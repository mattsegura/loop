// The state of Loop's own OAuth server in SQLite (lib/storage/oauth-state.mjs, arch-v2 step 1.8):
// a one-time import of the old JSON files, no silent eviction at 10,000 tokens, an atomic rotation,
// and replay details that survive a restart.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { McpOAuthServer, hashRefreshToken } from '../lib/mcp-oauth.mjs';
import { OAuthStateStore } from '../lib/storage/oauth-state.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';

const WS_A = 'a'.repeat(64);
const WS_B = 'b'.repeat(64);
const REDIRECT = 'http://127.0.0.1:51999/cb';

async function tempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-oauth-state-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function issue(server, { agentId = 'agent-1', clientId = 'client-1', workspaceId = WS_A, familyId = null, now = Date.now() } = {}) {
  return server.issueRefreshToken({ agentId, clientId, clientName: 'Test app', workspaceId, familyId, now });
}

test('an older Loop\'s JSON files are imported once, then kept as .migrated backups', async (t) => {
  const dir = await tempDir(t);
  const now = Date.now();
  const liveRaw = 'loop_rt_legacy_live_token';
  const usedRaw = 'loop_rt_legacy_used_token';
  const expiredRaw = 'loop_rt_legacy_expired_token';
  await writeFile(path.join(dir, 'oauth-clients.json'), JSON.stringify({
    version: 1,
    clients: [
      { client_id: 'loop_client_old', client_name: 'Old app', redirect_uris: [REDIRECT], confirmed: true, createdAt: now - 1000 },
      { client_id: 'loop_client_bad', client_name: 'Bad app', redirect_uris: [] },
    ],
  }));
  await writeFile(path.join(dir, 'oauth-refresh.json'), JSON.stringify({
    version: 1,
    tokens: [
      { hash: hashRefreshToken(liveRaw), familyId: 'fam_legacy', clientId: 'loop_client_old', agentId: 'agent-1', workspaceId: WS_A, issuedAt: now - 1000, expiresAt: null },
      { hash: hashRefreshToken(expiredRaw), familyId: 'fam_old', clientId: 'loop_client_old', issuedAt: now - 5000, expiresAt: now - 1 },
      { hash: 'not-a-hash', familyId: 'fam_x', clientId: 'loop_client_old' },
    ],
    used: [{ hash: hashRefreshToken(usedRaw), familyId: 'fam_legacy', usedAt: now - 500 }],
  }));

  const server = new McpOAuthServer(dir);
  assert.equal(server.clients.get('loop_client_old')?.confirmed, true, 'the client came over');
  assert.equal(server.clients.has('loop_client_bad'), false, 'a bad client was left out');
  assert.deepEqual(new OAuthStateStore(dir).counts(), { clients: 1, live: 1, used: 1 });
  const files = (await readdir(dir)).sort();
  assert.ok(files.includes('oauth-clients.json.migrated') && files.includes('oauth-refresh.json.migrated'));
  assert.equal(files.includes('oauth-refresh.json'), false);

  // A JSON file that shows up later (for example from a rollback) is not imported a second time.
  await writeFile(path.join(dir, 'oauth-clients.json'), JSON.stringify({
    version: 1,
    clients: [{ client_id: 'loop_client_late', client_name: 'Late app', redirect_uris: [REDIRECT], createdAt: now }],
  }));
  assert.equal(new McpOAuthServer(dir).clients.has('loop_client_late'), false);

  const rotated = server.exchangeRefreshToken({ refresh_token: liveRaw, client_id: 'loop_client_old' }, { now });
  assert.equal(rotated.familyId, 'fam_legacy', 'the imported token works');
  assert.throws(() => server.exchangeRefreshToken({ refresh_token: expiredRaw }, { now }), /invalid or expired/);

  // The imported used token is a replay: it ends the family, so the new token stops working too.
  assert.throws(() => server.exchangeRefreshToken({ refresh_token: usedRaw }, { now }), (err) => err.replay === true);
  assert.throws(() => server.exchangeRefreshToken({ refresh_token: rotated.refreshToken }, { now }), /invalid or expired/);
});

test('more than 10,000 live refresh tokens: the oldest one still works', () => {
  const server = new McpOAuthServer(null);
  const now = Date.now();
  const first = issue(server, { agentId: 'agent-first', now: now - 10_000 });
  for (let i = 0; i < 10_050; i += 1) issue(server, { agentId: `agent-${i}`, now: now - 9_000 + i });
  assert.equal(server._state.counts().live, 10_051);
  const rotated = server.exchangeRefreshToken({ refresh_token: first.refreshToken }, { now });
  assert.equal(rotated.agentId, 'agent-first');
});

test('a rotation is one transaction: a failed write keeps the old token valid', () => {
  const server = new McpOAuthServer(null);
  const now = Date.now();
  const first = issue(server, { now });
  const realPut = server._state.putRefresh.bind(server._state);
  server._state.putRefresh = () => {
    throw new Error('disk full');
  };
  assert.throws(() => server.exchangeRefreshToken({ refresh_token: first.refreshToken }, { now: now + 1 }), /disk full/);
  server._state.putRefresh = realPut;
  assert.equal(server._state.getUsed(hashRefreshToken(first.refreshToken)), null, 'the old token was not marked used');
  const retried = server.exchangeRefreshToken({ refresh_token: first.refreshToken }, { now: now + 2 });
  assert.match(retried.refreshToken, /^loop_rt_/);
});

test('after a restart, a retry inside the stored grace keeps the family; a reuse after it names its agent, app and workspace', async (t) => {
  const dir = await tempDir(t);
  const now = Date.now();
  const before = new McpOAuthServer(dir);
  const first = issue(before, { agentId: 'agent-7', clientId: 'client-7', workspaceId: WS_B, now });
  const second = before.exchangeRefreshToken({ refresh_token: first.refreshToken }, { now: now + 1 });

  // The answer of the first exchange is gone with the restart, but the grace window is on disk: the same
  // client retries, so Loop refuses only this token and keeps the family.
  const after = new McpOAuthServer(dir);
  assert.throws(
    () => after.exchangeRefreshToken({ refresh_token: first.refreshToken }, { now: now + 2 }),
    (err) => err.replay !== true && /newest refresh token/.test(err.message) && err.agentId === 'agent-7' && err.workspaceId === WS_B,
  );
  const third = after.exchangeRefreshToken({ refresh_token: second.refreshToken }, { now: now + 3 });
  assert.match(third.refreshToken, /^loop_rt_/, 'the family lives on');

  // After the grace window, a reuse is a replay: it names the agent, app and workspace, and ends the family.
  const late = now + after.refreshGraceMs + 10;
  assert.throws(
    () => after.exchangeRefreshToken({ refresh_token: first.refreshToken }, { now: late }),
    (err) => err.replay === true && err.agentId === 'agent-7' && err.clientId === 'client-7' && err.workspaceId === WS_B,
  );
  assert.throws(
    () => after.exchangeRefreshToken({ refresh_token: third.refreshToken }, { now: late + 1 }),
    /invalid or expired/,
    'the replay ended the whole family',
  );
});

test('revoke: by agent and workspace, by app, and by one token with its family', () => {
  const server = new McpOAuthServer(null);
  const now = Date.now();
  const a1 = issue(server, { agentId: 'agent-a', clientId: 'client-x', workspaceId: WS_A, now });
  const a2 = issue(server, { agentId: 'agent-a', clientId: 'client-x', workspaceId: WS_B, now });
  const b1 = issue(server, { agentId: 'agent-b', clientId: 'client-y', workspaceId: WS_A, now });
  const b2 = issue(server, { agentId: 'agent-b', clientId: 'client-y', workspaceId: WS_A, familyId: b1.familyId, now });
  const live = (tok) => server._state.getRefresh(hashRefreshToken(tok.refreshToken)) !== null;

  assert.equal(server.revokeRefreshTokens({ agentId: 'agent-a', workspaceId: WS_A }), 1);
  assert.deepEqual([live(a1), live(a2), live(b1), live(b2)], [false, true, true, true]);
  assert.ok(server._state.getUsed(hashRefreshToken(a1.refreshToken)), 'a revoked token is kept as used');

  assert.equal(server.revokeRefreshTokens({ token: b1.refreshToken }), 1, 'the given token goes, and the rest of its family counts');
  assert.deepEqual([live(b1), live(b2)], [false, false]);

  assert.equal(server.revokeRefreshTokens({ clientId: 'client-x' }), 1);
  assert.equal(live(a2), false);
  assert.equal(server.peekRefreshWorkspace(a2.refreshToken), undefined);
});

test('cleanup: expired tokens and old used tokens go; above a limit the oldest go first', () => {
  const store = new OAuthStateStore(null);
  const now = Date.now();
  const entry = (n, extra = {}) => ({ familyId: `fam_${n}`, clientId: 'c', agentId: null, issuedAt: now - 100 + n, expiresAt: null, ...extra });
  store.putRefresh('h-expired', entry(0, { expiresAt: now - 1 }));
  for (let n = 1; n <= 5; n += 1) store.putRefresh(`h-${n}`, entry(n));
  store.putUsed('u-old', { familyId: 'fam_1', usedAt: now - 40 * 86_400_000 });
  store.putUsed('u-new', { familyId: 'fam_1', usedAt: now });
  const removed = store.prune({ now, usedBefore: now - 30 * 86_400_000, maxLive: 3, maxUsed: 10 });
  assert.deepEqual(removed, { expired: 1, evicted: 2, used: 1 });
  assert.equal(store.getRefresh('h-1'), null, 'the oldest live token went first');
  assert.ok(store.getRefresh('h-5'));
  assert.equal(store.getUsed('u-old'), null);
  assert.ok(store.getUsed('u-new'));
});
