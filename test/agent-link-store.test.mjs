// Agent links in hub.db (lib/agent-handoff.mjs, arch-v2 step 1.8): a claim is on disk before the agent
// gets its token, so a stop of Loop never makes a used code valid again.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { AgentHandoffStore, normalizeClaimCode } from '../lib/agent-handoff.mjs';
import { closeWorkspaceDbsInDir, openWorkspaceDb } from '../lib/storage/workspace-db.mjs';

const WS = 'c'.repeat(64);

async function tempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-agent-links-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

const storeIn = (dir) => new AgentHandoffStore({ file: path.join(dir, 'agent-links.json') });
const linkRows = (dir) => Number(openWorkspaceDb(path.join(dir, 'hub.db')).prepare('SELECT COUNT(*) AS n FROM agent_links').get().n);
const makeLink = (store, agentId = 'agent-1') =>
  store.create({ workspaceId: WS, agentId, name: 'Field bot', agentKind: 'claude-code', origin: 'https://loop.example.test' });

test('a claim is on disk before the token goes out: after a stop, the code is used', async (t) => {
  const dir = await tempDir(t);
  const before = storeIn(dir);
  const link = makeLink(before);
  await before.flush(); // the link is on disk (the old JSON store also got this far)
  const claimed = before.claim({ id: link.id, claimCode: link.claimCode });
  assert.equal(claimed.agentId, 'agent-1');

  // No flush() after the claim: as if Loop stopped here. The old JSON store wrote the claim later,
  // so its next start found the code open, and a second agent could claim it.
  const after = storeIn(dir);
  assert.throws(
    () => after.claim({ id: link.id, claimCode: link.claimCode }),
    (err) => err.code === 'HANDOFF_ALREADY_CLAIMED',
  );
});

test('a claim that Loop cannot write fails, and the code stays open', async (t) => {
  const dir = await tempDir(t);
  const store = storeIn(dir);
  const link = makeLink(store);
  const saveLink = store._saveLink.bind(store);
  store._saveLink = () => {
    throw new Error('disk full');
  };
  assert.throws(() => store.claim({ id: link.id, claimCode: link.claimCode }), (err) => err.code === 'HANDOFF_UNAVAILABLE' && err.status === 503);
  store._saveLink = saveLink;
  assert.equal(store.claim({ id: link.id, claimCode: link.claimCode }).agentId, 'agent-1');
});

test('agent-links.json of an older Loop is imported once and kept as a backup', async (t) => {
  const dir = await tempDir(t);
  const now = Date.now();
  const code = 'LPAG-ABCD-EFGH-JKLM';
  const hash = createHash('sha256').update(normalizeClaimCode(code), 'utf8').digest('hex');
  const link = {
    id: 'abcdefghjkmnpq', claimCodeHash: hash, workspaceId: WS, name: 'Old bot', agentKind: 'other', profile: 'all',
    canManage: false, memoryAccess: 'read_write', createdBy: 'Owner', createdAt: now - 1000, expiresAt: now + 3_600_000,
    claimedAt: null, claimedAgentId: null, agentId: 'agent-old', from: '',
  };
  const ended = { ...link, id: 'qpnmkjhgfedcba', claimCodeHash: 'f'.repeat(64), expiresAt: now - 1 };
  await writeFile(path.join(dir, 'agent-links.json'), JSON.stringify({ links: [link, ended] }));

  const store = storeIn(dir);
  assert.equal(linkRows(dir), 1, 'the ended link was left out');
  assert.ok((await readdir(dir)).includes('agent-links.json.migrated'));
  assert.equal(store.claim({ id: link.id, claimCode: code }).agentId, 'agent-old');
  assert.throws(() => storeIn(dir).claim({ id: link.id, claimCode: code }), (err) => err.code === 'HANDOFF_ALREADY_CLAIMED');
});

test('an ended link leaves the database; a new link for the same agent replaces the old one', async (t) => {
  const dir = await tempDir(t);
  const store = storeIn(dir);
  makeLink(store, 'agent-a');
  const second = makeLink(store, 'agent-a');
  makeLink(store, 'agent-b');
  assert.equal(linkRows(dir), 2, 'one open link for each agent');
  assert.equal(store.revokeLink(WS, 'agent-b'), true);
  assert.equal(linkRows(dir), 1);
  assert.equal(storeIn(dir).claim({ id: second.id, claimCode: second.claimCode }).agentId, 'agent-a');
});
