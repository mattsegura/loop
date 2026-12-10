// The access that an agent gets with a yes (docs/arch-v2/PLAN.md 2.6d): the checks of the parts of Loop (`modules`)
// and the mounts of an app, the OAuth and device approvals end to end, and what the consent page shows and sends.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { test } from 'node:test';

import { MAX_AGENT_MOUNTS, modulesRefusal, mountsRefusal, storedModules, storedMounts } from '../lib/access-fields.mjs';
import { MOUNT_MODES } from '../lib/mcp/surface-compiler.mjs';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { hashAgentToken } from '../lib/agents.mjs';
import { AGENT_MODULE_KEYS, LoopStore } from '../lib/store.mjs';
import { isNativeCallback, reconnectableAgentsFor } from '../lib/routes/oauth-consent.mjs';
import { connectAgent } from '../public/ui/getin-agent.js';
import { consentAnswers, openPage } from './audit/probes/G7/live-app-fns.mjs';
import { localLoop, request } from './fixtures/loop-test-server.mjs';

test('the checks of modules and mounts take only the known parts and mount modes', () => {
  assert.deepEqual(AGENT_MODULE_KEYS, ['connections', 'vault', 'memory', 'skills']);
  assert.deepEqual(MOUNT_MODES, ['mount', 'yield', 'coexist']);
  for (const good of [undefined, null, {}, { vault: false }, { connections: true, memory: false }]) assert.equal(modulesRefusal(good), null);
  for (const bad of ['all', [], { web: false }, { vault: 'no' }, { vault: 0 }]) assert.match(modulesRefusal(bad), /modules must map/);
  assert.deepEqual(storedModules({ vault: false, memory: true }), { vault: false, memory: true });
  assert.equal(storedModules({}), null);
  assert.equal(storedModules(null), null);
  // builtinWeb turned off the built-in Web Feeds connection, which Loop no longer has: it is taken and dropped.
  assert.equal(modulesRefusal({ builtinWeb: false, vault: false }), null);
  assert.deepEqual(storedModules({ builtinWeb: false, vault: false }), { vault: false });
  assert.equal(storedModules({ builtinWeb: false }), null);

  for (const good of [undefined, null, {}, { github: 'yield', linear: 'coexist', notion: 'mount' }]) assert.equal(mountsRefusal(good), null);
  const many = Object.fromEntries(Array.from({ length: MAX_AGENT_MOUNTS + 1 }, (_, i) => [`c${i}`, 'yield']));
  for (const bad of ['yield', [], { github: 'hide' }, { ' ': 'yield' }, { ['a'.repeat(121)]: 'yield' }, { 'a\nb': 'yield' }, { constructor: 'yield' }, many]) {
    assert.match(mountsRefusal(bad), /mounts must map/);
  }
  assert.equal(mountsRefusal(Object.fromEntries(Array.from({ length: MAX_AGENT_MOUNTS }, (_, i) => [`c${i}`, 'yield']))), null);
  assert.deepEqual(storedMounts({ github: 'yield', linear: 'coexist', notion: 'mount' }), { github: 'yield', linear: 'coexist' });
  assert.equal(storedMounts({ notion: 'mount' }), null);
});

function makePkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url') };
}

/** An OAuth client of a local Loop: `start()` opens a consent request, `finish()` changes its code for a token. */
async function oauthClient(port, name) {
  const base = `http://127.0.0.1:${port}`;
  const redirectUri = 'http://localhost:54321/oauth-cb';
  const reg = await request(port, '/oauth/register', { method: 'POST', body: { client_name: name, redirect_uris: [redirectUri] } });
  assert.equal(reg.status, 201, reg.text);
  const clientId = reg.json.client_id;
  return {
    async start() {
      const pkce = makePkce();
      const query = new URLSearchParams({
        response_type: 'code', client_id: clientId, redirect_uri: redirectUri,
        code_challenge: pkce.challenge, code_challenge_method: 'S256', resource: `${base}/mcp`,
      });
      const auth = await request(port, `/oauth/authorize?${query}`);
      assert.equal(auth.status, 302, auth.text);
      return { txId: new URL(auth.headers.location, base).searchParams.get('loop-oauth'), pkce };
    },
    async finish(approved, pkce) {
      const code = new URL(approved.json.redirectUrl).searchParams.get('code');
      const tok = await request(port, '/oauth/token', {
        method: 'POST',
        body: { grant_type: 'authorization_code', code, code_verifier: pkce.verifier, redirect_uri: redirectUri, client_id: clientId },
      });
      assert.equal(tok.status, 200, tok.text);
      return tok.json.access_token;
    },
  };
}

test('the OAuth consent page sets the parts of Loop and the mounts, and shows them at the next sign-in', async (t) => {
  const { port, owner } = await localLoop(t);
  const client = await oauthClient(port, 'Hermes Agent');
  const approve = (txId, access) => owner(`/api/oauth/requests/${encodeURIComponent(txId)}/approve`, { method: 'POST', body: { access } });
  const agentNow = async () => (await owner('/api/agents')).json.agents.find((a) => a.name === 'Hermes Agent');

  const first = await client.start();
  const page = await owner(`/api/oauth/requests/${encodeURIComponent(first.txId)}`);
  assert.equal(page.status, 200);
  assert.equal(page.json.agentAccess, undefined);
  // A wrong value stops the approval, and the request stays open.
  const badModules = await approve(first.txId, { modules: { web: false } });
  assert.equal(badModules.status, 400);
  assert.match(badModules.json.error, /modules must map/);
  const badMounts = await approve(first.txId, { mounts: { github: 'hide' } });
  assert.equal(badMounts.status, 400);
  assert.match(badMounts.json.error, /mounts must map/);

  const libraryOnly = { connections: false, skills: false, vault: false };
  const ok = await approve(first.txId, { memoryAccess: 'read_write', modules: libraryOnly, mounts: { github: 'yield', notion: 'mount' } });
  assert.equal(ok.status, 200, ok.text);
  await client.finish(ok, first.pkce);
  let agent = await agentNow();
  assert.equal(agent.kind, 'hermes');
  assert.equal(agent.memoryAccess, 'read_write');
  assert.deepEqual(agent.modules, libraryOnly);
  assert.deepEqual(agent.mounts, { github: 'yield' });

  // The next sign-in shows what the Owner set. An approval without the two fields keeps them.
  const second = await client.start();
  const again = await owner(`/api/oauth/requests/${encodeURIComponent(second.txId)}`);
  assert.equal(again.json.agent.memoryAccess, 'read_write');
  assert.deepEqual(again.json.agentAccess.modules, libraryOnly);
  assert.deepEqual(again.json.agentAccess.mounts, { github: 'yield' });
  const keep = await approve(second.txId, { memoryAccess: 'read' });
  assert.equal(keep.status, 200, keep.text);
  await client.finish(keep, second.pkce);
  agent = await agentNow();
  assert.equal(agent.memoryAccess, 'read');
  assert.deepEqual(agent.modules, libraryOnly);
  assert.deepEqual(agent.mounts, { github: 'yield' });

  // "All" and no mounts clear both fields.
  const third = await client.start();
  const clear = await approve(third.txId, { modules: null, mounts: null });
  assert.equal(clear.status, 200, clear.text);
  await client.finish(clear, third.pkce);
  agent = await agentNow();
  assert.equal(agent.modules ?? null, null);
  assert.equal(agent.mounts ?? null, null);
  const fourth = await client.start();
  const empty = await owner(`/api/oauth/requests/${encodeURIComponent(fourth.txId)}`);
  assert.equal(empty.json.agentAccess.modules, null);
  assert.deepEqual(empty.json.agentAccess.mounts, {});
});

test('the device sign-in page sets the parts of Loop and the mounts of the apps that the Owner picks', async (t) => {
  const { port, owner } = await localLoop(t);
  const started = await request(port, '/oauth/device/code', {
    method: 'POST',
    body: { client_name: 'Loop CLI', agents: [{ id: 'hermes', name: 'Hermes' }, { id: 'codex', name: 'Codex' }] },
  });
  assert.equal(started.status, 200, started.text);
  const userCode = started.json.user_code;
  const page = await owner(`/api/oauth/device/${encodeURIComponent(userCode)}`);
  assert.equal(page.status, 200, page.text);
  assert.deepEqual(page.json.request.agents.map((a) => a.id), ['hermes', 'codex']);

  const approve = (access) => owner(`/api/oauth/device/${encodeURIComponent(userCode)}/approve`, { method: 'POST', body: { access, agents: ['hermes'] } });
  const bad = await approve({ mounts: { github: 'hide' } });
  assert.equal(bad.status, 400);
  assert.match(bad.json.error, /mounts must map/);
  assert.equal((await approve({ modules: { vault: 'off' } })).status, 400);
  const toolsOnly = { memory: false };
  const ok = await approve({ modules: toolsOnly, mounts: { github: 'coexist' } });
  assert.equal(ok.status, 200, ok.text);

  const token = await request(port, '/oauth/device/token', {
    method: 'POST',
    body: { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: started.json.device_code },
  });
  assert.equal(token.status, 200, token.text);
  assert.deepEqual(token.json.agents.map((a) => [a.id, a.kind]), [['hermes', 'hermes']]);
  const agent = (await owner('/api/agents')).json.agents.find((a) => a.kind === 'hermes');
  assert.deepEqual(agent.modules, toolsOnly);
  assert.deepEqual(agent.mounts, { github: 'coexist' });
});

const APPROVE = '/api/oauth/requests/tx1/approve';
const OVERVIEW = {
  mcps: [
    { id: 'github', name: 'GitHub', serviceKey: 'github', enabled: true, profiles: ['work'], tools: [] },
    { id: 'github_work', name: 'GitHub', serviceKey: 'github', accountLabel: 'Work', enabled: true, profiles: ['work'], tools: [] },
    { id: 'notion', name: 'Notion', serviceKey: 'notion', enabled: true, profiles: ['all'], tools: [] },
  ],
  agentKeys: [],
};
const openConsent = (t, data) => openPage(t, (view, ctx) => connectAgent(view, ctx, 'tx1'), consentAnswers({
  profileRecords: [{ id: 'all', name: 'General' }, { id: 'work', name: 'Work' }], ...data,
}, { '/api/overview?schemas=0': OVERVIEW }));

test('the consent page shows the apps and the Memory access of a new agent, and sends only what changed', async (t) => {
  const page = await openConsent(t, { request: { clientName: 'Hermes' } });
  assert.equal(page.title(), 'Connect Hermes to your Loop?');
  assert.match(page.text(), /It can use General, every app/);
  assert.match(page.text(), /Memory Reads and saves notes/);
  assert.match(page.text(), /The name is not verified\. Connect it only if you started this\./);
  assert.match(page.text(), /It can change your Loop/); // a new agent in General can manage Connections
  // The profiles open in place.
  await page.click('[data-act=open]');
  assert.deepEqual(page.all('[data-act=profile]').map((row) => [row.dataset.value, row.getAttribute('aria-checked')]), [['all', 'true'], ['work', 'false']]);
  await page.click('[data-act=profile][data-value=work]');
  assert.match(page.text(), /It can use Work, 1 app /, 'the two accounts of GitHub are one app');
  assert.doesNotMatch(page.text(), /It can change your Loop/);
  await page.click('[data-act=memory]');
  assert.match(page.text(), /Memory Does not see your notes/);
  await page.yes();
  assert.deepEqual(page.sent('POST', APPROVE), [{ profile: 'work', access: { memoryAccess: 'none' } }]);

  const unchanged = await openConsent(t, { request: { clientName: 'Hermes' } });
  await unchanged.yes();
  assert.deepEqual(unchanged.sent('POST', APPROVE), [{ profile: 'all' }]);

  const less = await openConsent(t, { request: { clientName: 'Hermes' } });
  await less.click('[data-act=changes]');
  await less.yes();
  assert.deepEqual(less.sent('POST', APPROVE), [{ profile: 'all', access: { canManage: false } }]);
});

test('the consent page starts from what an agent that signs in again has, and keeps its parts and mounts', async (t) => {
  const page = await openConsent(t, {
    request: { clientName: 'Hermes' },
    agent: { canManage: false, memoryAccess: 'read' },
    agentAccess: { profile: 'all', allowedConnections: ['github', 'notion'], allowedSkills: [], secrets: [], modules: { vault: false }, mounts: { notion: 'yield' } },
  });
  assert.equal(page.title(), 'Connect Hermes again?');
  assert.match(page.text(), /It keeps what you chose for it\./);
  assert.match(page.text(), /It can use General, 2 apps/);
  assert.match(page.text(), /Memory Reads your notes/);
  assert.match(page.text(), /The name is not verified\./);
  // The yes names no lists, parts or mounts, so Loop keeps them (the OAuth test above).
  await page.yes();
  assert.deepEqual(page.sent('POST', APPROVE), [{ profile: 'all' }]);
});

test('a new client id of an app reconnects the agent that the Owner picks, and keeps its Vault keys and rights', async (t) => {
  const { port, owner } = await localLoop(t);
  const approve = (txId, body) => owner(`/api/oauth/requests/${encodeURIComponent(txId)}/approve`, { method: 'POST', body });
  const cursors = async () => (await owner('/api/agents')).json.agents.filter((a) => /^Cursor/.test(a.name));

  const first = await oauthClient(port, 'Cursor');
  const one = await first.start();
  const ok = await approve(one.txId, {});
  assert.equal(ok.status, 200, ok.text);
  await first.finish(ok, one.pkce);
  const [agent] = await cursors();
  const set = await owner(`/api/agents/${agent.id}`, { method: 'PATCH', body: { secrets: ['DESIGN_KEY'], memoryAccess: 'read', canManage: false } });
  assert.equal(set.status, 200, set.text);

  // The app registers again (a new client id): the page offers the agent that exists, and nothing joins by itself.
  const second = await oauthClient(port, 'Cursor');
  const two = await second.start();
  const page = await owner(`/api/oauth/requests/${encodeURIComponent(two.txId)}`);
  assert.equal(page.json.agent, undefined);
  assert.deepEqual(page.json.existingAgents, [{ id: agent.id, name: 'Cursor', kind: 'cursor', profile: 'all', canManage: false, memoryAccess: 'read', secretsCount: 1, toolGrants: false }]);
  const wrong = await approve(two.txId, { existingAgentId: 'agent_nope' });
  assert.equal(wrong.status, 400);
  const yes = await approve(two.txId, { profile: 'all', existingAgentId: agent.id });
  assert.equal(yes.status, 200, yes.text);
  const token = await second.finish(yes, two.pkce);
  assert.ok(token);
  const after = await cursors();
  assert.deepEqual(after.map((a) => a.id), [agent.id], 'no "Cursor (2)"');
  assert.deepEqual(after[0].secrets, ['DESIGN_KEY']);
  assert.equal(after[0].memoryAccess, 'read');
  assert.equal(after[0].canManage, false);

  // A turned-off agent is not offered and cannot be named.
  const off = await owner(`/api/agents/${agent.id}`, { method: 'PATCH', body: { enabled: false } });
  assert.equal(off.status, 200, off.text);
  const third = await oauthClient(port, 'Cursor');
  const three = await third.start();
  assert.equal((await owner(`/api/oauth/requests/${encodeURIComponent(three.txId)}`)).json.existingAgents, undefined);
  assert.equal((await approve(three.txId, { existingAgentId: agent.id })).status, 400);
  // An app of another kind never sees it.
  const other = await oauthClient(port, 'Some Tool');
  const four = await other.start();
  assert.equal((await owner(`/api/oauth/requests/${encodeURIComponent(four.txId)}`)).json.existingAgents, undefined);
});

test('only an app on this computer may reconnect an agent: a remote callback never takes one over', () => {
  const agents = [
    { id: 'agent_c', name: 'Cursor', kind: 'cursor', enabled: true },
    { id: 'agent_tmp', name: 'Cursor temp', kind: 'cursor', enabled: true, ephemeral: true },
  ];
  for (const cb of ['http://127.0.0.1:5173/cb', 'http://localhost:1/cb', 'http://[::1]:9/cb', 'cursor://anysphere.cursor-mcp/oauth/callback']) {
    assert.equal(isNativeCallback(cb), true, cb);
    assert.deepEqual(reconnectableAgentsFor(agents, 'Cursor', cb).map((a) => a.id), ['agent_c'], cb);
  }
  // Any website can say that it is "Cursor": an https or remote http callback, or an unsafe scheme, gets a new agent.
  for (const cb of ['https://evil.example/cb', 'https://cursor.com/cb', 'http://evil.example/cb', 'javascript:alert(1)', 'data:text/html,x', '', null]) {
    assert.equal(isNativeCallback(cb), false, String(cb));
    assert.deepEqual(reconnectableAgentsFor(agents, 'Cursor', cb), [], String(cb));
  }
  assert.deepEqual(reconnectableAgentsFor(agents, 'Some Tool', 'http://127.0.0.1:1/cb'), [], 'an app that Loop does not know');
});

test('the store reconnects only an enabled, lasting agent that the Owner named, and never moves another binding', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-reconnect-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = new LoopStore(dir);
  const bind = (clientId, existingAgentId, extra = {}) => store.bindOAuthAgent({
    name: 'Pi Coding Agent', kind: 'pi', clientId, profile: 'all', tokenHash: hashAgentToken(`loop_${clientId}_${Math.random()}`), tokenHint: 'x', existingAgentId, ...extra,
  }, async () => {});
  const pi = await store.addAgent({ name: 'pi', kind: 'pi', secrets: ['KEY_A'], canManage: false, memoryAccess: 'read' });
  const temp = await store.addAgent({ name: 'pi temp', kind: 'pi', ephemeral: true, expiresAt: new Date(Date.now() + 60_000).toISOString() });
  const off = await store.addAgent({ name: 'pi off', kind: 'pi', enabled: false });
  const paired = await store.addAgent({ name: 'pi paired', kind: 'pi' });
  await store.updateAgent(paired.id, { oauthClientId: 'paired:dev_0123456789abcdef:pi' });
  for (const id of [temp.id, off.id, paired.id, 'agent_missing']) {
    await assert.rejects(bind('client-x', id), /cannot be reconnected/, id);
  }
  const before = (await store.listAgents()).length;
  const joined = await bind('client-1', pi.id);
  assert.equal(joined.id, pi.id);
  assert.equal(joined.name, 'pi');
  assert.equal(joined.oauthClientId, 'client-1');
  assert.deepEqual(joined.secrets, ['KEY_A']);
  assert.equal(joined.memoryAccess, 'read');
  assert.equal(joined.canManage, false);
  assert.equal((await store.listAgents()).length, before);
  // Without existingAgentId a new client id makes a new agent; and an exact match for another agent wins nothing.
  const fresh = await bind('client-2', null);
  assert.notEqual(fresh.id, pi.id);
  await assert.rejects(bind('client-2', pi.id), /already connected as another agent/);
});
