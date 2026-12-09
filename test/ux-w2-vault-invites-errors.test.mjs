// Wave 2A of the Loop UX friction audit:
//   P1-3  a new server that takes only an API key (api_key_only) gives the owner one Loop page (setupUrl).
//   P1-7  the Vault capture form can set who may use a new key (credential mode) and its kind.
//   P2-3  an invite link that the owner approved can be copied without a second question; a full billingUrl.
//   P2-4  refusals keep their words and add { code, field?, keys?, ownerUrl } in structuredContent.
// Every security rule stays: agents see only placeholders, never widen their own access, and never skip a question.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { parseHTML } from 'linkedom';

import { handleSave, ownerPageUrl, refusalResult } from '../lib/mcp/handlers/save.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';
import { HOSTED_HOST, hostedLoop, mcpClient, request, toolJson, localLoop as fixtureLocalLoop } from './fixtures/loop-test-server.mjs';

const PASSWORD = 'test-password-123';

async function tempDir(t, prefix) {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeAllWorkspaceDbs();
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  return dir;
}

async function localLoop(t, { upstreamFetch } = {}) {
  const dataDir = await tempDir(t, 'loop-ux-w2-');
  const srv = await startServer({
    port: 0,
    dataDir,
    authMode: 'local-test',
    detectLocalAgents: false,
    seedBuiltins: false,
    upstreamFetch: upstreamFetch || (async () => Response.json({ ok: true })),
  });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Connection: 'close' },
    body: JSON.stringify({ password: PASSWORD }),
  });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const owner = async (route, method = 'GET', body) => {
    const r = await fetch(`${base}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: cookie, Connection: 'close' },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* text */ }
    return { status: r.status, json, text };
  };
  const makeAgent = async (opts = {}) => {
    const made = await owner('/api/agents', 'POST', {
      name: opts.name || 'Helper',
      kind: 'claude-code',
      canManage: opts.canManage ?? true,
      ...(opts.profile ? { profile: opts.profile } : {}),
      ...(opts.modules ? { modules: opts.modules } : {}),
    });
    assert.equal(made.status, 201, made.text);
    let rpcId = 0;
    const call = async (name, args) => {
      const r = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${made.json.token}`,
          Connection: 'close',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method: 'tools/call', params: { name, arguments: args } }),
      });
      const result = (await r.json()).result;
      return { ...result, text: (result?.content || []).map((c) => c.text).join('\n') };
    };
    return { id: made.json.agent.id, token: made.json.token, call };
  };
  const conns = async () => (await owner('/api/mcps')).json.mcps;
  const secrets = async () => (await owner('/api/vault')).json.secrets;
  return { base, port: srv.port, dataDir, owner, makeAgent, conns, secrets };
}

function formIdFromUrl(rawUrl) {
  const m = /^#vault\?capture=([0-9a-f]{48})$/.exec(new URL(rawUrl).hash);
  assert.ok(m, `expected #vault?capture=<48hex>, got ${rawUrl}`);
  return m[1];
}

// An MCP server on this computer that takes only an API key: 401 without one, and no OAuth metadata anywhere.
async function apiKeyOnlyServer(t) {
  const seen = [];
  const srv = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization || '' });
    req.resume();
    if (req.url.startsWith('/.well-known/')) {
      res.writeHead(404, { 'Content-Type': 'application/json', Connection: 'close' });
      res.end('{}');
      return;
    }
    res.writeHead(401, { 'Content-Type': 'application/json', Connection: 'close' });
    res.end(JSON.stringify({ error: 'missing api key' }));
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => srv.close(() => resolve())));
  return { url: `http://127.0.0.1:${srv.address().port}/mcp`, seen };
}

// Calls loop__save as the agent; a question for the owner (a private address) is approved once, then the call repeats.
async function saveWithOwnerYes(loop, agent, args) {
  let res = await agent.call('loop__save', args);
  const first = res.structuredContent || (() => { try { return JSON.parse(res.text); } catch { return null; } })();
  if (first?.status === 'approval_required' && first.approvalId) {
    const ok = await loop.owner(`/api/approvals/${encodeURIComponent(first.approvalId)}/approve`, 'POST', {});
    assert.equal(ok.status, 200, ok.text);
    res = await agent.call('loop__save', { ...args, approvalId: first.approvalId });
  }
  return res;
}

// ---- P2-4: the shape of a refusal ----

test('P2-4: refusalResult keeps the words and adds code, field, keys and ownerUrl', () => {
  const access = { agent: { id: 'muse' }, dashboardUrl: 'https://loop.example/' };
  const out = refusalResult('Only the Loop owner can set "remoteAccess", in the Loop dashboard.', {
    code: 'owner_only_field',
    field: 'remoteAccess',
    keys: [],
    ownerUrl: ownerPageUrl(access, 'connection', 'notes'),
  });
  assert.equal(out.isError, true);
  assert.equal(out.content[0].text, 'Only the Loop owner can set "remoteAccess", in the Loop dashboard.');
  assert.deepEqual(out.structuredContent, {
    error: 'Only the Loop owner can set "remoteAccess", in the Loop dashboard.',
    code: 'owner_only_field',
    field: 'remoteAccess',
    ownerUrl: 'https://loop.example/#connections?conn=notes',
  });
  assert.equal(ownerPageUrl(access, 'agent', 'muse'), 'https://loop.example/#agents?agent=muse&tab=access');
  assert.equal(ownerPageUrl(access, 'vault', 'K 1'), 'https://loop.example/#vault?key=K%201');
  assert.equal(ownerPageUrl(access, 'billing'), 'https://loop.example/#settings?tab=billing');
  assert.equal(ownerPageUrl({ ...access, memberAgent: true }, 'connection', 'notes'), null, "a guest's agent never gets the owner's pages");
  assert.equal(ownerPageUrl(access, 'nothing'), null);
});

test('P2-4: connection refusals carry a code, the field or keys, and a link to the owner page', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'OWNER_KEY', value: 'owner_value_123456' });
  const made = await loop.owner('/api/mcps', 'POST', { name: 'Svc', transport: 'rest', url: 'https://svc.example/v1' });
  assert.equal(made.status, 201, made.text);
  const connId = made.json.mcp.id;
  const agent = await loop.makeAgent({ name: 'Muse' });

  // A field that only the owner sets.
  const remote = await agent.call('loop__save', { type: 'connection', id: connId, data: { remoteAccess: 'remote_auto' } });
  assert.equal(remote.isError, true);
  assert.match(remote.text, /Only the Loop owner can set "remoteAccess"/);
  assert.equal(remote.structuredContent.code, 'owner_only_field');
  assert.equal(remote.structuredContent.field, 'remoteAccess');
  assert.equal(remote.structuredContent.ownerUrl, `${loop.base}/#connections?conn=${connId}`);

  // An approval rule.
  const approval = await agent.call('loop__save', { type: 'connection', id: connId, data: { approval: 'allow' } });
  assert.equal(approval.isError, true);
  assert.match(approval.text, /Agents cannot change approval policies/);
  assert.deepEqual(
    [approval.structuredContent.code, approval.structuredContent.field, approval.structuredContent.ownerUrl],
    ['owner_only_field', 'approval', `${loop.base}/#connections?conn=${connId}`],
  );

  // A key that the agent does not have: the keys, and the agent's access page.
  // (An MCP server with a missing key also gets the setup page; the refusal keeps the same code.)
  const notShared = await agent.call('loop__save', { type: 'connection', data: { name: 'Mcp', transport: 'http', url: 'https://notes.example/mcp', headers: { 'X-Api-Key': '{{vault:OWNER_KEY}}' } } });
  assert.equal(notShared.isError, true);
  assert.equal(notShared.structuredContent.code, 'SECRET_NOT_SHARED');
  assert.deepEqual(notShared.structuredContent.missingSecrets, ['OWNER_KEY']);
  const noVault = await loop.makeAgent({ name: 'No vault', modules: { vault: false } });
  const plainNotShared = await noVault.call('loop__save', { type: 'connection', data: { name: 'Mcp', transport: 'http', url: 'https://notes.example/mcp', headers: { 'X-Api-Key': '{{vault:OWNER_KEY}}' } } });
  assert.equal(plainNotShared.isError, true);
  assert.match(plainNotShared.text, /OWNER_KEY.*(?:has|have) not been shared with this agent/);
  assert.deepEqual(plainNotShared.structuredContent, {
    error: plainNotShared.text,
    code: 'SECRET_NOT_SHARED',
    keys: ['OWNER_KEY'],
    ownerUrl: `${loop.base}/#agents?agent=${noVault.id}&tab=access`,
  });

  // A Vault item locked to another website.
  await loop.owner('/api/vault/OWNER_KEY', 'PATCH', { allowedSinks: ['https://elsewhere.example'] });
  const grant = await loop.owner(`/api/agents/${agent.id}`, 'PATCH', { secrets: ['OWNER_KEY'] });
  assert.equal(grant.status, 200, grant.text);
  const locked = await agent.call('loop__save', { type: 'connection', id: connId, data: { headers: { 'X-Api-Key': '{{vault:OWNER_KEY}}' } } });
  assert.equal(locked.isError, true);
  assert.match(locked.text, /bound to another destination/);
  assert.equal(locked.structuredContent.code, 'VAULT_SINK_MISMATCH');
  assert.equal(locked.structuredContent.reason, 'secret_bound_elsewhere');
  assert.equal(locked.structuredContent.vaultUrl, `${loop.base}/#vault?key=OWNER_KEY`);

  // No secret is in any refusal.
  for (const res of [remote, approval, notShared, plainNotShared, locked]) {
    assert.doesNotMatch(JSON.stringify(res), /owner_value_123456/);
  }
});

test('P2-4: an agent limited to a project, and an agent that cannot manage, get their access page', async (t) => {
  const loop = await localLoop(t);
  const proj = await loop.owner('/api/profiles', 'POST', { name: 'Trip' });
  assert.equal(proj.status, 201, proj.text);
  const made = await loop.owner('/api/mcps', 'POST', { name: 'Home svc', transport: 'rest', url: 'https://home.example/v1' });
  assert.equal(made.status, 201, made.text);

  const scoped = await loop.makeAgent({ name: 'Trip bot', profile: proj.json.profile.id });
  const scopedRes = await scoped.call('loop__save', { type: 'connection', data: { name: 'Away', transport: 'rest', url: 'https://away.example/v1', profiles: ['all'] } });
  assert.equal(scopedRes.isError, true);
  assert.match(scopedRes.text, /limited to the "trip" profile/);
  assert.equal(scopedRes.structuredContent.code, 'profile_scope');
  assert.equal(scopedRes.structuredContent.field, 'profiles');
  assert.equal(scopedRes.structuredContent.ownerUrl, `${loop.base}/#agents?agent=${scoped.id}&tab=access`);

  const reader = await loop.makeAgent({ name: 'Reader', canManage: false });
  const readerRes = await reader.call('loop__save', { type: 'connection', id: made.json.mcp.id, data: { description: 'changed' } });
  assert.equal(readerRes.isError, true);
  assert.match(readerRes.text, /not allowed to change one that is in Loop|not allowed to change Loop items/);
  assert.equal(readerRes.structuredContent.code, 'agent_cannot_manage');
  assert.equal(readerRes.structuredContent.field, 'canManage');
  assert.equal(readerRes.structuredContent.ownerUrl, `${loop.base}/#agents?agent=${reader.id}&tab=access`);
  // The refusal changes nothing: the agent still cannot manage.
  const after = (await loop.owner('/api/agents')).json.agents.find((a) => a.id === reader.id);
  assert.equal(after.canManage, false);
});

// ---- P1-7: who may use a new key, and its kind ----

test('P1-7: Vault.capture keeps the fast default and takes a credential mode and a kind', async (t) => {
  const dir = await tempDir(t, 'loop-ux-w2-vault-');
  const vault = new Vault(dir);
  const plain = await vault.capture('plain_value_123456', { label: 'Plain', type: 'api_key', profile: 'all' });
  const plainMeta = await vault.getMeta(plain.key);
  assert.equal(plainMeta.credential ?? null, null, 'the default is a Workspace credential (not stored)');
  assert.equal(plainMeta.kind ?? null, null);

  const own = await vault.capture('own_value_123456', { label: 'Own', type: 'api_key', profile: 'all', credential: { mode: 'person_own' }, kind: 'explicit_arg_secret' });
  const ownMeta = await vault.getMeta(own.key);
  assert.deepEqual(ownMeta.credential, { mode: 'person_own', holder: 'owner' });
  assert.equal(ownMeta.kind, 'explicit_arg_secret');
  assert.deepEqual(own.credential, { mode: 'person_own', holder: 'owner' });

  await assert.rejects(
    vault.capture('guest_value_123456', { label: 'G', type: 'api_key', profile: 'all', credential: { mode: 'person_own', holder: 'guest:0123456789abcdef' } }),
    /belongs to the owner/i,
  );
  await assert.rejects(vault.capture('bad_kind_123456', { label: 'K', type: 'api_key', profile: 'all', kind: 'everything' }), /kind/);

  // A bad rule does not use up the form.
  const form = vault.openCaptureForm({ label: 'Form', type: 'api_key', profile: 'all' });
  await assert.rejects(vault.submitCaptureForm(form, 'form_value_123456', { credential: { mode: 'nobody' } }), /credential\.mode/);
  const ok = await vault.submitCaptureForm(form, 'form_value_123456', { credential: { mode: 'delegated_step_up' } });
  assert.deepEqual((await vault.getMeta(ok.key)).credential, { mode: 'delegated_step_up', holder: 'owner' });
});

// Step-up is a Guard step for each use, so it needs a Vault PIN to exist. The owner types no PIN to set it.
test('P1-7: the capture form sets who can use a new key; Step-up needs a Vault PIN to exist; guests are refused', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Antigravity' });
  const open = async (purpose) => {
    const req = await agent.call('loop__save', { type: 'api_key', action: 'capture', id: purpose });
    assert.notEqual(req.isError, true, req.text);
    return formIdFromUrl(req.structuredContent.formUrl);
  };

  // The fast path is unchanged: no rule, a Workspace credential.
  const fast = await open('Fast key');
  const fastRes = await loop.owner('/api/vault/capture', 'POST', { form: fast, value: 'fast_value_123456', allowAgent: true });
  assert.equal(fastRes.status, 201, fastRes.text);
  const fastItem = (await loop.secrets()).find((s) => s.key === fastRes.json.key);
  assert.equal(fastItem.credential ?? null, null);

  // Only this agent, for tool arguments.
  const mine = await open('Agent key');
  const mineRes = await loop.owner('/api/vault/capture', 'POST', {
    form: mine, value: 'agent_value_123456', allowAgent: true,
    credential: { mode: 'bot_dedicated', holder: `agent:${agent.id}` }, kind: 'explicit_arg_secret',
  });
  assert.equal(mineRes.status, 201, mineRes.text);
  const mineItem = (await loop.secrets()).find((s) => s.key === mineRes.json.key);
  assert.deepEqual(mineItem.credential, { mode: 'bot_dedicated', holder: `agent:${agent.id}` });
  assert.equal(mineItem.kind, 'explicit_arg_secret');
  assert.equal(mineRes.json.grantsAdded, true);

  // Refusals come before the form is used: the same form still works after each.
  const form = await open('Careful key');
  const guest = await loop.owner('/api/vault/capture', 'POST', { form, value: 'g_value_123456', credential: { mode: 'person_own', holder: 'guest:0123456789abcdef' } });
  assert.equal(guest.status, 400);
  assert.match(guest.json.error, /belongs to the owner/i);
  const noAgent = await loop.owner('/api/vault/capture', 'POST', { form, value: 'n_value_123456', credential: { mode: 'bot_dedicated', holder: 'agent:nobody_here' } });
  assert.equal(noAgent.status, 400);
  const badKind = await loop.owner('/api/vault/capture', 'POST', { form, value: 'k_value_123456', kind: 'anything' });
  assert.equal(badKind.status, 400);
  const noPin = await loop.owner('/api/vault/capture', 'POST', { form, value: 's_value_123456', credential: { mode: 'delegated_step_up' } });
  assert.equal(noPin.status, 409, noPin.text);
  assert.equal(noPin.json.code, 'guard_no_password');
  assert.equal((await loop.owner('/api/auth/vault-pin', 'POST', { next: '246810' })).status, 200);
  const stepUp = await loop.owner('/api/vault/capture', 'POST', { form, value: 's_value_123456', credential: { mode: 'delegated_step_up' } });
  assert.equal(stepUp.status, 201, stepUp.text);
  const stepItem = (await loop.secrets()).find((s) => s.key === stepUp.json.key);
  assert.deepEqual(stepItem.credential, { mode: 'delegated_step_up', holder: 'owner' });
  // The raw value never comes back.
  assert.doesNotMatch(JSON.stringify(stepUp.json), /s_value_123456/);
});

test('P1-7: a setup form takes a rule for a new key only, and never makes a connection key a tool argument', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'SAVED_KEY', value: 'saved_value_123456', type: 'api_key' });
  const agent = await loop.makeAgent({ name: 'Muse' });
  const setup = await agent.call('loop__save', { type: 'connection', data: { name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' } } });
  assert.equal(setup.structuredContent?.reason, 'secret_setup_required', setup.text);
  const form = formIdFromUrl(setup.structuredContent.setupUrl);

  const argKind = await loop.owner('/api/vault/capture', 'POST', { form, value: 'boat_value_123456', kind: 'explicit_arg_secret', connect: true });
  assert.equal(argKind.status, 400);
  assert.match(argKind.json.error, /connection credential/);
  const onPicked = await loop.owner('/api/vault/capture', 'POST', { form, existingKey: 'SAVED_KEY', credential: { mode: 'person_own' }, connect: true });
  assert.equal(onPicked.status, 400);
  assert.match(onPicked.json.error, /only to a new key/);

  const done = await loop.owner('/api/vault/capture', 'POST', {
    form, value: 'boat_value_123456', connect: true, allowAgent: true, bindDestination: true, credential: { mode: 'person_own' },
  });
  assert.equal(done.status, 201, done.text);
  assert.ok(done.json.connection, done.text);
  const item = (await loop.secrets()).find((s) => s.key === done.json.key);
  assert.deepEqual(item.credential, { mode: 'person_own', holder: 'owner' });
});

// ---- P1-3: a server that takes only an API key ----

test('P1-3: api_key_only keeps requires_api_key and adds one Loop page where the owner pastes the key', { timeout: 60_000 }, async (t) => {
  const upstream = await apiKeyOnlyServer(t);
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });

  const res = await saveWithOwnerYes(loop, agent, { type: 'connection', data: { name: 'Keyed', transport: 'http', url: upstream.url } });
  assert.equal(res.isError, true, res.text);
  const body = res.structuredContent;
  assert.equal(body.saved, false);
  assert.equal(body.authCapable, false);
  assert.equal(body.reason, 'requires_api_key');
  assert.match(body.error, /requires an API key/);
  assert.equal(body.setupUrl, body.formUrl);
  assert.match(body.nextStep, /setupUrl once/);
  assert.match(body.use, /^\{\{vault:capture_[0-9a-f]{32}\}\}$/);
  assert.equal(JSON.parse(res.text).reason, 'requires_api_key', 'the text keeps the same JSON');
  // Nothing was saved, and Loop sent no key and started no sign-in.
  assert.equal((await loop.conns()).some((c) => c.name === 'Keyed'), false);
  assert.ok(upstream.seen.every((r) => !r.auth), 'the probe sends no credential');

  const formId = formIdFromUrl(body.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.status, 200, info.text);
  assert.equal(info.json.agent.id, agent.id);
  assert.equal(info.json.connection.url, upstream.url);
  assert.deepEqual(info.json.connection.missingKeys, [body.key]);
  assert.equal(info.json.connection.privateAddress, true);

  // The owner pastes the key and connects in one step.
  const done = await loop.owner('/api/vault/capture', 'POST', {
    form: formId, value: 'keyed_secret_value_123456', connect: true, allowAgent: true, bindDestination: true, trustPrivateAddress: true,
  });
  assert.equal(done.status, 201, done.text);
  assert.equal(done.json.key, body.key);
  assert.ok(done.json.connection, done.text);
  const conn = (await loop.conns()).find((c) => c.name === 'Keyed');
  assert.ok(conn, 'the connection is saved');
  assert.doesNotMatch(JSON.stringify(conn), /keyed_secret_value_123456/, 'the connection keeps a placeholder only');
  assert.equal((await loop.owner('/api/vault/capture', 'POST', { form: formId })).status, 410, 'the form works once');
});

test('P1-3: no page for an agent that may not ask for a credential', { timeout: 60_000 }, async (t) => {
  const upstream = await apiKeyOnlyServer(t);
  const loop = await localLoop(t);
  const noVault = await loop.makeAgent({ name: 'No vault', modules: { vault: false } });
  const res = await saveWithOwnerYes(loop, noVault, { type: 'connection', data: { name: 'Keyed', transport: 'http', url: upstream.url } });
  assert.equal(res.isError, true);
  assert.equal(res.structuredContent.reason, 'requires_api_key');
  assert.equal(res.structuredContent.setupUrl, undefined);
  assert.match(res.structuredContent.nextStep, /allowManualAuth/);
});

// ---- P1-7: the capture page in a small DOM (linkedom) ----

async function withDom(fn) {
  const { window, document } = parseHTML('<!doctype html><html><body><main id="root"></main></body></html>');
  const names = ['window', 'document', 'location', 'history', 'Element', 'Node', 'HTMLElement', 'Event'];
  const saved = Object.fromEntries(names.map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));
  const set = (name, value) => Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  window.HTMLElement.prototype.focus = function focus() {};
  set('window', window);
  set('document', document);
  set('Element', window.Element);
  set('Node', window.Node);
  set('HTMLElement', window.HTMLElement);
  set('Event', window.Event);
  set('location', { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#vault?capture=x', href: 'http://127.0.0.1:8799/#vault?capture=x' });
  set('history', { state: null, pushState() {}, replaceState() {} });
  try {
    return await fn({ window, document });
  } finally {
    for (const [name, desc] of Object.entries(saved)) {
      if (desc) Object.defineProperty(globalThis, name, desc);
      else delete globalThis[name];
    }
  }
}

const flush = async () => {
  for (let i = 0; i < 12; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// linkedom gives a select a value getter only: pick the option.
function choose(select, value) {
  for (const option of select.querySelectorAll('option')) {
    if (option.getAttribute('value') === value) option.setAttribute('selected', '');
    else option.removeAttribute('selected');
  }
  assert.equal(select.value, value);
}

test('P1-7: the capture page keeps the rule closed by default and saves Step-up without a Vault PIN', async () => {
  await withDom(async ({ window, document }) => {
    const { renderVaultCapture } = await import('../public/views/vault-view.js');
    const root = document.getElementById('root');
    const sent = [];
    const info = { type: 'api_key', label: 'Boat key', purpose: 'Boat API', agent: { id: 'muse', name: 'Muse' }, destination: 'origin:https://boat.dev', destinationLabel: 'https://boat.dev' };
    const api = async (_route, opts) => {
      const body = JSON.parse(opts.body);
      sent.push(body);
      if (body.value === undefined) return info;
      return { saved: true, key: 'capture_x', grantsAdded: true };
    };
    const deps = { api, render() {}, renderLoading() {}, getRenderSeq: () => 1 };
    await renderVaultCapture(root, 1, 'f'.repeat(48), deps);
    await flush();

    const access = root.querySelector('[data-capture-access]');
    assert.ok(access, 'the section is there');
    assert.equal(access.hidden, false);
    assert.equal(access.hasAttribute('open'), false, 'closed by default');
    const credential = root.querySelector('[data-capture-credential]');
    const values = [...credential.querySelectorAll('option')].map((o) => o.getAttribute('value'));
    assert.deepEqual(values, ['', 'person_own', 'agent:muse', 'delegated_step_up']);
    const kinds = [...root.querySelectorAll('[data-capture-kind] option')].map((o) => o.getAttribute('value'));
    assert.deepEqual(kinds, ['', 'connection_auth', 'explicit_arg_secret']);

    // The fast path sends no rule.
    const value = root.querySelector('input[name="value0"]');
    value.value = 'boat_value_123456';
    const form = root.querySelector('form');
    await form.onsubmit(new window.Event('submit'));
    await flush();
    const fast = sent.at(-1);
    assert.equal(fast.credential, undefined);
    assert.equal(fast.kind, undefined);
    assert.equal(fast.value, 'boat_value_123456');
  });

  await withDom(async ({ window, document }) => {
    const { renderVaultCapture } = await import('../public/views/vault-view.js');
    const root = document.getElementById('root');
    const sent = [];
    const api = async (_route, opts) => {
      const body = JSON.parse(opts.body);
      sent.push(body);
      if (body.value === undefined) return { type: 'api_key', label: 'Key', agent: { id: 'muse', name: 'Muse' } };
      return { saved: true, key: 'capture_y' };
    };
    await renderVaultCapture(root, 1, 'e'.repeat(48), { api, render() {}, renderLoading() {}, getRenderSeq: () => 1 });
    await flush();
    const credential = root.querySelector('[data-capture-credential]');
    choose(credential, 'delegated_step_up');
    root.querySelector('form').dispatchEvent(new window.Event('change'));
    assert.equal(root.querySelector('[data-capture-password-wrap]'), null);
    root.querySelector('input[name="value0"]').value = 'step_value_123456';
    choose(root.querySelector('[data-capture-kind]'), 'explicit_arg_secret');
    await root.querySelector('form').onsubmit(new window.Event('submit'));
    await flush();
    const last = sent.at(-1);
    assert.deepEqual(last.credential, { mode: 'delegated_step_up' });
    assert.equal(last.kind, 'explicit_arg_secret');
  });
});
