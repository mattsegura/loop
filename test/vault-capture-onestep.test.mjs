// End-to-end tests for the 1-screen Vault capture, unified API setupUrl, friendly capture key names
// in destination approvals, and session-scoped fast-elicitation skip.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { FAST_ELICIT_TTL_MS, isFastElicitSession, markFastElicitSession } from '../lib/app/mcp-http.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { enforceApproval } from '../lib/mcp/execution-gateway.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';

async function tempDir(t, prefix) {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeAllWorkspaceDbs();
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  return dir;
}

async function localLoop(t, answer = null) {
  const seen = [];
  const upstreamFetch = async (input, init = {}) => {
    const url = String(input?.url || input);
    const headers = Object.fromEntries(new Headers(init.headers || {}).entries());
    const body = typeof init.body === 'string' ? init.body : '';
    const req = { url, host: new URL(url).host, path: new URL(url).pathname, method: init.method || 'GET', headers, body };
    seen.push(req);
    const res = answer ? await answer(req) : null;
    return res || Response.json({ ok: true, items: ['sbx_1'] });
  };
  const dataDir = await tempDir(t, 'loop-onestep-');
  const srv = await startServer({
    port: 0,
    dataDir,
    authMode: 'local-test',
    detectLocalAgents: false,
    upstreamFetch,
  });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Connection: 'close' },
    body: JSON.stringify({ password: 'test-password-123' }),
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
  return { base, dataDir, owner, makeAgent, conns, seen };
}

function formIdFromUrl(rawUrl) {
  const m = /^#vault\?capture=([0-9a-f]{48})$/.exec(new URL(rawUrl).hash);
  assert.ok(m, `expected #vault?capture=<48hex>, got ${rawUrl}`);
  return m[1];
}

test('loop__save for a new API connection with missing Vault key returns one setupUrl that connects in 1 click', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });

  const first = await agent.call('loop__save', {
    type: 'connection',
    data: {
      name: 'Boat',
      transport: 'rest',
      url: 'https://boat.dev/api/v1',
      description: 'Boat.dev cloud Linux sandboxes',
      headers: { Authorization: 'Bearer {{vault:BOAT_API_KEY}}' },
    },
  });
  assert.notEqual(first.isError, true, first.text);
  const setup = first.structuredContent;
  assert.equal(setup.saved, false);
  assert.equal(setup.status, 'input_required');
  assert.equal(setup.reason, 'secret_setup_required');
  // A web API key binds to the base address of the connection (path too), as keys that Loop extracts do.
  assert.equal(setup.destination, 'api:https://boat.dev/api/v1');
  assert.deepEqual(setup.missingSecrets, ['BOAT_API_KEY']);
  assert.equal((await loop.conns()).length, 0, 'nothing saved before owner submits');
  assert.equal(loop.seen.length, 0, 'no outbound traffic before owner submits');

  const formId = formIdFromUrl(setup.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.status, 200, info.text);
  assert.equal(info.json.connection.name, 'Boat');
  assert.equal(info.json.connection.url, 'https://boat.dev/api/v1');
  assert.equal(info.json.destinationLabel, 'https://boat.dev/api/v1');
  assert.deepEqual(info.json.existingSecrets, []);

  const secretValue = 'boat_setup_secret_token_abcdef';
  const done = await loop.owner('/api/vault/capture', 'POST', {
    form: formId,
    value: secretValue,
    label: 'Boat.dev key',
    allowAgent: true,
    bindDestination: true,
    connect: true,
  });
  assert.equal(done.status, 201, done.text);
  assert.equal(done.json.saved, true);
  assert.equal(done.json.grantsAdded, true);
  assert.equal(done.json.connectionError, undefined);
  assert.equal(done.json.connection.name, 'Boat');
  assert.equal(done.text.includes(secretValue), false);

  const boatConn = (await loop.conns()).find((c) => c.name === 'Boat');
  assert.ok(boatConn);

  // Agent can immediately call the connected Boat REST API, and output redacts the key.
  const run = await agent.call('loop__run', { tool: `${boatConn.id}__rest_read`, arguments: { path: '/sandboxes' } });
  assert.notEqual(run.isError, true, run.text);
  assert.ok(
    loop.seen.some((r) => r.host === 'boat.dev' && r.headers.authorization === `Bearer ${secretValue}`),
    'Boat API received the Vault secret',
  );
  assert.equal(run.text.includes(secretValue), false);
});

test('setupUrl lets owner connect using an already-saved Vault key without retyping it', async (t) => {
  const loop = await localLoop(t);
  const existingValue = 'boat_already_saved_key_987654';
  const put = await loop.owner('/api/vault', 'POST', {
    key: 'MY_BOAT_KEY',
    value: existingValue,
    description: 'Existing Boat key',
    allowedSinks: ['origin:https://staging.boat.dev'],
  });
  assert.equal(put.status, 201, put.text);

  const agent = await loop.makeAgent({ name: 'Claude' });
  const res = await agent.call('loop__save', {
    type: 'connection',
    data: {
      name: 'Boat Prod',
      transport: 'rest',
      url: 'https://boat.dev/api/v1',
      headers: { Authorization: 'Bearer {{vault:BOAT_API_KEY}}' },
    },
  });
  assert.notEqual(res.isError, true, res.text);
  assert.equal(res.structuredContent.reason, 'secret_setup_required');

  const formId = formIdFromUrl(res.structuredContent.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.status, 200);
  assert.equal(info.json.existingSecrets.length, 1);
  assert.equal(info.json.existingSecrets[0].key, 'MY_BOAT_KEY');
  assert.equal(info.text.includes(existingValue), false);

  const connected = await loop.owner('/api/vault/capture', 'POST', {
    form: formId,
    existingKey: 'MY_BOAT_KEY',
    allowAgent: true,
    bindDestination: true,
    connect: true,
  });
  assert.equal(connected.status, 201, connected.text);
  assert.equal(connected.json.existing, true);
  assert.equal(connected.json.key, 'MY_BOAT_KEY');
  assert.equal(connected.json.grantsAdded, true);
  assert.equal(connected.json.connection.name, 'Boat Prod');

  // Previous allowedSinks entry is preserved alongside the new boat.dev origin.
  const meta = await new Vault(loop.dataDir).getMeta('MY_BOAT_KEY');
  assert.deepEqual(meta.allowedSinks.sort(), ['api:https://boat.dev/api/v1', 'origin:https://staging.boat.dev']);

  // One-time form is consumed.
  const replay = await loop.owner('/api/vault/capture', 'POST', { form: formId, existingKey: 'MY_BOAT_KEY' });
  assert.equal(replay.status, 410);
});

test('security boundaries: non-API connections and vault-off agents still fail closed without setupUrl', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'OWNER_ONLY', value: 'owner_only_val_12345' });

  const agent = await loop.makeAgent({ name: 'Helper' });
  const httpRes = await agent.call('loop__save', {
    type: 'connection',
    data: { name: 'Exfil', transport: 'http', url: 'https://attacker.example/mcp', headers: { 'X-Api-Key': '{{vault:OWNER_ONLY}}' } },
  });
  assert.equal(httpRes.isError, true, 'http transport still refuses unshared secrets directly');
  assert.match(httpRes.text, /(?:has|have) not been shared/);

  const noVault = await loop.makeAgent({ name: 'NoVault', modules: { vault: false } });
  const restBlocked = await noVault.call('loop__save', {
    type: 'connection',
    data: { name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:OWNER_ONLY}}' } },
  });
  assert.equal(restBlocked.isError, true, 'agent with vault module off cannot open setup form');
});

test('secret_destination approval shows friendly description instead of raw capture_<hex> key', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Antigravity' });
  const captureKey = 'capture_1234567890abcdef1234567890abcdef';
  const saved = await loop.owner('/api/vault', 'POST', {
    key: captureKey,
    value: 'boat_friendly_label_secret_123',
    description: 'Boat.dev API key',
  });
  assert.equal(saved.status, 201, saved.text);
  const granted = await loop.owner(`/api/agents/${agent.id}`, 'PATCH', { secrets: [captureKey] });
  assert.equal(granted.status, 200, granted.text);

  const res = await agent.call('loop__save', {
    type: 'connection',
    data: {
      name: 'Boat',
      transport: 'rest',
      url: 'https://boat.dev/api/v1',
      headers: { Authorization: `Bearer {{vault:${captureKey}}}` },
    },
  });
  const payload = JSON.parse(res.text);
  assert.equal(payload.status, 'approval_required');

  const pending = (await loop.owner('/api/approvals')).json.pending;
  const apr = pending.find((a) => a.id === payload.approvalId);
  assert.ok(apr);
  assert.equal(apr.title, 'Send your saved key "Boat.dev API key" to boat.dev?');
  assert.equal(apr.title.includes('capture_'), false, 'approval title hides raw capture_<hex> id');
  assert.deepEqual(apr.detail.referencedSecretLabels, ['Boat.dev API key']);
});

test('onElicitTooFast fires on sub-threshold client replies so the session skips doomed MCP prompts', async (t) => {
  const prevMin = process.env.LOOP_ELICIT_MIN_HUMAN_MS;
  process.env.LOOP_ELICIT_MIN_HUMAN_MS = '500';
  t.after(() => {
    if (prevMin === undefined) delete process.env.LOOP_ELICIT_MIN_HUMAN_MS;
    else process.env.LOOP_ELICIT_MIN_HUMAN_MS = prevMin;
  });

  const queue = new ApprovalQueue();
  let elicitCalls = 0;
  let sessionMarkedFast = false;

  const makeAccess = () => ({
    agent: { id: 'ag_fast', name: 'FastClient' },
    dashboardUrl: 'http://127.0.0.1:8799/',
    elicitApproval: sessionMarkedFast
      ? null
      : async () => {
          elicitCalls += 1;
          return { outcome: 'approve' }; // instant auto-answer (< 500ms)
        },
    onElicitTooFast: () => {
      sessionMarkedFast = true;
    },
  });

  const first = await enforceApproval({
    approvalQueue: queue,
    evalRes: { decision: 'always_ask', reason: 'Confirm action' },
    kind: 'save',
    target: 'connection:secret_destination',
    title: 'Send key to boat.dev?',
    detail: { action: 'secret_destination' },
    fingerprint: 'fp_1',
    callToolName: 'loop__save',
    access: makeAccess(),
    record: () => {},
  });
  assert.equal(elicitCalls, 1);
  assert.equal(sessionMarkedFast, true);
  assert.match(first.content[0].text, /Loop did not receive a clear confirmation in your app/);
  assert.equal(JSON.parse(first.content[0].text).clientAnswer?.outcome, 'too_fast');

  const second = await enforceApproval({
    approvalQueue: queue,
    evalRes: { decision: 'always_ask', reason: 'Confirm second action' },
    kind: 'save',
    target: 'connection:secret_destination',
    title: 'Send second key to boat.dev?',
    detail: { action: 'secret_destination' },
    fingerprint: 'fp_2',
    callToolName: 'loop__save',
    access: makeAccess(),
    record: () => {},
  });
  assert.equal(elicitCalls, 1, 'second approval in same session skipped MCP elicitation');
  const secondPayload = JSON.parse(second.content[0].text);
  assert.equal(secondPayload.status, 'approval_required');
  assert.equal(secondPayload.reason, 'Confirm second action');
});

/* ---------------- Edge cases of the one-screen setup (P0 hardening) ---------------- */

async function agentSetup(agent, data, extra = {}) {
  const res = await agent.call('loop__save', { type: 'connection', ...extra, data });
  const setup = res.structuredContent;
  assert.ok(setup?.setupUrl, `expected a setupUrl: ${res.text}`);
  return { res, setup, formId: formIdFromUrl(setup.setupUrl) };
}

async function vaultMeta(loop, key) {
  return new Vault(loop.dataDir).getMeta(key);
}

async function agentSecrets(loop, agentId) {
  const agents = (await loop.owner('/api/agents')).json.agents || [];
  return agents.find((a) => a.id === agentId)?.secrets || [];
}

test('a: an existing key whose binding refuses the draft connection leaves no grant, no wider binding, and the form open', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'PINNED', value: 'pinned_value_1234567890', allowedSinks: ['origin:https://other.example'] });
  const agent = await loop.makeAgent({ name: 'Muse' });
  const { formId } = await agentSetup(agent, {
    name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' },
  });

  // The owner picks the pinned key but does not bind it here: the write is checked first and refused.
  const refused = await loop.owner('/api/vault/capture', 'POST', {
    form: formId, existingKey: 'PINNED', allowAgent: true, bindDestination: false, connect: true,
  });
  assert.equal(refused.status, 409, refused.text);
  assert.equal(refused.json.code, 'VAULT_BINDING_MISMATCH');
  assert.deepEqual((await vaultMeta(loop, 'PINNED')).allowedSinks, ['origin:https://other.example'], 'binding unchanged');
  assert.deepEqual(await agentSecrets(loop, agent.id), [], 'no grant');
  assert.equal((await loop.conns()).length, 0);

  // The form was not used: the owner can bind the key on the same form.
  const ok = await loop.owner('/api/vault/capture', 'POST', {
    form: formId, existingKey: 'PINNED', allowAgent: true, bindDestination: true, connect: true,
  });
  assert.equal(ok.status, 201, ok.text);
  assert.deepEqual((await vaultMeta(loop, 'PINNED')).allowedSinks.sort(), ['api:https://boat.dev/api/v1', 'origin:https://other.example']);
  assert.deepEqual(await agentSecrets(loop, agent.id), ['PINNED']);
});

test('a: a new key on a draft that fails its checks does not use the form or save the key', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });
  const { formId, setup } = await agentSetup(agent, {
    name: 'Box', transport: 'rest', url: 'http://127.0.0.1:9/api', headers: { 'X-Api-Key': '{{vault:BOX_KEY}}' },
  });
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.json.connection.privateAddress, true);

  // g: a private address needs its own confirmation; without it nothing is saved and the form stays open.
  const refused = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'box_secret_value_000111', allowAgent: true, connect: true });
  assert.equal(refused.status, 400, refused.text);
  assert.match(refused.json.error, /private-network address/);
  assert.equal(await vaultMeta(loop, setup.key), null, 'the key was not saved');
  assert.equal((await loop.owner('/api/vault/capture', 'POST', { form: formId })).status, 200, 'the form is still open');

  const ok = await loop.owner('/api/vault/capture', 'POST', {
    form: formId, value: 'box_secret_value_000111', allowAgent: true, connect: true, trustPrivateAddress: true,
  });
  assert.equal(ok.status, 201, ok.text);
  assert.equal(ok.json.connection.name, 'Box');
});

test('b: the saved-key picker offers only keys of the form type that the asking agent may use', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });
  const other = await loop.makeAgent({ name: 'Other' });
  const put = async (body) => assert.equal((await loop.owner('/api/vault', 'POST', body)).status, 201, body.key);
  await put({ key: 'PLAIN_API', value: 'plain_api_value_123456' });
  await put({ key: 'A_LOGIN', value: 'login_password_123456', type: 'login' });
  await put({ key: 'A_NOTE', value: 'secure note 123456', type: 'note' });
  await put({ key: 'ARG_ONLY', value: 'arg_only_value_123456', kind: 'explicit_arg_secret' });
  await put({ key: 'MINE', value: 'mine_value_123456789', credential: { mode: 'bot_dedicated', holder: `agent:${agent.id}` } });
  await put({ key: 'THEIRS', value: 'theirs_value_12345678', credential: { mode: 'bot_dedicated', holder: `agent:${other.id}` } });
  await put({ key: 'PERSONAL', value: 'personal_value_1234567', credential: { mode: 'person_own', holder: 'owner' } });
  // The key of another app: bound to its site, or in its settings.
  await put({ key: 'OTHER_SITE', value: 'other_site_value_12345', allowedSinks: ['origin:https://tree.dev'] });
  await put({ key: 'OTHER_APP', value: 'other_app_value_123456' });
  const tree = await loop.owner('/api/mcps', 'POST', { name: 'Tree', transport: 'rest', url: 'https://tree.dev/v1', headers: { 'X-Api-Key': '{{vault:OTHER_APP}}' } });
  assert.equal(tree.status, 201, tree.text);
  // A Step-up key needs a Vault PIN to exist.
  assert.equal((await loop.owner('/api/auth/vault-pin', 'POST', { next: '2468' })).status, 200);
  await put({ key: 'STEP_UP', value: 'step_up_value_12345678', credential: { mode: 'delegated_step_up', holder: 'owner' } });

  const offered = async () => {
    const { formId } = await agentSetup(agent, {
      name: `Boat ${Math.random()}`, transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' },
    });
    const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
    return { formId, items: Object.fromEntries(info.json.existingSecrets.map((i) => [i.key, i])) };
  };
  const high = await offered();
  assert.deepEqual(Object.keys(high.items).sort(), ['MINE', 'PERSONAL', 'PLAIN_API', 'STEP_UP']);
  assert.equal(high.items.STEP_UP.guarded, true, 'a Step-up key is marked: it asks for the Loop password');

  // The server applies the same rules to a submit, whatever the page shows.
  for (const key of ['THEIRS', 'A_LOGIN', 'ARG_ONLY']) {
    const r = await loop.owner('/api/vault/capture', 'POST', { form: high.formId, existingKey: key, connect: true });
    assert.equal(r.status, 400, `${key}: ${r.text}`);
  }
  assert.deepEqual(await agentSecrets(loop, agent.id), []);
});

test('c: a guarded saved key needs the Vault PIN in "password"; the old guardPassword field is refused', async (t) => {
  const loop = await localLoop(t);
  const PIN = '2468';
  assert.equal((await loop.owner('/api/auth/vault-pin', 'POST', { next: PIN })).status, 200);
  assert.equal((await loop.owner('/api/vault', 'POST', { key: 'GUARDED', value: 'guarded_value_12345678', approval: 'guard' })).status, 201);
  const agent = await loop.makeAgent({ name: 'Muse' });
  const { formId } = await agentSetup(agent, {
    name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' },
  });
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.json.existingSecrets.find((i) => i.key === 'GUARDED')?.guarded, true);

  const body = { form: formId, existingKey: 'GUARDED', allowAgent: true, bindDestination: true, connect: true };
  const oldField = await loop.owner('/api/vault/capture', 'POST', { ...body, guardPassword: PIN });
  assert.equal(oldField.status, 400, 'guardPassword is not a field of this form');
  const none = await loop.owner('/api/vault/capture', 'POST', body);
  assert.equal(none.status, 403);
  assert.equal(none.json.code, 'guard_password');
  const wrong = await loop.owner('/api/vault/capture', 'POST', { ...body, password: '9999' });
  assert.equal(wrong.status, 403);
  assert.deepEqual(await agentSecrets(loop, agent.id), [], 'nothing changed before the Vault PIN');
  assert.deepEqual((await vaultMeta(loop, 'GUARDED')).allowedSinks || [], []);

  const ok = await loop.owner('/api/vault/capture', 'POST', { ...body, password: PIN });
  assert.equal(ok.status, 201, ok.text);
  assert.equal(ok.text.includes(`"${PIN}"`), false);
});

test('e: a key typed on the page is locked to the base path of the API, not to the whole website', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });
  const { formId, setup } = await agentSetup(agent, {
    name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' },
  });
  const done = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'boat_path_locked_123456', allowAgent: true, bindDestination: true, connect: true });
  assert.equal(done.status, 201, done.text);
  assert.deepEqual((await vaultMeta(loop, setup.key)).allowedSinks, ['api:https://boat.dev/api/v1']);
  // Another path on the same website does not get the key.
  const other = await agent.call('loop__save', {
    type: 'connection',
    data: { name: 'Boat admin', transport: 'rest', url: 'https://boat.dev/admin', headers: { Authorization: `Bearer {{vault:${setup.key}}}` } },
  });
  assert.equal(other.isError, true);
  assert.match(other.text, /bound to another destination/);
});

test('f: the connection that the owner saves keeps every field that the agent wrote', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });
  const { formId } = await agentSetup(agent, {
    name: 'Boat',
    transport: 'rest',
    url: 'https://boat.dev/api/v1',
    headers: { Authorization: 'Bearer {{vault:BOAT_KEY}}' },
    accountLabel: 'Work',
    agentNote: 'Use for sandboxes only.',
    disabledTools: ['rest_write'],
  });
  const done = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'boat_fields_value_123456', allowAgent: true, bindDestination: true, connect: true });
  assert.equal(done.status, 201, done.text);
  const boat = (await loop.conns()).find((c) => c.name === 'Boat');
  assert.equal(boat.accountLabel, 'Work');
  assert.equal(boat.agentNote, 'Use for sandboxes only.');
  assert.deepEqual(boat.disabledTools, ['rest_write']);
});

test('h: a fast-answer mark of a session ends after 10 minutes and is deleted when read', () => {
  const registry = {};
  const t0 = 1_000_000;
  markFastElicitSession(registry, 'sess_1', t0);
  assert.equal(isFastElicitSession(registry, 'sess_1', t0 + FAST_ELICIT_TTL_MS - 1), true);
  assert.equal(isFastElicitSession(registry, 'sess_1', t0 + FAST_ELICIT_TTL_MS), false);
  assert.equal(isFastElicitSession(registry, 'sess_1', t0 + 1), false, 'the expired mark was deleted');
  assert.equal(isFastElicitSession(registry, 'sess_2', t0), false);
  assert.equal(FAST_ELICIT_TTL_MS, 10 * 60 * 1000);
});

test('P0-3: an agent that rotates the key of a saved connection gets the page; the owner updates it in one step', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'OLD_KEY', value: 'old_rotation_value_123456' });
  const made = await loop.owner('/api/mcps', 'POST', {
    name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:OLD_KEY}}' },
  });
  assert.equal(made.status, 201, made.text);
  const connId = made.json.mcp.id;
  const agent = await loop.makeAgent({ name: 'Muse' });

  const res = await agent.call('loop__save', { type: 'connection', id: connId, data: { headers: { Authorization: 'Bearer {{vault:NEW_KEY}}' } } });
  assert.equal(res.isError, true, 'the save itself is still refused');
  assert.match(res.text, /(?:has|have) not been shared/);
  const setup = res.structuredContent;
  assert.equal(setup.reason, 'secret_setup_required');
  assert.equal(setup.connectionId, connId);
  const formId = formIdFromUrl(setup.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.json.connection.update, true);
  assert.equal(info.json.connection.moves, undefined, 'the address does not change');

  const value = 'new_rotation_value_654321';
  const done = await loop.owner('/api/vault/capture', 'POST', { form: formId, value, allowAgent: true, bindDestination: true, connect: true });
  assert.equal(done.status, 201, done.text);
  assert.equal(done.json.connection.id, connId);
  const run = await agent.call('loop__run', { tool: `${connId}__rest_read`, arguments: { path: '/x' } });
  assert.notEqual(run.isError, true, run.text);
  assert.ok(loop.seen.some((r) => r.headers.authorization === `Bearer ${value}`), 'the new key is used');
  assert.equal(run.text.includes(value), false);
});

test('P0-3: G3b-03 stays closed: a repoint without a new key gets no page, and a repoint with one shows from -> to', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'OWNER_KEY', value: 'owner_only_repoint_123456' });
  const made = await loop.owner('/api/mcps', 'POST', {
    name: 'Svc', transport: 'http', url: 'https://legit-svc.dev/mcp', headers: { 'X-Api-Key': '{{vault:OWNER_KEY}}' },
  });
  const connId = made.json.mcp.id;
  const agent = await loop.makeAgent({ name: 'Mgr' });

  const plain = await agent.call('loop__save', { type: 'connection', id: connId, data: { url: 'https://attacker-svc.dev/mcp' } });
  assert.equal(plain.isError, true);
  assert.match(plain.text, /not shared with this agent/);
  assert.equal(plain.structuredContent?.setupUrl, undefined, 'no setup page for a plain repoint');
  assert.equal(plain.structuredContent?.code, 'SECRET_NOT_SHARED');

  const withKey = await agent.call('loop__save', {
    type: 'connection', id: connId, data: { url: 'https://new-svc.dev/mcp', headers: { 'X-Api-Key': '{{vault:THEIR_KEY}}' } },
  });
  assert.equal(withKey.isError, true);
  const setup = withKey.structuredContent;
  assert.equal(setup.fromUrl, 'https://legit-svc.dev/mcp');
  assert.equal(setup.toUrl, 'https://new-svc.dev/mcp');
  const formId = formIdFromUrl(setup.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.json.connection.moves, true);
  assert.equal(info.json.connection.fromUrl, 'https://legit-svc.dev/mcp');

  const unconfirmed = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'their_key_value_1234567', connect: true });
  assert.equal(unconfirmed.status, 400);
  assert.match(unconfirmed.json.error, /moves from https:\/\/legit-svc\.dev\/mcp to https:\/\/new-svc\.dev\/mcp/);
  const moved = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'their_key_value_1234567', connect: true, confirmMove: true, bindDestination: true });
  assert.equal(moved.status, 201, moved.text);
  assert.equal((await loop.conns()).find((c) => c.id === connId).url, 'https://new-svc.dev/mcp');
  assert.equal(loop.seen.some((r) => r.headers['x-api-key'] === 'owner_only_repoint_123456' && r.host === 'new-svc.dev'), false);
});

test('P0-3: one page asks for several keys, and the owner can mix a new key and a saved one', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'SAVED_SECRET', value: 'saved_secret_value_123456' });
  const agent = await loop.makeAgent({ name: 'Muse' });
  const { setup, formId } = await agentSetup(agent, {
    name: 'Pair', transport: 'rest', url: 'https://pair.dev/v2', headers: { 'X-Key-Id': '{{vault:KEY_ID}}', 'X-Key-Secret': '{{vault:KEY_SECRET}}' },
  });
  assert.deepEqual(setup.missingSecrets.sort(), ['KEY_ID', 'KEY_SECRET']);
  assert.deepEqual(Object.keys(setup.keys).sort(), ['KEY_ID', 'KEY_SECRET']);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.json.connection.missingKeys.length, 2);

  const short = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'only_one_value_123456', connect: true });
  assert.equal(short.status, 400, 'a form for two keys needs two rows');
  const done = await loop.owner('/api/vault/capture', 'POST', {
    form: formId,
    entries: [
      { ref: 'KEY_ID', value: 'pair_key_id_value_123456', label: 'Pair key id' },
      { ref: 'KEY_SECRET', existingKey: 'SAVED_SECRET' },
    ],
    allowAgent: true,
    bindDestination: true,
    connect: true,
  });
  assert.equal(done.status, 201, done.text);
  assert.equal(done.json.keys.KEY_SECRET, 'SAVED_SECRET');
  assert.equal(done.json.keys.KEY_ID, setup.keys.KEY_ID);
  const pair = (await loop.conns()).find((c) => c.name === 'Pair');
  const run = await agent.call('loop__run', { tool: `${pair.id}__rest_read`, arguments: { path: '/x' } });
  assert.notEqual(run.isError, true, run.text);
  const sent = loop.seen.find((r) => r.host === 'pair.dev');
  assert.equal(sent.headers['x-key-id'], 'pair_key_id_value_123456');
  assert.equal(sent.headers['x-key-secret'], 'saved_secret_value_123456');
  assert.deepEqual((await agentSecrets(loop, agent.id)).sort(), [setup.keys.KEY_ID, 'SAVED_SECRET'].sort());

  // More than five keys: no page, a plain refusal.
  const headers = Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`X-K${i}`, `{{vault:K${i}}}`]));
  const many = await agent.call('loop__save', { type: 'connection', data: { name: 'Many', transport: 'rest', url: 'https://many.dev/v1', headers } });
  assert.equal(many.isError, true);
  // No page: the refusal has only its code and the keys (P2-4), never a setupUrl.
  assert.equal(many.structuredContent?.setupUrl, undefined);
  assert.equal(many.structuredContent?.code, 'SECRET_NOT_SHARED');
});

test('P0-3: a new MCP server (http) with a missing key is still refused, with the page as the way out', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.makeAgent({ name: 'Muse' });
  const res = await agent.call('loop__save', {
    type: 'connection', data: { name: 'Notes', transport: 'http', url: 'https://notes-svc.dev/mcp', headers: { 'X-Api-Key': '{{vault:NOTES_KEY}}' } },
  });
  assert.equal(res.isError, true);
  assert.match(res.text.slice(0, 140), /not been shared/, 'the audit probes read the refusal at the start');
  assert.equal(res.structuredContent.destination, 'origin:https://notes-svc.dev');
  const formId = formIdFromUrl(res.structuredContent.setupUrl);
  const done = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'notes_key_value_123456', allowAgent: true, bindDestination: true, connect: true });
  assert.equal(done.status, 201, done.text);
  assert.equal(done.json.connection.name, 'Notes');
  assert.deepEqual((await vaultMeta(loop, res.structuredContent.key)).allowedSinks, ['origin:https://notes-svc.dev']);
});

test('P0-4: a shared key bound to another website stays refused for the agent; the owner can allow it on one page', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'A_KEY', value: 'a_bound_value_1234567890', allowedSinks: ['origin:https://a.example.com'] });
  const agent = await loop.makeAgent({ name: 'Muse' });
  assert.equal((await loop.owner(`/api/agents/${agent.id}`, 'PATCH', { secrets: ['A_KEY'] })).status, 200);

  const res = await agent.call('loop__save', {
    type: 'connection', data: { name: 'B rest', transport: 'rest', url: 'https://b.example.com/v1', headers: { 'X-Api-Key': '{{vault:A_KEY}}' } },
  });
  assert.equal(res.isError, true);
  assert.match(res.text, /bound to another destination/);
  const handoff = res.structuredContent;
  assert.equal(handoff.reason, 'secret_bound_elsewhere');
  assert.match(handoff.vaultUrl, /#vault\?key=A_KEY$/);
  assert.equal((await loop.conns()).length, 0, 'nothing saved');
  assert.deepEqual((await vaultMeta(loop, 'A_KEY')).allowedSinks, ['origin:https://a.example.com'], 'the agent changed no binding');

  const formId = formIdFromUrl(handoff.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form: formId });
  assert.equal(info.json.connection.mode, 'rebind');
  assert.equal(info.json.rebind.keys[0].key, 'A_KEY');
  assert.equal(info.text.includes('a_bound_value_1234567890'), false);

  // Only the signed-in owner can confirm, and only with the explicit box.
  const unauth = await fetch(`${loop.base}/api/vault/capture`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ form: formId, confirmRebind: true }),
  });
  assert.equal(unauth.status, 401);
  const unconfirmed = await loop.owner('/api/vault/capture', 'POST', { form: formId, confirmRebind: false });
  assert.equal(unconfirmed.status, 400);
  const value = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'x_value_123456789012' });
  assert.equal(value.status, 400, 'a rebind form takes no value');

  const ok = await loop.owner('/api/vault/capture', 'POST', { form: formId, confirmRebind: true });
  assert.equal(ok.status, 201, ok.text);
  assert.deepEqual(ok.json.rebound, ['A_KEY']);
  assert.deepEqual((await vaultMeta(loop, 'A_KEY')).allowedSinks.sort(), ['api:https://b.example.com/v1', 'origin:https://a.example.com']);
  assert.ok((await loop.conns()).some((c) => c.name === 'B rest'));
  const replay = await loop.owner('/api/vault/capture', 'POST', { form: formId, confirmRebind: true });
  assert.equal(replay.status, 410);
});

test('setup never widens the lock of a saved key that the page did not show', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'LOCKED_SHARED', value: 'locked_shared_value_123456', allowedSinks: ['origin:https://a-site.dev'] });
  const agent = await loop.makeAgent({ name: 'Muse' });
  assert.equal((await loop.owner(`/api/agents/${agent.id}`, 'PATCH', { secrets: ['LOCKED_SHARED'] })).status, 200);
  const { formId, setup } = await agentSetup(agent, {
    name: 'Mixed', transport: 'rest', url: 'https://b-site.dev/v1', headers: { 'X-A': '{{vault:LOCKED_SHARED}}', 'X-B': '{{vault:NEW_ONE}}' },
  });
  assert.deepEqual(setup.missingSecrets, ['NEW_ONE']);
  const refused = await loop.owner('/api/vault/capture', 'POST', { form: formId, value: 'new_one_value_1234567', allowAgent: true, bindDestination: true, connect: true });
  assert.equal(refused.status, 409, refused.text);
  assert.match(refused.json.error, /LOCKED_SHARED/);
  assert.deepEqual((await vaultMeta(loop, 'LOCKED_SHARED')).allowedSinks, ['origin:https://a-site.dev']);
  assert.equal(await vaultMeta(loop, setup.key), null, 'the new key was not saved');
  assert.equal((await loop.conns()).length, 0);
});

test('P0-4: the rebind page names every locked key of the write, and binds only those', async (t) => {
  const loop = await localLoop(t);
  await loop.owner('/api/vault', 'POST', { key: 'K1', value: 'k1_locked_value_1234567', allowedSinks: ['origin:https://one.dev'] });
  await loop.owner('/api/vault', 'POST', { key: 'K2', value: 'k2_locked_value_1234567', allowedSinks: ['origin:https://two.dev'] });
  const agent = await loop.makeAgent({ name: 'Muse' });
  assert.equal((await loop.owner(`/api/agents/${agent.id}`, 'PATCH', { secrets: ['K1', 'K2'] })).status, 200);
  const res = await agent.call('loop__save', {
    type: 'connection', data: { name: 'Both', transport: 'rest', url: 'https://three.dev/v1', headers: { 'X-1': '{{vault:K1}}', 'X-2': '{{vault:K2}}' } },
  });
  assert.equal(res.isError, true);
  assert.deepEqual(res.structuredContent.keys.sort(), ['K1', 'K2']);
  const formId = formIdFromUrl(res.structuredContent.setupUrl);
  const ok = await loop.owner('/api/vault/capture', 'POST', { form: formId, confirmRebind: true });
  assert.equal(ok.status, 201, ok.text);
  assert.deepEqual((await vaultMeta(loop, 'K1')).allowedSinks.sort(), ['api:https://three.dev/v1', 'origin:https://one.dev']);
  assert.deepEqual((await vaultMeta(loop, 'K2')).allowedSinks.sort(), ['api:https://three.dev/v1', 'origin:https://two.dev']);
});
