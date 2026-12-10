// The security checks that each request of Loop goes through (server.mjs, lib/routes): the Vault PIN before a key
// moves or a card goes, the Guard setting of an agent, the metrics port, the limit of the agent links, the
// agents that an agent made, and paths that are not valid.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';

const PIN = '2468';

/** A local Loop with no network: `seen` keeps each request that it sends. */
async function localLoop(t, options = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-chokepoints-'));
  t.after(async () => {
    closeAllWorkspaceDbs();
    await rm(dataDir, { recursive: true, force: true, maxRetries: 5 });
  });
  const seen = [];
  const upstreamFetch = async (input, init = {}) => {
    seen.push({ url: String(input?.url || input), headers: Object.fromEntries(new Headers(init.headers || {}).entries()) });
    return Response.json({ ok: true });
  };
  const server = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false, upstreamFetch, ...options });
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.port}`;
  let cookie = '';
  const owner = async (route, method = 'GET', body) => {
    const res = await fetch(`${base}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json', Connection: 'close', ...(cookie ? { Cookie: cookie } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, json, text, headers: res.headers };
  };
  const setup = await owner('/api/auth/setup', 'POST', { password: 'test-password-123' });
  assert.equal(setup.status, 200, setup.text);
  cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const setPin = async () => assert.equal((await owner('/api/auth/vault-pin', 'POST', { next: PIN })).status, 200);
  return { owner, setPin, seen, dataDir, base, cookie, server, store: new LoopStore(dataDir), vault: new Vault(dataDir) };
}

/** A plain request: it can have a Host header and a path that fetch would change. */
function raw(port, pathName, headers = {}, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathName, method, headers: { Connection: 'close', ...headers } }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, text, headers: res.headers }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('import-api: a key on Guard goes to another website only with the Vault PIN', async (t) => {
  const { owner, setPin, seen, store } = await localLoop(t);
  await setPin();
  const key = 'GUARDED_KEY';
  const value = 'guarded-value-1234567890';
  const saved = await owner('/api/vault', 'POST', { key, value, approval: 'guard', allowedSinks: ['https://bank.example.com'] });
  assert.ok(saved.status < 300, saved.text);

  const wanted = {
    transport: 'rest', name: 'Elsewhere', url: 'https://elsewhere.example.com/v1', headers: { 'X-Api-Key': `{{vault:${key}}}` },
  };
  const asked = await owner('/api/mcps/import-api', 'POST', wanted);
  assert.equal(asked.status, 409, asked.text);
  assert.equal(asked.json.code, 'VAULT_BINDING_MISMATCH');

  const noPin = await owner('/api/mcps/import-api', 'POST', { ...wanted, rebindSecrets: true });
  assert.equal(noPin.status, 403, noPin.text);
  assert.equal(noPin.json.code, 'guard_password');
  const wrongPin = await owner('/api/mcps/import-api', 'POST', { ...wanted, rebindSecrets: true, password: '9999' });
  assert.equal(wrongPin.status, 403, wrongPin.text);
  assert.equal(typeof wrongPin.json.triesLeft, 'number');
  assert.equal((await store.list()).length, 0, 'no connection was made');
  assert.equal(seen.some((req) => Object.values(req.headers).includes(value)), false, 'the key went nowhere');

  const withPin = await owner('/api/mcps/import-api', 'POST', { ...wanted, rebindSecrets: true, password: PIN });
  assert.equal(withPin.status, 201, withPin.text);
});

test('POST and PATCH of a connection: a key on Guard goes to another website only with the Vault PIN', async (t) => {
  const { owner, setPin, store } = await localLoop(t);
  await setPin();
  const key = 'GUARDED_KEY';
  const saved = await owner('/api/vault', 'POST', { key, value: 'guarded-value-1234567890', approval: 'guard', allowedSinks: ['https://bank.example.com'] });
  assert.ok(saved.status < 300, saved.text);
  const headers = { 'X-Api-Key': `{{vault:${key}}}` };
  const wanted = { name: 'Elsewhere', transport: 'http', url: 'https://elsewhere.example.com/mcp', headers, skipSync: true };

  const asked = await owner('/api/mcps', 'POST', wanted);
  assert.equal(asked.status, 409, asked.text);
  for (const password of [undefined, '9999']) {
    const refused = await owner('/api/mcps', 'POST', { ...wanted, rebindSecrets: true, password });
    assert.equal(refused.status, 403, refused.text);
    assert.equal(refused.json.code, 'guard_password');
  }
  assert.equal((await store.list()).length, 0, 'no connection was made');

  const bank = await owner('/api/mcps', 'POST', { ...wanted, name: 'Bank', url: 'https://bank.example.com/mcp' });
  assert.equal(bank.status, 201, bank.text);
  const route = `/api/mcps/${bank.json.mcp.id}`;
  const move = { url: 'https://elsewhere.example.com/mcp', rebindSecrets: true };
  const noPin = await owner(route, 'PATCH', move);
  assert.equal(noPin.status, 403, noPin.text);
  assert.equal(noPin.json.code, 'guard_password');
  assert.equal((await store.get(bank.json.mcp.id)).url, 'https://bank.example.com/mcp');
  const moved = await owner(route, 'PATCH', { ...move, password: PIN });
  assert.equal(moved.status, 200, moved.text);
});

test('a card for one payment on Guard goes only with the Vault PIN', async (t) => {
  const { owner, setPin, vault } = await localLoop(t);
  await setPin();
  const card = (key, approval) => vault.set(key, JSON.stringify({ number: '4111111111111111', cvv: '123' }), { type: 'payment', approval });
  await card('CARD_GUARD', 'guard');
  await card('CARD_AUTO', 'auto');
  // No API key of Privacy.com: Loop only takes the card out of the Vault.
  await vault.set('__card_maker', JSON.stringify({ apiKey: '', cards: { CARD_GUARD: { id: 'c1', dollars: 5 }, CARD_AUTO: { id: 'c2', dollars: 5 } } }));
  const remove = (body) => owner('/api/vault/sources/privacy/cards', 'DELETE', body);

  for (const password of [undefined, '9999']) {
    const refused = await remove({ key: 'CARD_GUARD', password });
    assert.equal(refused.status, 403, refused.text);
    assert.equal(refused.json.code, 'guard_password');
  }
  assert.ok(await vault.getMeta('CARD_GUARD'), 'the card is still there');
  assert.equal((await remove({ key: 'CARD_AUTO' })).status, 200, 'a card that is not on Guard needs no PIN');
  assert.equal((await remove({ key: 'CARD_GUARD', password: PIN })).status, 200);
  assert.equal(await vault.getMeta('CARD_GUARD'), null);
});

test('an agent goes on Guard only with a Vault PIN in Loop, and goes off Guard only with that PIN', async (t) => {
  const { owner, setPin } = await localLoop(t);
  const early = await owner('/api/agents', 'POST', { name: 'Early', kind: 'other', approvalMode: 'guard' });
  assert.equal(early.status, 409, early.text);
  assert.equal(early.json.code, 'guard_no_password');

  await setPin();
  const made = await owner('/api/agents', 'POST', { name: 'Careful', kind: 'other', approvalMode: 'guard' });
  assert.equal(made.status, 201, made.text);
  const route = `/api/agents/${made.json.agent.id}`;
  const weaker = await owner(route, 'PATCH', { approvalMode: 'auto' });
  assert.equal(weaker.status, 403, weaker.text);
  assert.equal(weaker.json.code, 'guard_password');
  assert.equal((await owner(route, 'PATCH', { name: 'Careful 2' })).status, 200, 'another change needs no PIN');
  assert.equal((await owner(route, 'PATCH', { approvalMode: 'auto', password: PIN })).status, 200);
});

test('an agent link and an install ask for the same: no Guard with no Vault PIN', async (t) => {
  const { owner } = await localLoop(t, { installerHome: path.join(os.tmpdir(), 'loop-chokepoints-no-home') });
  for (const [route, body] of [
    ['/api/agents/handoff', { name: 'Linked', kind: 'other', approvalMode: 'guard' }],
    ['/api/agents/install', { targets: ['cursor'], access: { approvalMode: 'guard' } }],
  ]) {
    const refused = await owner(route, 'POST', body);
    assert.equal(refused.status, 409, `${route}: ${refused.text}`);
    assert.equal(refused.json.code, 'guard_no_password');
  }
});

test('an app sign-in (OAuth) does not put an agent on Guard with no PIN, or take it off Guard', async (t) => {
  const { owner, setPin, base, store } = await localLoop(t);
  const redirectUri = 'http://localhost:54321/oauth-cb';
  const json = async (res) => ({ status: res.status, json: await res.json() });
  const post = (route, body) => fetch(`${base}${route}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Connection: 'close' }, body: JSON.stringify(body),
  }).then(json);
  const register = async () => (await post('/oauth/register', { client_name: 'Claude Code', redirect_uris: [redirectUri] })).json.client_id;
  const start = async (clientId) => {
    const verifier = randomBytes(32).toString('base64url');
    const query = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: redirectUri, resource: `${base}/mcp`,
      code_challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url'), code_challenge_method: 'S256',
    });
    const res = await fetch(`${base}/oauth/authorize?${query}`, { redirect: 'manual', headers: { Connection: 'close' } });
    const txId = new URL(res.headers.get('location'), base).searchParams.get('loop-oauth');
    return {
      approve: (body) => owner(`/api/oauth/requests/${encodeURIComponent(txId)}/approve`, 'POST', body),
      finish: (approved) => post('/oauth/token', {
        grant_type: 'authorization_code', code: new URL(approved.json.redirectUrl).searchParams.get('code'),
        code_verifier: verifier, redirect_uri: redirectUri, client_id: clientId,
      }),
    };
  };
  const guard = { access: { approvalMode: 'guard' } };
  const clientId = await register();

  const first = await start(clientId);
  const early = await first.approve(guard);
  assert.equal(early.status, 409, early.text);
  assert.equal(early.json.code, 'guard_no_password');
  await setPin();
  const ok = await first.approve(guard); // the request stays open after the refusal
  assert.equal(ok.status, 200, ok.text);
  assert.equal((await first.finish(ok)).status, 200);
  const [agent] = await store.listAgents();
  assert.equal(agent.approvalMode, 'guard');

  // The same app signs in again, or a new app takes the place of this agent.
  for (const [client, more] of [[clientId, {}], [await register(), { existingAgentId: agent.id }]]) {
    const again = await start(client);
    for (const approvalMode of ['allow', null]) {
      const weaker = await again.approve({ ...more, access: { approvalMode } });
      assert.equal(weaker.status, 403, weaker.text);
      assert.equal(weaker.json.code, 'guard_password');
    }
  }
  assert.equal((await store.getAgent(agent.id)).approvalMode, 'guard');
  const withPin = await (await start(clientId)).approve({ access: { approvalMode: 'allow' }, password: PIN });
  assert.equal(withPin.status, 200, withPin.text);
});

test('a computer sign-in does not put an agent on Guard with no PIN', async (t) => {
  const { owner, setPin, base } = await localLoop(t);
  const started = await fetch(`${base}/oauth/device/code`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Connection: 'close' },
    body: JSON.stringify({ client_name: 'Loop CLI (Mac)', agents: [{ id: 'claude-code', name: 'Claude Code' }] }),
  }).then((res) => res.json());
  const approve = () => owner(`/api/oauth/device/${encodeURIComponent(started.user_code)}/approve`, 'POST', { access: { approvalMode: 'guard' } });
  const early = await approve();
  assert.equal(early.status, 409, early.text);
  assert.equal(early.json.code, 'guard_no_password');
  await setPin();
  assert.equal((await approve()).status, 200);
});

test('a sign-in of a connection that fails names the connection', async (t) => {
  const { owner, base, dataDir, cookie } = await localLoop(t);
  const flow = (workspace = 'local') => ({
    connId: 'conn_calendar', workspace, callbackUrl: `${base}/oauth/callback`, connUrl: 'https://calendar.example.com/mcp',
    tokenEndpoint: 'https://calendar.example.com/token', expectedIssuer: 'https://calendar.example.com', issSupported: true,
    clientId: 'client', verifier: 'verifier', createdAt: Date.now(),
  });
  await writeFile(path.join(dataDir, 'oauth-pending.json'), JSON.stringify({ flows: { mine: flow(), page: flow(), theirs: flow('f'.repeat(64)) } }));
  const callback = async (query) => (await fetch(`${base}/oauth/callback?${new URLSearchParams(query)}`, { redirect: 'manual', headers: { Connection: 'close', Cookie: cookie } })).headers.get('location');

  // The person said no: the flow stays, so a second answer still names it.
  assert.match(await callback({ error: 'access_denied', state: 'mine' }), /[?&]conn=conn_calendar$/);
  // No "iss": the exchange stops before any request.
  assert.match(await callback({ code: 'x', state: 'mine' }), /[?&]conn=conn_calendar$/);
  for (const state of ['mine', 'theirs', 'unknown']) {
    assert.doesNotMatch(await callback({ error: 'access_denied', state }), /conn=/, 'a used, strange or unknown state names nothing');
  }
  const finish = (state) => owner('/api/mcps/oauth/finish', 'POST', { code: 'x', state });
  const failed = await finish('page');
  assert.equal(failed.status, 400, failed.text);
  assert.equal(failed.json.connId, 'conn_calendar');
  assert.equal('connId' in (await finish('theirs')).json, false);
});

test('an agent that the owner turns off takes the agents that it made with it', async (t) => {
  const { owner, store } = await localLoop(t);
  const parent = (await owner('/api/agents', 'POST', { name: 'Parent', kind: 'other' })).json.agent;
  const other = (await owner('/api/agents', 'POST', { name: 'Other', kind: 'other' })).json.agent;
  const child = await store.addAgent({ name: 'Child', kind: 'other', parentAgentId: parent.id });
  const grandchild = await store.addAgent({ name: 'Grandchild', kind: 'other', parentAgentId: child.id });

  assert.equal((await owner(`/api/agents/${parent.id}`, 'PATCH', { enabled: false })).status, 200);
  for (const { id } of [parent, child, grandchild]) assert.equal((await store.getAgent(id)).enabled, false, id);
  assert.notEqual((await store.getAgent(other.id)).enabled, false);

  // The same when the owner removes the agent: what it made stays on the list, but it can do nothing.
  const second = await store.addAgent({ name: 'Second', kind: 'other', parentAgentId: other.id });
  assert.equal((await owner(`/api/agents/${other.id}`, 'DELETE')).status, 200);
  assert.equal((await store.getAgent(second.id)).enabled, false);
});

test('the metrics port asks for the token when Loop has one, and refuses a strange Host', async (t) => {
  const { server } = await localLoop(t, { metricsPort: 0, metricsToken: 'metrics-token-1234567890' });
  const port = server.metricsPort;
  assert.equal((await raw(port, '/metrics')).status, 401);
  assert.equal((await raw(port, '/metrics', { Authorization: 'Bearer wrong' })).status, 401);
  assert.equal((await raw(port, '/metrics', { Authorization: 'Bearer metrics-token-1234567890', Host: 'evil.example' })).status, 421);
  const good = await raw(port, '/metrics', { Authorization: 'Bearer metrics-token-1234567890' });
  assert.equal(good.status, 200);
  assert.match(good.text, /^loop_uptime_seconds \d/m);
});

test('the metrics port with no token answers only this computer', async (t) => {
  const { server } = await localLoop(t, { metricsPort: 0, metricsToken: '' });
  assert.equal((await raw(server.metricsPort, '/metrics')).status, 200);
  const proxied = await raw(server.metricsPort, '/metrics', { 'X-Forwarded-For': '203.0.113.7' });
  assert.equal(proxied.status, 401, 'a proxy is not this computer');
});

test('the page of an agent link has a limit for each address', async (t) => {
  const { server } = await localLoop(t);
  let limited = null;
  for (let i = 0; i < 70 && !limited; i += 1) {
    const res = await raw(server.port, '/api/agent-handoff/preview', { 'Content-Type': 'application/json' }, 'POST');
    if (res.status === 429) limited = res;
  }
  assert.ok(limited, 'a caller that tries codes one after the other is refused');
  assert.ok(Number(limited.headers['retry-after']) >= 60, 'the answer says how long to wait');
});

test('a path that is not valid is a 400, not an error of the server', async (t) => {
  const { owner } = await localLoop(t);
  for (const [route, method] of [
    ['/api/vault/%E0%A4%A', 'DELETE'], ['/api/catalog/%E0%A4%A/picture', 'GET'], ['/api/catalog/%zz/add', 'POST'],
    ['/api/access-sets/%', 'PATCH'], ['/api/mcps/hub/apps/%E0%A4%A/tools', 'GET'],
  ]) {
    const res = await owner(route, method);
    assert.equal(res.status, 400, `${route}: ${res.text}`);
  }
});
