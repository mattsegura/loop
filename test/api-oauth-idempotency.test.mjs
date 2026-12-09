// Item 23 (web API transports renew an OAuth token) and Item 5 (Idempotency-Key on REST and OpenAPI writes).

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import http from 'node:http';
import { test } from 'node:test';

import { API_HTTP_STATUS } from '../lib/api-common.mjs';
import { executeApiTransportTool } from '../lib/api-transports.mjs';
import { buildIdempotencyKey } from '../lib/idempotency-key.mjs';

const TOKEN_ENDPOINT = 'https://auth.provider.example/token';
const ACCESS_KEY = '__oauth_access_api_11111111';
const REFRESH_KEY = '__oauth_refresh_api_11111111';
const OLD_ACCESS = 'access-OLD-aaaaaaaaaaaaaaaa';
const NEW_ACCESS = 'access-NEW-bbbbbbbbbbbbbbbb';
const OLD_REFRESH = 'refresh-OLD-cccccccccccccccc';

// A local API that records each request and answers by a function.
async function startApi(t, answer = null) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      calls.push({ method: req.method, url: req.url, headers: req.headers, body: raw });
      if (answer && answer(req, res, raw, calls) !== false) return;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); }));
  return { calls, origin: `http://127.0.0.1:${srv.address().port}` };
}

function memoryVault(initial = {}) {
  const items = new Map(Object.entries(initial));
  return {
    items,
    deleted: [],
    async get(key) { return items.get(key) ?? null; },
    async set(key, value) { items.set(key, value); },
    async delete(key) { this.deleted.push(key); items.delete(key); },
    async getMeta() { return null; },
  };
}

// The token endpoint of the provider.
function tokenNetwork(answer = { body: { access_token: NEW_ACCESS, expires_in: 3600 } }) {
  const calls = [];
  return {
    calls,
    assertUrl: (raw) => new URL(raw),
    async fetch(url, init = {}) {
      calls.push({ url: String(url), body: new URLSearchParams(init.body || '') });
      const a = typeof answer === 'function' ? answer(calls.length) : answer;
      return new Response(JSON.stringify(a.body ?? {}), { status: a.status ?? 200, headers: { 'Content-Type': 'application/json' } });
    },
  };
}

// A connection store that keeps one connection.
function memoryStore(conn) {
  const state = { conn: structuredClone(conn), patches: [] };
  return {
    state,
    async get(id) { return id === state.conn.id ? structuredClone(state.conn) : null; },
    async updateIf(id, predicate, patch) {
      if (id !== state.conn.id || !(await predicate(structuredClone(state.conn)))) return null;
      state.patches.push(patch);
      state.conn = { ...state.conn, ...patch };
      return structuredClone(state.conn);
    },
  };
}

function oauthConn(origin, { expiresInMs = 3_600_000, ...extra } = {}, connExtra = {}) {
  return {
    id: 'api',
    name: 'Mail API',
    transport: 'rest',
    url: `${origin}/v1`,
    headers: {},
    oauth: {
      grantId: '11111111-0000-4000-8000-000000000001',
      clientId: 'client-1',
      clientOrigin: 'static',
      tokenEndpoint: TOKEN_ENDPOINT,
      issuer: 'https://auth.provider.example',
      boundOrigin: origin,
      accessTokenVaultKey: ACCESS_KEY,
      refreshTokenVaultKey: REFRESH_KEY,
      ttlMs: 3_600_000,
      expiresAt: Date.now() + expiresInMs,
      ...extra,
    },
    ...connExtra,
  };
}

const freshVault = () => memoryVault({ [ACCESS_KEY]: OLD_ACCESS, [REFRESH_KEY]: OLD_REFRESH });

// ---------------------------------------------------------------------------------------------------------
// OAuth on a web API connection.

test('API OAuth: a token that is still good goes as the Bearer credential, with no token request', async (t) => {
  const { calls, origin } = await startApi(t);
  const network = tokenNetwork();
  const result = await executeApiTransportTool({
    conn: oauthConn(origin), toolName: 'rest_read', args: { path: '/messages' }, vault: freshVault(), oauth: { network },
  });
  assert.equal(result[API_HTTP_STATUS], 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers.authorization, `Bearer ${OLD_ACCESS}`);
  assert.equal(network.calls.length, 0);
});

test('API OAuth: a token at its end is renewed before the request, and the new grant is saved in the record', async (t) => {
  const { calls, origin } = await startApi(t, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ saw: req.headers.authorization }));
  });
  const network = tokenNetwork();
  const vault = freshVault();
  const conn = oauthConn(origin, { expiresInMs: 5_000 }); // inside the renewal window
  const store = memoryStore(conn);

  const result = await executeApiTransportTool({
    conn, toolName: 'rest_read', args: { path: '/messages' }, vault, oauth: { network, store },
  });
  assert.equal(network.calls.length, 1);
  assert.equal(network.calls[0].url, TOKEN_ENDPOINT);
  assert.equal(network.calls[0].body.get('grant_type'), 'refresh_token');
  assert.equal(network.calls[0].body.get('refresh_token'), OLD_REFRESH);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers.authorization, `Bearer ${NEW_ACCESS}`);
  assert.equal(vault.items.get(ACCESS_KEY), NEW_ACCESS);

  // The record has the renewed grant: the next call does not renew again.
  assert.equal(store.state.patches.length, 1);
  assert.ok(store.state.conn.oauth.expiresAt > Date.now() + 3_000_000);
  assert.equal(store.state.conn.oauth.grantId, conn.oauth.grantId);
  // The API sent the token back in its answer: the result masks it.
  assert.equal(JSON.stringify(result).includes(NEW_ACCESS), false);

  await executeApiTransportTool({
    conn: await store.get('api'), toolName: 'rest_read', args: { path: '/messages' }, vault, oauth: { network, store },
  });
  assert.equal(network.calls.length, 1, 'one renewal for two calls');
  assert.equal(calls[1].headers.authorization, `Bearer ${NEW_ACCESS}`);
});

test('API OAuth: without a store, the caller gets the renewed grant through onRefreshed', async (t) => {
  const { calls, origin } = await startApi(t);
  const seen = [];
  await executeApiTransportTool({
    conn: oauthConn(origin, { expiresInMs: -60_000 }),
    toolName: 'rest_read',
    args: { path: '/messages' },
    vault: freshVault(),
    oauth: { network: tokenNetwork(), onRefreshed: (refreshed) => { seen.push(refreshed); } },
  });
  assert.equal(calls[0].headers.authorization, `Bearer ${NEW_ACCESS}`);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].accessTokenVaultKey, ACCESS_KEY);
  assert.ok(seen[0].expiresAt > Date.now());
});

test('API OAuth: a 401 for a token that is not at its end renews it once and sends the request again', async (t) => {
  const { calls, origin } = await startApi(t, (req, res) => {
    if (req.headers.authorization === `Bearer ${OLD_ACCESS}`) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_token' }));
      return true;
    }
    return false;
  });
  const network = tokenNetwork();
  const conn = oauthConn(origin);
  const store = memoryStore(conn);
  const result = await executeApiTransportTool({
    conn,
    toolName: 'rest_write',
    args: { method: 'POST', path: '/messages/send', body: { to: 'a@example.com' } },
    vault: freshVault(),
    oauth: { network, store },
    operationId: 'op-send-1',
    agent: { id: 'agent_1' },
  });
  assert.equal(result[API_HTTP_STATUS], 200);
  assert.equal(result.isError, false);
  assert.equal(network.calls.length, 1);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers.authorization, `Bearer ${OLD_ACCESS}`);
  assert.equal(calls[1].headers.authorization, `Bearer ${NEW_ACCESS}`);
  // The second attempt is the same request: same body, same retry identity.
  assert.equal(calls[1].body, calls[0].body);
  assert.ok(calls[0].headers['idempotency-key']);
  assert.equal(calls[1].headers['idempotency-key'], calls[0].headers['idempotency-key']);
  assert.equal(store.state.patches.length, 1);
});

test('API OAuth: a 401 after the renewal is the answer; Loop renews one time only', async (t) => {
  const { calls, origin } = await startApi(t, (req, res) => {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'invalid_token' }));
  });
  const network = tokenNetwork();
  const result = await executeApiTransportTool({
    conn: oauthConn(origin), toolName: 'rest_read', args: { path: '/messages' }, vault: freshVault(), oauth: { network },
  });
  assert.equal(result[API_HTTP_STATUS], 401);
  assert.equal(result.isError, true);
  assert.equal(calls.length, 2);
  assert.equal(network.calls.length, 1);
});

test('API OAuth: a token at its end that the provider does not renew stops the call and asks for a sign-in', async (t) => {
  const { calls, origin } = await startApi(t);
  const network = tokenNetwork({ status: 400, body: { error: 'invalid_grant' } });
  const vault = freshVault();
  const conn = oauthConn(origin, { expiresInMs: -60_000 });
  const store = memoryStore(conn);
  await assert.rejects(
    () => executeApiTransportTool({ conn, toolName: 'rest_read', args: { path: '/messages' }, vault, oauth: { network, store } }),
    (err) => {
      assert.equal(err.code, 'OAUTH_SIGN_IN_REQUIRED');
      assert.equal(err.status, 401);
      assert.match(err.message, /Mail API.*Sign in again in Loop/);
      return true;
    },
  );
  assert.equal(calls.length, 0, 'no request goes out with a token that is at its end');
  assert.equal(store.state.conn.authRequired, true);
  assert.equal(store.state.conn.lastError, 'Sign in required.');
  assert.ok(vault.deleted.includes(REFRESH_KEY), 'the dead refresh token leaves the Vault');
});

test('API OAuth: a grant that another sign-in replaced during the renewal is not used', async (t) => {
  const { calls, origin } = await startApi(t);
  const conn = oauthConn(origin, { expiresInMs: -60_000 });
  // The record has another grant now, with other Vault items.
  const store = memoryStore({
    ...conn,
    oauth: { ...conn.oauth, grantId: '22222222-0000-4000-8000-000000000002', accessTokenVaultKey: '__oauth_access_api_22222222', refreshTokenVaultKey: '__oauth_refresh_api_22222222' },
  });
  const vault = freshVault();
  await assert.rejects(
    () => executeApiTransportTool({ conn, toolName: 'rest_read', args: { path: '/messages' }, vault, oauth: { network: tokenNetwork(), store } }),
    (err) => err.code === 'OAUTH_GRANT_CHANGED' && err.status === 409,
  );
  assert.equal(calls.length, 0);
  assert.equal(store.state.patches.length, 0);
  assert.ok(vault.deleted.includes(ACCESS_KEY) && vault.deleted.includes(REFRESH_KEY), 'the items of the old grant do not stay behind');
});

test('API OAuth: a configured Authorization header and a grant of another origin keep the token back', async (t) => {
  const { calls, origin } = await startApi(t);
  const network = tokenNetwork();

  // The owner configured the header: Loop sends that one and does not touch the grant.
  const keyed = oauthConn(origin, { expiresInMs: -60_000 }, { headers: { Authorization: 'Bearer {{vault:OWN}}' } });
  const vault = freshVault();
  vault.items.set('OWN', 'own-key-0123456789abcdef');
  await executeApiTransportTool({ conn: keyed, toolName: 'rest_read', args: { path: '/messages' }, vault, oauth: { network } });
  assert.equal(calls[0].headers.authorization, 'Bearer own-key-0123456789abcdef');
  assert.equal(network.calls.length, 0);

  // The grant belongs to another origin than the address of the connection: the token does not go there.
  const moved = oauthConn(origin, { boundOrigin: 'https://api.other.example' });
  await executeApiTransportTool({ conn: moved, toolName: 'rest_read', args: { path: '/messages' }, vault: freshVault(), oauth: { network } });
  assert.equal(calls[1].headers.authorization, undefined);
  assert.equal(network.calls.length, 0);
});

test('API OAuth: an agent cannot set Authorization on a connection that signs in with OAuth', async (t) => {
  const { calls, origin } = await startApi(t);
  await assert.rejects(
    () => executeApiTransportTool({
      conn: oauthConn(origin), toolName: 'rest_read', args: { path: '/messages', headers: { Authorization: 'Bearer agent' } }, vault: freshVault(), oauth: { network: tokenNetwork() },
    }),
    (err) => err.code === 'REST_HEADER_BLOCKED',
  );
  assert.equal(calls.length, 0);
});

// ---------------------------------------------------------------------------------------------------------
// Idempotency-Key.

const keyOf = (scope, operationId) => `loop-${createHash('sha256').update(JSON.stringify([scope, operationId])).digest('hex')}`;
const plainVault = { get: async () => null, getMeta: async () => null };
const plainRest = (origin) => ({ id: 'pay', name: 'Pay', transport: 'rest', url: `${origin}/v1`, headers: {} });

test('Idempotency-Key: the formula is "loop-" + sha256hex(canonicalJSON([scope, operationId]))', () => {
  assert.equal(buildIdempotencyKey('agent_1', 'op-1'), keyOf('agent_1', 'op-1'));
  assert.equal(
    buildIdempotencyKey('agent_1', 'op-1'),
    `loop-${createHash('sha256').update('["agent_1","op-1"]').digest('hex')}`,
  );
  assert.match(buildIdempotencyKey('owner', 'wh:hook_1:evt_9'), /^loop-[0-9a-f]{64}$/);
  // Stable for the same caller and operation; another caller or operation gives another key.
  assert.equal(buildIdempotencyKey('agent_1', 'op-1'), buildIdempotencyKey('agent_1', 'op-1'));
  assert.notEqual(buildIdempotencyKey('agent_1', 'op-1'), buildIdempotencyKey('agent_2', 'op-1'));
  assert.notEqual(buildIdempotencyKey('agent_1', 'op-1'), buildIdempotencyKey('agent_1', 'op-2'));
  // The parts do not run together: ["a", "b:c"] is not ["a:b", "c"].
  assert.notEqual(buildIdempotencyKey('a', 'b:c'), buildIdempotencyKey('a:b', 'c'));
  // Canonical JSON: the keys of an object are in sorted order.
  assert.equal(buildIdempotencyKey({ b: 1, a: 2 }, 'op'), buildIdempotencyKey({ a: 2, b: 1 }, 'op'));
  assert.equal(
    buildIdempotencyKey({ b: 1, a: { d: [1, { z: 1, y: 2 }], c: null } }, 'op'),
    `loop-${createHash('sha256').update('[{"a":{"c":null,"d":[1,{"y":2,"z":1}]},"b":1},"op"]').digest('hex')}`,
  );
});

test('Idempotency-Key: a REST write with an operation ID gets the key of its caller; a read gets none', async (t) => {
  const { calls, origin } = await startApi(t);
  const conn = plainRest(origin);
  const run = (toolName, args, more = {}) => executeApiTransportTool({ conn, toolName, args, vault: plainVault, ...more });

  await run('rest_write', { method: 'POST', path: '/charges', body: { amount: 5 } }, { operationId: 'op-1', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('agent_1', 'op-1'));

  // The scope: idempotencyScope, else the ID of the agent, else "owner".
  await run('rest_write', { method: 'POST', path: '/charges', body: {} }, { operationId: 'op-1', agent: { id: 'agent_1' }, idempotencyScope: 'webhook:hook_1' });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('webhook:hook_1', 'op-1'));
  await run('rest_write', { method: 'POST', path: '/charges', body: {} }, { operationId: 'op-1' });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('owner', 'op-1'));
  await run('rest_write', { method: 'POST', path: '/charges', body: {} }, { operationId: 'op-1', agent: {} });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('owner', 'op-1'));

  // Every method that writes.
  await run('rest_write', { method: 'PUT', path: '/charges/1', body: {} }, { operationId: 'op-2', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('agent_1', 'op-2'));
  await run('rest_write', { method: 'PATCH', path: '/charges/1', body: {} }, { operationId: 'op-3', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('agent_1', 'op-3'));
  await run('rest_delete', { path: '/charges/1' }, { operationId: 'op-4', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).method, 'DELETE');
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('agent_1', 'op-4'));

  // A read is safe to repeat: no key.
  await run('rest_read', { path: '/charges' }, { operationId: 'op-5', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], undefined);
  await run('rest_read', { path: '/charges', method: 'HEAD' }, { operationId: 'op-5', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], undefined);

  // No operation ID (or an empty one): the call is as before.
  await run('rest_write', { method: 'POST', path: '/charges', body: {} }, { agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], undefined);
  await run('rest_write', { method: 'POST', path: '/charges', body: {} }, { operationId: '   ', agent: { id: 'agent_1' } });
  assert.equal(calls.at(-1).headers['idempotency-key'], undefined);
});

test('Idempotency-Key: a key that the caller or the connection set stays', async (t) => {
  const { calls, origin } = await startApi(t);
  const conn = plainRest(origin);
  await executeApiTransportTool({
    conn, toolName: 'rest_write', vault: plainVault, operationId: 'op-1', agent: { id: 'agent_1' },
    args: { method: 'POST', path: '/charges', body: {}, headers: { 'idempotency-key': 'agent-own-key' } },
  });
  assert.equal(calls.at(-1).headers['idempotency-key'], 'agent-own-key');
  assert.equal(calls.at(-1).rawCount, undefined);

  await executeApiTransportTool({
    conn: { ...conn, headers: { 'Idempotency-Key': 'connection-key' } }, toolName: 'rest_write', vault: plainVault, operationId: 'op-1',
    args: { method: 'POST', path: '/charges', body: {} },
  });
  assert.equal(calls.at(-1).headers['idempotency-key'], 'connection-key');
});

test('Idempotency-Key: an OpenAPI write gets it, an OpenAPI read and a GraphQL mutation do not', async (t) => {
  const { calls, origin } = await startApi(t);
  const openapi = {
    id: 'shop', name: 'Shop', transport: 'openapi', url: `${origin}/v1`, headers: {},
    apiOperations: {
      createOrder: { method: 'POST', path: '/orders', hasBody: true, bodyContentType: 'application/json' },
      getOrder: { method: 'GET', path: '/orders/{id}', pathParams: ['id'] },
      createKeyed: { method: 'POST', path: '/keyed', hasBody: true, headerParams: ['Idempotency-Key'] },
    },
  };
  const more = { vault: plainVault, operationId: 'sch:nightly:2026-12-06T00:00:00Z', idempotencyScope: 'schedule:nightly' };
  await executeApiTransportTool({ conn: openapi, toolName: 'createOrder', args: { body: { sku: 'a' } }, ...more });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('schedule:nightly', 'sch:nightly:2026-12-06T00:00:00Z'));
  await executeApiTransportTool({ conn: openapi, toolName: 'getOrder', args: { id: '7' }, ...more });
  assert.equal(calls.at(-1).headers['idempotency-key'], undefined);
  // The operation has the header as a parameter and the caller gave a value: that value goes.
  await executeApiTransportTool({ conn: openapi, toolName: 'createKeyed', args: { 'Idempotency-Key': 'spec-key', body: {} }, ...more });
  assert.equal(calls.at(-1).headers['idempotency-key'], 'spec-key');
  // The same operation without a value from the caller gets the key of Loop.
  await executeApiTransportTool({ conn: openapi, toolName: 'createKeyed', args: { body: {} }, ...more });
  assert.equal(calls.at(-1).headers['idempotency-key'], keyOf('schedule:nightly', 'sch:nightly:2026-12-06T00:00:00Z'));

  const graphql = { id: 'gql', name: 'Graph', transport: 'graphql', url: `${origin}/graphql`, headers: {} };
  await executeApiTransportTool({ conn: graphql, toolName: 'graphql_mutation', args: { query: 'mutation { addItem { id } }' }, ...more });
  assert.equal(calls.at(-1).method, 'POST');
  assert.equal(calls.at(-1).headers['idempotency-key'], undefined);
});
