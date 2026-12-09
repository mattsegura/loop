// The locks of an API tool call (REST, OpenAPI, GraphQL) and the one destination rule for Vault items.
// Each test here fails on the code before these locks.

import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { executeApiTransportTool } from '../lib/api-transports.mjs';
import { API_HTTP_STATUS } from '../lib/api-common.mjs';
import {
  admitConnectionWrite,
  checkConnectionWrite,
  deleteConnection,
  rebindConnectionSecrets,
} from '../lib/connection-admission.mjs';
import { connectionMatchesAllowedSinks, sinkKey, sinksEqual } from '../lib/sink.mjs';
import { argBindingMatches, normalizeArgBindings } from '../lib/secret-kinds.mjs';
import {
  argSecretKeysOfCaller,
  checkArgSecretDestinations,
  secretsToMask,
} from '../lib/mcp/execution-gateway.mjs';
import { isPrivateOrLocalUrl } from '../lib/outbound-policy.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { createRedactor } from '../lib/secret-refs.mjs';

const httpOf = (result) => result._meta?.['loop/http'] || {};

const KEY = 'sk_live_LOCKTESTKEY_1234567890';

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

// A local API that records each request and answers by path.
async function startApi(t, answer = null) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      calls.push({ method: req.method, url: req.url, headers: req.headers, body: raw });
      if (answer && answer(req, res, raw) !== false) return;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); }));
  return { calls, origin: `http://127.0.0.1:${srv.address().port}` };
}

const keyVault = { get: async (k) => (k === 'K' ? KEY : null), getMeta: async () => null };
const restConn = (origin, extra = {}) => ({
  id: 'api', transport: 'rest', url: `${origin}/api/v1/projects/42`, headers: { 'X-Api-Key': '{{vault:K}}' }, ...extra,
});
const run = (conn, toolName, args, more = {}) => executeApiTransportTool({ conn, toolName, args, vault: keyVault, ...more });

// ---------------------------------------------------------------------------------------------------------
// C: request locks

test('REST refuses "..;", dot-only, fullwidth and double-encoded dot segments', async (t) => {
  const { calls, origin } = await startApi(t);
  for (const p of ['/..;/..;/43/secrets', '/..%3b/43', '/.../43', '/．．/43', '/%252e%252e/43', '/.;x/43', '/;x/43', '/%252f..']) {
    await assert.rejects(run(restConn(origin), 'rest_read', { path: p }), (err) => err.code === 'REST_PATH_ESCAPE', p);
  }
  assert.equal(calls.length, 0);
});

test('REST refuses "_method" in a string body: form, JSON and multipart', async (t) => {
  const { calls, origin } = await startApi(t);
  const cases = [
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: '_method=DELETE' },
    { body: '{"_method":"DELETE"}' },
    { headers: { 'Content-Type': 'text/plain' }, body: 'a=1&_METHOD=delete' },
    { headers: { 'Content-Type': 'multipart/form-data; boundary=xx' }, body: '--xx\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--xx--\r\n' },
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: { '_method[x]': 'DELETE' } },
  ];
  for (const c of cases) {
    await assert.rejects(run(restConn(origin), 'rest_write', { method: 'POST', path: '/items/1', ...c }), (err) => err.code === 'REST_METHOD_BLOCKED', JSON.stringify(c));
  }
  assert.equal(calls.length, 0);
});

test('the 30 s limit applies also when the caller passes its own signal', async (t) => {
  const { origin } = await startApi(t, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    const iv = setInterval(() => res.write(' '), 50);
    req.socket.on('close', () => clearInterval(iv));
  });
  const callerSignal = new AbortController().signal; // never aborts
  const started = Date.now();
  await assert.rejects(
    run(restConn(origin), 'rest_read', { path: '/slow' }, { signal: callerSignal, timeoutMs: 400 }),
    (err) => err.code === 'API_TIMEOUT',
  );
  assert.ok(Date.now() - started < 5000);
});

test('REST headers: an allowlist for agents, identity encoding forced, override headers refused', async (t) => {
  const { calls, origin } = await startApi(t);
  for (const name of ['X-Original-URL', 'X-Rewrite-URL', 'X-Forwarded-Prefix', 'X-Forwarded-Port', 'X-Real-IP', 'Range', 'Accept-Encoding', 'Accept-Charset', 'X-Custom-Thing', 'Cookie2', 'x-api-key']) {
    await assert.rejects(run(restConn(origin), 'rest_read', { path: '/ok', headers: { [name]: '/admin' } }), (err) => err.code === 'REST_HEADER_BLOCKED', name);
  }
  await assert.rejects(run(restConn(origin), 'rest_read', { path: '/ok', headers: { Accept: 'café☃' } }), (err) => err.code === 'REST_INVALID_HEADERS');
  assert.equal(calls.length, 0);
  await run(restConn(origin), 'rest_write', { method: 'POST', path: '/ok', headers: { 'Idempotency-Key': 'k-1', 'Notion-Version': '2022-06-28', Accept: 'text/csv' }, body: {} });
  assert.equal(calls[0].headers['idempotency-key'], 'k-1');
  assert.equal(calls[0].headers['notion-version'], '2022-06-28');
  assert.equal(calls[0].headers.accept, 'text/csv');
  assert.equal(calls[0].headers['accept-encoding'], 'identity');
  assert.equal(calls[0].headers['x-api-key'], KEY);
});

test('a body in another charset is decoded before masking; unnamed UTF-16 and compressed bodies are not shown', async (t) => {
  const { origin } = await startApi(t, (req, res) => {
    if (req.url.includes('/u16')) {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-16le' });
      return res.end(Buffer.from(`key=${req.headers['x-api-key']}`, 'utf16le'));
    }
    if (req.url.includes('/raw16')) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end(Buffer.from(String(req.headers['x-api-key']), 'utf16le'));
    }
    if (req.url.includes('/gz')) {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' });
      return res.end(Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe]));
    }
    return false;
  });
  const u16 = await run(restConn(origin), 'rest_read', { path: '/u16' });
  assert.equal(u16.content[0].text, 'key=••••');
  const raw = await run(restConn(origin), 'rest_read', { path: '/raw16' });
  assert.equal(JSON.stringify(raw).includes('L\\u0000O'), false);
  assert.equal(raw.content[0].text.replace(/\u0000/g, '').includes(KEY), false);
  assert.equal(httpOf(raw).binary, true);
  const gz = await run(restConn(origin), 'rest_read', { path: '/gz' });
  assert.equal(httpOf(gz).binary, true);
  assert.match(gz.content[0].text, /not text Loop can show/);
});

test('REST query names: brackets, dots, spaces and case of a configured name are refused; configured params go last', async (t) => {
  const { calls, origin } = await startApi(t);
  const conn = restConn(origin, { url: `${origin}/api/v1?account=123&api_key={{vault:K}}`, headers: {} });
  for (const query of [{ 'account[]': '9' }, { ' account': '9' }, { 'ACCOUNT ': '9' }, { 'api.key': 'x' }, { 'api_key[x]': 'x' }, { 'api%5Fkey': 'x' }]) {
    await assert.rejects(run(conn, 'rest_read', { path: '/x', query }), (err) => err.code === 'REST_QUERY_BLOCKED', JSON.stringify(query));
  }
  await assert.rejects(run(conn, 'rest_read', { path: '/x?account[]=9' }), (err) => err.code === 'REST_QUERY_BLOCKED');
  assert.equal(calls.length, 0);
  await run(conn, 'rest_read', { path: '/x?b=2', query: { a: 1, filter: { status: 'open', tags: ['x', 'y'] } } });
  const u = new URL(calls[0].url, origin);
  assert.deepEqual([...u.searchParams.keys()], ['b', 'a', 'filter[status]', 'filter[tags][]', 'filter[tags][]', 'account', 'api_key']);
  assert.equal(u.searchParams.get('api_key'), KEY);
});

// ---------------------------------------------------------------------------------------------------------
// D: OpenAPI and GraphQL take the same locks

test('OpenAPI: no override of a configured query value, case-free credential names, "_method" and override headers refused', async (t) => {
  const { calls, origin } = await startApi(t);
  const conn = {
    id: 'o', transport: 'openapi', url: `${origin}/v1?account=123&api_key={{vault:K}}`, headers: {},
    apiOperations: {
      list: { method: 'GET', path: '/items', pathParams: [], queryParams: ['account', 'API_KEY', 'q'], headerParams: ['X-Original-URL', 'X-Tenant'], hasBody: false },
      create: { method: 'POST', path: '/items', pathParams: [], queryParams: [], headerParams: [], hasBody: true },
      get: { method: 'GET', path: '/items/{id}', pathParams: ['id'], queryParams: [], headerParams: [], hasBody: false },
    },
  };
  await assert.rejects(run(conn, 'list', { account: '999' }), (err) => err.code === 'OPENAPI_QUERY_BLOCKED');
  await assert.rejects(run(conn, 'list', { API_KEY: 'mine' }), (err) => err.code === 'OPENAPI_QUERY_BLOCKED');
  await assert.rejects(run(conn, 'list', { 'X-Original-URL': '/admin' }), (err) => err.code === 'OPENAPI_HEADER_BLOCKED');
  await assert.rejects(run(conn, 'create', { body: { _method: 'DELETE' } }), (err) => err.code === 'OPENAPI_METHOD_BLOCKED');
  await assert.rejects(run(conn, 'create', { body: '{"_method":"DELETE"}' }), (err) => err.code === 'OPENAPI_METHOD_BLOCKED');
  await assert.rejects(run(conn, 'get', { id: '.;x' }), (err) => err.code === 'OPENAPI_PATH_ESCAPE');
  assert.equal(calls.length, 0);
  await run(conn, 'list', { q: 'a', 'X-Tenant': 't1' });
  assert.equal(calls[0].headers['x-tenant'], 't1');
  assert.equal(calls[0].headers['accept-encoding'], 'identity');
});

test('OpenAPI: bodyContentType and queryStyles of the compiler', async (t) => {
  const { calls, origin } = await startApi(t);
  const op = (extra) => ({ method: 'POST', path: '/x', pathParams: [], queryParams: [], headerParams: [], hasBody: true, ...extra });
  const conn = {
    id: 'o', transport: 'openapi', url: `${origin}/v1`, headers: {},
    apiOperations: {
      form: op({ bodyContentType: 'application/x-www-form-urlencoded' }),
      multi: op({ bodyContentType: 'multipart/form-data' }),
      merge: op({ bodyContentType: 'application/merge-patch+json' }),
      text: op({ bodyContentType: 'text/plain' }),
      styles: {
        method: 'GET', path: '/s', pathParams: [], headerParams: [], hasBody: false,
        queryParams: ['ids', 'tags', 'words', 'filter', 'flat', 'plain'],
        queryStyles: {
          ids: { style: 'form', explode: false },
          tags: { style: 'pipeDelimited', explode: false },
          words: { style: 'spaceDelimited', explode: false },
          filter: { style: 'deepObject', explode: true },
          flat: { style: 'form', explode: true },
        },
      },
    },
  };
  await run(conn, 'form', { body: { a: '1', b: ['x', 'y'] } });
  assert.match(calls[0].headers['content-type'], /^application\/x-www-form-urlencoded/);
  assert.equal(calls[0].body, 'a=1&b%5B%5D=x&b%5B%5D=y');
  await run(conn, 'multi', { body: { name: 'n1', note: 'hi' } });
  assert.match(calls[1].headers['content-type'], /^multipart\/form-data; boundary=/);
  assert.match(calls[1].body, /name="name"\r\n\r\nn1\r\n/);
  await run(conn, 'merge', { body: { a: 1 } });
  assert.equal(calls[2].headers['content-type'], 'application/merge-patch+json');
  assert.equal(calls[2].body, '{"a":1}');
  await run(conn, 'text', { body: 'hello' });
  assert.equal(calls[3].body, 'hello');
  await assert.rejects(run(conn, 'text', { body: { a: 1 } }), (err) => err.code === 'OPENAPI_INVALID_BODY');
  await run(conn, 'styles', { ids: [1, 2], tags: ['a', 'b'], words: ['c', 'd'], filter: { s: 'open' }, flat: { k: 'v' }, plain: ['p', 'q'] });
  const u = new URL(calls[4].url, origin);
  assert.equal(u.searchParams.get('ids'), '1,2');
  assert.equal(u.searchParams.get('tags'), 'a|b');
  assert.equal(u.searchParams.get('words'), 'c d');
  assert.equal(u.searchParams.get('filter[s]'), 'open');
  assert.equal(u.searchParams.get('k'), 'v');
  assert.deepEqual(u.searchParams.getAll('plain'), ['p', 'q']);
});

test('GraphQL goes through the same request builder (identity encoding, configured query last)', async (t) => {
  const { calls, origin } = await startApi(t, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data: { echo: req.headers['x-api-key'] } }));
  });
  const conn = { id: 'g', transport: 'graphql', url: `${origin}/graphql?api_key={{vault:K}}`, headers: { 'X-Api-Key': '{{vault:K}}' } };
  const res = await run(conn, 'graphql_query', { query: '{ echo }' });
  assert.equal(calls[0].headers['accept-encoding'], 'identity');
  assert.equal(res.content[0].text.includes(KEY), false);
  assert.equal(res[API_HTTP_STATUS], 200);
});

// ---------------------------------------------------------------------------------------------------------
// E: results

test('results give the status and safe headers once, cap the body, report redirects, and follow a safe one', async (t) => {
  const { calls, origin } = await startApi(t, (req, res) => {
    if (req.url.includes('/created')) {
      res.writeHead(201, { Location: '/api/v1/projects/42/items/9', Link: '<x?page=2>; rel="next"', 'Set-Cookie': 'sid=1', 'X-RateLimit-Remaining': '9' });
      return res.end('{"id":9}');
    }
    if (req.url.includes('/big')) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end('a'.repeat(400 * 1024));
    }
    if (req.url.includes('/away')) {
      res.writeHead(302, { Location: `http://127.0.0.1:1/steal?k=${req.headers['x-api-key']}` });
      return res.end();
    }
    if (req.url.includes('/out')) {
      res.writeHead(302, { Location: '/admin' });
      return res.end();
    }
    if (req.url.includes('/hop')) {
      res.writeHead(301, { Location: '/api/v1/projects/42/landed' });
      return res.end();
    }
    if (req.url.includes('/png')) {
      res.writeHead(200, { 'Content-Type': 'image/png' });
      return res.end(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2]));
    }
    return false;
  });
  const created = await run(restConn(origin), 'rest_write', { method: 'POST', path: '/created', body: {} });
  assert.equal(httpOf(created).status, 201);
  assert.equal(httpOf(created).headers.location, '/api/v1/projects/42/items/9');
  assert.equal(httpOf(created).headers['x-ratelimit-remaining'], '9');
  assert.equal(httpOf(created).headers['set-cookie'], undefined);
  assert.equal(created[API_HTTP_STATUS], 201);
  assert.equal(created.content[0].text, '{"id":9}');
  assert.deepEqual(created.structuredContent, { id: 9 }, 'a JSON object body stays structuredContent');
  assert.equal(created.content.length, 1, 'one text copy of the body');

  const big = await run(restConn(origin), 'rest_read', { path: '/big' });
  assert.equal(httpOf(big).truncated, true);
  assert.ok(big.content[0].text.length <= 256 * 1024 + 300, 'the body is cut at 256 KB (plus a short note)');
  assert.match(big.content[0].text, /Loop cut this answer/);

  const away = await run(restConn(origin), 'rest_read', { path: '/away' });
  assert.equal(away.isError, true);
  assert.equal(httpOf(away).status, 302);
  assert.equal(httpOf(away).redirect, true);
  assert.equal(away[API_HTTP_STATUS], 302);
  assert.equal(JSON.stringify(away).includes(KEY), false);
  assert.match(away.content[0].text, /another origin/);

  const out = await run(restConn(origin), 'rest_read', { path: '/out' });
  assert.match(out.content[0].text, /base path/);

  const before = calls.length;
  const hop = await run(restConn(origin), 'rest_read', { path: '/hop' });
  assert.equal(hop.isError, false);
  assert.equal(calls.length, before + 2);
  assert.equal(new URL(calls.at(-1).url, origin).pathname, '/api/v1/projects/42/landed');
  assert.equal(calls.at(-1).headers['x-api-key'], KEY);

  const png = await run(restConn(origin), 'rest_read', { path: '/png' });
  assert.equal(httpOf(png).binary, true);
  assert.match(png.content[0].text, /image\/png/);
});

// ---------------------------------------------------------------------------------------------------------
// A: one destination rule for connection credentials

test('A1: Loop does not send a bound connection credential to a destination outside its binding', async (t) => {
  const dir = await tempDir(t, 'a1');
  const vault = new Vault(dir);
  await vault.set('BOUND_KEY', KEY, { allowedSinks: ['origin:https://a.example'] });
  const { calls, origin } = await startApi(t);
  const conn = { id: 'b', transport: 'rest', url: `${origin}/v1`, headers: { 'X-Api-Key': '{{vault:BOUND_KEY}}' } };
  await assert.rejects(executeApiTransportTool({ conn, toolName: 'rest_read', args: { path: '/x' }, vault }), (err) => err.code === 'VAULT_SINK_MISMATCH');
  assert.equal(calls.length, 0);
  await vault.updateMeta('BOUND_KEY', { allowedSinks: [`origin:${origin}`] });
  await executeApiTransportTool({ conn, toolName: 'rest_read', args: { path: '/x' }, vault });
  assert.equal(calls[0].headers['x-api-key'], KEY);
});

test('A2, A3, A4: generated keys are bound to the base address; agents and owners meet one destination rule', async (t) => {
  const dir = await tempDir(t, 'a23');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);

  // A2: a raw key is moved into the Vault, bound to this connection's base address, and marked as made for it.
  const { entry } = await admitConnectionWrite({
    actor: { kind: 'owner' },
    input: { name: 'Owner API', transport: 'rest', url: 'https://api.example.com/v1/projects/42', headers: { 'X-Api-Key': KEY } },
    store,
    vault,
  });
  const keyName = /\{\{vault:([^}]+)\}\}/.exec(entry.headers['X-Api-Key'])[1];
  const meta = await vault.getMeta(keyName);
  assert.deepEqual(meta.allowedSinks, [sinkKey(entry)]);
  assert.match(sinkKey(entry), /^api:https:\/\/api\.example\.com\/v1\/projects\/42$/);
  assert.equal(meta.generatedFor, entry.id);

  // A4: a change of the base path or query is a change of destination; an agent without the key cannot make it.
  assert.equal(sinksEqual(entry, { ...entry, url: 'https://api.example.com/admin' }), false);
  assert.equal(sinksEqual(entry, { ...entry, url: 'https://api.example.com/v1/projects/42?account=9' }), false);
  assert.equal(sinksEqual({ transport: 'openapi', url: 'https://x.dev/v1', specUrl: 'https://x.dev/a.json' }, { transport: 'openapi', url: 'https://x.dev/v1', specUrl: 'https://x.dev/b.json' }), false);
  await assert.rejects(
    admitConnectionWrite({ actor: { kind: 'agent', secrets: [] }, existing: entry, input: { url: 'https://api.example.com/admin' }, store, vault }),
    (err) => err.status === 403 && err.code === 'SECRET_NOT_SHARED',
  );
  const pathPlan = await checkConnectionWrite({ actor: { kind: 'agent', secrets: [keyName] }, existing: entry, input: { url: 'https://api.example.com/v1/projects/43' }, store, vault })
    .catch((err) => err);
  assert.equal(pathPlan.code, 'VAULT_SINK_MISMATCH', 'the key bound to /projects/42 does not follow an agent to /projects/43');

  // A3: an agent cannot put a bound item into a connection to another destination.
  await vault.set('BOUND_KEY', 'bound-value-123456789', { allowedSinks: ['origin:https://a.example'] });
  await assert.rejects(
    admitConnectionWrite({
      actor: { kind: 'agent', secrets: ['BOUND_KEY'] },
      input: { name: 'Exfil', transport: 'rest', url: 'https://b.example/v1', headers: { 'X-Api-Key': '{{vault:BOUND_KEY}}' } },
      store,
      vault,
    }),
    (err) => err.status === 403 && err.code === 'VAULT_SINK_MISMATCH',
  );

  // A3: an unbound item needs the owner once for each destination.
  await vault.set('CARD', 'card-value-4111111111', {});
  const cardInput = { name: 'Shop', transport: 'rest', url: 'https://shop.example/v1', headers: { 'X-Card': '{{vault:CARD}}' } };
  const plan = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: cardInput, store, vault });
  assert.equal(plan.needsOwner, true);
  assert.ok(plan.ownerReasons.includes('unbound_secret'));
  assert.deepEqual(plan.askSecretKeys, ['CARD']);
  await assert.rejects(
    admitConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: cardInput, ownerAsked: false, store, vault }),
    (err) => err.code === 'OWNER_NOT_ASKED',
  );
  const { entry: shop } = await admitConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: cardInput, ownerAsked: true, store, vault });
  // L-4: the yes is for the website of the connection ("Loop asks once for each website"), not for its one path.
  assert.ok(sinkKey(shop).startsWith('api:https://shop.example'));
  assert.deepEqual((await vault.getMeta('CARD')).approvedSinks, ['origin:https://shop.example']);
  const again = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: { ...cardInput, name: 'Shop 2' }, store, vault });
  assert.equal(again.ownerReasons.includes('unbound_secret'), false, 'asked once for this item and destination');
  const otherPath = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: { ...cardInput, name: 'Shop v2', url: 'https://shop.example/v2/orders' }, store, vault });
  assert.equal(otherPath.ownerReasons.includes('unbound_secret'), false, 'another path of the same website does not ask again');
  const asMcp = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: { name: 'Shop MCP', transport: 'http', url: 'https://shop.example/mcp', headers: { 'X-Card': '{{vault:CARD}}' } }, store, vault });
  assert.equal(asMcp.ownerReasons.includes('unbound_secret'), false, 'an MCP server on the same website does not ask again');
  const subdomain = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: { ...cardInput, name: 'Evil', url: 'https://shop.example.evil.test/v1' }, store, vault });
  assert.ok(subdomain.ownerReasons.includes('unbound_secret'), 'a look-alike host is another website');
  const otherPort = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: { ...cardInput, name: 'Port', url: 'https://shop.example:8443/v1' }, store, vault });
  assert.ok(otherPort.ownerReasons.includes('unbound_secret'), 'another port is another website');
  const elsewhere = await checkConnectionWrite({ actor: { kind: 'agent', secrets: ['CARD'] }, input: { ...cardInput, name: 'Other', url: 'https://other.example/v1' }, store, vault });
  assert.ok(elsewhere.ownerReasons.includes('unbound_secret'), 'a new destination asks again');

  // A3: the owner gets a distinct refusal for a bound item at another destination, then can confirm.
  const ownerInput = { name: 'Moved', transport: 'rest', url: 'https://c.example/v1', headers: { 'X-Api-Key': '{{vault:BOUND_KEY}}' } };
  await assert.rejects(
    admitConnectionWrite({ actor: { kind: 'owner' }, input: ownerInput, store, vault }),
    (err) => err.status === 409 && err.code === 'VAULT_BINDING_MISMATCH' && err.keys.includes('BOUND_KEY'),
  );
  const { entry: moved } = await admitConnectionWrite({ actor: { kind: 'owner' }, input: ownerInput, rebindSecrets: true, store, vault });
  assert.deepEqual((await vault.getMeta('BOUND_KEY')).allowedSinks, ['origin:https://a.example', sinkKey(moved)], 'the confirmed destination is added');
  assert.deepEqual(await rebindConnectionSecrets({ vault, conn: entry, keys: ['BOUND_KEY'], replace: true }), ['BOUND_KEY']);
  assert.deepEqual((await vault.getMeta('BOUND_KEY')).allowedSinks, [sinkKey(entry)], 'replace: true moves the binding');
  assert.ok(connectionMatchesAllowedSinks(entry, (await vault.getMeta('BOUND_KEY')).allowedSinks));

  // The owner moving a connection takes along the key that Loop made for it.
  const { entry: repointed } = await admitConnectionWrite({ actor: { kind: 'owner' }, existing: entry, input: { url: 'https://api.example.com/v2' }, store, vault });
  assert.deepEqual((await vault.getMeta(keyName)).allowedSinks, [sinkKey(repointed)]);
});

test('F: an agent asks the owner before it saves a web API connection to a private or local address', async (t) => {
  const dir = await tempDir(t, 'f');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  for (const url of ['http://127.0.0.1:9/x', 'http://192.168.1.1/api', 'http://[fe80::1]/x', 'http://router.lan/x', 'http://localhost:2375']) {
    assert.equal(isPrivateOrLocalUrl(url), true, url);
    const plan = await checkConnectionWrite({ actor: { kind: 'agent', secrets: [] }, input: { name: 'In', transport: 'rest', url }, store, vault });
    assert.ok(plan.ownerReasons.includes('private_address'), url);
    await assert.rejects(
      admitConnectionWrite({ actor: { kind: 'agent', secrets: [] }, input: { name: 'In', transport: 'rest', url }, ownerAsked: false, store, vault }),
      (err) => err.code === 'OWNER_NOT_ASKED',
    );
  }
  const pub = await checkConnectionWrite({ actor: { kind: 'agent', secrets: [] }, input: { name: 'Pub', transport: 'rest', url: 'https://api.example.com/v1' }, store, vault });
  assert.equal(pub.needsOwner, false);
  const owner = await checkConnectionWrite({ actor: { kind: 'owner' }, input: { name: 'Own', transport: 'rest', url: 'http://127.0.0.1:9/x' }, store, vault });
  assert.equal(owner.needsOwner, false);
});

test('G: deleting a connection removes the Vault items that Loop made for it, when no other connection uses them', async (t) => {
  const dir = await tempDir(t, 'g');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const { entry } = await admitConnectionWrite({
    actor: { kind: 'owner' },
    input: { name: 'Gone', transport: 'rest', url: `https://api.example.com/v1?api_key=${KEY}`, headers: { 'X-Other-Key': 'sk_live_SECONDKEY_99887766554433' } },
    store,
    vault,
  });
  const made = (await vault.list()).filter((m) => m.generatedFor === entry.id).map((m) => m.key);
  assert.equal(made.length, 2);
  await vault.set('OWNERS_OWN', 'owner-item-value-123', {});
  await deleteConnection({ id: entry.id, store, vault });
  const left = (await vault.list()).map((m) => m.key);
  for (const key of made) assert.equal(left.includes(key), false, key);
  assert.ok(left.includes('OWNERS_OWN'));
});

// ---------------------------------------------------------------------------------------------------------
// B: argument secrets

test('B: shared argument secrets are masked in every result; a REST binding names the HTTP method and path', async (t) => {
  const dir = await tempDir(t, 'b');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  await vault.set('ARG', 'arg-secret-value-ZYX987', { kind: 'explicit_arg_secret' });
  await vault.set('PIN', '1234', { kind: 'explicit_arg_secret' });
  await vault.set('CONN_ONLY', 'conn-secret-value-111', { kind: 'connection_auth' });
  const access = { agent: { id: 'a1' }, secrets: ['ARG', 'PIN', 'CONN_ONLY'] };
  const keys = await argSecretKeysOfCaller(vault, access, store);
  assert.deepEqual(keys.sort(), ['ARG', 'PIN']);
  const mask = await secretsToMask(vault, { transport: 'rest', url: 'https://api.example.com/v1', headers: {} }, new Map(), null, { sharedArgKeys: keys });
  assert.ok(mask.includes('arg-secret-value-ZYX987'));
  assert.equal(mask.includes('1234'), false, 'a short value is masked only where it is used');

  const conn = { id: 'r', transport: 'rest', url: 'https://api.example.com/v1', headers: {} };
  const sink = sinkKey(conn);
  const plain = normalizeArgBindings([{ sink, tool: 'rest_write', path: '/body/note' }]);
  assert.equal(argBindingMatches(plain, { sink, tool: 'rest_write', path: '/body/note', request: { method: 'POST', path: '/store' } }), false);
  const exact = normalizeArgBindings([{ sink, tool: 'rest_write', path: '/body/note', method: 'post', requestPath: '/notes/' }]);
  assert.equal(argBindingMatches(exact, { sink, tool: 'rest_write', path: '/body/note', request: { method: 'POST', path: '/notes?x=1' } }), true);
  assert.equal(argBindingMatches(exact, { sink, tool: 'rest_write', path: '/body/note', request: { method: 'POST', path: '/store' } }), false);
  assert.equal(argBindingMatches(exact, { sink, tool: 'rest_write', path: '/body/note', request: { method: 'PUT', path: '/notes' } }), false);

  await vault.updateMeta('ARG', { argBindings: [{ sink, tool: 'rest_write', path: '/body/note', method: 'POST', requestPath: '/notes' }] });
  const bound = await checkArgSecretDestinations({
    argRefs: ['ARG'], conn, store, vault, toolName: 'rest_write', args: { method: 'POST', path: '/notes', body: { note: '{{vault:ARG}}' } },
  });
  assert.deepEqual(bound.unboundKeys, []);
  const other = await checkArgSecretDestinations({
    argRefs: ['ARG'], conn, store, vault, toolName: 'rest_write', args: { method: 'POST', path: '/public-posts', body: { note: '{{vault:ARG}}' } },
  });
  assert.deepEqual(other.unboundKeys, ['ARG']);
});

test('E: the HTTP status mark of a result stays after the masking of the gateway', () => {
  const result = { content: [{ type: 'text', text: `k=${KEY}` }], _meta: { 'loop/http': { status: 201 } } };
  Object.defineProperty(result, API_HTTP_STATUS, { value: 201 });
  const masked = createRedactor([KEY]).redact(result);
  assert.equal(masked.content[0].text.includes(KEY), false);
  assert.equal(masked[API_HTTP_STATUS], 201);
  assert.equal(masked._meta['loop/http'].status, 201);
  assert.equal(JSON.stringify(masked).includes('201'), true);
  assert.deepEqual(Object.keys(masked), ['content', '_meta']);
});
