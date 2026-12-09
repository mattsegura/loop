// Item 26: a Vault binding can limit the HTTP methods (allowedMethods) and the paths
// (allowedPathPrefixes) that a secret may go with. Loop refuses a request outside those limits with a
// clear error and sends nothing.

import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { executeApiTransportTool } from '../lib/api-transports.mjs';
import { rebindConnectionSecrets } from '../lib/connection-admission.mjs';
import { checkArgSecretDestinations } from '../lib/mcp/execution-gateway.mjs';
import {
  SINK_METHODS,
  assertSecretsMayGoTo,
  connectionMatchesAllowedSinks,
  normalizeAllowedSinkEntry,
  normalizeAllowedSinks,
  normalizeSinkMethods,
  normalizeSinkPathPrefixes,
  parseAllowedSinkEntry,
  pathUnderPrefix,
  rebaseSinkLimits,
  secretsGuardFor,
  sinkKey,
  sinkRequestOfCall,
  sinkRequestRefusal,
  validateAllowedSinks,
} from '../lib/sink.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';

const KEY = 'sk_live_SINKLIMITKEY_1234567890';
const ORIGIN = 'origin:https://api.example.com';
const restConn = (extra = {}) => ({ id: 'pay', name: 'Pay', transport: 'rest', url: 'https://api.example.com/v1', headers: {}, ...extra });
const invalid = (pattern) => (err) => {
  assert.equal(err.code, 'VAULT_SINK_INVALID');
  assert.equal(err.status, 400);
  assert.match(err.message, pattern);
  return true;
};

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function startApi(t) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      calls.push({ method: req.method, url: req.url, headers: req.headers });
      if (req.url.startsWith('/v1/redirect')) {
        res.writeHead(307, { Location: '/v1/refunds/after-redirect' });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); }));
  return { calls, origin: `http://127.0.0.1:${srv.address().port}` };
}

// ---------------------------------------------------------------------------------------------------------
// The validation of the configuration.

test('config: allowedMethods is a list of HTTP methods, kept in one form', () => {
  assert.deepEqual([...SINK_METHODS], ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
  assert.equal(normalizeSinkMethods(undefined), null);
  assert.equal(normalizeSinkMethods(null), null);
  assert.deepEqual(normalizeSinkMethods(['post', ' get ', 'POST']), ['GET', 'POST']);
  assert.deepEqual(normalizeSinkMethods('delete,GET'), ['GET', 'DELETE']);
  assert.throws(() => normalizeSinkMethods([]), invalid(/allowedMethods must be a list with one HTTP method or more/));
  assert.throws(() => normalizeSinkMethods('GET '.repeat(0)), invalid(/allowedMethods/));
  assert.throws(() => normalizeSinkMethods(['GET', 'TRACE']), invalid(/allowedMethods has "TRACE", which is not one of GET, HEAD, POST/));
  assert.throws(() => normalizeSinkMethods(['*']), invalid(/"\*"/));
  assert.throws(() => normalizeSinkMethods([5]), invalid(/allowedMethods has "5"/));
  assert.throws(() => normalizeSinkMethods({ GET: true }), invalid(/allowedMethods must be a list/));
});

test('config: allowedPathPrefixes is a list of root paths that Loop can match safely', () => {
  assert.equal(normalizeSinkPathPrefixes(undefined), null);
  assert.deepEqual(normalizeSinkPathPrefixes(['/v1/customers/', '/v1/charges', '/v1/charges']), ['/v1/charges', '/v1/customers']);
  assert.deepEqual(normalizeSinkPathPrefixes('/v1/a,/v1/b'), ['/v1/a', '/v1/b']);
  assert.deepEqual(normalizeSinkPathPrefixes(['/']), ['/']);
  assert.throws(() => normalizeSinkPathPrefixes([]), invalid(/allowedPathPrefixes must be a list with one path prefix or more/));
  assert.throws(() => normalizeSinkPathPrefixes(['v1/charges']), invalid(/must start with "\/"/));
  assert.throws(() => normalizeSinkPathPrefixes(['https://api.example.com/v1']), invalid(/must start with "\/"/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1/../admin']), invalid(/cannot have "\/\/", a "\." or "\.\." segment/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1//charges']), invalid(/cannot have/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1/%2e%2e/admin']), invalid(/encoded slash, backslash or dot/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1/a%2Fb']), invalid(/encoded slash/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1/a b']), invalid(/character that is not allowed/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1?x=1']), invalid(/character that is not allowed/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1|m=GET']), invalid(/character that is not allowed/));
  assert.throws(() => normalizeSinkPathPrefixes(['/v1/%zz']), invalid(/character that is not allowed/));
  assert.throws(() => normalizeSinkPathPrefixes([`/${'a'.repeat(300)}`]), invalid(/longer than 256 characters/));
  assert.throws(() => normalizeSinkPathPrefixes(Array.from({ length: 17 }, (_, i) => `/p${i}`)), invalid(/at most 16 path prefixes/));
});

test('config: an entry holds its limits in its text, and the object form gives the same text', () => {
  const text = 'origin:https://api.example.com|m=GET,POST|p=/v1/charges,/v1/customers';
  assert.equal(normalizeAllowedSinkEntry('https://API.example.com/x|p=/v1/customers/,/v1/charges|m=post,get'), text);
  assert.equal(
    normalizeAllowedSinkEntry({ sink: 'https://api.example.com', allowedMethods: ['POST', 'GET'], allowedPathPrefixes: ['/v1/customers', '/v1/charges'] }),
    text,
  );
  assert.deepEqual(parseAllowedSinkEntry(text), {
    sink: ORIGIN,
    allowedMethods: ['GET', 'POST'],
    allowedPathPrefixes: ['/v1/charges', '/v1/customers'],
  });
  // An entry without limits is as before.
  assert.equal(normalizeAllowedSinkEntry('https://api.example.com/v1'), ORIGIN);
  assert.deepEqual(parseAllowedSinkEntry(ORIGIN), { sink: ORIGIN, allowedMethods: null, allowedPathPrefixes: null });
  // The hash of a web API base address stays in front of the limits.
  const api = sinkKey({ transport: 'rest', url: 'https://api.example.com/v1?account=a' });
  assert.match(api, /^api:.*\|q=[0-9a-f]+$/);
  assert.equal(normalizeAllowedSinkEntry(`${api}|m=GET`), `${api}|m=GET`);
  assert.deepEqual(parseAllowedSinkEntry(`${api}|m=GET`).sink, api);

  // The lenient form (used when the Vault reads a record) drops an entry that is not valid.
  assert.equal(normalizeAllowedSinkEntry(`${ORIGIN}|m=TRACE`), null);
  assert.equal(normalizeAllowedSinkEntry(`${ORIGIN}|x=1`), null);
  assert.deepEqual(normalizeAllowedSinks([text, `${ORIGIN}|m=TRACE`, text]), [text]);
});

test('config: the strict validation refuses an entry with a clear error', () => {
  assert.deepEqual(
    validateAllowedSinks([
      { sink: ORIGIN, allowedMethods: ['get'] },
      'https://other.example.com|p=/v2',
      'conn:conn_abc|m=POST',
    ]),
    ['origin:https://api.example.com|m=GET', 'origin:https://other.example.com|p=/v2', 'conn:conn_abc|m=POST'],
  );
  assert.throws(() => validateAllowedSinks([`${ORIGIN}|m=GET,TRACE`]), invalid(/allowedMethods has "TRACE"/));
  assert.throws(() => validateAllowedSinks([`${ORIGIN}|p=charges`]), invalid(/Path prefix "charges" must start with "\/"/));
  assert.throws(() => validateAllowedSinks([`${ORIGIN}|x=1`]), invalid(/part after "\|" that Loop does not know \(use m= for methods and p= for path prefixes\)/));
  assert.throws(() => validateAllowedSinks([`${ORIGIN}|m=`]), invalid(/allowedMethods|part after/));
  assert.throws(() => validateAllowedSinks([{ sink: `${ORIGIN}|m=GET`, allowedMethods: ['POST'] }]), invalid(/Give the limits of a destination once/));
  assert.throws(() => validateAllowedSinks([{ sink: ORIGIN, allowedMethod: ['GET'] }]), invalid(/cannot have the field "allowedMethod"/));
  assert.throws(() => validateAllowedSinks([{ allowedMethods: ['GET'] }]), invalid(/needs a "sink" string/));
  assert.throws(() => validateAllowedSinks([{ sink: 'not a destination', allowedMethods: ['GET'] }]), invalid(/is not a destination that Loop knows/));
  assert.throws(() => validateAllowedSinks([42]), invalid(/must be a string or an object/));
  // Limits make sense only where Loop sends HTTP requests.
  assert.throws(() => validateAllowedSinks(['stdio:0123456789abcdef|m=GET']), invalid(/apply to a web destination only/));
  assert.throws(
    () => validateAllowedSinks([{ sink: 'hub:parent:composio:gmail:acct', allowedPathPrefixes: ['/v1'] }]),
    invalid(/apply to a web destination only/),
  );
});

// ---------------------------------------------------------------------------------------------------------
// The match of a request.

test('match: a path prefix matches whole segments, and a path that can mean another path matches none', () => {
  assert.equal(pathUnderPrefix('/v1/charges', '/v1/charges'), true);
  assert.equal(pathUnderPrefix('/v1/charges/ch_1', '/v1/charges'), true);
  assert.equal(pathUnderPrefix('/v1/charges/', '/v1/charges'), true);
  assert.equal(pathUnderPrefix('/v1/charges2', '/v1/charges'), false);
  assert.equal(pathUnderPrefix('/v1/charge', '/v1/charges'), false);
  assert.equal(pathUnderPrefix('/V1/charges', '/v1/charges'), false, 'paths are case-sensitive');
  assert.equal(pathUnderPrefix('/anything/at/all', '/'), true);
  assert.equal(pathUnderPrefix('', '/'), true);
  for (const tricky of [
    '/v1/charges/../refunds',
    '/v1/charges/./x',
    '/v1/charges/%2e%2e/refunds',
    '/v1/charges/%2E%2E%2Frefunds',
    '/v1/charges%2f..%2frefunds',
    '/v1/charges/..%5crefunds',
    '/v1/charges\\..\\refunds',
  ]) {
    assert.equal(pathUnderPrefix(tricky, '/v1/charges'), false, tricky);
    assert.equal(pathUnderPrefix(tricky, '/'), false, `${tricky} under "/"`);
  }
});

test('match: the request of a call, for each transport', () => {
  assert.deepEqual(sinkRequestOfCall(restConn(), 'rest_read', { path: '/charges?limit=3' }), { methods: ['GET'], path: '/v1/charges' });
  assert.deepEqual(sinkRequestOfCall(restConn(), 'rest_read', { path: 'charges', method: 'head' }), { methods: ['HEAD'], path: '/v1/charges' });
  assert.deepEqual(sinkRequestOfCall(restConn(), 'rest_write', { method: 'post', path: '/charges' }), { methods: ['POST'], path: '/v1/charges' });
  assert.deepEqual(sinkRequestOfCall(restConn(), 'rest_delete', { path: '/charges/1' }), { methods: ['DELETE'], path: '/v1/charges/1' });
  assert.deepEqual(sinkRequestOfCall(restConn(), 'rest_read', { path: '' }), { methods: ['GET'], path: '/v1' });
  assert.equal(sinkRequestOfCall(restConn(), 'rest_write', { path: '/charges' }), null, 'a write without a method');
  assert.equal(sinkRequestOfCall(restConn(), null, null), null, 'a REST connection without the call');

  const openapi = restConn({
    transport: 'openapi',
    apiOperations: { getCharge: { method: 'get', path: '/charges/{id}', pathParams: ['id'] }, makeCharge: { method: 'POST', path: '/charges' } },
  });
  assert.deepEqual(sinkRequestOfCall(openapi, 'getCharge', { id: 'ch 1/x' }), { methods: ['GET'], path: '/v1/charges/ch%201%2Fx' });
  assert.deepEqual(sinkRequestOfCall(openapi, 'makeCharge', {}), { methods: ['POST'], path: '/v1/charges' });
  assert.equal(sinkRequestOfCall(openapi, 'unknownOperation', {}), null);

  assert.deepEqual(sinkRequestOfCall({ transport: 'graphql', url: 'https://api.example.com/graphql' }, 'graphql_query', {}), { methods: ['POST'], path: '/graphql' });
  assert.deepEqual(sinkRequestOfCall({ transport: 'http', url: 'https://mcp.example.com/mcp' }), { methods: ['POST', 'GET', 'DELETE'], path: '/mcp' });
  assert.deepEqual(sinkRequestOfCall({ transport: 'sse', url: 'https://mcp.example.com/sse' }), { methods: ['GET', 'POST'], path: '/sse' });
  assert.equal(sinkRequestOfCall({ transport: 'stdio', command: 'npx' }), null);
});

test('match: a binding with limits refuses a method or a path outside them, and names the limit', () => {
  const conn = restConn();
  const limited = [`${ORIGIN}|m=GET,POST|p=/v1/charges,/v1/customers`];
  assert.equal(connectionMatchesAllowedSinks(conn, limited), true, 'the destination itself matches');
  assert.equal(sinkRequestRefusal(conn, limited, { method: 'GET', path: '/v1/charges/ch_1' }), null);
  assert.equal(sinkRequestRefusal(conn, limited, { method: 'post', path: '/v1/customers' }), null);

  const byMethod = sinkRequestRefusal(conn, limited, { method: 'DELETE', path: '/v1/charges/ch_1' });
  assert.equal(byMethod.dimension, 'method');
  assert.equal(byMethod.reason, 'may go with GET, POST requests only, not with DELETE');
  assert.deepEqual(byMethod.allowedMethods, ['GET', 'POST']);

  const byPath = sinkRequestRefusal(conn, limited, { method: 'GET', path: '/v1/refunds' });
  assert.equal(byPath.dimension, 'path');
  assert.equal(byPath.reason, 'may go to paths under /v1/charges, /v1/customers only, and this request goes to another path');
  assert.deepEqual(byPath.allowedPathPrefixes, ['/v1/charges', '/v1/customers']);

  // The method comes first when the two are outside the limits.
  assert.equal(sinkRequestRefusal(conn, limited, { method: 'DELETE', path: '/v1/refunds' }).dimension, 'method');
  // A request that Loop cannot tell is refused, not allowed.
  assert.equal(sinkRequestRefusal(conn, limited, null).dimension, 'request');
  assert.equal(sinkRequestRefusal(conn, limited, { method: 'GET' }).dimension, 'request');
  assert.equal(sinkRequestRefusal(conn, limited, { path: '/v1/charges' }).dimension, 'request');
  // Every method that a call can use must be inside the limits (an MCP server uses POST, GET and DELETE).
  assert.equal(sinkRequestRefusal(conn, limited, { methods: ['GET', 'POST'], path: '/v1/charges' }), null);
  assert.equal(sinkRequestRefusal(conn, limited, { methods: ['GET', 'DELETE'], path: '/v1/charges' }).dimension, 'method');

  // No binding, a binding without limits, or a binding for another destination: no refusal here.
  assert.equal(sinkRequestRefusal(conn, [], { method: 'DELETE', path: '/x' }), null);
  assert.equal(sinkRequestRefusal(conn, [ORIGIN], { method: 'DELETE', path: '/x' }), null);
  assert.equal(sinkRequestRefusal(conn, ['origin:https://other.example.com|m=GET'], { method: 'DELETE', path: '/x' }), null);
  assert.equal(connectionMatchesAllowedSinks(conn, ['origin:https://other.example.com|m=GET']), false);
});

test('match: several entries for one destination; an entry must take the method and the path together', () => {
  const conn = restConn();
  const split = [`${ORIGIN}|m=GET|p=/v1`, `${ORIGIN}|m=POST|p=/v1/charges`];
  assert.equal(sinkRequestRefusal(conn, split, { method: 'GET', path: '/v1/refunds' }), null);
  assert.equal(sinkRequestRefusal(conn, split, { method: 'POST', path: '/v1/charges' }), null);
  const refused = sinkRequestRefusal(conn, split, { method: 'POST', path: '/v1/refunds' });
  assert.equal(refused.dimension, 'path', 'POST is allowed, but not on this path');
  assert.deepEqual(refused.allowedPathPrefixes, ['/v1/charges']);
  assert.equal(sinkRequestRefusal(conn, split, { method: 'DELETE', path: '/v1/charges' }).dimension, 'method');
  // One entry without limits makes the destination open.
  assert.equal(sinkRequestRefusal(conn, [...split, ORIGIN], { method: 'DELETE', path: '/anything' }), null);
  // Only methods, or only paths.
  assert.equal(sinkRequestRefusal(conn, [`${ORIGIN}|m=GET`], { method: 'GET', path: '/anything' }), null);
  assert.equal(sinkRequestRefusal(conn, [`${ORIGIN}|p=/v1`], { method: 'DELETE', path: '/v1/x' }), null);
  assert.equal(sinkRequestRefusal(conn, [`${ORIGIN}|p=/v1`], { method: 'GET', path: '/v2/x' }).dimension, 'path');
});

// ---------------------------------------------------------------------------------------------------------
// The Vault and the use of a secret.

test('Vault: an item keeps its limits, and the guard refuses a request outside them with VAULT_SINK_MISMATCH', async (t) => {
  const dir = await tempDir(t, 'sink-guard');
  const vault = new Vault(dir);
  const entry = `${ORIGIN}|m=GET|p=/v1/charges`;
  await vault.set('PAY_KEY', KEY, { allowedSinks: [{ sink: 'https://api.example.com', allowedMethods: ['get'], allowedPathPrefixes: ['/v1/charges/'] }] });
  assert.deepEqual((await vault.getMeta('PAY_KEY')).allowedSinks, [entry]);
  assert.deepEqual((await new Vault(dir).getMeta('PAY_KEY')).allowedSinks, [entry], 'the limits are in the saved record');

  const conn = restConn({ headers: { Authorization: 'Bearer {{vault:PAY_KEY}}' } });
  const guard = await secretsGuardFor(vault, conn, ['PAY_KEY']);
  assert.deepEqual(guard.limitedKeys, ['PAY_KEY']);
  guard.assertRequest({ method: 'GET', path: '/v1/charges/ch_1' });
  assert.throws(() => guard.assertRequest({ method: 'POST', path: '/v1/charges' }), (err) => {
    assert.equal(err.code, 'VAULT_SINK_MISMATCH');
    assert.equal(err.status, 403);
    assert.equal(err.dimension, 'method');
    assert.deepEqual(err.keys, ['PAY_KEY']);
    assert.deepEqual(err.allowedMethods, ['GET']);
    assert.match(err.message, /Vault item "PAY_KEY" may go with GET requests only, not with POST, so Loop does not send it to .*The owner can change its binding in the Vault\./);
    assert.equal(err.message.includes(KEY), false);
    return true;
  });
  assert.throws(() => guard.assertRequest({ method: 'GET', path: '/v1/refunds' }), (err) => {
    assert.equal(err.code, 'VAULT_SINK_MISMATCH');
    assert.equal(err.dimension, 'path');
    assert.deepEqual(err.allowedPathPrefixes, ['/v1/charges']);
    assert.match(err.message, /Vault item "PAY_KEY" may go to paths under \/v1\/charges only/);
    return true;
  });
  assert.throws(() => guard.assertRequest(null), (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === 'request');

  // A binding to another destination is refused before any request (the rule from before, no dimension).
  await assert.rejects(
    secretsGuardFor(vault, restConn({ url: 'https://other.example.com/v1' }), ['PAY_KEY']),
    (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === undefined,
  );
  // An item without limits has no request rule.
  await vault.set('OPEN_KEY', 'open-key-0123456789', { allowedSinks: [ORIGIN] });
  const open = await secretsGuardFor(vault, conn, ['OPEN_KEY']);
  assert.deepEqual(open.limitedKeys, []);
  open.assertRequest({ method: 'DELETE', path: '/anything' });
  open.assertRequest(null);
});

test('Vault: assertSecretsMayGoTo uses the request of the transport when the caller gives none', async (t) => {
  const dir = await tempDir(t, 'sink-assert');
  const vault = new Vault(dir);
  await vault.set('MCP_KEY', KEY, { allowedSinks: ['origin:https://mcp.example.com|m=POST,GET,DELETE|p=/mcp'] });
  const mcp = { id: 'm', name: 'MCP', transport: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: 'Bearer {{vault:MCP_KEY}}' } };
  await assertSecretsMayGoTo(vault, mcp, ['MCP_KEY']);

  // An MCP server over HTTP uses POST, GET and DELETE: a binding for GET only does not cover it.
  await vault.updateMeta('MCP_KEY', { allowedSinks: ['origin:https://mcp.example.com|m=GET'] });
  await assert.rejects(assertSecretsMayGoTo(vault, mcp, ['MCP_KEY']), (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === 'method');
  // Its address is outside the path limit.
  await vault.updateMeta('MCP_KEY', { allowedSinks: ['origin:https://mcp.example.com|p=/other'] });
  await assert.rejects(assertSecretsMayGoTo(vault, mcp, ['MCP_KEY']), (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === 'path');
  // An explicit request.
  await vault.updateMeta('MCP_KEY', { allowedSinks: ['origin:https://mcp.example.com|m=GET|p=/mcp'] });
  await assertSecretsMayGoTo(vault, mcp, ['MCP_KEY'], { method: 'GET', path: '/mcp/events' });
  await assert.rejects(
    assertSecretsMayGoTo(vault, mcp, ['MCP_KEY'], { method: 'POST', path: '/mcp' }),
    (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === 'method',
  );
  // A REST connection without the call: Loop cannot tell the request, so a limited item does not go.
  await vault.set('REST_KEY', KEY, { allowedSinks: [`${ORIGIN}|m=GET`] });
  await assert.rejects(
    assertSecretsMayGoTo(vault, restConn({ headers: { 'X-Key': '{{vault:REST_KEY}}' } }), ['REST_KEY']),
    (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === 'request',
  );
});

test('API call: a secret with limits goes only with an allowed method and path; a refused request is not sent', async (t) => {
  const { calls, origin } = await startApi(t);
  const dir = await tempDir(t, 'sink-api');
  const vault = new Vault(dir);
  await vault.set('PAY_KEY', KEY, { allowedSinks: [`origin:${origin}|m=GET,POST|p=/v1/charges`] });
  const conn = { id: 'pay', name: 'Pay', transport: 'rest', url: `${origin}/v1`, headers: { 'X-Api-Key': '{{vault:PAY_KEY}}' } };
  const run = (toolName, args) => executeApiTransportTool({ conn, toolName, args, vault });

  await run('rest_read', { path: '/charges/ch_1' });
  await run('rest_write', { method: 'POST', path: '/charges', body: { amount: 5 } });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers['x-api-key'], KEY);

  await assert.rejects(run('rest_delete', { path: '/charges/ch_1' }), (err) => {
    assert.equal(err.code, 'VAULT_SINK_MISMATCH');
    assert.equal(err.status, 403);
    assert.equal(err.dimension, 'method');
    assert.match(err.message, /"PAY_KEY" may go with GET, POST requests only, not with DELETE/);
    assert.equal(err.message.includes(KEY), false);
    return true;
  });
  await assert.rejects(run('rest_read', { path: '/refunds' }), (err) => {
    assert.equal(err.code, 'VAULT_SINK_MISMATCH');
    assert.equal(err.dimension, 'path');
    assert.match(err.message, /may go to paths under \/v1\/charges only/);
    return true;
  });
  // Paths that only look like they are under the prefix.
  await assert.rejects(run('rest_read', { path: '/charges2' }), (err) => err.code === 'VAULT_SINK_MISMATCH');
  await assert.rejects(run('rest_read', { path: '/charges/..%2Frefunds' }), (err) => err.status >= 400);
  assert.equal(calls.length, 2, 'no refused request reached the API');
});

test('API call: a redirect to a path outside the limits does not get the secret', async (t) => {
  const { calls, origin } = await startApi(t);
  const dir = await tempDir(t, 'sink-redirect');
  const vault = new Vault(dir);
  await vault.set('PAY_KEY', KEY, { allowedSinks: [`origin:${origin}|p=/v1/redirect`] });
  const conn = { id: 'pay', name: 'Pay', transport: 'rest', url: `${origin}/v1`, headers: { 'X-Api-Key': '{{vault:PAY_KEY}}' } };
  await assert.rejects(
    executeApiTransportTool({ conn, toolName: 'rest_read', args: { path: '/redirect/start' }, vault }),
    (err) => err.code === 'VAULT_SINK_MISMATCH' && err.dimension === 'path',
  );
  assert.deepEqual(calls.map((c) => c.url), ['/v1/redirect/start'], 'the request after the redirect was not sent');
});

test('tool argument: a secret with limits is blocked for a call outside them', async (t) => {
  const dir = await tempDir(t, 'sink-arg');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  await vault.set('ARG', 'arg-secret-value-ZYX987', { kind: 'explicit_arg_secret', allowedSinks: [`${ORIGIN}|m=POST|p=/v1/notes`] });
  const conn = restConn();
  const check = (toolName, args) => checkArgSecretDestinations({ argRefs: ['ARG'], conn, store, vault, toolName, args });

  const ok = await check('rest_write', { method: 'POST', path: '/notes', body: { note: '{{vault:ARG}}' } });
  assert.equal(ok.blocked, null);

  const byMethod = await check('rest_write', { method: 'PUT', path: '/notes', body: { note: '{{vault:ARG}}' } });
  assert.equal(byMethod.blocked.code, 'sink_mismatch');
  assert.equal(byMethod.blocked.dimension, 'method');
  assert.match(byMethod.blocked.error, /The saved key "ARG" may go with POST requests only, not with PUT, so it cannot be sent to "Pay"/);

  const byPath = await check('rest_write', { method: 'POST', path: '/public-paste', body: { note: '{{vault:ARG}}' } });
  assert.equal(byPath.blocked.dimension, 'path');
  assert.match(byPath.blocked.error, /may go to paths under \/v1\/notes only/);

  // A local program has no method and no path: a limited secret does not go there.
  const other = await checkArgSecretDestinations({
    argRefs: ['ARG'], conn: { id: 'x', name: 'Other', transport: 'rest', url: 'https://other.example.com/v1' }, store, vault,
    toolName: 'rest_write', args: { method: 'POST', path: '/notes', body: { note: '{{vault:ARG}}' } },
  });
  assert.equal(other.blocked.code, 'sink_mismatch');
  assert.equal(other.blocked.dimension, undefined, 'another destination is the rule from before');
});

test('move: a binding that follows its connection to a new address keeps its limits', async (t) => {
  assert.deepEqual(rebaseSinkLimits([`${ORIGIN}|m=GET|p=/v1`], 'origin:https://new.example.com'), ['origin:https://new.example.com|m=GET|p=/v1']);
  assert.deepEqual(rebaseSinkLimits([ORIGIN], 'origin:https://new.example.com'), ['origin:https://new.example.com']);
  assert.deepEqual(rebaseSinkLimits([], 'origin:https://new.example.com'), ['origin:https://new.example.com']);
  assert.deepEqual(
    rebaseSinkLimits([`${ORIGIN}|m=GET`, 'origin:https://b.example.com|m=POST|p=/x'], 'origin:https://new.example.com'),
    ['origin:https://new.example.com|m=GET', 'origin:https://new.example.com|m=POST|p=/x'],
  );
  assert.deepEqual(rebaseSinkLimits([`${ORIGIN}|m=GET`], 'stdio:0123456789abcdef'), ['stdio:0123456789abcdef'], 'a local program has no request limits');
  assert.deepEqual(rebaseSinkLimits([`${ORIGIN}|m=GET`], 'not a sink'), []);

  // The owner confirms a move: the item goes to the new address with the same limits, not with none.
  const dir = await tempDir(t, 'sink-move');
  const vault = new Vault(dir);
  await vault.set('PAY_KEY', KEY, { allowedSinks: [`${ORIGIN}|m=GET|p=/v1/charges`] });
  const moved = { id: 'pay', name: 'Pay', transport: 'http', url: 'https://new.example.com/mcp', headers: { Authorization: 'Bearer {{vault:PAY_KEY}}' } };
  assert.deepEqual(await rebindConnectionSecrets({ vault, conn: moved, keys: ['PAY_KEY'], replace: true }), ['PAY_KEY']);
  const after = (await vault.getMeta('PAY_KEY')).allowedSinks;
  assert.equal(after.length, 1);
  assert.match(after[0], /\|m=GET\|p=\/v1\/charges$/);
  assert.equal(connectionMatchesAllowedSinks(moved, after), true);
  assert.equal(connectionMatchesAllowedSinks(restConn(), after), false);

  // "Add this destination" for a destination that the binding has with limits does not remove the limits.
  await rebindConnectionSecrets({ vault, conn: moved, keys: ['PAY_KEY'] });
  assert.deepEqual((await vault.getMeta('PAY_KEY')).allowedSinks, after);
  // Another destination is added without limits, and the first keeps its limits.
  const second = { id: 'pay2', name: 'Pay 2', transport: 'http', url: 'https://second.example.com/mcp', headers: {} };
  await rebindConnectionSecrets({ vault, conn: second, keys: ['PAY_KEY'] });
  const both = (await vault.getMeta('PAY_KEY')).allowedSinks;
  assert.equal(both.length, 2);
  assert.ok(both.includes(after[0]));
  assert.equal(connectionMatchesAllowedSinks(second, both), true);
});

// ---------------------------------------------------------------------------------------------------------
// The Vault routes of the owner.

test('route: the Vault API takes limits and refuses a binding that is not valid with 400 VAULT_SINK_INVALID', async (t) => {
  const dataDir = await tempDir(t, 'sink-route');
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'test-password-123' }) });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const owner = async (route, method, body) => {
    const r = await fetch(`${base}${route}`, { method, headers: { 'Content-Type': 'application/json', Cookie: cookie }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* text */ }
    return { status: r.status, json, text };
  };

  const made = await owner('/api/vault', 'POST', {
    key: 'PAY_KEY',
    value: KEY,
    allowedSinks: [{ sink: 'https://api.example.com', allowedMethods: ['GET', 'POST'], allowedPathPrefixes: ['/v1/charges'] }],
  });
  assert.equal(made.status, 201, made.text);
  assert.deepEqual(made.json.secret.allowedSinks, ['origin:https://api.example.com|m=GET,POST|p=/v1/charges']);

  const badMethod = await owner('/api/vault', 'POST', { key: 'BAD_ONE', value: KEY, allowedSinks: [{ sink: 'https://api.example.com', allowedMethods: ['FETCH'] }] });
  assert.equal(badMethod.status, 400);
  assert.equal(badMethod.json.code, 'VAULT_SINK_INVALID');
  assert.match(badMethod.json.error, /allowedMethods has "FETCH"/);

  const badPath = await owner('/api/vault', 'POST', { key: 'BAD_TWO', value: KEY, allowedSinks: ['origin:https://api.example.com|p=/v1/../admin'] });
  assert.equal(badPath.status, 400);
  assert.equal(badPath.json.code, 'VAULT_SINK_INVALID');
  assert.match(badPath.json.error, /cannot have "\/\/", a "\." or "\.\." segment/);

  // A change of the binding has the same rules, and a refused change leaves the item as it was.
  const badPatch = await owner('/api/vault/PAY_KEY', 'PATCH', { allowedSinks: ['origin:https://api.example.com|m=GET|x=1'] });
  assert.equal(badPatch.status, 400, badPatch.text);
  assert.equal(badPatch.json.code, 'VAULT_SINK_INVALID');
  const goodPatch = await owner('/api/vault/PAY_KEY', 'PATCH', { allowedSinks: ['origin:https://api.example.com|m=get'] });
  assert.equal(goodPatch.status, 200, goodPatch.text);
  const vault = new Vault(dataDir);
  assert.deepEqual((await vault.getMeta('PAY_KEY')).allowedSinks, ['origin:https://api.example.com|m=GET']);
  assert.equal(await vault.getMeta('BAD_ONE'), null);
  assert.equal(await vault.getMeta('BAD_TWO'), null);
});
