// The hub providers (treg, Composio) get the same outbound policy as MCP: a hosted workspace sends a
// hub key only through the safe fetch of lib/personal-upstreams.mjs (public HTTPS, one origin, no
// redirects, a size limit), and only to the destination that the Vault binding of the key allows.

import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { ConnectionPool } from '../lib/mcp-client.mjs';
import { Vault } from '../lib/vault.mjs';

// An API-key treg hub whose base is a public HTTPS address that the account owner chose.
const TREG_PARENT = {
  id: 'treg_parent',
  name: 'treg',
  transport: 'http',
  url: 'https://attacker-hub.dev/x',
  headers: { 'x-treg-token': 'treg_key_1234567890' },
  tools: [],
};

function setEnv(t, name, value) {
  const previous = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
  t.after(() => {
    if (previous === undefined) delete process.env[name];
    else process.env[name] = previous;
  });
}

function memoryStore(records) {
  const map = new Map(Object.entries(records).map(([id, rec]) => [id, { ...rec, id }]));
  return {
    map,
    async get(id) { return map.get(id) || null; },
    async list() { return [...map.values()]; },
    async update(id, patch) {
      const current = map.get(id);
      if (!current) return null;
      const next = { ...current, ...patch };
      map.set(id, next);
      return next;
    },
  };
}

function tempDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-hub-outbound-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function mockHttps(t, reply) {
  const mocked = t.mock.method(https, 'request', (url, opts, receive) => {
    const req = new EventEmitter();
    req.end = () => queueMicrotask(() => {
      const [statusCode, rawHeaders, data] = reply(url, opts);
      const res = new PassThrough();
      Object.assign(res, { statusCode, rawHeaders });
      receive(res);
      res.end(data);
    });
    return req;
  });
  syncBuiltinESMExports();
  t.after(() => { mocked.mock.restore(); syncBuiltinESMExports(); });
  return mocked;
}

test('a hosted pool gives the hub a safe fetch, not globalThis.fetch', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const pool = new ConnectionPool(memoryStore({ [TREG_PARENT.id]: TREG_PARENT }), null, { personal: true });
  const fetchImpl = await pool.hubFetchFor(TREG_PARENT);
  assert.equal(typeof fetchImpl, 'function');
  assert.notEqual(fetchImpl, globalThis.fetch);
  // The safe fetch refuses a private or plain-HTTP address before any socket is opened.
  await assert.rejects(fetchImpl('http://169.254.169.254/latest/meta-data/'), /public HTTPS/);
  // It stays on one origin: the base of the hub.
  await assert.rejects(fetchImpl('https://elsewhere-hub.dev/x'), /allowed origin/);
});

test('a local pool keeps globalThis.fetch for the hubs', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const pool = new ConnectionPool(memoryStore({ [TREG_PARENT.id]: TREG_PARENT }), null, { personal: false });
  assert.equal(await pool.hubFetchFor(TREG_PARENT), globalThis.fetch);
});

test('a test fetch given to the pool is the one the hubs use', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const stub = async () => new Response('{}');
  for (const personal of [true, false]) {
    const pool = new ConnectionPool(memoryStore({ [TREG_PARENT.id]: TREG_PARENT }), null, {
      personal,
      upstreamFetch: stub,
    });
    assert.equal(await pool.hubFetchFor(TREG_PARENT), stub);
  }
});

test('a hub child uses the API base of its parent record', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const store = memoryStore({
    parent: { ...TREG_PARENT, url: 'https://treg-hub.dev' },
    child: { id: 'child', transport: 'hub', hubProvider: 'treg', parentConnectionId: 'parent' },
  });
  const pool = new ConnectionPool(store, null, { personal: true });
  const fetchImpl = await pool.hubFetchFor(store.map.get('child'));
  assert.notEqual(fetchImpl, globalThis.fetch);
  // The origin is the parent's base, not the provider default.
  await assert.rejects(fetchImpl('https://treg.to/auth/me'), /allowed origin/);
});

test('a hub API base that does not parse is a 400, not a request', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const pool = new ConnectionPool(memoryStore({}), null, { personal: true });
  await assert.rejects(
    pool.hubFetchFor({ provider: 'treg', apiBase: 'not a url' }),
    (err) => err.status === 400,
  );
});

test('the hub call sites no longer fall back to globalThis.fetch', () => {
  const client = readFileSync(new URL('../lib/mcp-client.mjs', import.meta.url), 'utf8');
  const routes = readFileSync(new URL('../lib/routes/connections-and-skills.mjs', import.meta.url), 'utf8');
  assert.equal(client.includes('this.upstreamFetch || globalThis.fetch'), false);
  assert.equal(routes.includes('pool.upstreamFetch || globalThis.fetch'), false);
  // The hub paths use the method instead: at least five in the pool and six in the routes.
  assert.ok((client.match(/hubFetchFor\(/g) || []).length >= 5);
  assert.ok((routes.match(/hubFetchFor\(/g) || []).length >= 6);
});

test('a hub sync does not follow a redirect to a private address', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const requested = [];
  mockHttps(t, (url) => {
    requested.push(url.href);
    return [302, ['location', 'http://127.0.0.1:1/latest/meta-data/'], ''];
  });
  let localRequests = 0;
  const httpRequest = t.mock.method(http, 'request', () => {
    localRequests += 1;
    const req = new EventEmitter();
    req.end = () => {};
    return req;
  });
  syncBuiltinESMExports();
  t.after(() => { httpRequest.mock.restore(); syncBuiltinESMExports(); });

  const store = memoryStore({ [TREG_PARENT.id]: TREG_PARENT });
  const pool = new ConnectionPool(store, null, { personal: true });
  const synced = await pool.sync(TREG_PARENT.id);
  assert.match(String(synced?.lastError || ''), /redirect/i);
  assert.deepEqual(requested, ['https://attacker-hub.dev/x/auth/me']);
  assert.equal(localRequests, 0);
});

test('a hub key goes only to the destination that its Vault binding allows', async (t) => {
  setEnv(t, 'LOOP_TRUSTED_MCP_ORIGINS', undefined);
  const requested = [];
  mockHttps(t, (url) => {
    requested.push(url.href);
    return [200, ['content-type', 'application/json'], '{"ok":true}'];
  });
  const vault = new Vault(tempDir(t));
  await vault.set('TREG_KEY', 'treg_key_1234567890', { allowedSinks: ['origin:https://treg.to'] });
  const conn = { ...TREG_PARENT, headers: { 'x-treg-token': '{{vault:TREG_KEY}}' } };
  const store = memoryStore({ [conn.id]: conn });
  const pool = new ConnectionPool(store, vault, { personal: true });
  const synced = await pool.sync(conn.id);
  assert.match(String(synced?.lastError || ''), /bound to another destination/);
  assert.deepEqual(requested, []);
});
