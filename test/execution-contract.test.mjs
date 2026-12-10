// Execution contract, transport reliability, hybrid API (OpenAPI/GraphQL), ActivityLog,
// batch chaining ($from/pick/parallel), /mcp/whoami, /metrics, and stateful tool-vs-skill evaluation.

import assert from 'node:assert/strict';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import http, { createServer } from 'node:http';
import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

import { ActivityLog } from '../lib/activity.mjs';
import { findAgentByToken, issueAgentToken } from '../lib/agents.mjs';
import { compileOpenApiSpec, executeApiTransportTool, parseYamlOrJson } from '../lib/api-transports.mjs';
import { ConnectionPool } from '../lib/mcp-client.mjs';
import { applicationTypeForCallback, refreshOAuthToken, startOAuthFlow } from '../lib/oauth.mjs';
import { DEFAULT_USER_AGENT, probeConnection } from '../lib/outbound-policy.mjs';
import { serviceKeyOf } from '../lib/services.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';

const bodyOf = async (req) => {
  let out = '';
  for await (const chunk of req) out += chunk;
  return out;
};

const listenHttp = (handler) =>
  new Promise((resolve) => {
    const srv = createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      resolve({
        url: `http://127.0.0.1:${srv.address().port}`,
        close: () => new Promise((r) => { srv.closeAllConnections?.(); srv.close(() => r()); }),
      });
    });
  });

const sendJson = (res, status, obj, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(obj));
};

async function mcpPost(port, token, body) {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

function reqJson(port, route, { method = 'GET', headers = {}, body } = {}) {
  const payload = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: route,
        method,
        headers: { ...(payload !== null ? { 'Content-Type': 'application/json' } : {}), ...headers },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = text ? JSON.parse(text) : null; } catch { json = null; }
          resolve({ status: res.statusCode, headers: res.headers, json, text });
        });
      },
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

test('notifications/cancelled aborts in-flight upstream tool call and keeps session healthy', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-cancel-'));
  const seen = { started: 0, finished: 0, closedEarly: 0, cancelNotices: 0 };
  let resolveStarted;
  const startedPromise = new Promise((r) => { resolveStarted = r; });
  const upstream = await listenHttp(async (req, res) => {
    const raw = await bodyOf(req);
    const msg = raw ? JSON.parse(raw) : {};
    if (msg.method === 'notifications/cancelled') {
      seen.cancelNotices += 1;
      res.writeHead(202).end();
      return;
    }
    if (req.method !== 'POST' || msg.id === undefined) {
      res.writeHead(req.method === 'POST' ? 202 : 405).end();
      return;
    }
    if (msg.method === 'initialize') {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: { protocolVersion: msg.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'slow', version: '1' } },
      });
    }
    if (msg.method === 'tools/list') {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: { tools: [{ name: 'slow_write', description: 'Slow write', inputSchema: { type: 'object' } }] },
      });
    }
    if (msg.method === 'tools/call') {
      seen.started += 1;
      let done = false;
      res.on('close', () => { if (!done) seen.closedEarly += 1; });
      resolveStarted?.();
      await new Promise((r) => setTimeout(r, 600));
      if (res.destroyed) return;
      done = true;
      seen.finished += 1;
      return sendJson(res, 200, { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'written' }] } });
    }
    res.writeHead(404).end();
  });

  let srv;
  let client;
  try {
    const store = new LoopStore(dir);
    const vault = new Vault(dir);
    const pool = new ConnectionPool(store, vault);
    const conn = await store.add({ name: 'Slow', transport: 'http', url: `${upstream.url}/mcp` });
    await pool.sync(conn.id);
    await pool.closeAll();

    const agent = await store.addAgent({ name: 'Claude', kind: 'claude-code', profile: 'all', enabled: true, canManage: true, secrets: [] });
    const { token } = await issueAgentToken(store, vault, agent.id);
    srv = await startServer({ port: 0, dataDir: dir, detectLocalAgents: false, authMode: 'local-test', schedulePollMs: 0 });

    client = new Client({ name: 'cancel-test', version: '1' }, { capabilities: {} });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${srv.port}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${token}` } },
      }),
    );

    const ac = new AbortController();
    const callPromise = client.callTool(
      { name: 'loop__run', arguments: { tool: `${conn.id}__slow_write`, arguments: {} } },
      undefined,
      { signal: ac.signal },
    );
    await startedPromise;
    ac.abort('user pressed Esc');
    await assert.rejects(callPromise);
    const deadline = Date.now() + 500;
    while (seen.closedEarly === 0 && seen.cancelNotices === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }

    assert.equal(seen.started, 1);
    assert.ok(seen.closedEarly >= 1 || seen.cancelNotices >= 1, 'upstream should be notified or closed early on cancel');
    assert.equal(seen.finished, 0, 'cancelled upstream write must not finish');

    const followUp = await client.callTool({ name: 'loop__search', arguments: { type: 'connections' } });
    assert.equal(Boolean(followUp.isError), false, 'session remains healthy after cancel');
  } finally {
    await client?.close().catch(() => {});
    await srv?.close().catch(() => {});
    await upstream.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('outputSchema without structuredContent never fails post-write and preserves title/outputSchema', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-outschema-'));
  let ran = 0;
  const upstream = await listenHttp(async (req, res) => {
    const raw = await bodyOf(req);
    const msg = raw ? JSON.parse(raw) : {};
    if (req.method !== 'POST' || msg.id === undefined) {
      res.writeHead(req.method === 'POST' ? 202 : 405).end();
      return;
    }
    if (msg.method === 'initialize') {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: { protocolVersion: msg.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'shop', version: '1' } },
      });
    }
    if (msg.method === 'tools/list') {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          tools: [
            {
              name: 'create_order',
              title: 'Create an order',
              inputSchema: { type: 'object' },
              outputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
            },
          ],
        },
      });
    }
    if (msg.method === 'tools/call') {
      ran += 1;
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: { content: [{ type: 'text', text: '{"id":"ord_1"}' }] },
      });
    }
    res.writeHead(404).end();
  });

  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const pool = new ConnectionPool(store, vault);
  try {
    const conn = await store.add({ name: 'Shop', transport: 'http', url: `${upstream.url}/mcp` });
    await pool.sync(conn.id);
    const saved = await store.get(conn.id);
    assert.equal(saved.tools[0].title, 'Create an order');
    assert.equal(saved.tools[0].description, 'Create an order');
    assert.deepEqual(saved.tools[0].outputSchema.required, ['id']);

    const res = await pool.callTool(conn.id, 'create_order', {});
    assert.equal(ran, 1);
    assert.equal(res.content[0].text, '{"id":"ord_1"}');
  } finally {
    await pool.closeAll();
    await upstream.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('OAuth keeps refresh token on invalid_client, re-registers DCR, handles HTTP 200 error, string expires_in, and Retry-After', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-oauth-'));
  const state = { token: null, registrations: 0, tokenCalls: 0, lastRegistration: null, seenUserAgents: [] };
  const as = await listenHttp(async (req, res) => {
    state.seenUserAgents.push(req.headers['user-agent'] || '');
    const url = new URL(req.url, 'http://x');
    const raw = await bodyOf(req);
    if (url.pathname.startsWith('/.well-known/oauth-protected-resource')) {
      return sendJson(res, 200, { resource: `${as.url}/mcp`, authorization_servers: [as.url] });
    }
    if (url.pathname.startsWith('/.well-known/oauth-authorization-server')) {
      return sendJson(res, 200, {
        issuer: as.url,
        authorization_endpoint: `${as.url}/authorize`,
        token_endpoint: `${as.url}/token`,
        registration_endpoint: `${as.url}/register`,
        code_challenge_methods_supported: ['S256'],
      });
    }
    if (url.pathname === '/register') {
      state.registrations += 1;
      state.lastRegistration = JSON.parse(raw);
      return sendJson(res, 201, { client_id: `new-client-${state.registrations}` });
    }
    if (url.pathname === '/token') {
      state.tokenCalls += 1;
      return sendJson(res, state.token.status, state.token.body, state.token.headers || {});
    }
    res.writeHead(404).end();
  });

  const makeVault = (init) => {
    const m = new Map(Object.entries(init));
    return {
      deleted: [],
      async get(k) { return m.get(k) ?? null; },
      async set(k, v) { m.set(k, v); },
      async delete(k) { this.deleted.push(k); m.delete(k); },
    };
  };
  const makeConn = (extra = {}) => ({
    id: 'c1',
    name: 'Probe',
    url: `${as.url}/mcp`,
    oauth: {
      clientId: 'old-client',
      clientOrigin: 'dcr',
      tokenEndpoint: `${as.url}/token`,
      issuer: as.url,
      callbackUrl: 'http://127.0.0.1:8799/oauth/callback',
      accessTokenVaultKey: 'a',
      refreshTokenVaultKey: 'r',
      grantId: 'g1g1g1g1',
      boundOrigin: as.url,
      ...extra,
    },
  });

  try {
    state.token = { status: 401, body: { error: 'invalid_client' } };
    const v1 = makeVault({ a: 'acc', r: 'ref' });
    let clientRejected = false;
    let revoked = null;
    const c1 = makeConn();
    const r1 = await refreshOAuthToken(c1, v1, {
      onRevoked: async (e) => { revoked = e; },
      onClientRejected: async () => { clientRejected = true; },
    });
    assert.equal(r1, null);
    assert.equal(v1.deleted.includes('r'), false, 'refresh token must survive invalid_client');
    assert.equal(revoked, null);
    assert.equal(clientRejected, true);
    const flow1 = await startOAuthFlow(c1, c1.oauth.callbackUrl, { dataDir: dir, workspace: 'local' });
    assert.equal(new URL(flow1.authorizeUrl).searchParams.get('client_id'), 'new-client-1');
    // RFC 8252 and OIDC DCR: a loopback or plain-HTTP callback registers a native client (the callback of this
    // test is http://127.0.0.1); only a public HTTPS callback registers a web client.
    assert.equal(state.lastRegistration.application_type, 'native');
    assert.equal(applicationTypeForCallback('https://useloop.sh/oauth/callback'), 'web');
    assert.equal(applicationTypeForCallback('https://localhost:8799/oauth/callback'), 'native');
    assert.equal(applicationTypeForCallback('http://example.com/oauth/callback'), 'native');
    assert.ok(state.seenUserAgents.every((ua) => ua === DEFAULT_USER_AGENT), 'every OAuth request sends User-Agent');

    state.token = { status: 200, body: { error: 'bad_refresh_token', error_description: 'expired' } };
    const v2 = makeVault({ a: 'acc', r: 'ref' });
    let revoked2 = null;
    const r2 = await refreshOAuthToken(makeConn({ grantId: 'g2g2g2g2' }), v2, { onRevoked: async (e) => { revoked2 = e; } });
    assert.equal(r2, null);
    assert.equal(revoked2, 'bad_refresh_token');
    assert.equal(v2.deleted.includes('r'), true);

    state.token = { status: 200, body: { access_token: 'fresh-tok', token_type: 'bearer', expires_in: '3600' } };
    const v3 = makeVault({ a: 'acc', r: 'ref' });
    const r3 = await refreshOAuthToken(makeConn({ grantId: 'g3g3g3g3' }), v3, {});
    assert.equal(r3.ttlMs, 3_600_000);
    assert.ok(r3.expiresAt > Date.now());

    state.token = { status: 429, body: { error: 'slow_down' }, headers: { 'Retry-After': '120' } };
    const callsBefore = state.tokenCalls;
    const v4 = makeVault({ a: 'acc', r: 'ref' });
    const c4 = makeConn({ grantId: 'g4g4g4g4' });
    for (let i = 0; i < 4; i += 1) {
      await refreshOAuthToken(c4, v4, {});
    }
    assert.equal(state.tokenCalls - callsBefore, 1, 'Retry-After must prevent hammering token endpoint');
  } finally {
    await as.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('probeConnection detects 403 HTML firewall, tools/list auth gate, session cleanup, and sends User-Agent', async () => {
  let firewallUa = '';
  const firewall = await listenHttp((req, res) => {
    firewallUa = req.headers['user-agent'] || '';
    res.writeHead(403, { 'Content-Type': 'text/html' });
    res.end('<html><title>Access denied</title></html>');
  });

  const calls = [];
  const gated = await listenHttp(async (req, res) => {
    const raw = await bodyOf(req);
    const msg = raw ? JSON.parse(raw) : {};
    calls.push(`${req.method} ${msg.method || ''}`.trim());
    if (req.method === 'DELETE') {
      res.writeHead(204).end();
      return;
    }
    if (msg.method === 'initialize') {
      return sendJson(
        res,
        200,
        { jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'gated', version: '1' } } },
        { 'Mcp-Session-Id': 's1' },
      );
    }
    if (msg.method === 'tools/list') {
      return sendJson(res, 401, { error: 'unauthorized' });
    }
    res.writeHead(202).end();
  });

  try {
    const fwRes = await probeConnection(`${firewall.url}/mcp`, { timeoutMs: 3000 });
    assert.equal(firewallUa, DEFAULT_USER_AGENT);
    assert.equal(fwRes.status, 'error');
    assert.equal(fwRes.reason, 'refused');

    const gatedRes = await probeConnection(`${gated.url}/mcp`, { timeoutMs: 3000 });
    assert.equal(gatedRes.status, 'api_key');
    assert.ok(calls.includes('POST tools/list'), 'probe must verify tools/list');
    assert.ok(calls.includes('DELETE'), 'probe must close the temporary MCP session');
  } finally {
    await firewall.close();
    await gated.close();
  }
});

test('YAML OpenAPI parsing refuses alias bombs and OpenAPI path parameters block path escape', async () => {
  const bomb = [
    'a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]',
    'b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]',
    'c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]',
    'd: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]',
  ].join('\n');
  assert.throws(() => parseYamlOrJson(bomb), /alias bomb/i);

  const yamlSpec = `
openapi: "3.0.3"
info:
  title: Invoices API
  description: Manage customer invoices
servers:
  - url: https://api.example.com/v1
paths:
  /invoices/{id}:
    get:
      operationId: getInvoice
      summary: Fetch one invoice
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
    delete:
      operationId: deleteInvoice
      summary: Delete an invoice
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
`;
  const parsed = parseYamlOrJson(yamlSpec);
  const compiled = compileOpenApiSpec(parsed);
  assert.equal(compiled.title, 'Invoices API');
  assert.equal(compiled.tools.length, 2);
  const getTool = compiled.tools.find((t) => t.name === 'getinvoice');
  const delTool = compiled.tools.find((t) => t.name === 'deleteinvoice');
  assert.equal(getTool.annotations.readOnlyHint, true);
  assert.equal(delTool.annotations.destructiveHint, true);

  await assert.rejects(
    executeApiTransportTool({
      conn: { id: 'inv', transport: 'openapi', url: 'http://127.0.0.1:9999/v1', apiOperations: compiled.operations, headers: {} },
      toolName: 'getinvoice',
      args: { id: '../admin' },
    }),
    /path-escape/i,
  );
});

test('OpenAPI and GraphQL import-api, execution with Vault redaction, Access sets, accountChoice, approvalMode, and rate limits', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-hybrid-'));
  const apiSrv = await listenHttp(async (req, res) => {
    const raw = await bodyOf(req);
    if (req.url === '/openapi.json') {
      return sendJson(res, 200, {
        openapi: '3.0.0',
        info: { title: 'CRM API', description: 'Demo CRM' },
        servers: [{ url: `${apiSrv.url}/api` }],
        paths: {
          '/contacts/{id}': {
            get: {
              operationId: 'get_contact',
              summary: 'Read a contact',
              parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
            },
            delete: {
              operationId: 'delete_contact',
              summary: 'Delete a contact',
              parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
            },
          },
        },
      });
    }
    if (req.url === '/api/contacts/42' && req.method === 'GET') {
      return sendJson(res, 200, { id: '42', name: 'Ada', echoAuth: req.headers.authorization || '' });
    }
    if (req.url === '/api/contacts/42' && req.method === 'DELETE') {
      return sendJson(res, 200, { deleted: true });
    }
    if (req.url === '/graphql') {
      const body = JSON.parse(raw || '{}');
      if (String(body.query || '').includes('__schema')) {
        return sendJson(res, 200, {
          data: {
            __schema: {
              queryType: { name: 'Query', fields: [{ name: 'viewer', args: [] }] },
              mutationType: { name: 'Mutation', fields: [{ name: 'updateViewer', args: [] }] },
            },
          },
        });
      }
      return sendJson(res, 200, { data: { viewer: { id: 'u1' } } });
    }
    res.writeHead(404).end();
  });

  let srv;
  try {
    srv = await startServer({ port: 0, dataDir: dir, detectLocalAgents: false, authMode: 'local-test', schedulePollMs: 0 });
    const base = `http://127.0.0.1:${srv.port}`;
    const setupAuth = await fetch(`${base}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'test-owner-password' }),
    });
    assert.equal(setupAuth.status, 200);
    const cookie = setupAuth.headers.get('set-cookie').split(';')[0];
    const apiFetch = (p, init = {}) =>
      fetch(`${base}${p}`, { ...init, headers: { Cookie: cookie, ...(init.headers || {}) } });

    const catRes = await apiFetch('/api/catalog').then((r) => r.json());
    assert.ok(catRes.items.some((i) => i.id === 'linear' && i.available === true));
    const setupBefore = await apiFetch('/api/setup/status').then((r) => r.json());
    assert.equal(setupBefore.connections, 0);

    const secretVal = 'Bearer super-secret-crm-token-998877';
    const imp1 = await apiFetch('/api/mcps/import-api', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'openapi',
        url: `${apiSrv.url}/openapi.json`,
        name: 'CRM Work',
        accountLabel: 'Work',
        agentNote: 'Use for enterprise leads only.',
        authHeader: 'Authorization',
        authValue: secretVal,
      }),
    }).then((r) => r.json());
    assert.equal(imp1.connection.transport, 'openapi');
    assert.equal(imp1.connection.accountLabel, 'Work');
    assert.equal(imp1.connection.headers, undefined);
    assert.equal(imp1.connection.hasAuth, true);
    assert.ok(imp1.connection.headerKeys.includes('Authorization'));
    const storedImp1 = await new LoopStore(dir).get(imp1.connection.id);
    assert.match(storedImp1.headers.Authorization, /\{\{vault:[A-Za-z0-9_.-]+\}\}/);
    assert.equal(storedImp1.headers.Authorization.includes('super-secret-crm-token-998877'), false);

    const imp2 = await apiFetch('/api/mcps/import-api', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        kind: 'openapi',
        url: `${apiSrv.url}/openapi.json`,
        name: 'CRM Personal',
        accountLabel: 'Personal',
      }),
    }).then((r) => r.json());
    assert.equal(serviceKeyOf(imp1.connection), serviceKeyOf(imp2.connection));

    const gqlImp = await apiFetch('/api/mcps/import-api', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'graphql', url: `${apiSrv.url}/graphql`, name: 'Demo GraphQL' }),
    }).then((r) => r.json());
    assert.equal(gqlImp.connection.transport, 'graphql');
    assert.ok(gqlImp.connection.tools.some((t) => t.name === 'graphql_query'));

    const svcRes = await apiFetch('/api/services').then((r) => r.json());
    const crmSvc = svcRes.services.find((s) => s.key === serviceKeyOf(imp1.connection));
    assert.equal(crmSvc.accounts.length, 2);

    const setRes = await apiFetch('/api/access-sets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Research', connections: { [imp1.connection.id]: ['get_contact'] }, skills: [] }),
    }).then((r) => r.json());
    assert.equal(setRes.set.id, 'research');

    const store = new LoopStore(dir);
    const vault = new Vault(dir);

    const roAgent = await store.addAgent({
      name: 'RO Bot',
      kind: 'other',
      profile: 'all',
      enabled: true,
      accessSet: 'read-only',
      accountChoice: { [crmSvc.key]: imp1.connection.id },
      rateLimitPerMin: 2,
    });
    const { token: roTok } = await issueAgentToken(store, vault, roAgent.id);
    const { token: roTok2 } = await issueAgentToken(store, vault, roAgent.id, { keepExisting: true });
    assert.ok(await findAgentByToken(store, roTok));
    assert.ok(await findAgentByToken(store, roTok2));

    const getCall = await mcpPost(srv.port, roTok, {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${imp1.connection.id}__get_contact`, arguments: { id: '42' } } },
    });
    assert.equal(Boolean(getCall.json.result.isError), false);
    assert.ok(getCall.json.result.content[0].text.includes('Ada'));
    assert.equal(getCall.json.result.content[0].text.includes('super-secret-crm-token-998877'), false);

    const otherAcc = await mcpPost(srv.port, roTok, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${imp2.connection.id}__get_contact`, arguments: { id: '42' } } },
    });
    assert.equal(Boolean(otherAcc.json.result.isError), true);

    const secondOk = await mcpPost(srv.port, roTok, {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${imp1.connection.id}__get_contact`, arguments: { id: '42' } } },
    });
    assert.equal(Boolean(secondOk.json.result.isError), false);
    const rateBlocked = await mcpPost(srv.port, roTok, {
      jsonrpc: '2.0',
      id: 31,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${imp1.connection.id}__get_contact`, arguments: { id: '42' } } },
    });
    assert.equal(Boolean(rateBlocked.json.result.isError), true);
    assert.match(rateBlocked.json.result.content[0].text, /rate limit/i);

    const custAgent = await store.addAgent({ name: 'Researcher', kind: 'other', profile: 'all', enabled: true, accessSet: 'research' });
    const { token: custTok } = await issueAgentToken(store, vault, custAgent.id);

    const delBlocked = await mcpPost(srv.port, custTok, {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${imp1.connection.id}__delete_contact`, arguments: { id: '42' } } },
    });
    assert.equal(Boolean(delBlocked.json.result.isError), true);
    assert.match(delBlocked.json.result.content[0].text, /Research set/i);

    const delSetRes = await apiFetch('/api/access-sets/research', { method: 'DELETE' });
    assert.equal(delSetRes.status, 409);

    const fullAgent = await store.addAgent({ name: 'Full', kind: 'other', profile: 'all', enabled: true, approvalMode: 'ask' });
    const { token: fullTok } = await issueAgentToken(store, vault, fullAgent.id);
    const gqlCall = await mcpPost(srv.port, fullTok, {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${gqlImp.connection.id}__graphql_query`, arguments: { query: '{ viewer { id } }' } } },
    });
    assert.equal(Boolean(gqlCall.json.result.isError), false);
    assert.ok(gqlCall.json.result.content[0].text.includes('"u1"'));

    const askDel = await mcpPost(srv.port, fullTok, {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${imp1.connection.id}__delete_contact`, arguments: { id: '42' } } },
    });
    assert.match(askDel.json.result.content[0].text, /approval_required|approvalId/i);
  } finally {
    await srv?.close().catch(() => {});
    await apiSrv.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('SQLite ActivityLog migrates legacy jsonl, assigns call_ IDs, supports exact lookup and filters', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-act-'));
  try {
    await writeFile(
      path.join(dir, 'activity.jsonl'),
      JSON.stringify({ at: '2026-11-20T00:00:00.000Z', agentId: 'a1', agentName: 'Legacy', method: 'tools/call', target: 'gh__list', ok: true }) + '\n',
      'utf8',
    );
    const log = new ActivityLog(dir);
    const rec1 = await log.record({ agentId: 'a1', agentName: 'Claude', method: 'tools/call', target: 'stripe__charge', ok: false, outcome: 'blocked', error: 'policy_denied' });
    const rec2 = await log.record({ agentId: 'a1', agentName: 'Claude', method: 'secret/use', target: 'STRIPE_KEY → stripe__charge', ok: true });
    assert.match(rec1.callId, /^call_[0-9a-f]{14}$/);

    const exact = await log.listPage({ callId: rec1.callId, filter: 'vault' });
    assert.equal(exact.entries.length, 1);
    assert.equal(exact.entries[0].callId, rec1.callId);

    const stopped = await log.listPage({ filter: 'stopped' });
    assert.equal(stopped.entries.length, 1);
    assert.equal(stopped.entries[0].outcome, 'blocked');

    const vaultOnly = await log.listPage({ filter: 'vault' });
    assert.equal(vaultOnly.entries.length, 1);
    assert.equal(vaultOnly.entries[0].vaultKey, 'STRIPE_KEY');

    const all = await log.listPage({ limit: 10 });
    assert.equal(all.total, 3, 'includes migrated legacy jsonl row plus two new rows');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('Batch run supports parallel: true, $from chaining, pick projection, no duplicate output/structuredContent, structured errors with callId, and /mcp/whoami', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-batch-'));
  let concurrentPeak = 0;
  let concurrentNow = 0;

  const upstream = await listenHttp(async (req, res) => {
    const raw = await bodyOf(req);
    const msg = raw ? JSON.parse(raw) : {};
    if (req.method !== 'POST' || msg.id === undefined) {
      res.writeHead(202).end();
      return;
    }
    if (msg.method === 'initialize') {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: { protocolVersion: msg.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'demo', version: '1' } },
      });
    }
    if (msg.method === 'tools/list') {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          tools: [
            { name: 'slow_read', description: 'Slow read', inputSchema: { type: 'object', properties: { tag: { type: 'string' } } }, annotations: { readOnlyHint: true } },
            { name: 'get_user', description: 'Get user', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
            { name: 'greet_user', description: 'Greet user', inputSchema: { type: 'object', properties: { userId: { type: 'string' } }, required: ['userId'] }, annotations: { readOnlyHint: true } },
            { name: 'fail_write', description: 'Failing write', inputSchema: { type: 'object' }, annotations: { destructiveHint: true } },
          ],
        },
      });
    }
    if (msg.method === 'tools/call') {
      const { name, arguments: a = {} } = msg.params;
      if (name === 'slow_read') {
        concurrentNow += 1;
        concurrentPeak = Math.max(concurrentPeak, concurrentNow);
        await new Promise((r) => setTimeout(r, 60));
        concurrentNow -= 1;
        const obj = { tag: a.tag, extra: 'drop-me', nested: { keep: 1 } };
        return sendJson(res, 200, { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: JSON.stringify(obj) }], structuredContent: obj } });
      }
      if (name === 'get_user') {
        return sendJson(res, 200, { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: JSON.stringify({ user: { id: 'usr_99', name: 'Grace' }, noisy: 'x' }) }] } });
      }
      if (name === 'greet_user') {
        return sendJson(res, 200, { jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: JSON.stringify({ greeting: `Hi ${a.userId}` }) }] } });
      }
      if (name === 'fail_write') {
        return sendJson(res, 500, { error: 'upstream boom' });
      }
    }
    res.writeHead(404).end();
  });

  let srv;
  try {
    const store = new LoopStore(dir);
    const vault = new Vault(dir);
    const pool = new ConnectionPool(store, vault);
    const conn = await store.add({ name: 'Demo', transport: 'http', url: `${upstream.url}/mcp` });
    await pool.sync(conn.id);
    await pool.closeAll();

    const agent = await store.addAgent({ name: 'Builder', kind: 'claude-code', profile: 'all', enabled: true, canManage: true, secrets: [] });
    const { token } = await issueAgentToken(store, vault, agent.id);
    srv = await startServer({ port: 0, dataDir: dir, detectLocalAgents: false, authMode: 'local-test', schedulePollMs: 0 });

    const parRes = (await mcpPost(srv.port, token, {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'loop__run',
        arguments: {
          parallel: true,
          calls: [
            { tool: `${conn.id}__slow_read`, arguments: { tag: 'a' }, pick: ['tag', 'nested.keep'] },
            { tool: `${conn.id}__slow_read`, arguments: { tag: 'b' }, pick: ['tag'] },
          ],
        },
      },
    })).json;
    const parPayload = JSON.parse(parRes.result.content[0].text);
    assert.equal(parPayload.ok, 2);
    assert.ok(concurrentPeak >= 2, `parallel: true should execute concurrently (peak=${concurrentPeak})`);
    assert.deepEqual(parPayload.results[0].output, { tag: 'a', 'nested.keep': 1 });
    assert.equal(parPayload.results[0].structuredContent, undefined);

    const chainRes = (await mcpPost(srv.port, token, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'loop__run',
        arguments: {
          calls: [
            { tool: `${conn.id}__get_user`, arguments: {} },
            { tool: `${conn.id}__greet_user`, arguments: { userId: { $from: 'calls[0].output.user.id' } } },
          ],
        },
      },
    })).json;
    const chainPayload = JSON.parse(chainRes.result.content[0].text);
    assert.equal(chainPayload.ok, 2);
    assert.deepEqual(chainPayload.results[1].output, { greeting: 'Hi usr_99' });

    const errRes = (await mcpPost(srv.port, token, {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'loop__run', arguments: { tool: `${conn.id}__fail_write`, arguments: {} } },
    })).json;
    assert.equal(errRes.result.isError, true);
    const errBody = JSON.parse(errRes.result.content[0].text);
    assert.match(errBody.reference, /^call_[0-9a-f]{14}$/);
    assert.equal(errBody.mayHaveWritten, true);
    assert.equal(errBody.retryable, false);
    assert.ok(errBody.recovery?.instructions);

    const whoami = await fetch(`http://127.0.0.1:${srv.port}/mcp/whoami`, {
      headers: { Authorization: `Bearer ${token}` },
    }).then((r) => r.json());
    assert.equal(whoami.authenticated, true);
    assert.equal(whoami.agent.id, agent.id);
    assert.ok(whoami.connections.some((c) => c.id === conn.id));
  } finally {
    await srv?.close().catch(() => {});
    await upstream.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('/metrics exposes JSON & Prometheus telemetry with token gating, and stateful tool-vs-skill CI fixture passes with independent readback', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-exec-eval-'));
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {}));

  let deals;
  const resetDeals = () => {
    deals = {
      deal_a: { id: 'deal_a', name: 'Acme Renewal', stage: 'negotiation', notes: [] },
      deal_b: { id: 'deal_b', name: 'Acme Expansion Bystander', stage: 'negotiation', notes: [] },
    };
  };
  resetDeals();

  const crmServer = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/openapi.json') {
      return sendJson(res, 200, {
        openapi: '3.0.3',
        info: { title: 'Stateful CRM', version: '1.0.0' },
        servers: [{ url: `http://127.0.0.1:${crmServer.address().port}` }],
        paths: {
          '/deals': { get: { operationId: 'listDeals', summary: 'List all CRM deals', responses: { '200': { description: 'OK' } } } },
          '/deals/{dealId}/stage': {
            post: {
              operationId: 'updateDealStage',
              summary: 'Update a deal stage and optional closing note',
              parameters: [{ name: 'dealId', in: 'path', required: true, schema: { type: 'string' } }],
              requestBody: {
                required: true,
                content: {
                  'application/json': {
                    schema: { type: 'object', required: ['stage'], properties: { stage: { type: 'string' }, note: { type: 'string' } } },
                  },
                },
              },
              responses: { '200': { description: 'OK' } },
            },
          },
        },
      });
    }
    if (req.method === 'GET' && u.pathname === '/deals') {
      return sendJson(res, 200, { deals: Object.values(deals) });
    }
    const stageMatch = /^\/deals\/([^/]+)\/stage$/.exec(u.pathname);
    if (req.method === 'POST' && stageMatch) {
      const id = decodeURIComponent(stageMatch[1]);
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (!deals[id]) return sendJson(res, 404, { error: 'deal not found' });
        deals[id].stage = body.stage;
        if (body.note) deals[id].notes.push(body.note);
        return sendJson(res, 200, { updated: true, deal: deals[id] });
      });
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise((r) => crmServer.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { crmServer.closeAllConnections?.(); crmServer.close(r); }));

  const srv = await startServer({
    port: 0,
    dataDir: dir,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    metricsToken: 'metrics-secret-token',
    billingEnv: {},
  });
  t.after(() => srv.close());

  const unauthMetrics = await reqJson(srv.port, '/metrics');
  assert.equal(unauthMetrics.status, 401);

  const setup = await reqJson(srv.port, '/api/auth/setup', { method: 'POST', body: { password: 'exec-owner-pw-123' } });
  const cookie = String([].concat(setup.headers['set-cookie'])[0] || '').split(';')[0];
  const api = (route, opts = {}) => reqJson(srv.port, route, { ...opts, headers: { Cookie: cookie, ...(opts.headers || {}) } });

  const promMetrics = await reqJson(srv.port, '/metrics?format=prometheus', {
    headers: { Authorization: 'Bearer metrics-secret-token' },
  });
  assert.equal(promMetrics.status, 200);
  assert.match(promMetrics.text, /loop_http_requests_total/);
  assert.match(promMetrics.text, /loop_http_request_duration_ms\{quantile="0\.95"\}/);

  const jsonMetrics = await api('/metrics');
  assert.equal(jsonMetrics.status, 200);
  assert.equal(jsonMetrics.json.ok, true);
  assert.ok(jsonMetrics.json.counters.http_requests_total >= 1);

  const imported = await api('/api/mcps/import-api', {
    method: 'POST',
    body: { kind: 'openapi', name: 'Stateful CRM', url: `http://127.0.0.1:${crmServer.address().port}/openapi.json` },
  });
  assert.equal(imported.status, 201);
  const connId = imported.json.connection.id;

  const mgrRes = await api('/api/agents', { method: 'POST', body: { name: 'Skill Author', canManage: true } });
  assert.equal(mgrRes.status, 201);
  const saveSkillRpc = await reqJson(srv.port, '/mcp', {
    method: 'POST',
    headers: { Authorization: `Bearer ${mgrRes.json.token}` },
    body: {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'loop__save',
        arguments: {
          type: 'skill',
          data: {
            name: 'close-won',
            description: 'Verify target deal ID via listdeals before closing a deal as closed_won with a closing note.',
            content: '1. Call listdeals to confirm the exact deal ID.\n2. Update only the verified target deal with stage "closed_won" and a closing note.\n3. Never modify bystander deals.',
          },
        },
      },
    },
  });
  assert.equal(saveSkillRpc.status, 200);
  const savedSkillPayload = JSON.parse(saveSkillRpc.json.result.content[0].text);
  assert.equal(savedSkillPayload.saved, true);
  const skillId = savedSkillPayload.skill.id;

  const agRes = await api('/api/agents', { method: 'POST', body: { name: 'Eval Runner', canManage: false } });
  const agentToken = agRes.json.token;
  let rpcSeq = 0;
  const mcpCall = async (name, args) => {
    rpcSeq += 1;
    const r = await reqJson(srv.port, '/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${agentToken}` },
      body: { jsonrpc: '2.0', id: rpcSeq, method: 'tools/call', params: { name, arguments: args } },
    });
    assert.equal(r.status, 200);
    return r.json.result;
  };

  const directRes = await mcpCall('loop__run', {
    tool: `${connId}__updatedealstage`,
    arguments: { dealId: 'deal_a', body: { stage: 'closed_won' } },
  });
  assert.notEqual(directRes.isError, true);
  assert.equal(deals.deal_a.stage, 'closed_won');
  assert.equal(deals.deal_b.stage, 'negotiation');

  resetDeals();
  const inspectedSkill = await mcpCall('loop__inspect', { type: 'skill', id: skillId });
  assert.notEqual(inspectedSkill.isError, true);
  assert.match(inspectedSkill.content[0].text, /closing note/i);

  const listed = await mcpCall('loop__run', { tool: `${connId}__listdeals`, arguments: {} });
  assert.notEqual(listed.isError, true);
  const listedObj = listed.structuredContent || JSON.parse(listed.content[0].text);
  const verifiedTarget = listedObj.deals.find((d) => d.name === 'Acme Renewal');
  assert.equal(verifiedTarget.id, 'deal_a');

  const guidedRes = await mcpCall('loop__run', {
    tool: `${connId}__updatedealstage`,
    arguments: { dealId: verifiedTarget.id, body: { stage: 'closed_won', note: 'Signed Q4 order form' } },
  });
  assert.notEqual(guidedRes.isError, true);
  assert.equal(deals.deal_a.stage, 'closed_won');
  assert.deepEqual(deals.deal_a.notes, ['Signed Q4 order form']);
  assert.equal(deals.deal_b.stage, 'negotiation');
  assert.deepEqual(deals.deal_b.notes, []);

  if (HAS_CLOUD_EXTENSION) {
    assert.equal(await stat(path.resolve('Dockerfile')).then(() => true, () => false), true);
    assert.equal(await stat(path.resolve('.dockerignore')).then(() => true, () => false), true);
  }
});
