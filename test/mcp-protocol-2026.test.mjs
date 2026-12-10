// MCP 2026-07-28 conformance of what Loop advertises (study plan, Tier 1 item 6; docs/mcp-protocol.md):
// cacheScope "private", UnsupportedProtocolVersionError (-32022), a deterministic tools/list, the standard request
// headers (Mcp-Method, Mcp-Name, traceparent) and `subscriptions/listen`.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFile, readdir, mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { MCP_STREAM_OPENED } from '../lib/mcp/handlers/protocol-methods.mjs';
import {
  HEADER_MISMATCH,
  MISSING_REQUIRED_CLIENT_CAPABILITY,
  SUPPORTED_PROTOCOL_VERSION_LIST,
  UNSUPPORTED_PROTOCOL_VERSION,
  FALLBACK_PROTOCOL_VERSION,
  decodeMcpHeaderValue,
  encodeMcpHeaderValue,
  negotiateProtocolVersion,
  parseTraceparent,
  protocolVersionMismatch,
  readMcpRequestContext,
  requestProtocolVersion,
  sortToolsDeterministic,
  validateMcpRequestHeaders,
  withModernResultFields,
} from '../lib/mcp/protocol.mjs';
import { McpSubscriptionHub, honoredSubscriptionFilter, parseSubscriptionFilter } from '../lib/mcp/subscriptions.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SUBSCRIPTION_ID = 'io.modelcontextprotocol/subscriptionId';
const TRACEPARENT = '00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01';
const meta2026 = (extensions = {}) => ({
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': { name: 'conformance-client', version: '1.0.0' },
  'io.modelcontextprotocol/clientCapabilities': Object.keys(extensions).length ? { extensions } : {},
});

async function loopWith(t, extraOpts = {}) {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'loop-mcp-2026-'));
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false, ...extraOpts });
  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    await srv.close();
  };
  t.after(async () => {
    await close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'conformance-password' }),
  });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  // A test Connection with a tool that the owner can turn off (test/fixtures/stub-tools.mjs).
  const notes = await startStubTools(t, { tools: ['list_notes', 'send_note'] });
  const notesId = await addStubConnection(base, { Cookie: cookie }, { name: 'Notes', url: notes.url });
  const owner = async (pathname, { method = 'GET', body } = {}) => {
    const res = await fetch(`${base}${pathname}`, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null };
  };
  const made = await owner('/api/agents', { method: 'POST', body: { name: 'Conformance Bot', kind: 'custom' } });
  assert.equal(made.status, 201, JSON.stringify(made.json));
  const token = made.json.token;
  const rpc = async (body, { headers = {}, bearer = token } = {}) => {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
        ...headers,
      },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, headers: res.headers, json: text ? JSON.parse(text) : null };
  };
  return { base, srv, close, owner, token, rpc, agent: made.json.agent, notesId };
}

// The response stream of one POST: each `data:` frame as a parsed message, in the order it came.
async function openStream(t, base, token, body, { headers = {} } = {}) {
  const ac = new AbortController();
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${token}`, ...headers },
    body: JSON.stringify(body),
    signal: ac.signal,
  });
  const messages = [];
  let ended = false;
  let wake = () => {};
  const isStream = String(res.headers.get('content-type') || '').includes('text/event-stream');
  if (isStream) {
    (async () => {
      const decoder = new TextDecoder();
      let buf = '';
      for await (const chunk of res.body) {
        buf += decoder.decode(chunk, { stream: true });
        let at;
        while ((at = buf.indexOf('\n\n')) !== -1) {
          const frame = buf.slice(0, at);
          buf = buf.slice(at + 2);
          const data = frame.split('\n').filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim()).join('\n');
          if (data) messages.push(JSON.parse(data));
          wake();
        }
      }
    })().catch(() => {}).finally(() => {
      ended = true;
      wake();
    });
  }
  t.after(() => ac.abort());
  let taken = 0;
  return {
    res,
    isStream,
    messages,
    // The next message that the test has not taken yet, or null after `ms`.
    async next(ms = 5000) {
      const until = Date.now() + ms;
      while (messages.length <= taken) {
        if (ended || Date.now() >= until) return null;
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, Math.min(100, until - Date.now()));
          wake = () => { clearTimeout(timer); resolve(); };
        });
      }
      taken += 1;
      return messages[taken - 1];
    },
    async waitEnd(ms = 5000) {
      const until = Date.now() + ms;
      while (!ended && Date.now() < until) await new Promise((resolve) => setTimeout(resolve, 20));
      return ended;
    },
    close: () => ac.abort(),
  };
}

/* ---------------- unit: lib/mcp/protocol.mjs ---------------- */

test('protocol: a version that Loop does not support is UnsupportedProtocolVersionError (-32022)', () => {
  const bad = protocolVersionMismatch({ jsonrpc: '2.0', id: 7, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } });
  assert.equal(bad.id, 7);
  assert.equal(bad.error.code, -32022);
  assert.equal(UNSUPPORTED_PROTOCOL_VERSION, -32022);
  assert.equal(bad.error.message, 'Unsupported protocol version');
  assert.deepEqual(bad.error.data, { supported: [...SUPPORTED_PROTOCOL_VERSION_LIST], requested: '1900-01-01' });
  assert.equal(SUPPORTED_PROTOCOL_VERSION_LIST[0], '2026-07-28', 'the newest version is first');

  const discover = protocolVersionMismatch({ jsonrpc: '2.0', id: 1, method: 'server/discover', params: { protocolVersion: '2099-01-01' } });
  assert.equal(discover.error.code, -32022);
  assert.equal(discover.error.data.requested, '2099-01-01');

  for (const version of SUPPORTED_PROTOCOL_VERSION_LIST) {
    assert.equal(protocolVersionMismatch({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': version } } }), null, version);
  }
  // `initialize` negotiates in its body: the older versions say that the server answers with a version it supports.
  assert.equal(protocolVersionMismatch({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2099-01-01' } }), null);
  assert.equal(protocolVersionMismatch({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }), null, 'a request with no version is a session request');
});

test('protocol: initialize answers a newer unknown version with the newest supported one', () => {
  for (const version of SUPPORTED_PROTOCOL_VERSION_LIST) assert.equal(negotiateProtocolVersion(version), version, version);
  assert.equal(negotiateProtocolVersion(' 2025-06-18 '), '2025-06-18');
  // A client newer than Loop: the newest version Loop supports (the specification's SHOULD), not the fallback.
  assert.equal(negotiateProtocolVersion('2099-12-31'), SUPPORTED_PROTOCOL_VERSION_LIST[0]);
  // No version, a value that is not a version, or an old unknown one: unchanged, the fallback.
  for (const bad of [undefined, null, '', 42, {}, 'latest', '2099-1-1', '1900-01-01']) {
    assert.equal(negotiateProtocolVersion(bad), FALLBACK_PROTOCOL_VERSION, String(bad));
  }
});

test('protocol: Mcp-Method, Mcp-Name and MCP-Protocol-Version must agree with the body', () => {
  const call = { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'loop__search', arguments: {} } };
  assert.equal(validateMcpRequestHeaders({}, call), null, 'a client of an older version sends no such header');
  assert.equal(validateMcpRequestHeaders({ 'mcp-method': 'tools/call', 'mcp-name': 'loop__search', 'mcp-protocol-version': '2026-07-28' }, call), null);

  const wrongMethod = validateMcpRequestHeaders({ 'mcp-method': 'tools/list' }, call);
  assert.equal(wrongMethod.status, 400);
  assert.equal(wrongMethod.body.error.code, HEADER_MISMATCH);
  assert.equal(wrongMethod.body.id, 3);
  assert.match(wrongMethod.body.error.message, /Mcp-Method/);

  const wrongName = validateMcpRequestHeaders({ 'mcp-name': 'loop__run' }, call);
  assert.equal(wrongName.status, 400);
  assert.equal(wrongName.body.error.code, -32020);
  assert.match(wrongName.body.error.message, /Mcp-Name header value 'loop__run' does not match body value 'loop__search'/);

  // The Base64 sentinel form is decoded before the comparison.
  const odd = { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'büro tool' } };
  const encoded = encodeMcpHeaderValue('büro tool');
  assert.match(encoded, /^=\?base64\?.+\?=$/);
  assert.equal(decodeMcpHeaderValue(encoded), 'büro tool');
  assert.equal(validateMcpRequestHeaders({ 'mcp-name': encoded }, odd), null);
  assert.equal(encodeMcpHeaderValue('get_weather'), 'get_weather');
  assert.equal(validateMcpRequestHeaders({ 'mcp-name': '=?base64?***?=' }, odd).body.error.code, -32020, 'a malformed value');

  const uri = { jsonrpc: '2.0', id: 5, method: 'resources/read', params: { uri: 'skill://deploy/SKILL.md' } };
  assert.equal(validateMcpRequestHeaders({ 'mcp-name': 'skill://deploy/SKILL.md' }, uri), null);
  assert.equal(validateMcpRequestHeaders({ 'mcp-name': 'skill://other/SKILL.md' }, uri).status, 400);

  const versions = validateMcpRequestHeaders(
    { 'mcp-protocol-version': '2025-11-25' },
    { jsonrpc: '2.0', id: 6, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } } },
  );
  assert.equal(versions.body.error.code, -32020, 'the header and the body name different versions');

  const unsupported = validateMcpRequestHeaders({ 'mcp-protocol-version': '1900-01-01' }, { jsonrpc: '2.0', id: 8, method: 'tools/list' });
  assert.equal(unsupported.status, 400);
  assert.equal(unsupported.body.error.code, -32022);
  assert.equal(unsupported.body.error.data.requested, '1900-01-01');
  assert.equal(validateMcpRequestHeaders({ 'mcp-protocol-version': '2099-01-01' }, { jsonrpc: '2.0', id: 9, method: 'initialize', params: {} }), null, 'initialize negotiates');
});

test('protocol: traceparent is read from the body first, then from the header, and an invalid one is ignored', () => {
  assert.deepEqual(parseTraceparent(TRACEPARENT), {
    version: '00', traceId: '0af7651916cd43dd8448eb211c80319c', parentSpanId: '00f067aa0ba902b7', flags: '01', sampled: true,
  });
  assert.equal(parseTraceparent('00-00000000000000000000000000000000-00f067aa0ba902b7-01'), null);
  assert.equal(parseTraceparent('00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01'), null);
  assert.equal(parseTraceparent('not a traceparent'), null);
  assert.equal(parseTraceparent(undefined), null);
  assert.equal(parseTraceparent('00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-00').sampled, false);

  const fromHeader = readMcpRequestContext(
    { 'mcp-method': 'tools/call', 'mcp-name': 'loop__run', 'mcp-protocol-version': '2026-07-28', traceparent: TRACEPARENT, tracestate: 'vendor=1' },
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run' } },
  );
  assert.deepEqual(fromHeader, { method: 'tools/call', name: 'loop__run', protocolVersion: '2026-07-28', traceparent: TRACEPARENT, tracestate: 'vendor=1' });

  const bodyTrace = '00-11111111111111111111111111111111-2222222222222222-01';
  const fromBody = readMcpRequestContext({ traceparent: TRACEPARENT }, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { traceparent: bodyTrace } } });
  assert.equal(fromBody.traceparent, bodyTrace);
  assert.equal(fromBody.method, 'tools/list');
  assert.equal(readMcpRequestContext({ traceparent: 'garbage' }, { jsonrpc: '2.0', id: 1, method: 'tools/list' }).traceparent, '');
});

test('protocol: tools/list order is a function of the set of tools, and Loop tools keep their place', () => {
  const loopTools = [{ name: 'loop__search' }, { name: 'loop__inspect' }, { name: 'loop__run' }];
  const a = sortToolsDeterministic([...loopTools, { name: 'zeta__b' }, { name: 'alpha__z' }, { name: 'Alpha__a' }, { name: 'alpha__a' }], 3);
  const b = sortToolsDeterministic([...loopTools, { name: 'alpha__a' }, { name: 'Alpha__a' }, { name: 'zeta__b' }, { name: 'alpha__z' }], 3);
  assert.deepEqual(a.map((tool) => tool.name), ['loop__search', 'loop__inspect', 'loop__run', 'Alpha__a', 'alpha__a', 'alpha__z', 'zeta__b']);
  assert.deepEqual(a, b);
  assert.deepEqual(sortToolsDeterministic([{ name: 'b' }, { name: 'a' }]).map((tool) => tool.name), ['a', 'b']);
  assert.deepEqual(sortToolsDeterministic(null), []);
});

test('protocol: a 2026-07-28 result has resultType, and ttlMs and cacheScope "private" where the version wants them', () => {
  const list = withModernResultFields('tools/list', { jsonrpc: '2.0', id: 1, result: { tools: [] } }, '2026-07-28');
  assert.deepEqual(list.result, { tools: [], resultType: 'complete', ttlMs: 0, cacheScope: 'private' });
  const call = withModernResultFields('tools/call', { jsonrpc: '2.0', id: 1, result: { content: [] } }, '2026-07-28');
  assert.deepEqual(call.result, { content: [], resultType: 'complete' });
  const old = withModernResultFields('tools/list', { jsonrpc: '2.0', id: 1, result: { tools: [] } }, '2025-11-25');
  assert.deepEqual(old.result, { tools: [] }, 'an older client gets what it got before');
  // A wrong scope cannot leave Loop for a 2026-07-28 request.
  const fixed = withModernResultFields('resources/list', { jsonrpc: '2.0', id: 1, result: { resources: [], cacheScope: 'session' } }, '2026-07-28');
  assert.equal(fixed.result.cacheScope, 'private');
  const error = { jsonrpc: '2.0', id: 1, error: { code: -32601, message: 'x' } };
  assert.equal(withModernResultFields('tools/list', error, '2026-07-28'), error);
  const frozen = withModernResultFields('tools/list', { jsonrpc: '2.0', id: 1, result: Object.freeze({ tools: [] }) }, '2026-07-28');
  assert.equal(frozen.result.cacheScope, 'private');
});

test('source: no file of Loop sends cacheScope "session"', async () => {
  const files = [];
  const walk = async (dir) => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) await walk(path.join(dir, entry.name));
      else if (entry.name.endsWith('.mjs')) files.push(path.join(dir, entry.name));
    }
  };
  await walk(path.join(ROOT, 'lib'));
  files.push(path.join(ROOT, 'server.mjs'), path.join(ROOT, 'stdio.mjs'));
  for (const file of files) {
    const text = await readFile(file, 'utf8');
    assert.doesNotMatch(text, /cacheScope['"]?\s*:\s*['"]session['"]/, path.relative(ROOT, file));
  }
});

/* ---------------- unit: lib/mcp/subscriptions.mjs ---------------- */

test('subscriptions: the filter is checked, and Loop honors only what it can send to this caller', () => {
  assert.equal(parseSubscriptionFilter({}).ok, false);
  assert.equal(parseSubscriptionFilter({ notifications: [] }).ok, false);
  assert.equal(parseSubscriptionFilter({ notifications: { toolsListChanged: 'yes' } }).ok, false);
  assert.equal(parseSubscriptionFilter({ notifications: { taskIds: [1] } }).ok, false);
  assert.equal(parseSubscriptionFilter({ notifications: { resourceSubscriptions: 'file:///x' } }).ok, false);
  const parsed = parseSubscriptionFilter({ notifications: { toolsListChanged: true, promptsListChanged: false, resourcesListChanged: true, eventsListChanged: true, resourceSubscriptions: ['file:///a'], taskIds: ['t1', 't1', 't2'] } });
  assert.deepEqual(parsed, { ok: true, requested: { toolsListChanged: true, resourcesListChanged: true, eventsListChanged: true, resourceSubscriptions: ['file:///a'], taskIds: ['t1', 't2'] } });

  // Loop sends no notifications/resources/updated and its event types are fixed: neither is in the answer.
  assert.deepEqual(honoredSubscriptionFilter(parsed.requested, { ownsTask: (id) => id === 't2' }), { toolsListChanged: true, resourcesListChanged: true, taskIds: ['t2'] });
  assert.deepEqual(honoredSubscriptionFilter(parsed.requested, { listChanges: ['toolsListChanged'] }), { toolsListChanged: true });
  assert.deepEqual(honoredSubscriptionFilter({}), {});
});

function fakeResponse() {
  const res = new PassThrough();
  res.statusCode = 0;
  res.sentHeaders = null;
  res.writeHead = (status, headers) => { res.statusCode = status; res.sentHeaders = headers; return res; };
  const chunks = [];
  res.on('data', (chunk) => chunks.push(chunk.toString('utf8')));
  res.messages = () => chunks.join('').split('\n\n').map((frame) => frame.split('\n').find((line) => line.startsWith('data:'))).filter(Boolean).map((line) => JSON.parse(line.slice(5)));
  return res;
}

test('subscriptions: the hub sends the ACK first, stamps the subscription id and sends only the asked types', () => {
  const hub = new McpSubscriptionHub();
  const toolsRes = fakeResponse();
  const promptsRes = fakeResponse();
  hub.listen(toolsRes, { subscriptionId: 'sub-1', filter: { toolsListChanged: true }, viewerKey: 'agent:a' });
  hub.listen(promptsRes, { subscriptionId: 42, filter: { promptsListChanged: true, taskIds: ['task-9'] }, viewerKey: 'agent:b' });
  assert.equal(hub.size, 2);
  assert.equal(toolsRes.statusCode, 200);
  assert.match(toolsRes.sentHeaders['Content-Type'], /text\/event-stream/);

  assert.equal(hub.publishListChanged('notifications/tools/list_changed'), 1);
  assert.equal(hub.publishListChanged('notifications/prompts/list_changed'), 1);
  assert.equal(hub.publishListChanged('notifications/resources/list_changed'), 0);
  assert.equal(hub.publishListChanged('notifications/message'), 0, 'not a list change');
  assert.equal(hub.publishTask({ taskId: 'task-9', status: 'completed' }), 1);
  assert.equal(hub.publishTask({ taskId: 'task-other', status: 'completed' }), 0);

  hub.closeAll();
  assert.equal(hub.size, 0);
  assert.deepEqual(toolsRes.messages(), [
    { jsonrpc: '2.0', method: 'notifications/subscriptions/acknowledged', params: { notifications: { toolsListChanged: true }, _meta: { [SUBSCRIPTION_ID]: 'sub-1' } } },
    { jsonrpc: '2.0', method: 'notifications/tools/list_changed', params: { _meta: { [SUBSCRIPTION_ID]: 'sub-1' } } },
    { jsonrpc: '2.0', id: 'sub-1', result: { resultType: 'complete', _meta: { [SUBSCRIPTION_ID]: 'sub-1' } } },
  ]);
  assert.deepEqual(promptsRes.messages().map((m) => m.method || 'result'), [
    'notifications/subscriptions/acknowledged', 'notifications/prompts/list_changed', 'notifications/tasks', 'result',
  ]);
  assert.equal(promptsRes.messages()[2].params[SUBSCRIPTION_ID], undefined);
  assert.equal(promptsRes.messages()[2].params._meta[SUBSCRIPTION_ID], 42, 'a numeric request id stays a number');
  assert.equal(toolsRes.writableEnded, true);
  assert.equal(hub.hasRoomFor('agent:a'), false, 'a closed hub opens no stream');
});

test('subscriptions: a caller has a cap on open streams, and losing access ends its streams', () => {
  const hub = new McpSubscriptionHub({ maxPerViewer: 2 });
  const first = fakeResponse();
  hub.listen(first, { subscriptionId: 1, filter: {}, viewerKey: 'agent:a' });
  hub.listen(fakeResponse(), { subscriptionId: 2, filter: {}, viewerKey: 'agent:a' });
  assert.equal(hub.hasRoomFor('agent:a'), false);
  assert.equal(hub.hasRoomFor('agent:b'), true);
  hub.closeFor('agent:a');
  assert.equal(hub.size, 0);
  assert.equal(first.writableEnded, true);
  assert.equal(first.messages().length, 1, 'only the ACK: a stream that Loop cuts gets no closing result');
  assert.equal(hub.hasRoomFor('agent:a'), true);
});

/* ---------------- dispatcher: a deterministic tools/list ---------------- */

function catalog(order) {
  const tool = (name) => ({ name, description: `${name} tool`, inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } });
  const conns = {
    zeta: { id: 'zeta', name: 'Zeta', enabled: true, transport: 'http', url: 'https://zeta.example.invalid/mcp', tools: order.zeta.map(tool) },
    alpha: { id: 'alpha', name: 'Alpha', enabled: true, transport: 'http', url: 'https://alpha.example.invalid/mcp', tools: order.alpha.map(tool) },
  };
  const list = order.conns.map((id) => conns[id]);
  return {
    list: async () => list,
    get: async (id) => list.find((conn) => conn.id === id),
    getSettings: async () => ({ defaultProfile: 'all' }),
  };
}

test('tools/list: the same tools in another store order give the same list, page by page', async () => {
  const one = catalog({ conns: ['zeta', 'alpha'], zeta: ['write', 'read'], alpha: ['search', 'fetch', 'count'] });
  const two = catalog({ conns: ['alpha', 'zeta'], zeta: ['read', 'write'], alpha: ['count', 'search', 'fetch'] });
  const pool = { callTool: async () => ({ content: [] }) };
  const listAll = async (store, agent, options = {}) => {
    const names = [];
    let cursor;
    for (let page = 0; page < 20; page += 1) {
      const reply = await handleMcpRequest(store, null, pool, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: cursor ? { cursor } : {} }, { agent, ...options });
      assert.ok(reply.result, JSON.stringify(reply));
      names.push(...reply.result.tools.map((tool) => tool.name));
      cursor = reply.result.nextCursor;
      if (!cursor) break;
    }
    return names;
  };

  // An Agent with selected actions: only the tools of its connections, all in the order of their names.
  const selected = { id: 'sel', name: 'Selected', enabled: true, profile: 'all', allowedConnections: ['zeta', 'alpha'], allowedSkills: [], secrets: [],
    canManage: false, memoryAccess: 'none', toolGrants: { zeta: ['write', 'read'], alpha: ['search', 'fetch', 'count'] } };
  const selectedOne = await listAll(one, selected);
  assert.equal(selectedOne.length, 5);
  assert.deepEqual(selectedOne, [...selectedOne].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)), 'sorted by name');
  assert.deepEqual(await listAll(two, selected), selectedOne);
  assert.deepEqual(await listAll(two, selected, { toolsPageSize: 2 }), selectedOne, 'the pages of a sorted list join to the same list');

  // A direct caller: the tools of Loop first, in their own fixed order; the tools of the connections by name.
  const direct = { id: 'dir', name: 'Direct', enabled: true, profile: 'all', allowedSkills: [], secrets: [], canManage: false, memoryAccess: 'none', toolMode: 'direct' };
  const directOne = await listAll(one, direct);
  const directTwo = await listAll(two, direct);
  assert.deepEqual(directTwo, directOne);
  const upstream = directOne.filter((name) => /^(alpha|zeta)__/.test(name));
  assert.equal(upstream.length, 5);
  assert.deepEqual(upstream, [...upstream].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
  assert.deepEqual(directOne.slice(-5), upstream, 'the tools of Loop come before the tools of the connections');
  for (let i = 0; i < 3; i += 1) assert.deepEqual(await listAll(one, direct), directOne, 'the same answer each time');
});

/* ---------------- dispatcher: subscriptions/listen without a session ---------------- */

test('subscriptions/listen: an Agent with selected actions hears only tool list changes; a batch cannot hold a stream', async () => {
  const store = catalog({ conns: ['alpha'], zeta: [], alpha: ['search'] });
  const agent = { id: 'sel', name: 'Selected', enabled: true, profile: 'all', allowedConnections: ['alpha'], allowedSkills: [], secrets: [],
    canManage: false, memoryAccess: 'none', toolGrants: { alpha: ['search'] } };
  const hub = new McpSubscriptionHub();
  const res = fakeResponse();
  const listen = { jsonrpc: '2.0', id: 'listen-1', method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { toolsListChanged: true, promptsListChanged: true, resourcesListChanged: true } } };
  const reply = await handleMcpRequest(store, null, {}, listen, { agent, mcpSubscriptions: hub, streamTransport: { res } });
  assert.equal(reply[MCP_STREAM_OPENED], true);
  assert.deepEqual(res.messages()[0].params.notifications, { toolsListChanged: true });
  assert.equal(hub.publishListChanged('notifications/prompts/list_changed'), 0);
  assert.equal(hub.publishListChanged('notifications/tools/list_changed'), 1);

  // No stream transport (for example the REST bridge): a clear error, no half-open state.
  const noStream = await handleMcpRequest(store, null, {}, listen, { agent, mcpSubscriptions: hub });
  assert.equal(noStream.error.code, -32600);
  const inBatch = await handleMcpRequest(store, null, {}, [listen], { agent, mcpSubscriptions: hub, streamTransport: { res: fakeResponse() } });
  assert.equal(inBatch[0].error.code, -32600);
  assert.equal(hub.size, 1);

  const noHub = await handleMcpRequest(store, null, {}, listen, { agent });
  assert.equal(noHub.error.code, -32601);
  hub.closeAll();
});

/* ---------------- HTTP: the whole path ---------------- */

test('HTTP: every cacheable result of a 2026-07-28 request has cacheScope "private"', async (t) => {
  const loop = await loopWith(t);
  const discover = await loop.rpc({ jsonrpc: '2.0', id: 1, method: 'server/discover', params: { _meta: meta2026() } });
  assert.equal(discover.status, 200);
  assert.equal(discover.json.result.protocolVersion, '2026-07-28');
  assert.equal(discover.json.result.cacheScope, 'private');
  assert.equal(discover.json.result.resultType, 'complete');
  assert.equal(typeof discover.json.result.ttlMs, 'number');
  assert.ok(discover.json.result.capabilities.extensions['io.modelcontextprotocol/tasks'], 'Loop advertises the tasks extension');
  assert.ok(discover.json.result.capabilities.extensions['io.modelcontextprotocol/events'], 'Loop advertises the events extension');

  // server/discover with no version at all is the newest version.
  const bare = await loop.rpc({ jsonrpc: '2.0', id: 2, method: 'server/discover' });
  assert.equal(bare.json.result.protocolVersion, '2026-07-28');
  assert.equal(bare.json.result.cacheScope, 'private');

  for (const method of ['tools/list', 'prompts/list', 'resources/list', 'resources/templates/list', 'skills/list']) {
    const reply = await loop.rpc({ jsonrpc: '2.0', id: 3, method, params: { _meta: meta2026({ 'io.modelcontextprotocol/skills': {} }) } });
    assert.equal(reply.status, 200, `${method}: ${JSON.stringify(reply.json)}`);
    assert.equal(reply.json.result.cacheScope, 'private', method);
    assert.equal(reply.json.result.resultType, 'complete', method);
    assert.ok(Number.isFinite(reply.json.result.ttlMs) && reply.json.result.ttlMs >= 0, method);
    assert.doesNotMatch(JSON.stringify(reply.json), /"cacheScope":"session"/, method);
  }

  // A client of an older version, in a session, gets the result of its version.
  const init = await loop.rpc({ jsonrpc: '2.0', id: 4, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'old-client', version: '1' } } });
  assert.equal(init.json.result.protocolVersion, '2025-11-25');
  const session = init.headers.get('mcp-session-id');
  assert.ok(session);
  const oldList = await loop.rpc({ jsonrpc: '2.0', id: 5, method: 'tools/list' }, { headers: { 'Mcp-Session-Id': session } });
  assert.equal(oldList.json.result.cacheScope, undefined);
  assert.equal(oldList.json.result.resultType, undefined);
});

test('HTTP: a version mismatch is 400 Bad Request with -32022, and initialize still negotiates', async (t) => {
  const loop = await loopWith(t);
  const inBody = await loop.rpc({ jsonrpc: '2.0', id: 11, method: 'tools/list', params: { _meta: { ...meta2026(), 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } });
  assert.equal(inBody.status, 400);
  assert.equal(inBody.json.id, 11);
  assert.equal(inBody.json.error.code, -32022);
  assert.equal(inBody.json.error.data.requested, '1900-01-01');
  assert.deepEqual(inBody.json.error.data.supported, [...SUPPORTED_PROTOCOL_VERSION_LIST]);

  const discover = await loop.rpc({ jsonrpc: '2.0', id: 12, method: 'server/discover', params: { protocolVersion: '2099-12-31' } });
  assert.equal(discover.status, 400);
  assert.equal(discover.json.error.code, -32022);
  assert.equal(discover.json.error.data.requested, '2099-12-31');

  const inHeader = await loop.rpc({ jsonrpc: '2.0', id: 13, method: 'tools/list' }, { headers: { 'MCP-Protocol-Version': '1900-01-01' } });
  assert.equal(inHeader.status, 400);
  assert.equal(inHeader.json.error.code, -32022);

  const disagree = await loop.rpc({ jsonrpc: '2.0', id: 14, method: 'tools/list', params: { _meta: meta2026() } }, { headers: { 'MCP-Protocol-Version': '2025-11-25' } });
  assert.equal(disagree.status, 400);
  assert.equal(disagree.json.error.code, -32020);

  // The handshake of the older versions: the server answers with a version that it supports.
  const init = await loop.rpc({ jsonrpc: '2.0', id: 15, method: 'initialize', params: { protocolVersion: '2099-12-31', capabilities: {}, clientInfo: { name: 'future', version: '1' } } });
  assert.equal(init.status, 200);
  assert.equal(init.json.result.protocolVersion, SUPPORTED_PROTOCOL_VERSION_LIST[0], 'a future version gets the newest supported one');

  // In a batch each request has its own answer; the HTTP status stays 200.
  const batch = await loop.rpc([
    { jsonrpc: '2.0', id: 'ok', method: 'tools/list', params: { _meta: meta2026() } },
    { jsonrpc: '2.0', id: 'bad', method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } },
  ]);
  assert.equal(batch.status, 200);
  assert.ok(batch.json.find((r) => r.id === 'ok').result.tools.length > 0);
  assert.equal(batch.json.find((r) => r.id === 'bad').error.code, -32022);
});

test('HTTP: Mcp-Method, Mcp-Name and traceparent are accepted, and a header that disagrees is 400 with -32020', async (t) => {
  const loop = await loopWith(t);
  const call = { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'loop__search', arguments: { type: 'connections' }, _meta: meta2026() } };
  const good = await loop.rpc(call, { headers: { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'loop__search', traceparent: TRACEPARENT, tracestate: 'vendor=abc' } });
  assert.equal(good.status, 200, JSON.stringify(good.json));
  assert.equal(good.json.result.isError, false);
  assert.equal(good.json.result.resultType, 'complete');

  const encoded = await loop.rpc(call, { headers: { 'Mcp-Method': 'tools/call', 'Mcp-Name': `=?base64?${Buffer.from('loop__search').toString('base64')}?=` } });
  assert.equal(encoded.status, 200);

  const wrongMethod = await loop.rpc(call, { headers: { 'Mcp-Method': 'tools/list' } });
  assert.equal(wrongMethod.status, 400);
  assert.equal(wrongMethod.json.error.code, -32020);
  assert.equal(wrongMethod.json.id, 21);

  const wrongName = await loop.rpc(call, { headers: { 'Mcp-Method': 'tools/call', 'Mcp-Name': 'loop__run' } });
  assert.equal(wrongName.status, 400);
  assert.equal(wrongName.json.error.code, -32020);
  assert.match(wrongName.json.error.message, /Mcp-Name/);

  // An invalid traceparent is ignored (W3C Trace Context); the call still runs.
  const badTrace = await loop.rpc(call, { headers: { traceparent: 'garbage' } });
  assert.equal(badTrace.status, 200);

  // A caller without a key learns nothing from the header check.
  const noKey = await loop.rpc(call, { headers: { 'Mcp-Method': 'tools/list' }, bearer: 'loop_not_a_real_key' });
  assert.equal(noKey.status, 401);
});

test('HTTP: subscriptions/listen needs no session, sends the ACK first and stamps each notification', async (t) => {
  const loop = await loopWith(t);
  const toggle = (enabled) => loop.owner(`/api/mcps/${loop.notesId}/tools/toggle`, { method: 'POST', body: { toolName: 'send_note', enabled } });

  // No initialize, no Mcp-Session-Id: the request carries all that Loop needs.
  const tools = await openStream(t, loop.base, loop.token, {
    jsonrpc: '2.0', id: 'listen-tools', method: 'subscriptions/listen',
    params: { _meta: meta2026(), notifications: { toolsListChanged: true, resourceSubscriptions: ['file:///project/config.json'] } },
  }, { headers: { 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'subscriptions/listen' } });
  assert.equal(tools.res.status, 200);
  assert.equal(tools.isStream, true);
  assert.equal(tools.res.headers.get('mcp-session-id'), null, 'Loop makes no session for a stateless request');
  const ack = await tools.next();
  assert.deepEqual(ack, {
    jsonrpc: '2.0',
    method: 'notifications/subscriptions/acknowledged',
    // resourceSubscriptions is not in the answer: Loop sends no notifications/resources/updated.
    params: { notifications: { toolsListChanged: true }, _meta: { [SUBSCRIPTION_ID]: 'listen-tools' } },
  });

  const prompts = await openStream(t, loop.base, loop.token, {
    jsonrpc: '2.0', id: 77, method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { promptsListChanged: true } },
  });
  assert.deepEqual((await prompts.next()).params, { notifications: { promptsListChanged: true }, _meta: { [SUBSCRIPTION_ID]: 77 } });

  assert.equal((await toggle(false)).status, 200);
  assert.deepEqual(await tools.next(), { jsonrpc: '2.0', method: 'notifications/tools/list_changed', params: { _meta: { [SUBSCRIPTION_ID]: 'listen-tools' } } });
  assert.equal(await prompts.next(300), null, 'a stream gets only the types that it asked for');

  // A session client can listen too (the session id is not needed, and not refused).
  const init = await loop.rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'session-client', version: '1' } } });
  const session = init.headers.get('mcp-session-id');
  const inSession = await openStream(t, loop.base, loop.token, {
    jsonrpc: '2.0', id: 'listen-session', method: 'subscriptions/listen', params: { notifications: { toolsListChanged: true } },
  }, { headers: { 'Mcp-Session-Id': session } });
  assert.equal((await inSession.next()).method, 'notifications/subscriptions/acknowledged');
  assert.equal((await toggle(true)).status, 200);
  assert.equal((await inSession.next()).params._meta[SUBSCRIPTION_ID], 'listen-session');
  assert.equal((await tools.next()).method, 'notifications/tools/list_changed');

  // The client ends a subscription when it closes the stream; the others stay.
  inSession.close();
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal((await toggle(false)).status, 200);
  assert.equal((await tools.next()).method, 'notifications/tools/list_changed');

  // Requests that Loop refuses, each with a JSON answer and no stream.
  const noFilter = await loop.rpc({ jsonrpc: '2.0', id: 31, method: 'subscriptions/listen', params: { _meta: meta2026() } });
  assert.equal(noFilter.json.error.code, -32602);
  const badType = await loop.rpc({ jsonrpc: '2.0', id: 32, method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { toolsListChanged: 'yes' } } });
  assert.equal(badType.json.error.code, -32602);
  const tasksNoCapability = await loop.rpc({ jsonrpc: '2.0', id: 33, method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { taskIds: ['abc'] } } });
  assert.equal(tasksNoCapability.json.error.code, MISSING_REQUIRED_CLIENT_CAPABILITY);
  assert.deepEqual(tasksNoCapability.json.error.data, { requiredCapabilities: { extensions: { 'io.modelcontextprotocol/tasks': {} } } });
  const noAccept = await fetch(`${loop.base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Bearer ${loop.token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 34, method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { toolsListChanged: true } } }),
  });
  assert.equal((await noAccept.json()).error.code, -32600);

  // Loop ends the subscription itself at shutdown: the response of the long-lived request, then the end.
  await loop.close();
  const last = await tools.next();
  assert.deepEqual(last, { jsonrpc: '2.0', id: 'listen-tools', result: { resultType: 'complete', _meta: { [SUBSCRIPTION_ID]: 'listen-tools' } } });
  assert.equal(await tools.waitEnd(), true);
  const lastPrompts = await prompts.next();
  assert.equal(lastPrompts.id, 77);
  assert.equal(lastPrompts.result._meta[SUBSCRIPTION_ID], 77);
});

test('HTTP: a key that the owner turns off loses its subscription stream', async (t) => {
  const loop = await loopWith(t);
  const stream = await openStream(t, loop.base, loop.token, {
    jsonrpc: '2.0', id: 1, method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { toolsListChanged: true } },
  });
  assert.equal((await stream.next()).method, 'notifications/subscriptions/acknowledged');
  const off = await loop.owner(`/api/agents/${loop.agent.id}`, { method: 'PATCH', body: { enabled: false } });
  assert.equal(off.status, 200, JSON.stringify(off.json));
  assert.equal(await stream.waitEnd(), true, 'the stream ends');
  const again = await loop.rpc({ jsonrpc: '2.0', id: 2, method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { toolsListChanged: true } } });
  assert.equal(again.status, 403);
});

/* ---------------- the version of a request: the body, else the header ---------------- */

test('protocol: the version of a request is the one of its body, else the one of its MCP-Protocol-Version header', () => {
  const bare = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  const withMeta = { jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2025-11-25' } } };
  assert.equal(requestProtocolVersion(bare, null), '');
  assert.equal(requestProtocolVersion(bare, {}), '');
  assert.equal(requestProtocolVersion(bare, { protocolVersion: ' 2026-07-28 ' }), '2026-07-28');
  assert.equal(requestProtocolVersion(bare, readMcpRequestContext({ 'mcp-protocol-version': '2026-07-28' }, bare)), '2026-07-28');
  assert.equal(requestProtocolVersion(withMeta, { protocolVersion: '2026-07-28' }), '2025-11-25', 'the body comes first');
  assert.equal(requestProtocolVersion(bare, { protocolVersion: 42 }), '');

  // A resultType that is not one of the specification is replaced, for a result that Loop passes on from upstream.
  const odd = withModernResultFields('tools/call', { jsonrpc: '2.0', id: 1, result: { content: [], resultType: 'private text of an upstream server' } }, '2026-07-28');
  assert.deepEqual(odd.result, { content: [], resultType: 'complete' });
  for (const resultType of ['complete', 'task', 'input_required']) {
    assert.equal(withModernResultFields('tools/call', { jsonrpc: '2.0', id: 1, result: { resultType } }, '2026-07-28').result.resultType, resultType);
  }
  assert.equal(withModernResultFields('tools/list', { jsonrpc: '2.0', id: 1, result: { tools: [], resultType: 7 } }, '2026-07-28').result.resultType, 'complete');
});

test('dispatcher: a request that names 2026-07-28 only in its header gets the 2026-07-28 result fields', async () => {
  const store = catalog({ conns: ['alpha'], zeta: [], alpha: ['search'] });
  const agent = { id: 'hdr', name: 'Header', enabled: true, profile: 'all', allowedSkills: [], secrets: [], canManage: false, memoryAccess: 'none' };
  const rpc = (method, params, version) => handleMcpRequest(store, null, { callTool: async () => ({ content: [] }) }, { jsonrpc: '2.0', id: 1, method, ...(params ? { params } : {}) }, {
    agent,
    ...(version ? { mcpRequest: readMcpRequestContext({ 'mcp-protocol-version': version }, { jsonrpc: '2.0', id: 1, method }) } : {}),
  });
  for (const method of ['tools/list', 'resources/list', 'prompts/list', 'resources/templates/list']) {
    const modern = await rpc(method, undefined, '2026-07-28');
    assert.equal(modern.result.resultType, 'complete', method);
    assert.equal(modern.result.cacheScope, 'private', method);
    assert.equal(typeof modern.result.ttlMs, 'number', method);
    for (const older of ['2025-11-25', '2025-06-18', undefined]) {
      const reply = await rpc(method, undefined, older);
      assert.equal(reply.result.resultType, undefined, `${method} ${older}`);
      assert.equal(reply.result.cacheScope, undefined, `${method} ${older}`);
      assert.equal(reply.result.ttlMs, undefined, `${method} ${older}`);
    }
  }
  // The body comes first: an older version in `_meta` is an older request, whatever the header says.
  const bodyOlder = await handleMcpRequest(store, null, {}, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2025-11-25' } } }, {
    agent, mcpRequest: { protocolVersion: '2026-07-28' },
  });
  assert.equal(bodyOlder.result.resultType, undefined);
  const call = await rpc('tools/call', { name: 'loop__run', arguments: { tool: 'alpha__search', arguments: {} } }, '2026-07-28');
  assert.equal(call.result.resultType, 'complete');
  assert.equal(call.result.cacheScope, undefined, 'the result of a call is not cacheable');
});

test('HTTP: MCP-Protocol-Version: 2026-07-28 with no version in the body is a 2026-07-28 request', async (t) => {
  const loop = await loopWith(t);
  const header = { 'MCP-Protocol-Version': '2026-07-28' };
  for (const method of ['tools/list', 'resources/list', 'prompts/list']) {
    const reply = await loop.rpc({ jsonrpc: '2.0', id: 1, method }, { headers: header });
    assert.equal(reply.status, 200, `${method}: ${JSON.stringify(reply.json)}`);
    assert.equal(reply.json.result.resultType, 'complete', method);
    assert.equal(reply.json.result.cacheScope, 'private', method);
    assert.ok(Number.isFinite(reply.json.result.ttlMs) && reply.json.result.ttlMs >= 0, method);
    // The same request with the version in the body gives the same fields.
    const inBody = await loop.rpc({ jsonrpc: '2.0', id: 1, method, params: { _meta: meta2026() } });
    assert.deepEqual(
      { resultType: reply.json.result.resultType, cacheScope: reply.json.result.cacheScope, ttlMs: reply.json.result.ttlMs },
      { resultType: inBody.json.result.resultType, cacheScope: inBody.json.result.cacheScope, ttlMs: inBody.json.result.ttlMs },
      method,
    );
  }
  const call = await loop.rpc({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'loop__search', arguments: { type: 'connections' } } }, { headers: header });
  assert.equal(call.json.result.resultType, 'complete');

  // A header of an older version, or no header: the result of that version.
  for (const headers of [{ 'MCP-Protocol-Version': '2025-11-25' }, {}]) {
    const older = await loop.rpc({ jsonrpc: '2.0', id: 3, method: 'tools/list' }, { headers });
    assert.equal(older.status, 200);
    assert.equal(older.json.result.resultType, undefined);
    assert.equal(older.json.result.cacheScope, undefined);
  }

  // The capability rules follow the same version: a 2026-07-28 request names its capabilities itself.
  const noCapability = await loop.rpc({ jsonrpc: '2.0', id: 4, method: 'tasks/list' }, { headers: header });
  assert.equal(noCapability.json.error.code, MISSING_REQUIRED_CLIENT_CAPABILITY);
  const declared = await loop.rpc({ jsonrpc: '2.0', id: 5, method: 'tasks/list', params: { _meta: { 'io.modelcontextprotocol/clientCapabilities': { extensions: { 'io.modelcontextprotocol/tasks': {} } } } } }, { headers: header });
  assert.deepEqual(declared.json.result, { resultType: 'complete', tasks: [] });
  const olderTasks = await loop.rpc({ jsonrpc: '2.0', id: 6, method: 'tasks/list' }, { headers: { 'MCP-Protocol-Version': '2025-11-25' } });
  assert.deepEqual(olderTasks.json.result.tasks, [], 'a client of 2025-11-25 said its capabilities in initialize');
  const listen = await loop.rpc({ jsonrpc: '2.0', id: 7, method: 'subscriptions/listen', params: { notifications: { taskIds: ['abc'] } } }, { headers: header });
  assert.equal(listen.json.error.code, MISSING_REQUIRED_CLIENT_CAPABILITY);
});

/* ---------------- the stdio bridge ---------------- */

// A stdio client cannot send HTTP headers, so `stdio.mjs` writes the standard headers from the body of each request.
function stdioBridge(t, url, token = 'loop_stdio_test_key') {
  const child = spawn(process.execPath, [path.join(ROOT, 'stdio.mjs'), `--url=${url}`], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, LOOP_HUB_TOKEN: token, LOOP_HUB_URL: '', LOOP_HUB_PROFILE: '' },
  });
  const lines = [];
  let wake = () => {};
  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    if (!line.trim()) return;
    lines.push(JSON.parse(line));
    wake();
  });
  const exited = new Promise((resolve) => child.on('exit', resolve));
  t.after(() => { child.kill(); });
  let taken = 0;
  return {
    send: (msg) => child.stdin.write(`${JSON.stringify(msg)}\n`),
    async next(ms = 10_000) {
      const until = Date.now() + ms;
      while (lines.length <= taken) {
        if (Date.now() >= until) return null;
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 50);
          wake = () => { clearTimeout(timer); resolve(); };
        });
      }
      taken += 1;
      return lines[taken - 1];
    },
    end: () => child.stdin.end(),
    exited,
  };
}

test('stdio bridge: it writes Mcp-Method, Mcp-Name, MCP-Protocol-Version and traceparent from the request body', async (t) => {
  const seen = [];
  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || 'null');
      seen.push({ headers: req.headers, body });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(Array.isArray(body) ? body.map((m) => ({ jsonrpc: '2.0', id: m.id, result: {} })) : { jsonrpc: '2.0', id: body.id, result: {} }));
    });
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { upstream.closeAllConnections?.(); upstream.close(resolve); }));
  const bridge = stdioBridge(t, `http://127.0.0.1:${upstream.address().port}/mcp`);

  bridge.send({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__search', arguments: { query: 'x' }, _meta: { ...meta2026(), traceparent: TRACEPARENT } } });
  assert.equal((await bridge.next()).id, 1);
  bridge.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'büro tool', arguments: {} } });
  assert.equal((await bridge.next()).id, 2);
  bridge.send({ jsonrpc: '2.0', id: 3, method: 'resources/read', params: { uri: 'skill://deploy/SKILL.md', _meta: { traceparent: 'garbage' } } });
  assert.equal((await bridge.next()).id, 3);
  bridge.send([{ jsonrpc: '2.0', id: 4, method: 'ping' }]);
  assert.equal((await bridge.next())[0].id, 4);

  const [call, encoded, read, batch] = seen;
  assert.equal(call.headers['mcp-method'], 'tools/call');
  assert.equal(call.headers['mcp-name'], 'loop__search');
  assert.equal(call.headers['mcp-protocol-version'], '2026-07-28');
  assert.equal(call.headers.traceparent, TRACEPARENT);
  assert.equal(call.headers['x-loop-bridge'], 'stdio');
  assert.equal(validateMcpRequestHeaders(call.headers, call.body), null, 'Loop accepts what the bridge writes');

  assert.equal(encoded.headers['mcp-name'], `=?base64?${Buffer.from('büro tool', 'utf8').toString('base64')}?=`);
  assert.equal(encoded.headers['mcp-protocol-version'], undefined, 'no version in the body, no version header');
  assert.equal(encoded.headers.traceparent, undefined);
  assert.equal(validateMcpRequestHeaders(encoded.headers, encoded.body), null);

  assert.equal(read.headers['mcp-method'], 'resources/read');
  assert.equal(read.headers['mcp-name'], 'skill://deploy/SKILL.md');
  assert.equal(read.headers.traceparent, undefined, 'an invalid traceparent is not passed on as a header');
  assert.equal(batch.headers['mcp-method'], undefined, 'a batch has no single method');
});

test('stdio bridge: a subscriptions/listen stream and a -32022 answer reach the stdio client', async (t) => {
  const loop = await loopWith(t);
  const bridge = stdioBridge(t, `${loop.base}/mcp`, loop.token);

  bridge.send({ jsonrpc: '2.0', id: 'bad', method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } });
  const refused = await bridge.next();
  assert.equal(refused.id, 'bad');
  assert.equal(refused.error.code, -32022);
  assert.equal(refused.error.data.requested, '1900-01-01');

  bridge.send({ jsonrpc: '2.0', id: 'listen', method: 'subscriptions/listen', params: { _meta: meta2026(), notifications: { toolsListChanged: true } } });
  const ack = await bridge.next();
  assert.equal(ack.method, 'notifications/subscriptions/acknowledged');
  assert.equal(ack.params._meta[SUBSCRIPTION_ID], 'listen');
  // The stream is open, and the bridge still serves other requests.
  bridge.send({ jsonrpc: '2.0', id: 'ping', method: 'ping', params: { _meta: meta2026() } });
  assert.equal((await bridge.next()).id, 'ping');
  const toggled = await loop.owner(`/api/mcps/${loop.notesId}/tools/toggle`, { method: 'POST', body: { toolName: 'send_note', enabled: false } });
  assert.equal(toggled.status, 200);
  const changed = await bridge.next();
  assert.equal(changed.method, 'notifications/tools/list_changed');
  assert.equal(changed.params._meta[SUBSCRIPTION_ID], 'listen');

  // The client goes away: the bridge ends the stream and stops.
  bridge.end();
  let timer;
  const code = await Promise.race([bridge.exited, new Promise((resolve) => { timer = setTimeout(() => resolve('timeout'), 10_000); })]);
  clearTimeout(timer);
  assert.notEqual(code, 'timeout', 'the bridge does not hang on the open stream');
});
