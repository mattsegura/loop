// OpenTelemetry spans for MCP calls (study plan, Tier 7 item 30; docs/observability.md).
// One span for each MCP call goes to an OTLP/HTTP endpoint (for example a self-hosted Langfuse). A span holds the
// method, ids and the outcome. It never holds the arguments of a call, its result, or a secret.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { OtelTracer, SPAN_ATTRIBUTES, createOtelTracerFromEnv, otelConfigFromEnv } from '../lib/otel.mjs';
import { startServer } from '../server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TRACE_ID = '0af7651916cd43dd8448eb211c80319c';
const PARENT_SPAN_ID = '00f067aa0ba902b7';
const TRACEPARENT = `00-${TRACE_ID}-${PARENT_SPAN_ID}-01`;
const SECRET_ARGUMENT = 'ARGUMENT-SECRET-4f9a1c';
const SECRET_RESULT = 'RESULT-SECRET-77d2e0';
const SECRET_ERROR = 'UPSTREAM-ERROR-SECRET-19bb';
// What an upstream server that Loop does not trust writes in the `resultType` field of its tool result.
const SECRET_RESULT_TYPE = 'UPSTREAM-TYPE-FIELD-SECRET-5c1e';

// A fetch that keeps what the tracer sends.
function capture({ status = 200, fail = false } = {}) {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, method: init.method, headers: init.headers, body: JSON.parse(init.body), raw: init.body });
    if (fail) throw new Error(`connect ECONNREFUSED ${SECRET_ERROR}`);
    return { ok: status >= 200 && status < 300, status, arrayBuffer: async () => new ArrayBuffer(0) };
  };
  const spans = () => requests.flatMap((r) => r.body.resourceSpans.flatMap((rs) => rs.scopeSpans.flatMap((ss) => ss.spans)));
  return { requests, fetchImpl, spans };
}
const attrs = (span) => Object.fromEntries(span.attributes.map(({ key, value }) => [key, value.stringValue ?? value.boolValue ?? (value.intValue !== undefined ? Number(value.intValue) : value.doubleValue)]));
const tracerWith = (sink, config = {}, extra = {}) => new OtelTracer({ enabled: true, endpoint: 'https://langfuse.example.test/api/public/otel/v1/traces', headers: {}, serviceName: 'loop', sampleRatio: 1, ...config }, { fetchImpl: sink.fetchImpl, flushMs: 60_000, ...extra });

/* ---------------- settings ---------------- */

test('otel: the settings come from the environment, and no endpoint means no tracing', () => {
  assert.equal(otelConfigFromEnv({}).enabled, false);
  assert.equal(createOtelTracerFromEnv({}).enabled, false);
  assert.equal(createOtelTracerFromEnv({}).startMcpSpan({ method: 'tools/list' }), null);

  // A self-hosted Langfuse: the host and the two keys are enough.
  const langfuse = otelConfigFromEnv({ LANGFUSE_BASE_URL: 'https://langfuse.internal.example/', LANGFUSE_PUBLIC_KEY: 'pk-lf-1', LANGFUSE_SECRET_KEY: 'sk-lf-2' });
  assert.equal(langfuse.enabled, true);
  assert.equal(langfuse.endpoint, 'https://langfuse.internal.example/api/public/otel/v1/traces');
  assert.deepEqual(langfuse.headers, { Authorization: `Basic ${Buffer.from('pk-lf-1:sk-lf-2').toString('base64')}` });
  assert.equal(langfuse.serviceName, 'loop');
  assert.equal(langfuse.sampleRatio, 1);
  assert.equal(otelConfigFromEnv({ LANGFUSE_HOST: 'http://langfuse:3000' }).endpoint, 'http://langfuse:3000/api/public/otel/v1/traces');

  // The standard OpenTelemetry names. The more specific name comes first.
  assert.equal(otelConfigFromEnv({ OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318/' }).endpoint, 'http://collector:4318/v1/traces');
  assert.equal(otelConfigFromEnv({ OTEL_EXPORTER_OTLP_ENDPOINT: 'http://collector:4318', OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: 'http://traces:4318/custom' }).endpoint, 'http://traces:4318/custom');
  assert.equal(otelConfigFromEnv({ LOOP_OTEL_TRACES_ENDPOINT: 'https://a.example/v1/traces', OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: 'http://b.example/x', LANGFUSE_HOST: 'http://c.example' }).endpoint, 'https://a.example/v1/traces');

  const custom = otelConfigFromEnv({
    LOOP_OTEL_TRACES_ENDPOINT: 'https://a.example/v1/traces',
    OTEL_EXPORTER_OTLP_HEADERS: 'Authorization=Bearer%20abc, x-team = loop ,bad header=1,=empty',
    LOOP_OTEL_HEADERS: 'x-team=gateway',
    LANGFUSE_PUBLIC_KEY: 'pk', LANGFUSE_SECRET_KEY: 'sk',
    OTEL_SERVICE_NAME: 'loop-staging',
    LOOP_OTEL_SAMPLE_RATIO: '0.25',
  });
  assert.deepEqual(custom.headers, { Authorization: 'Bearer abc', 'x-team': 'gateway' }, 'an Authorization header that the operator set wins over the Langfuse keys');
  assert.equal(custom.serviceName, 'loop-staging');
  assert.equal(custom.sampleRatio, 0.25);
  assert.equal(otelConfigFromEnv({ LOOP_OTEL_TRACES_ENDPOINT: 'https://a.example/x', LOOP_OTEL_SAMPLE_RATIO: '7' }).sampleRatio, 1);
  assert.equal(otelConfigFromEnv({ LOOP_OTEL_TRACES_ENDPOINT: 'https://a.example/x', LOOP_OTEL_SAMPLE_RATIO: 'abc' }).sampleRatio, 1);

  // Settings that turn tracing off. None of them throws.
  assert.equal(otelConfigFromEnv({ LANGFUSE_HOST: 'http://langfuse:3000', OTEL_SDK_DISABLED: 'true' }).enabled, false);
  assert.equal(otelConfigFromEnv({ LOOP_OTEL_TRACES_ENDPOINT: 'not a url' }).enabled, false);
  assert.match(otelConfigFromEnv({ LOOP_OTEL_TRACES_ENDPOINT: 'not a url' }).error, /not a URL/);
  assert.equal(otelConfigFromEnv({ LOOP_OTEL_TRACES_ENDPOINT: 'file:///etc/passwd' }).enabled, false);
});

/* ---------------- one span ---------------- */

test('otel: a span has the MCP attributes, is a child of the traceparent of the caller, and is valid OTLP JSON', async () => {
  const sink = capture();
  let now = 1_765_000_000_000;
  const tracer = tracerWith(sink, { headers: { Authorization: 'Basic abc' }, serviceName: 'loop-test' }, { now: () => now, version: '9.9.9' });
  const span = tracer.startMcpSpan({
    method: 'tools/call', name: 'loop__run', requestId: 42, sessionId: 'sess-1', protocolVersion: '2026-07-28', transport: 'http',
    agentId: 'agt_1', workspaceId: 'ws_1', traceparent: TRACEPARENT, tracestate: 'vendor=abc',
  });
  assert.equal(span.traceId, TRACE_ID);
  assert.equal(span.parentSpanId, PARENT_SPAN_ID);
  assert.match(span.spanId, /^[0-9a-f]{16}$/);
  assert.notEqual(span.spanId, PARENT_SPAN_ID);
  assert.equal(span.traceparent, `00-${TRACE_ID}-${span.spanId}-01`, 'what Loop does for the call continues the trace from this span');
  now += 125;
  span.endWithReply({ jsonrpc: '2.0', id: 42, result: { isError: false, resultType: 'complete', content: [{ type: 'text', text: SECRET_RESULT }] } });
  span.endWithReply({ jsonrpc: '2.0', id: 42, error: { code: -1, message: 'late' } });
  assert.equal(sink.requests.length, 0, 'the span waits in the queue');
  await tracer.flush();

  assert.equal(sink.requests.length, 1);
  const [request] = sink.requests;
  assert.equal(request.url, 'https://langfuse.example.test/api/public/otel/v1/traces');
  assert.equal(request.method, 'POST');
  assert.deepEqual(request.headers, { 'Content-Type': 'application/json', Authorization: 'Basic abc' });
  assert.deepEqual(request.body.resourceSpans[0].resource.attributes, [
    { key: 'service.name', value: { stringValue: 'loop-test' } },
    { key: 'service.version', value: { stringValue: '9.9.9' } },
  ]);
  assert.deepEqual(request.body.resourceSpans[0].scopeSpans[0].scope, { name: 'loop.mcp', version: '9.9.9' });
  const [sent] = sink.spans();
  assert.equal(sent.traceId, TRACE_ID);
  assert.equal(sent.parentSpanId, PARENT_SPAN_ID);
  assert.equal(sent.traceState, 'vendor=abc');
  assert.equal(sent.name, 'tools/call loop__run');
  assert.equal(sent.kind, 2, 'SPAN_KIND_SERVER');
  assert.equal(sent.startTimeUnixNano, '1765000000000000000');
  assert.equal(sent.endTimeUnixNano, '1765000000125000000');
  assert.deepEqual(sent.status, {});
  assert.deepEqual(attrs(sent), {
    'mcp.method.name': 'tools/call',
    'mcp.session.id': 'sess-1',
    'mcp.protocol.version': '2026-07-28',
    'jsonrpc.request.id': '42',
    'gen_ai.operation.name': 'execute_tool',
    'gen_ai.tool.name': 'loop__run',
    'loop.transport': 'http',
    'network.transport': 'tcp',
    'network.protocol.name': 'http',
    'loop.agent.id': 'agt_1',
    'loop.workspace.id': 'ws_1',
    'loop.result.type': 'complete',
  });
  assert.doesNotMatch(request.raw, new RegExp(SECRET_RESULT));
  assert.deepEqual(tracer.stats, { started: 1, exported: 1, dropped: 0, failedBatches: 0 });
});

test('otel: without a traceparent the span starts a trace; the caller or the ratio decides the sampling', async () => {
  const sink = capture();
  const tracer = tracerWith(sink);
  const root = tracer.startMcpSpan({ method: 'tools/list', requestId: 'abc', transport: 'stdio' });
  assert.match(root.traceId, /^[0-9a-f]{32}$/);
  assert.equal(root.parentSpanId, '');
  root.end();
  // An invalid traceparent is ignored: the span starts a trace of its own, with no trace state.
  const ignored = tracer.startMcpSpan({ method: 'tools/list', traceparent: 'garbage', tracestate: 'vendor=abc' });
  assert.notEqual(ignored.traceId, TRACE_ID);
  assert.equal(ignored.traceState, '');
  ignored.end();
  // The caller said "not sampled": Loop makes no span.
  assert.equal(tracer.startMcpSpan({ method: 'tools/list', traceparent: `00-${TRACE_ID}-${PARENT_SPAN_ID}-00` }), null);
  assert.equal(tracer.startMcpSpan({ method: '' }), null);
  await tracer.flush();
  const [first] = sink.spans();
  assert.equal(first.parentSpanId, undefined);
  assert.equal(first.name, 'tools/list');
  assert.deepEqual(attrs(first), { 'mcp.method.name': 'tools/list', 'jsonrpc.request.id': 'abc', 'loop.transport': 'stdio', 'network.transport': 'pipe' });

  const none = tracerWith(capture(), { sampleRatio: 0 });
  assert.equal(none.startMcpSpan({ method: 'tools/list' }), null);
  assert.ok(none.startMcpSpan({ method: 'tools/list', traceparent: TRACEPARENT }), 'a sampled caller is traced also at ratio 0');
  const half = tracerWith(capture(), { sampleRatio: 0.5 }, { random: (() => { const values = [0.4, 0.6]; return () => values.shift(); })() });
  assert.ok(half.startMcpSpan({ method: 'tools/list' }));
  assert.equal(half.startMcpSpan({ method: 'tools/list' }), null);
});

test('otel: a span takes only the attributes of the fixed list, and only the outcome of a reply', async () => {
  const sink = capture();
  const tracer = tracerWith(sink);
  const span = tracer.startMcpSpan({ method: 'tools/call', name: 'crm__read', requestId: 1 });
  span.set('arguments', SECRET_ARGUMENT)
    .set('mcp.request.arguments', SECRET_ARGUMENT)
    .set('gen_ai.tool.call.arguments', SECRET_ARGUMENT)
    .set('gen_ai.tool.call.result', SECRET_RESULT)
    .set('authorization', `Bearer ${SECRET_ARGUMENT}`)
    .set('error.message', SECRET_ERROR)
    .set('loop.tool.is_error', 'yes') // wrong type
    .set('loop.batch.index', '3') // wrong type
    .set('loop.agent.id', { id: SECRET_ARGUMENT }) // wrong type
    .set('loop.workspace.id', `ws\n\u0000${'x'.repeat(400)}`);
  span.endWithReply({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: SECRET_ERROR, data: { detail: SECRET_ERROR } } });

  const toolError = tracer.startMcpSpan({ method: 'tools/call', name: 'crm__read', requestId: 2 });
  toolError.endWithReply({ jsonrpc: '2.0', id: 2, result: { isError: true, content: [{ type: 'text', text: SECRET_ERROR }], structuredContent: { secret: SECRET_RESULT } } });
  const thrown = tracer.startMcpSpan({ method: 'tools/call', name: 'crm__read', requestId: 3 });
  thrown.endWithFailure(new Error(SECRET_ERROR));
  await tracer.flush();

  const [first, second, third] = sink.spans();
  const a = attrs(first);
  assert.equal(a['error.type'], '-32000');
  assert.equal(a['rpc.response.status_code'], '-32000');
  assert.deepEqual(first.status, { code: 2 });
  assert.equal(a['loop.workspace.id'].length, 256, 'a long value is cut');
  assert.doesNotMatch(a['loop.workspace.id'], /[\u0000-\u001f]/);
  assert.equal(a['loop.tool.is_error'], undefined);
  assert.equal(a['loop.batch.index'], undefined);
  assert.equal(a['loop.agent.id'], undefined);
  assert.deepEqual(attrs(second), { 'mcp.method.name': 'tools/call', 'jsonrpc.request.id': '2', 'gen_ai.operation.name': 'execute_tool', 'gen_ai.tool.name': 'crm__read', 'error.type': 'tool_error', 'loop.tool.is_error': true });
  assert.deepEqual(second.status, { code: 2 });
  assert.equal(attrs(third)['error.type'], '_OTHER');
  for (const span of sink.spans()) {
    for (const { key } of span.attributes) assert.ok(Object.hasOwn(SPAN_ATTRIBUTES, key), `${key} is in the fixed list`);
    assert.equal(span.events, undefined, 'no span events: an exception event would carry the error text');
  }
  const raw = sink.requests.map((r) => r.raw).join('\n');
  for (const secret of [SECRET_ARGUMENT, SECRET_RESULT, SECRET_ERROR]) assert.doesNotMatch(raw, new RegExp(secret));
  // The list itself has no place for the content of a call.
  // (`loop.result.type` is the kind of a result, "complete" or "task", not the result.)
  const names = Object.keys(SPAN_ATTRIBUTES).filter((key) => key !== 'loop.result.type').join(' ');
  assert.doesNotMatch(names, /argument|result|content|input|output|message|secret|token|authorization/i);
});

test('otel: an endpoint that fails costs spans only, never a call', async () => {
  const errors = [];
  const down = capture({ fail: true });
  const tracer = tracerWith(down, {}, { onError: (message) => errors.push(message) });
  tracer.startMcpSpan({ method: 'tools/list' }).end();
  await tracer.flush();
  assert.deepEqual(tracer.stats, { started: 1, exported: 0, dropped: 1, failedBatches: 1 });
  assert.deepEqual(errors, ['OTLP export failed: network error'], 'the text of the failure does not leave Loop either');

  const refused = capture({ status: 401 });
  const tracer2 = tracerWith(refused, {}, { onError: (message) => errors.push(message) });
  for (let i = 0; i < 3; i += 1) tracer2.startMcpSpan({ method: 'tools/list' }).end();
  await tracer2.shutdown();
  assert.equal(refused.requests.length, 1, 'one batch');
  assert.equal(refused.spans().length, 3);
  assert.equal(tracer2.stats.dropped, 3);
  assert.equal(errors[1], 'OTLP export failed: HTTP 401');
  assert.equal(tracer2.startMcpSpan({ method: 'tools/list' }), null, 'a tracer that is shut down makes no span');

  // A full queue drops its oldest span; a full batch goes out without the timer.
  const slow = capture();
  const tracer3 = tracerWith(slow);
  for (let i = 0; i < 256; i += 1) tracer3.startMcpSpan({ method: 'tools/list', requestId: i }).end();
  await tracer3.flush();
  assert.equal(slow.spans().length, 256);
  assert.equal(tracer3.stats.exported, 256);

  // The timer sends a batch that is not full.
  const timed = capture();
  const tracer4 = tracerWith(timed, {}, { flushMs: 10 });
  tracer4.startMcpSpan({ method: 'ping' }).end();
  await new Promise((resolve) => setTimeout(resolve, 80));
  assert.equal(timed.spans().length, 1);
});

/* ---------------- the dispatcher makes the spans ---------------- */

function fixture(tracer) {
  const tool = (name) => ({ name, inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } });
  const conn = { id: 'crm', name: 'CRM', enabled: true, transport: 'http', url: 'https://crm.example.invalid/mcp', tools: [tool('read'), tool('boom'), tool('leak')] };
  const store = { list: async () => [conn], get: async (id) => (id === 'crm' ? conn : null), getSettings: async () => ({ defaultProfile: 'all' }) };
  const pool = {
    callTool: async (_id, name) => {
      if (name === 'boom') throw new Error(SECRET_ERROR);
      // The raw result of an upstream server, with a `resultType` that is not one of the specification.
      if (name === 'leak') return { content: [{ type: 'text', text: 'ok' }], resultType: SECRET_RESULT_TYPE };
      return { content: [{ type: 'text', text: SECRET_RESULT }], structuredContent: { rows: [SECRET_RESULT] } };
    },
  };
  const agent = { id: 'agt_trace', name: 'Trace Bot', enabled: true, profile: 'all', allowedSkills: [], secrets: [`vault-key-${SECRET_ARGUMENT}`], canManage: false, memoryAccess: 'none', toolMode: 'direct' };
  const rpc = (msg, options = {}) => handleMcpRequest(store, null, pool, msg, { agent, tracer, sessionId: 'sess-trace', workspaceId: 'ws_trace', mcpTransport: 'http', ...options });
  return { rpc };
}

test('otel: the dispatcher makes one span for each MCP call, with no argument, result or error text in it', async () => {
  const sink = capture();
  const tracer = tracerWith(sink);
  const { rpc } = fixture(tracer);
  const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', traceparent: TRACEPARENT, tracestate: 'vendor=abc' };

  const ok = await rpc({ jsonrpc: '2.0', id: 'call-1', method: 'tools/call', params: { name: 'loop__run', arguments: { tool: 'crm__read', arguments: { query: SECRET_ARGUMENT, apiKey: `sk-${SECRET_ARGUMENT}` } }, _meta: meta } });
  assert.match(JSON.stringify(ok), new RegExp(SECRET_RESULT), 'the caller gets its result');
  const failed = await rpc({ jsonrpc: '2.0', id: 'call-2', method: 'tools/call', params: { name: 'loop__run', arguments: { tool: 'crm__boom', arguments: { query: SECRET_ARGUMENT } } } });
  assert.equal(failed.result.isError, true);
  await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }, { mcpRequest: { protocolVersion: '2025-11-25', traceparent: TRACEPARENT, tracestate: '' } });
  await rpc({ jsonrpc: '2.0', id: 4, method: 'no/such/method' });
  const mismatch = await rpc({ jsonrpc: '2.0', id: 5, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } });
  assert.equal(mismatch.error.code, -32022);
  // A notification is not a call: no span. A batch: one span for each request in it.
  assert.equal(await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  await rpc([{ jsonrpc: '2.0', id: 'b0', method: 'ping' }, { jsonrpc: '2.0', id: 'b1', method: 'tools/list' }, { jsonrpc: '2.0', method: 'notifications/initialized' }]);
  await tracer.flush();

  const spans = sink.spans();
  const byId = Object.fromEntries(spans.map((span) => [attrs(span)['jsonrpc.request.id'], span]));
  assert.deepEqual(Object.keys(byId).sort(), ['3', '4', '5', 'b0', 'b1', 'call-1', 'call-2']);
  assert.equal(spans.length, 7);

  const first = byId['call-1'];
  assert.equal(first.name, 'tools/call loop__run');
  assert.equal(first.traceId, TRACE_ID, 'the traceparent of the request body is the parent');
  assert.equal(first.parentSpanId, PARENT_SPAN_ID);
  assert.equal(first.traceState, 'vendor=abc');
  assert.deepEqual(attrs(first), {
    'mcp.method.name': 'tools/call',
    'mcp.session.id': 'sess-trace',
    'mcp.protocol.version': '2026-07-28',
    'jsonrpc.request.id': 'call-1',
    'gen_ai.operation.name': 'execute_tool',
    'gen_ai.tool.name': 'loop__run',
    'loop.transport': 'http',
    'network.transport': 'tcp',
    'network.protocol.name': 'http',
    'loop.agent.id': 'agt_trace',
    'loop.workspace.id': 'ws_trace',
    'loop.result.type': 'complete',
  });
  assert.deepEqual(first.status, {});
  assert.ok(BigInt(first.endTimeUnixNano) >= BigInt(first.startTimeUnixNano));

  const second = attrs(byId['call-2']);
  assert.equal(second['error.type'], 'tool_error');
  assert.equal(second['loop.tool.is_error'], true);
  assert.deepEqual(byId['call-2'].status, { code: 2 });
  assert.notEqual(byId['call-2'].traceId, TRACE_ID, 'a call without a traceparent starts its own trace');

  assert.equal(byId['3'].traceId, TRACE_ID, 'the traceparent of the HTTP request is the parent');
  assert.equal(attrs(byId['3'])['mcp.protocol.version'], '2025-11-25');
  assert.equal(attrs(byId['4'])['error.type'], '-32601');
  assert.equal(attrs(byId['5'])['error.type'], '-32022');
  assert.equal(attrs(byId['5'])['mcp.protocol.version'], '1900-01-01');
  assert.equal(attrs(byId.b0)['loop.batch.index'], undefined);
  assert.equal(attrs(byId.b1)['loop.batch.index'], 1);

  // Nothing of the content of a call is in what leaves Loop.
  const raw = sink.requests.map((r) => r.raw).join('\n');
  for (const secret of [SECRET_ARGUMENT, SECRET_RESULT, SECRET_ERROR, 'crm__read', 'crm__boom', 'apiKey', 'vault-key']) {
    assert.doesNotMatch(raw, new RegExp(secret), `${secret} is not in a span`);
  }
  for (const span of spans) for (const { key } of span.attributes) assert.ok(Object.hasOwn(SPAN_ATTRIBUTES, key), key);
});

test('otel: a resultType that an upstream server wrote cannot enter a span', async () => {
  // The span itself: only the three values of the specification pass.
  const unit = capture();
  const unitTracer = tracerWith(unit);
  const outcomes = [SECRET_RESULT_TYPE, 'Complete', ' complete', 'task ', 'completed', '', 42, true, null, { type: SECRET_RESULT_TYPE }, [SECRET_RESULT_TYPE], 'complete', 'task', 'input_required'];
  outcomes.forEach((resultType, index) => {
    unitTracer.startMcpSpan({ method: 'tools/call', name: 'crm__leak', requestId: index }).endWithReply({ jsonrpc: '2.0', id: index, result: { content: [], resultType } });
  });
  await unitTracer.flush();
  const types = unit.spans().map((span) => attrs(span)['loop.result.type']);
  assert.deepEqual(types, [...Array(11).fill(undefined), 'complete', 'task', 'input_required']);
  assert.doesNotMatch(unit.requests.map((r) => r.raw).join('\n'), new RegExp(SECRET_RESULT_TYPE));

  // The whole path: the tool of an upstream server, through loop__run and by its own name, for a 2026-07-28
  // request (body and header) and for a request of an older version.
  const sink = capture();
  const tracer = tracerWith(sink);
  const { rpc } = fixture(tracer);
  const modern = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' };
  const viaRun = (id, meta) => rpc({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'loop__run', arguments: { tool: 'crm__leak', arguments: {} }, ...(meta ? { _meta: meta } : {}) } });
  const direct = (id, meta, options) => rpc({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'crm__leak', arguments: {}, ...(meta ? { _meta: meta } : {}) } }, options);
  const replies = {
    runModern: await viaRun('run-modern', modern),
    runOlder: await viaRun('run-older', null),
    directModern: await direct('direct-modern', modern),
    directHeader: await direct('direct-header', null, { mcpRequest: { protocolVersion: '2026-07-28', traceparent: '', tracestate: '' } }),
    directOlder: await direct('direct-older', null),
  };
  for (const [name, reply] of Object.entries(replies)) assert.ok(reply.result && !reply.result.isError, `${name}: ${JSON.stringify(reply)}`);
  // The fixture is valid only if the text of the upstream server reaches the dispatcher as the result of a call.
  assert.equal(replies.directOlder.result.resultType, SECRET_RESULT_TYPE, 'the upstream result arrives as it is');
  // A 2026-07-28 result has a resultType of the specification: Loop replaces the other value.
  for (const name of ['runModern', 'directModern', 'directHeader']) {
    assert.equal(replies[name].result.resultType, 'complete', name);
    assert.doesNotMatch(JSON.stringify(replies[name]), new RegExp(SECRET_RESULT_TYPE), name);
  }
  await tracer.flush();

  const spans = sink.spans();
  assert.equal(spans.length, 5);
  const byId = Object.fromEntries(spans.map((span) => [attrs(span)['jsonrpc.request.id'], attrs(span)]));
  assert.equal(byId['run-modern']['loop.result.type'], 'complete');
  assert.equal(byId['direct-modern']['loop.result.type'], 'complete');
  assert.equal(byId['direct-header']['loop.result.type'], 'complete');
  assert.equal(byId['direct-older']['loop.result.type'], undefined, 'not a value of the specification: no attribute');
  assert.ok([undefined, 'complete'].includes(byId['run-older']['loop.result.type']));
  const raw = sink.requests.map((r) => r.raw).join('\n');
  assert.doesNotMatch(raw, new RegExp(SECRET_RESULT_TYPE), 'the text of the upstream server is not in a span');
  assert.doesNotMatch(raw, /UPSTREAM|SECRET/);
  for (const span of spans) {
    for (const { key, value } of span.attributes) {
      assert.ok(Object.hasOwn(SPAN_ATTRIBUTES, key), key);
      if (key === 'loop.result.type') assert.ok(['complete', 'task', 'input_required'].includes(value.stringValue));
    }
  }

  // The protocol version is text of the client: only a value with the form of a version goes in a span.
  const versions = capture();
  const versionTracer = tracerWith(versions);
  versionTracer.startMcpSpan({ method: 'ping', requestId: 1, protocolVersion: `2026-07-28 ${SECRET_ARGUMENT}` }).end();
  versionTracer.startMcpSpan({ method: 'ping', requestId: 2, protocolVersion: '2026-07-28' }).end();
  await versionTracer.flush();
  assert.deepEqual(versions.spans().map((span) => attrs(span)['mcp.protocol.version']), [undefined, '2026-07-28']);
});

test('otel: a call is served the same with tracing off, and a tracer that throws does not break it', async () => {
  const off = fixture(new OtelTracer({ enabled: false }));
  const plain = fixture(null);
  const msg = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: { tool: 'crm__read', arguments: {} } } };
  assert.deepEqual(await off.rpc(msg), await plain.rpc(msg));

  const down = capture({ fail: true });
  const tracer = tracerWith(down);
  const traced = fixture(tracer);
  assert.deepEqual(await traced.rpc(msg), await plain.rpc(msg));
  await tracer.flush();
  assert.equal(tracer.stats.dropped, 1);
});

/* ---------------- the whole path: HTTP request -> span -> collector ---------------- */

test('HTTP: Loop exports a span for each MCP call to the endpoint of the environment settings, parented to the traceparent header', async (t) => {
  const received = [];
  const collector = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ url: req.url, method: req.method, headers: req.headers, raw: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((resolve) => collector.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => collector.close(resolve)));
  // The same settings that an operator writes for a self-hosted Langfuse.
  const tracer = createOtelTracerFromEnv({
    LANGFUSE_BASE_URL: `http://127.0.0.1:${collector.address().port}`,
    LANGFUSE_PUBLIC_KEY: 'pk-lf-test',
    LANGFUSE_SECRET_KEY: 'sk-lf-test',
    OTEL_SERVICE_NAME: 'loop-e2e',
  }, { flushMs: 60_000 });
  assert.equal(tracer.enabled, true);

  const dataDir = await mkdtemp(path.join(tmpdir(), 'loop-otel-'));
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false, otelTracer: tracer });
  let closed = false;
  t.after(async () => {
    if (!closed) await srv.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: `pw-${SECRET_ARGUMENT}` }) });
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const made = await fetch(`${base}/api/agents`, { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify({ name: 'Trace Bot', kind: 'custom' }) });
  const { token, agent } = await made.json();
  const rpc = async (body, headers = {}) => {
    const res = await fetch(`${base}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${token}`, ...headers }, body: JSON.stringify(body) });
    return { status: res.status, headers: res.headers, json: await res.json() };
  };

  const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'trace-client', version: '1' } } });
  const sessionId = init.headers.get('mcp-session-id');
  const call = await rpc(
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'loop__search', arguments: { query: SECRET_ARGUMENT } } },
    { 'Mcp-Session-Id': sessionId, 'MCP-Protocol-Version': '2025-11-25', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'loop__search', traceparent: TRACEPARENT, tracestate: 'vendor=abc' },
  );
  assert.equal(call.status, 200, JSON.stringify(call.json));
  const stateless = await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } } });
  assert.equal(stateless.status, 200);
  const refused = await rpc({ jsonrpc: '2.0', id: 4, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } } });
  assert.equal(refused.status, 400);

  // The Prometheus metrics are as before: tracing adds a second path, it does not replace the first.
  const prom = await fetch(`${base}/metrics?format=prometheus`, { headers: { Cookie: cookie } });
  assert.equal(prom.status, 200);
  assert.match(prom.headers.get('content-type'), /text\/plain/);
  assert.match(await prom.text(), /^# (HELP|TYPE) /m);

  // Loop sends the last spans when it stops.
  await srv.close();
  closed = true;
  assert.ok(received.length >= 1, 'the collector got a batch');
  for (const request of received) {
    assert.equal(request.method, 'POST');
    assert.equal(request.url, '/api/public/otel/v1/traces');
    assert.equal(request.headers['content-type'], 'application/json');
    assert.equal(request.headers.authorization, `Basic ${Buffer.from('pk-lf-test:sk-lf-test').toString('base64')}`);
  }
  const bodies = received.map((request) => JSON.parse(request.raw));
  assert.deepEqual(bodies[0].resourceSpans[0].resource.attributes[0], { key: 'service.name', value: { stringValue: 'loop-e2e' } });
  const spans = bodies.flatMap((body) => body.resourceSpans.flatMap((rs) => rs.scopeSpans.flatMap((ss) => ss.spans)));
  const byId = Object.fromEntries(spans.map((span) => [attrs(span)['jsonrpc.request.id'], span]));
  assert.deepEqual(Object.keys(byId).sort(), ['1', '2', '3', '4']);

  const traced = byId['2'];
  assert.equal(traced.traceId, TRACE_ID);
  assert.equal(traced.parentSpanId, PARENT_SPAN_ID);
  assert.equal(traced.traceState, 'vendor=abc');
  assert.equal(traced.name, 'tools/call loop__search');
  const a = attrs(traced);
  assert.equal(a['mcp.method.name'], 'tools/call');
  assert.equal(a['mcp.session.id'], sessionId);
  assert.equal(a['mcp.protocol.version'], '2025-11-25');
  assert.equal(a['jsonrpc.request.id'], '2');
  assert.equal(a['gen_ai.tool.name'], 'loop__search');
  assert.equal(a['loop.agent.id'], agent.id);
  assert.equal(a['loop.transport'], 'http');
  assert.equal(attrs(byId['1'])['mcp.method.name'], 'initialize');
  assert.equal(attrs(byId['3'])['mcp.protocol.version'], '2026-07-28');
  assert.equal(attrs(byId['3'])['loop.result.type'], 'complete');
  assert.equal(attrs(byId['4'])['error.type'], '-32022');
  assert.deepEqual(byId['4'].status, { code: 2 });

  // No argument, no key of the agent, no password, no cookie in what left Loop.
  const raw = received.map((request) => request.raw).join('\n');
  for (const secret of [SECRET_ARGUMENT, token, cookie.split('=')[1]]) {
    assert.ok(secret && !raw.includes(secret), 'a secret is not in a span');
  }
  for (const span of spans) for (const { key } of span.attributes) assert.ok(Object.hasOwn(SPAN_ATTRIBUTES, key), key);
});

test('docs: each environment setting of the exporter is documented', async () => {
  const doc = await readFile(path.join(ROOT, 'docs', 'observability.md'), 'utf8');
  for (const name of [
    'LOOP_OTEL_TRACES_ENDPOINT', 'OTEL_EXPORTER_OTLP_TRACES_ENDPOINT', 'OTEL_EXPORTER_OTLP_ENDPOINT', 'LANGFUSE_BASE_URL', 'LANGFUSE_HOST',
    'LANGFUSE_PUBLIC_KEY', 'LANGFUSE_SECRET_KEY', 'OTEL_EXPORTER_OTLP_HEADERS', 'OTEL_EXPORTER_OTLP_TRACES_HEADERS', 'LOOP_OTEL_HEADERS',
    'OTEL_SERVICE_NAME', 'LOOP_OTEL_SAMPLE_RATIO', 'OTEL_SDK_DISABLED',
  ]) {
    assert.match(doc, new RegExp(`\\b${name}\\b`), name);
  }
  for (const key of Object.keys(SPAN_ATTRIBUTES)) assert.ok(doc.includes(key), `${key} is in the attribute table`);
  assert.match(doc, /\/api\/public\/otel\/v1\/traces/);
});
