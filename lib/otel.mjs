// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One OpenTelemetry span for each MCP call, sent as OTLP/HTTP JSON to the endpoint that the operator sets
// (for example a self-hosted Langfuse: <host>/api/public/otel/v1/traces). docs/observability.md has the settings.
//
// This is a small exporter written by hand, with no OpenTelemetry package: Loop needs one span shape and one
// export path, and each dependency of a gateway is one more thing to audit.
//
// What a span may hold is a fixed list (SPAN_ATTRIBUTES): the method, the name of the tool, ids, the protocol
// version, the outcome and the time. A span NEVER holds the arguments of a call, its result, an error text of an
// upstream service, a key or a token. `McpSpan.set` drops each attribute that is not in the list, so new code
// cannot add one by accident.
//
// The names follow the OpenTelemetry semantic conventions for MCP (semantic-conventions, docs/gen-ai/mcp.md, still
// marked Development): mcp.method.name, mcp.session.id, mcp.protocol.version, jsonrpc.request.id, gen_ai.tool.name.

import { randomBytes } from 'node:crypto';
import { RESULT_TYPES, parseTraceparent } from './mcp/protocol.mjs';

const SPAN_KIND_SERVER = 2;
const STATUS_UNSET = 0;
const STATUS_ERROR = 2;
const MAX_QUEUE = 2_048;
const MAX_BATCH = 256;
const FLUSH_MS = 5_000;
const EXPORT_TIMEOUT_MS = 10_000;
const MAX_TEXT = 256;

// attribute -> the type it must have. Nothing else leaves Loop in a span.
export const SPAN_ATTRIBUTES = Object.freeze({
  'mcp.method.name': 'string',
  'mcp.session.id': 'string',
  'mcp.protocol.version': 'string',
  'jsonrpc.request.id': 'string',
  'gen_ai.operation.name': 'string',
  'gen_ai.tool.name': 'string',
  'gen_ai.prompt.name': 'string',
  'error.type': 'string',
  'rpc.response.status_code': 'string',
  'network.transport': 'string',
  'network.protocol.name': 'string',
  'loop.transport': 'string',
  'loop.agent.id': 'string',
  'loop.workspace.id': 'string',
  'loop.result.type': 'string',
  'loop.tool.is_error': 'boolean',
  'loop.batch.index': 'number',
});

function cleanText(value) {
  // Control characters out, then a hard cap: an id or a name is short, and nothing longer belongs in a span.
  return String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, MAX_TEXT);
}

function attributeValue(type, value) {
  if (type === 'string' && (typeof value === 'string' || typeof value === 'number')) {
    const text = cleanText(value);
    return text ? { stringValue: text } : null;
  }
  if (type === 'boolean' && typeof value === 'boolean') return { boolValue: value };
  if (type === 'number' && typeof value === 'number' && Number.isFinite(value)) {
    return Number.isInteger(value) ? { intValue: String(value) } : { doubleValue: value };
  }
  return null;
}

function nanos(ms) {
  // Milliseconds as a decimal string of nanoseconds (OTLP JSON wants a string: the number is too big for a double).
  return `${Math.max(0, Math.round(ms))}000000`;
}

function parseHeaderList(raw) {
  const out = {};
  for (const part of String(raw || '').split(',')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    let value = part.slice(eq + 1).trim();
    try { value = decodeURIComponent(value); } catch { /* keep the raw value */ }
    if (key && value && /^[\w!#$%&'*+.^`|~-]+$/.test(key)) out[key] = value;
  }
  return out;
}

function tracesEndpoint(env) {
  const direct = env.LOOP_OTEL_TRACES_ENDPOINT || env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT;
  if (direct) return direct.trim();
  if (env.OTEL_EXPORTER_OTLP_ENDPOINT) return `${env.OTEL_EXPORTER_OTLP_ENDPOINT.trim().replace(/\/+$/, '')}/v1/traces`;
  const langfuse = env.LANGFUSE_BASE_URL || env.LANGFUSE_HOST;
  if (langfuse) return `${langfuse.trim().replace(/\/+$/, '')}/api/public/otel/v1/traces`;
  return '';
}

/**
 * The export settings from the environment. `enabled` is false when no endpoint is set, when the endpoint is not
 * an http(s) URL, or when OTEL_SDK_DISABLED is true. Reading the settings never throws.
 */
export function otelConfigFromEnv(env = process.env) {
  const off = { enabled: false, endpoint: '', headers: {}, serviceName: 'loop', sampleRatio: 1 };
  if (String(env.OTEL_SDK_DISABLED || '').trim().toLowerCase() === 'true') return off;
  const endpoint = tracesEndpoint(env);
  if (!endpoint) return off;
  let url;
  try { url = new URL(endpoint); } catch { return { ...off, error: 'The OTLP traces endpoint is not a URL.' }; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { ...off, error: 'The OTLP traces endpoint must be http or https.' };
  const headers = {
    ...parseHeaderList(env.OTEL_EXPORTER_OTLP_HEADERS),
    ...parseHeaderList(env.OTEL_EXPORTER_OTLP_TRACES_HEADERS),
    ...parseHeaderList(env.LOOP_OTEL_HEADERS),
  };
  const hasAuth = Object.keys(headers).some((key) => key.toLowerCase() === 'authorization');
  if (!hasAuth && env.LANGFUSE_PUBLIC_KEY && env.LANGFUSE_SECRET_KEY) {
    headers.Authorization = `Basic ${Buffer.from(`${env.LANGFUSE_PUBLIC_KEY}:${env.LANGFUSE_SECRET_KEY}`, 'utf8').toString('base64')}`;
  }
  const ratio = Number(env.LOOP_OTEL_SAMPLE_RATIO);
  return {
    enabled: true,
    endpoint: url.toString(),
    headers,
    serviceName: cleanText(env.OTEL_SERVICE_NAME || 'loop') || 'loop',
    sampleRatio: env.LOOP_OTEL_SAMPLE_RATIO !== undefined && env.LOOP_OTEL_SAMPLE_RATIO !== '' && Number.isFinite(ratio)
      ? Math.min(1, Math.max(0, ratio))
      : 1,
  };
}

export class McpSpan {
  constructor(tracer, { name, traceId, spanId, parentSpanId, traceState, flags, sampled, startMs }) {
    this._tracer = tracer;
    this.name = cleanText(name) || 'mcp';
    this.traceId = traceId;
    this.spanId = spanId;
    this.parentSpanId = parentSpanId || '';
    this.traceState = traceState || '';
    this.flags = flags;
    this.sampled = sampled;
    this.startMs = startMs;
    this.attributes = new Map();
    this.ended = false;
    this.statusCode = STATUS_UNSET;
  }

  /** The W3C trace context of THIS span: what a call that Loop makes for it carries on. */
  get traceparent() {
    return `00-${this.traceId}-${this.spanId}-${this.flags}`;
  }

  /** Sets an attribute of the fixed list. Any other key, or a value of the wrong type, is dropped. */
  set(key, value) {
    const type = SPAN_ATTRIBUTES[key];
    if (!type || this.ended || value === undefined || value === null) return this;
    const wire = attributeValue(type, value);
    if (wire) this.attributes.set(key, wire);
    return this;
  }

  /**
   * Ends the span from the JSON-RPC response of the call. It reads the outcome only: the error CODE of a JSON-RPC
   * error, the `isError` flag, and the `resultType` of a result when it is one of the values of the specification.
   * It does not read a message, content or data.
   */
  endWithReply(reply) {
    const error = reply && typeof reply === 'object' ? reply.error : null;
    if (error && Number.isInteger(error.code)) {
      this.set('error.type', String(error.code));
      this.set('rpc.response.status_code', String(error.code));
      this.statusCode = STATUS_ERROR;
    } else if (reply && typeof reply === 'object' && reply.result && typeof reply.result === 'object') {
      if (reply.result.isError === true) {
        // A tool that failed: the call itself was served. The convention marks it as an error of the tool.
        this.set('error.type', 'tool_error');
        this.set('loop.tool.is_error', true);
        this.statusCode = STATUS_ERROR;
      }
      // Only the three values of the specification. The result of an upstream tool reaches this place as the
      // upstream server wrote it, so any other string in `resultType` is content of that server.
      if (RESULT_TYPES.has(reply.result.resultType)) this.set('loop.result.type', reply.result.resultType);
    }
    this.end();
  }

  /** Ends the span of a call that threw. Only the fact goes out, not the text of the error. */
  endWithFailure() {
    this.set('error.type', '_OTHER');
    this.statusCode = STATUS_ERROR;
    this.end();
  }

  end() {
    if (this.ended) return;
    this.ended = true;
    this.endMs = this._tracer._now();
    this._tracer._finish(this);
  }

  toOtlp() {
    return {
      traceId: this.traceId,
      spanId: this.spanId,
      ...(this.parentSpanId ? { parentSpanId: this.parentSpanId } : {}),
      ...(this.traceState ? { traceState: this.traceState } : {}),
      name: this.name,
      kind: SPAN_KIND_SERVER,
      startTimeUnixNano: nanos(this.startMs),
      endTimeUnixNano: nanos(Math.max(this.endMs ?? this.startMs, this.startMs)),
      attributes: [...this.attributes].map(([key, value]) => ({ key, value })),
      status: this.statusCode === STATUS_ERROR ? { code: STATUS_ERROR } : {},
    };
  }
}

export class OtelTracer {
  /**
   * `config` is what `otelConfigFromEnv` gives. `fetchImpl`, `now` and `random` are for tests.
   * A tracer that is not enabled makes no span and sends nothing.
   */
  constructor(config = {}, { fetchImpl = globalThis.fetch, now = () => Date.now(), random = Math.random, version = '', flushMs = FLUSH_MS, onError = null } = {}) {
    this.enabled = config.enabled === true && typeof config.endpoint === 'string' && Boolean(config.endpoint);
    this.endpoint = this.enabled ? config.endpoint : '';
    this.headers = { ...(config.headers || {}) };
    this.serviceName = config.serviceName || 'loop';
    this.sampleRatio = typeof config.sampleRatio === 'number' ? config.sampleRatio : 1;
    this.version = cleanText(version || '');
    this._fetch = fetchImpl;
    this._now = now;
    this._random = random;
    this._flushMs = flushMs;
    this._onError = onError;
    this._queue = [];
    this._timer = null;
    this._inFlight = new Set();
    this._closed = false;
    this.stats = { started: 0, exported: 0, dropped: 0, failedBatches: 0 };
  }

  /**
   * Starts the span of one MCP call, or returns null (tracing off, or the call is not sampled).
   * `traceparent`: the W3C trace context of the caller; the span is then a child in the trace of the caller and
   * takes its sampling decision. Without it, the span starts a trace and Loop samples by LOOP_OTEL_SAMPLE_RATIO.
   */
  startMcpSpan({ method, name = '', requestId = undefined, sessionId = '', protocolVersion = '', transport = '', agentId = '', workspaceId = '', traceparent = '', tracestate = '', batchIndex = null } = {}) {
    if (!this.enabled || this._closed || typeof method !== 'string' || !method) return null;
    const parent = parseTraceparent(traceparent);
    const sampled = parent ? parent.sampled : this._random() < this.sampleRatio;
    if (!sampled) return null;
    const target = typeof name === 'string' && name ? cleanText(name) : '';
    const span = new McpSpan(this, {
      name: target ? `${cleanText(method)} ${target}` : method,
      traceId: parent ? parent.traceId : randomBytes(16).toString('hex'),
      spanId: randomBytes(8).toString('hex'),
      parentSpanId: parent ? parent.parentSpanId : '',
      traceState: parent && typeof tracestate === 'string' ? tracestate.slice(0, 512) : '',
      flags: '01',
      sampled,
      startMs: this._now(),
    });
    this.stats.started += 1;
    span.set('mcp.method.name', method);
    if (sessionId) span.set('mcp.session.id', sessionId);
    // The client writes this value: only a text that has the form of a version goes in.
    if (typeof protocolVersion === 'string' && /^[\w.-]{1,32}$/.test(protocolVersion)) span.set('mcp.protocol.version', protocolVersion);
    if (requestId !== undefined && requestId !== null) span.set('jsonrpc.request.id', String(requestId));
    if (method === 'tools/call') {
      span.set('gen_ai.operation.name', 'execute_tool');
      if (target) span.set('gen_ai.tool.name', target);
    } else if (method === 'prompts/get' && target) {
      span.set('gen_ai.prompt.name', target);
    }
    if (transport) {
      span.set('loop.transport', transport);
      span.set('network.transport', transport === 'stdio' ? 'pipe' : 'tcp');
      if (transport !== 'stdio') span.set('network.protocol.name', 'http');
    }
    if (agentId) span.set('loop.agent.id', agentId);
    if (workspaceId) span.set('loop.workspace.id', workspaceId);
    if (Number.isInteger(batchIndex)) span.set('loop.batch.index', batchIndex);
    return span;
  }

  _finish(span) {
    if (this._closed) return;
    if (this._queue.length >= MAX_QUEUE) {
      // The endpoint is slow or down. Loop serves calls first: the oldest spans go.
      this._queue.shift();
      this.stats.dropped += 1;
    }
    this._queue.push(span.toOtlp());
    if (this._queue.length >= MAX_BATCH) {
      void this.flush();
    } else if (!this._timer) {
      this._timer = setTimeout(() => {
        this._timer = null;
        void this.flush();
      }, this._flushMs);
      this._timer.unref?.();
    }
  }

  _body(spans) {
    return {
      resourceSpans: [{
        resource: {
          attributes: [
            { key: 'service.name', value: { stringValue: this.serviceName } },
            ...(this.version ? [{ key: 'service.version', value: { stringValue: this.version } }] : []),
          ],
        },
        scopeSpans: [{ scope: { name: 'loop.mcp', ...(this.version ? { version: this.version } : {}) }, spans }],
      }],
    };
  }

  /** Sends what is in the queue. Never throws: a failed export drops its batch and counts it. */
  async flush({ maxWaitMs = EXPORT_TIMEOUT_MS } = {}) {
    clearTimeout(this._timer);
    this._timer = null;
    const deadline = Number.isFinite(Number(maxWaitMs)) && Number(maxWaitMs) > 0
      ? Date.now() + Number(maxWaitMs)
      : Infinity;
    while (this._queue.length > 0 && Date.now() < deadline) {
      const batch = this._queue.splice(0, MAX_BATCH);
      const send = this._send(batch, Math.max(250, Math.min(EXPORT_TIMEOUT_MS, deadline - Date.now())));
      this._inFlight.add(send);
      await send;
      this._inFlight.delete(send);
    }
    if (this._queue.length > 0 && Date.now() >= deadline) {
      this.stats.dropped += this._queue.length;
      this._queue.length = 0;
    }
    await Promise.all([...this._inFlight]);
  }

  async _send(batch, timeoutMs = EXPORT_TIMEOUT_MS) {
    try {
      const res = await this._fetch(this.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...this.headers },
        body: JSON.stringify(this._body(batch)),
        signal: AbortSignal.timeout(timeoutMs),
      });
      // Read the body so that the connection is free again; Loop has no use for it.
      await res.arrayBuffer?.().catch(() => {});
      if (res.ok) {
        this.stats.exported += batch.length;
      } else {
        this.stats.failedBatches += 1;
        this.stats.dropped += batch.length;
        this._onError?.(`OTLP export failed: HTTP ${res.status}`);
      }
    } catch (err) {
      this.stats.failedBatches += 1;
      this.stats.dropped += batch.length;
      this._onError?.(`OTLP export failed: ${err?.name === 'TimeoutError' ? 'timeout' : 'network error'}`);
    }
  }

  /** Sends the rest and stops. After this the tracer makes no span. */
  async shutdown({ maxWaitMs = 2_500 } = {}) {
    if (this._closed) return;
    this._closed = true;
    clearTimeout(this._timer);
    this._timer = null;
    await this.flush({ maxWaitMs });
  }
}

/** The tracer of this process from the environment. Not enabled when no endpoint is set. */
export function createOtelTracerFromEnv(env = process.env, extra = {}) {
  return new OtelTracer(otelConfigFromEnv(env), extra);
}
