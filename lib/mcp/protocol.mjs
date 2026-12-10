// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// MCP protocol rules that Loop must obey for the versions it advertises (docs/mcp-protocol.md).
// Source: modelcontextprotocol/modelcontextprotocol, schema/2026-07-28/schema.ts and
// docs/specification/2026-07-28 (changelog, basic/versioning, basic/transports/streamable-http).
// No state and no dependency: the dispatcher, the HTTP transport and the tests all read from here.

export const LATEST_PROTOCOL_VERSION = '2026-07-28';
// The version Loop gives to an `initialize` that names no usable version (see negotiateProtocolVersion).
export const FALLBACK_PROTOCOL_VERSION = '2025-03-26';
// Newest first: UnsupportedProtocolVersionError.data.supported gives this list.
export const SUPPORTED_PROTOCOL_VERSION_LIST = Object.freeze([
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);
export const SUPPORTED_PROTOCOL_VERSIONS = new Set(SUPPORTED_PROTOCOL_VERSION_LIST);
const PROTOCOL_VERSION_SHAPE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * The version that Loop answers to an `initialize` that asks for `requested`.
 * - A version Loop supports: that version.
 * - A newer version that Loop does not know yet (a well-formed date after the newest Loop supports): the newest
 *   version Loop supports, as the specification says a server SHOULD (basic/lifecycle, version negotiation).
 *   The client then disconnects if it cannot speak it.
 * - Anything else (no version, not a string, not a date, or an older unknown date): FALLBACK_PROTOCOL_VERSION.
 */
export function negotiateProtocolVersion(requested) {
  const version = typeof requested === 'string' ? requested.trim() : '';
  if (SUPPORTED_PROTOCOL_VERSIONS.has(version)) return version;
  if (PROTOCOL_VERSION_SHAPE.test(version) && version > SUPPORTED_PROTOCOL_VERSION_LIST[0]) return SUPPORTED_PROTOCOL_VERSION_LIST[0];
  return FALLBACK_PROTOCOL_VERSION;
}

// The error codes that the specification itself allocates (-32020 to -32099).
export const HEADER_MISMATCH = -32020;
export const MISSING_REQUIRED_CLIENT_CAPABILITY = -32021;
export const UNSUPPORTED_PROTOCOL_VERSION = -32022;
export const NOT_FOUND = -32023;
export const UNSUPPORTED = -32026;

// CacheableResult.cacheScope allows only "public" | "private". Every Loop result depends on the caller, so "private".
export const CACHE_SCOPE_PRIVATE = 'private';

export const META_PROTOCOL_VERSION = 'io.modelcontextprotocol/protocolVersion';
export const META_CLIENT_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';
export const META_CLIENT_INFO = 'io.modelcontextprotocol/clientInfo';
export const META_SUBSCRIPTION_ID = 'io.modelcontextprotocol/subscriptionId';
export const META_RELATED_TASK = 'io.modelcontextprotocol/related-task';
export const TASKS_EXTENSION = 'io.modelcontextprotocol/tasks';
export const EVENTS_EXTENSION = 'io.modelcontextprotocol/events';

// The results that 2026-07-28 makes cacheable (CacheableResult). Loop gives no freshness promise: ttlMs 0.
const CACHEABLE_METHODS = new Set([
  'server/discover',
  'tools/list',
  'prompts/list',
  'resources/list',
  'resources/read',
  'resources/templates/list',
]);

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function isModernProtocol(version) {
  return typeof version === 'string' && version >= LATEST_PROTOCOL_VERSION && SUPPORTED_PROTOCOL_VERSIONS.has(version);
}

/** The protocol version that the body of a request declares in `_meta`, or ''. */
export function metaProtocolVersionOf(msg) {
  const meta = isPlainObject(msg?.params?._meta) ? msg.params._meta : null;
  const value = meta?.[META_PROTOCOL_VERSION];
  return typeof value === 'string' ? value.trim() : '';
}

/**
 * The protocol version of one request: what its body declares in `_meta`, else what its transport declared for it
 * (the `MCP-Protocol-Version` header, in `requestContext` from `readMcpRequestContext`), else ''.
 * Each rule that depends on the version of a request uses this one answer.
 */
export function requestProtocolVersion(msg, requestContext = null) {
  const fromBody = metaProtocolVersionOf(msg);
  if (fromBody) return fromBody;
  return typeof requestContext?.protocolVersion === 'string' ? requestContext.protocolVersion.trim() : '';
}

// The values of `resultType` that the specification and its Tasks extension define. A result can come from an
// upstream server as it is, so any other value is text of that server, not a result type.
export const RESULT_TYPES = new Set(['complete', 'input_required', 'task']);

/** UnsupportedProtocolVersionError (-32022) with the versions that Loop supports. */
export function unsupportedProtocolVersionError(id, requested) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: UNSUPPORTED_PROTOCOL_VERSION,
      message: 'Unsupported protocol version',
      data: {
        supported: [...SUPPORTED_PROTOCOL_VERSION_LIST],
        requested: String(requested ?? '').slice(0, 64),
      },
    },
  };
}

/** MissingRequiredClientCapability (-32021) for an extension that the request did not declare. */
export function missingClientCapabilityError(id, extension) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: MISSING_REQUIRED_CLIENT_CAPABILITY,
      message: 'Missing required client capability',
      data: { requiredCapabilities: { extensions: { [extension]: {} } } },
    },
  };
}

export function headerMismatchError(id, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code: HEADER_MISMATCH, message: `Header mismatch: ${message}` } };
}

/**
 * The version check of one request.
 * - `server/discover` and each request with a version in `_meta` (the stateless form): an unknown version is -32022.
 * - `initialize`: the handshake of the older versions negotiates, so an unknown version is not an error there.
 * Returns the error response, or null.
 */
export function protocolVersionMismatch(msg) {
  if (!isPlainObject(msg) || typeof msg.method !== 'string') return null;
  const fromMeta = metaProtocolVersionOf(msg);
  if (msg.method === 'initialize' && !fromMeta) return null;
  const fromParams = msg.method === 'server/discover' && typeof msg.params?.protocolVersion === 'string'
    ? msg.params.protocolVersion.trim()
    : '';
  for (const requested of [fromMeta, fromParams]) {
    if (requested && !SUPPORTED_PROTOCOL_VERSIONS.has(requested)) {
      return unsupportedProtocolVersionError(msg.id, requested);
    }
  }
  return null;
}

/* ---------------- Standard request headers (SEP-2243) ---------------- */

const BASE64_SENTINEL = /^=\?base64\?([A-Za-z0-9+/_-]*={0,2})\?=$/;

/** The value of an `Mcp-Name` / `Mcp-Param-*` header: plain ASCII, or the Base64 sentinel form. Null when malformed. */
export function decodeMcpHeaderValue(raw) {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  const m = BASE64_SENTINEL.exec(value);
  if (!m) return value.startsWith('=?base64?') ? null : value;
  try {
    return Buffer.from(m[1], 'base64').toString('utf8');
  } catch {
    return null;
  }
}

/** The header form of a value: plain when it is safe ASCII, else the Base64 sentinel form. */
export function encodeMcpHeaderValue(value) {
  const text = String(value ?? '');
  // Printable ASCII with no space at either end; a plain value must not look like the sentinel.
  if (/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(text) && !text.startsWith('=?base64?')) return text;
  return `=?base64?${Buffer.from(text, 'utf8').toString('base64')}?=`;
}

// The field of the body that `Mcp-Name` mirrors, by method.
const NAME_SOURCE = new Map([
  ['tools/call', 'name'],
  ['prompts/get', 'name'],
  ['resources/read', 'uri'],
  ['tasks/get', 'taskId'],
  ['tasks/update', 'taskId'],
  ['tasks/cancel', 'taskId'],
  ['tasks/result', 'taskId'],
  ['events/poll', 'name'],
  ['events/stream', 'name'],
]);

/** What `Mcp-Name` must carry for this request, or null when the method has no name. */
export function mcpNameOf(msg) {
  const field = NAME_SOURCE.get(msg?.method);
  const value = field ? msg?.params?.[field] : null;
  return typeof value === 'string' && value ? value : null;
}

function headerText(headers, name) {
  const raw = headers?.[name];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return typeof value === 'string' ? value.trim() : '';
}

const TRACEPARENT = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

/** W3C Trace Context `traceparent`, or null when absent or invalid (an invalid one is ignored, as the W3C rule says). */
export function parseTraceparent(raw) {
  if (typeof raw !== 'string') return null;
  const m = TRACEPARENT.exec(raw.trim().toLowerCase());
  if (!m || m[1] === 'ff' || /^0+$/.test(m[2]) || /^0+$/.test(m[3])) return null;
  return { version: m[1], traceId: m[2], parentSpanId: m[3], flags: m[4], sampled: (parseInt(m[4], 16) & 1) === 1 };
}

export function formatTraceparent({ traceId, spanId, flags = '01' }) {
  return `00-${traceId}-${spanId}-${flags}`;
}

/**
 * The MCP headers of an HTTP request and the trace context of its body, as one record that Loop passes on
 * (dispatcher options, spans, logs). `_meta.traceparent` of the body comes before the HTTP header: the body is what
 * the MCP client itself wrote; a proxy can have set the header.
 */
export function readMcpRequestContext(headers, msg) {
  const meta = isPlainObject(msg?.params?._meta) ? msg.params._meta : null;
  const metaTraceparent = typeof meta?.traceparent === 'string' ? meta.traceparent : '';
  const headerTraceparent = headerText(headers, 'traceparent');
  const trace = parseTraceparent(metaTraceparent) || parseTraceparent(headerTraceparent);
  const tracestate = (parseTraceparent(metaTraceparent) && typeof meta?.tracestate === 'string' ? meta.tracestate : '')
    || headerText(headers, 'tracestate');
  const rawName = headerText(headers, 'mcp-name');
  return {
    method: headerText(headers, 'mcp-method') || (typeof msg?.method === 'string' ? msg.method : ''),
    name: (rawName ? decodeMcpHeaderValue(rawName) : null) ?? mcpNameOf(msg),
    protocolVersion: headerText(headers, 'mcp-protocol-version') || metaProtocolVersionOf(msg),
    traceparent: trace ? formatTraceparent({ traceId: trace.traceId, spanId: trace.parentSpanId, flags: trace.flags }) : '',
    tracestate: trace ? tracestate.slice(0, 512) : '',
  };
}

/**
 * Server validation of the standard headers against the body of one request.
 * Loop accepts a request without `Mcp-Method` / `Mcp-Name` (clients before 2026-07-28 do not send them, nor does a
 * bridge in front of them). A header that IS there must agree with the body: else 400 and HeaderMismatch (-32020).
 * An `MCP-Protocol-Version` that Loop does not support is 400 and UnsupportedProtocolVersionError (-32022);
 * `initialize` is exempt, because its body negotiates the version.
 * Returns { status, body } to send, or null.
 */
export function validateMcpRequestHeaders(headers, msg) {
  if (!isPlainObject(msg) || typeof msg.method !== 'string') return null;
  const id = Object.hasOwn(msg, 'id') ? msg.id : null;
  const method = headerText(headers, 'mcp-method');
  if (method && method !== msg.method) {
    return { status: 400, body: headerMismatchError(id, `Mcp-Method header value '${method.slice(0, 80)}' does not match body value '${msg.method.slice(0, 80)}'`) };
  }
  const rawName = headerText(headers, 'mcp-name');
  if (rawName) {
    const name = decodeMcpHeaderValue(rawName);
    const expected = mcpNameOf(msg);
    if (name === null) return { status: 400, body: headerMismatchError(id, 'Mcp-Name header value is malformed') };
    if (expected !== null && name !== expected) {
      return { status: 400, body: headerMismatchError(id, `Mcp-Name header value '${name.slice(0, 80)}' does not match body value '${expected.slice(0, 80)}'`) };
    }
  }
  const headerVersion = headerText(headers, 'mcp-protocol-version');
  const metaVersion = metaProtocolVersionOf(msg);
  if (headerVersion && metaVersion && headerVersion !== metaVersion) {
    return { status: 400, body: headerMismatchError(id, `MCP-Protocol-Version header value '${headerVersion.slice(0, 40)}' does not match body value '${metaVersion.slice(0, 40)}'`) };
  }
  if (headerVersion && msg.method !== 'initialize' && !SUPPORTED_PROTOCOL_VERSIONS.has(headerVersion)) {
    return { status: 400, body: unsupportedProtocolVersionError(id, headerVersion) };
  }
  return null;
}

/* ---------------- Results ---------------- */

/**
 * tools/list order: the first `fixedCount` tools (Loop's own, whose order is already fixed and has a meaning for the
 * model) stay in place; the others are in the order of their names by code unit. The same set of tools gives the same
 * list on every server and in every process, so a client cache and a prompt cache stay valid.
 */
export function sortToolsDeterministic(tools, fixedCount = 0) {
  const list = Array.isArray(tools) ? tools : [];
  const head = list.slice(0, Math.max(0, fixedCount));
  const tail = list.slice(Math.max(0, fixedCount)).map((tool, index) => ({ tool, index }));
  tail.sort((a, b) => {
    const x = String(a.tool?.name ?? '');
    const y = String(b.tool?.name ?? '');
    if (x < y) return -1;
    if (x > y) return 1;
    return a.index - b.index;
  });
  return [...head, ...tail.map((entry) => entry.tool)];
}

/**
 * The fields that 2026-07-28 requires on a result: `resultType` on each one, `ttlMs` and `cacheScope` on the
 * cacheable ones. Only for a request of that version: an older client gets what it got before.
 */
export function withModernResultFields(method, reply, version) {
  if (!isModernProtocol(version) || !isPlainObject(reply) || !isPlainObject(reply.result)) return reply;
  const result = reply.result;
  const cacheable = CACHEABLE_METHODS.has(method) && result.resultType !== 'input_required' && result.resultType !== 'task';
  // Also a `resultType` that is not one of the specification: an upstream server wrote it.
  const needsType = !RESULT_TYPES.has(result.resultType);
  const needsCache = cacheable && (typeof result.ttlMs !== 'number' || (result.cacheScope !== 'public' && result.cacheScope !== 'private'));
  if (!needsType && !needsCache) return reply;
  const next = {
    ...(needsType ? { resultType: 'complete' } : {}),
    ...(cacheable ? {
      ttlMs: typeof result.ttlMs === 'number' && result.ttlMs >= 0 ? result.ttlMs : 0,
      cacheScope: result.cacheScope === 'public' ? 'public' : CACHE_SCOPE_PRIVATE,
    } : {}),
  };
  if (!Object.isExtensible(result)) return { ...reply, result: { ...result, ...next } };
  // Keep the object itself: Loop marks its own approval and sign-in answers with symbols on it.
  Object.assign(result, next);
  return reply;
}

/** The extensions that the client declared for THIS request (`_meta`), then those of its `initialize`. */
export function clientDeclaresExtension(msg, extension, sessionCapabilities = null) {
  const meta = isPlainObject(msg?.params?._meta) ? msg.params._meta : null;
  const perRequest = isPlainObject(meta?.[META_CLIENT_CAPABILITIES]) ? meta[META_CLIENT_CAPABILITIES] : null;
  if (isPlainObject(perRequest?.extensions?.[extension])) return true;
  // A request of the stateless form names its capabilities itself: Loop must not infer them from an earlier request.
  if (perRequest || metaProtocolVersionOf(msg)) return false;
  return isPlainObject(sessionCapabilities?.extensions?.[extension]);
}
