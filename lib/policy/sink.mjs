// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Canonical immutable destination ("Sink") representation shared across Vault secret binding,
// OAuth origin binding, connection admission, and approval cards/fingerprints.

import { createHash } from 'node:crypto';
import { normalizeEncodedVaultRefs } from '../base/api-common.mjs';
import { API_TRANSPORTS as API_TRANSPORT_NAMES, TRANSPORT_ALIASES } from '../base/transports.mjs';

// The web API transports: their destination is the base address (origin, path and query), not the origin
// alone, because Loop locks every request of such a connection to that base path and query.
export const API_TRANSPORTS = new Set(API_TRANSPORT_NAMES);
const MAX_API_BASE_CHARS = 400;

export function resolveTransportLoose(obj) {
  const raw = String(obj?.transport ?? obj?.type ?? '').trim().toLowerCase();
  if (raw && TRANSPORT_ALIASES[raw]) return TRANSPORT_ALIASES[raw];
  return obj?.command && !obj?.url ? 'stdio' : 'http';
}

export function normalizedOriginOf(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin.toLowerCase();
  } catch {
    return null;
  }
}

function shortHash(text) {
  return createHash('sha256').update(String(text)).digest('hex').slice(0, 16);
}

// The base address of a web API connection, in one written form: origin, the path without a slash at the
// end, and the query, with {{vault:KEY}} written the same way whether it was encoded or not. null when the
// address is not an http(s) URL.
export function apiBaseOf(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  const pathname = normalizeEncodedVaultRefs(u.pathname).replace(/\/+$/, '');
  const query = u.search ? normalizeEncodedVaultRefs(new URLSearchParams(u.search).toString()) : '';
  return `${u.origin.toLowerCase()}${pathname}${query ? `?${query}` : ''}`;
}

function normalizedSpecUrl(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  try {
    const u = new URL(raw.trim());
    u.hash = '';
    return normalizeEncodedVaultRefs(u.href);
  } catch {
    return null;
  }
}

// The sink key of a web API base address: "api:<origin><path>", with a hash of the query (and of a long path),
// so that a key stays short enough for a binding and never holds a value of the query.
function apiSinkKeyOf(base) {
  if (!base) return null;
  const qIdx = base.indexOf('?');
  const head = qIdx === -1 ? base : base.slice(0, qIdx);
  const query = qIdx === -1 ? '' : base.slice(qIdx + 1);
  const originMatch = /^https?:\/\/[^/]+/i.exec(head);
  if (!originMatch) return null;
  const origin = originMatch[0];
  const pathPart = head.slice(origin.length);
  const pathKey = pathPart.length > MAX_API_BASE_CHARS || /[\s|#]/.test(pathPart) ? `/#${shortHash(pathPart)}` : pathPart;
  return `api:${origin}${pathKey}${query ? `|q=${shortHash(query)}` : ''}`;
}

// The address of an account on a computer (lib/loop-connect.mjs: RELAY_URL_RE). All of them share one origin, so
// the destination of each is its computer and its account, not the origin.
const RELAY_ACCOUNT_URL_RE = /^https:\/\/relay\.useloop\.sh\/d\/(dev_[0-9a-f]{16})\/([a-z0-9][a-z0-9_]*)$/i;

export function sinkOf(conn) {
  if (!conn || typeof conn !== 'object') {
    return { transport: 'http', origin: null };
  }
  const transport = resolveTransportLoose(conn);
  const relay = transport === 'http' && typeof conn.url === 'string' ? RELAY_ACCOUNT_URL_RE.exec(conn.url.trim()) : null;
  if (relay) {
    return { transport: 'relay', origin: null, deviceId: relay[1].toLowerCase(), connId: relay[2] };
  }
  if (transport === 'hub') {
    const parentId = typeof conn.parentConnectionId === 'string' ? conn.parentConnectionId.trim() : '';
    const provider = typeof conn.hubProvider === 'string' ? conn.hubProvider.trim().toLowerCase() : '';
    const app = typeof conn.hubApp === 'string' ? conn.hubApp.trim().toLowerCase() : '';
    const accountId = typeof conn.hubAccountId === 'string' ? conn.hubAccountId.trim() : '';
    return {
      transport: 'hub',
      parentId: parentId || null,
      provider: provider || null,
      app: app || null,
      accountId: accountId || 'default',
    };
  }
  if (transport === 'stdio') {
    return {
      transport: 'stdio',
      command: typeof conn.command === 'string' ? conn.command.trim() : '',
      args: Array.isArray(conn.args) ? conn.args.map(String) : [],
      cwd: typeof conn.cwd === 'string' && conn.cwd.trim() ? conn.cwd.trim() : null,
    };
  }
  const origin =
    Object.hasOwn(conn, 'origin') && conn.url === undefined
      ? typeof conn.origin === 'string'
        ? conn.origin.toLowerCase()
        : null
      : normalizedOriginOf(conn.url);
  if (API_TRANSPORTS.has(transport)) {
    const base =
      Object.hasOwn(conn, 'base') && conn.url === undefined
        ? (typeof conn.base === 'string' ? conn.base : null)
        : apiBaseOf(conn.url);
    const out = { transport, origin, base };
    if (transport === 'openapi') {
      out.spec = Object.hasOwn(conn, 'spec') && conn.url === undefined
        ? (typeof conn.spec === 'string' ? conn.spec : null)
        : normalizedSpecUrl(conn.specUrl);
    }
    return out;
  }
  return { transport, origin };
}

export function sinksEqual(a, b) {
  const sa = sinkOf(a);
  const sb = sinkOf(b);
  if (sa.transport !== sb.transport) return false;
  if (sa.transport === 'relay') {
    return Boolean(sa.deviceId && sa.deviceId === sb.deviceId && sa.connId && sa.connId === sb.connId);
  }
  if (sa.transport === 'hub') {
    return Boolean(
      sa.parentId &&
      sa.parentId === sb.parentId &&
      sa.provider &&
      sa.provider === sb.provider &&
      sa.app &&
      sa.app === sb.app &&
      sa.accountId === sb.accountId,
    );
  }
  if (sa.transport === 'stdio') {
    if (!sa.command || sa.command !== sb.command) return false;
    if (sa.cwd !== sb.cwd) return false;
    if (sa.args.length !== sb.args.length) return false;
    for (let i = 0; i < sa.args.length; i += 1) {
      if (sa.args[i] !== sb.args[i]) return false;
    }
    return true;
  }
  if (API_TRANSPORTS.has(sa.transport)) {
    // A change of the base path or the base query (or of the specification) moves a web API connection.
    if (sa.base !== sb.base) return false;
    if (sa.transport === 'openapi' && (sa.spec || null) !== (sb.spec || null)) return false;
  }
  return sa.origin !== null && sa.origin === sb.origin;
}

// Deterministic canonical sink key for binding Vault secrets & OAuth grants to a destination.
// HTTP/SSE: "origin:https://api.example.com"
// Stdio:    "stdio:<sha256-of-canonical-command-args-cwd>"
export function sinkKey(connOrSink) {
  const s =
    connOrSink && typeof connOrSink === 'object' && ('origin' in connOrSink || 'command' in connOrSink || 'parentId' in connOrSink) && !('url' in connOrSink)
      ? connOrSink
      : sinkOf(connOrSink);
  if (s.transport === 'relay') {
    if (!s.deviceId || !s.connId) return null;
    return `relay:${s.deviceId}:${s.connId}`;
  }
  if (s.transport === 'hub') {
    if (!s.parentId || !s.provider || !s.app) return null;
    return `hub:${s.parentId}:${s.provider}:${s.app}:${s.accountId || 'default'}`;
  }
  if (s.transport === 'stdio') {
    if (!s.command) return null;
    const digest = createHash('sha256')
      .update(JSON.stringify([s.command, s.args || [], s.cwd || null]))
      .digest('hex')
      .slice(0, 24);
    return `stdio:${digest}`;
  }
  if (API_TRANSPORTS.has(s.transport) && s.base) {
    return apiSinkKeyOf(s.base);
  }
  if (!s.origin) return null;
  return `origin:${s.origin.toLowerCase()}`;
}

// Human-readable destination label shown prominently on approval cards and audit logs.
export function sinkDisplay(conn) {
  const s = sinkOf(conn);
  if (s.transport === 'hub') {
    const acct = s.accountId && s.accountId !== 'default' ? ` (${s.accountId})` : '';
    return `${s.app || 'app'} via ${s.provider || 'hub'}${acct}`;
  }
  if (s.transport === 'stdio') {
    const cmdLine = [s.command, ...(s.args || [])].filter(Boolean).join(' ');
    return s.cwd ? `${cmdLine} (cwd: ${s.cwd})` : cmdLine || '(local command)';
  }
  if (API_TRANSPORTS.has(s.transport) && s.base) {
    // The path shows; a query can hold a value, so it shows as "?…".
    const qIdx = s.base.indexOf('?');
    return qIdx === -1 ? s.base : `${s.base.slice(0, qIdx)}?…`;
  }
  return s.origin || '(unknown origin)';
}

// ---------------------------------------------------------------------------------------------------------
// Request limits of a binding: the HTTP methods and the path prefixes that an item may go with.
//
// An entry of allowedSinks names a destination, and can also limit the requests to it:
//   "origin:https://api.example.com|m=GET,POST|p=/v1/charges,/v1/customers"
// `m=` is allowedMethods and `p=` is allowedPathPrefixes. A path prefix is a path from the root of the
// origin (not from the base path of a connection) and matches whole segments: "/v1/charges" allows
// "/v1/charges" and "/v1/charges/ch_1", not "/v1/charges2". An entry can also come as an object:
//   { sink: "origin:https://api.example.com", allowedMethods: ["GET"], allowedPathPrefixes: ["/v1"] }
// Limits apply to the destinations that Loop sends HTTP requests to (origin:, api:, conn:).

export const SINK_METHODS = Object.freeze(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const MAX_SINK_ENTRY_CHARS = 2048;
const MAX_SINK_PATH_PREFIXES = 16;
const MAX_SINK_PATH_PREFIX_CHARS = 256;
const SINK_PATH_PREFIX_RE = /^\/[A-Za-z0-9._~!$&'()*+;=:@%/-]*$/;
const ENCODED_PATH_BREAK_RE = /%(?:2f|5c|2e)/i;

function sinkConfigError(message) {
  return Object.assign(new Error(message), { status: 400, code: 'VAULT_SINK_INVALID' });
}

/**
 * allowedMethods in its stored form: upper case, no copies, in the order of SINK_METHODS. null for no
 * limit (undefined or null). Throws 400 VAULT_SINK_INVALID for a value that is not a list of methods.
 * @returns {string[]|null}
 */
export function normalizeSinkMethods(raw) {
  if (raw === undefined || raw === null) return null;
  const list = typeof raw === 'string' ? raw.split(',') : raw;
  if (!Array.isArray(list) || list.length === 0) {
    throw sinkConfigError('allowedMethods must be a list with one HTTP method or more (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS).');
  }
  const seen = new Set();
  for (const item of list) {
    const method = typeof item === 'string' ? item.trim().toUpperCase() : '';
    if (!SINK_METHODS.includes(method)) {
      throw sinkConfigError(`allowedMethods has "${String(item).slice(0, 20)}", which is not one of ${SINK_METHODS.join(', ')}.`);
    }
    seen.add(method);
  }
  return SINK_METHODS.filter((method) => seen.has(method));
}

/**
 * allowedPathPrefixes in its stored form: no slash at the end, no copies, sorted. null for no limit.
 * Throws 400 VAULT_SINK_INVALID for a prefix that Loop cannot match safely.
 * @returns {string[]|null}
 */
export function normalizeSinkPathPrefixes(raw) {
  if (raw === undefined || raw === null) return null;
  const list = typeof raw === 'string' ? raw.split(',') : raw;
  if (!Array.isArray(list) || list.length === 0) {
    throw sinkConfigError('allowedPathPrefixes must be a list with one path prefix or more, such as "/v1/charges".');
  }
  if (list.length > MAX_SINK_PATH_PREFIXES) {
    throw sinkConfigError(`allowedPathPrefixes can have at most ${MAX_SINK_PATH_PREFIXES} path prefixes.`);
  }
  const out = new Set();
  for (const item of list) {
    const text = typeof item === 'string' ? item.trim() : '';
    const shown = String(item).slice(0, 60);
    if (!text.startsWith('/')) throw sinkConfigError(`Path prefix "${shown}" must start with "/".`);
    if (text.length > MAX_SINK_PATH_PREFIX_CHARS) throw sinkConfigError(`Path prefix "${shown}…" is longer than ${MAX_SINK_PATH_PREFIX_CHARS} characters.`);
    if (!SINK_PATH_PREFIX_RE.test(text) || /%(?![0-9a-f]{2})/i.test(text)) {
      throw sinkConfigError(`Path prefix "${shown}" has a character that is not allowed (a space, a comma, "|", "?", "#", "\\", or a broken "%").`);
    }
    if (ENCODED_PATH_BREAK_RE.test(text) || text.includes('//') || text.split('/').some((seg) => seg === '.' || seg === '..')) {
      throw sinkConfigError(`Path prefix "${shown}" cannot have "//", a "." or ".." segment, or an encoded slash, backslash or dot.`);
    }
    out.add(text.replace(/\/+$/, '') || '/');
  }
  return [...out].sort();
}

// The destination part of an entry, in its one written form, or null:
// - "origin:https://host[:port]"
// - "stdio:<hash>"
// - "conn:<id>" (explicit connection binding fallback)
// - "api:<origin><path>[|q=<hash>]" (the base address of one web API connection)
// - "hub:<parent>:<provider>:<app>:<account>"
// Also accepts raw "https://..." / "http://..." URLs and converts them to "origin:..."
function normalizeSinkBase(trimmed) {
  if (trimmed.startsWith('api:')) {
    const m = /^api:(https?:\/\/[^/|#?\s]+)(\/#[0-9a-f]{16}|[^|\s#?]*)(\|q=[0-9a-f]{16})?$/i.exec(trimmed);
    if (!m) return null;
    const origin = normalizedOriginOf(m[1]);
    if (!origin) return null;
    const pathPart = m[2].startsWith('/#') ? m[2].toLowerCase() : m[2];
    return `api:${origin}${pathPart}${m[3] ? m[3].toLowerCase() : ''}`;
  }
  if (trimmed.startsWith('origin:')) {
    const origin = normalizedOriginOf(trimmed.slice('origin:'.length));
    return origin ? `origin:${origin}` : null;
  }
  if (trimmed.startsWith('stdio:')) {
    const hash = trimmed.slice('stdio:'.length).trim().toLowerCase();
    return /^[0-9a-f]{16,64}$/.test(hash) ? `stdio:${hash}` : null;
  }
  if (trimmed.startsWith('conn:')) {
    const id = trimmed.slice('conn:'.length).trim();
    return /^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$/.test(id) ? `conn:${id}` : null;
  }
  if (trimmed.startsWith('hub:')) {
    return /^hub:[a-z0-9_-]{1,80}:[a-z0-9_-]{1,32}:[a-z0-9._-]{1,120}:[A-Za-z0-9._-]{1,120}$/.test(trimmed)
      ? trimmed
      : null;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    const origin = normalizedOriginOf(trimmed);
    return origin ? `origin:${origin}` : null;
  }
  return null;
}

// "<destination>[|q=<hash>][|m=<methods>][|p=<prefixes>]" in its parts. The "|q=" part belongs to the destination.
function splitSinkEntry(text) {
  const parts = text.split('|');
  const base = [parts[0]];
  let methods = null;
  let prefixes = null;
  for (const part of parts.slice(1)) {
    if (part.startsWith('q=') && base.length === 1 && methods === null && prefixes === null) base.push(part);
    else if (part.startsWith('m=') && methods === null) methods = part.slice(2);
    else if (part.startsWith('p=') && prefixes === null) prefixes = part.slice(2);
    else return null;
  }
  return { base: base.join('|'), methods, prefixes };
}

// One entry (a string or an object) in its parts. Throws 400 VAULT_SINK_INVALID with the reason.
function parseSinkEntryStrict(raw) {
  let text;
  let methodsRaw = null;
  let prefixesRaw = null;
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    if (typeof raw.sink !== 'string') throw sinkConfigError('A destination entry in object form needs a "sink" string.');
    const unknown = Object.keys(raw).find((k) => k !== 'sink' && k !== 'allowedMethods' && k !== 'allowedPathPrefixes');
    if (unknown) throw sinkConfigError(`A destination entry cannot have the field "${unknown.slice(0, 40)}".`);
    text = raw.sink.trim();
    methodsRaw = raw.allowedMethods ?? null;
    prefixesRaw = raw.allowedPathPrefixes ?? null;
  } else if (typeof raw === 'string') {
    text = raw.trim();
  } else {
    throw sinkConfigError('A destination entry must be a string or an object.');
  }
  if (!text || text.length > MAX_SINK_ENTRY_CHARS) throw sinkConfigError('A destination entry is empty or too long.');
  const split = splitSinkEntry(text);
  if (!split) throw sinkConfigError(`Destination "${text.slice(0, 80)}" has a part after "|" that Loop does not know (use m= for methods and p= for path prefixes).`);
  if ((split.methods !== null && methodsRaw !== null) || (split.prefixes !== null && prefixesRaw !== null)) {
    throw sinkConfigError('Give the limits of a destination once: in its text (m=, p=) or in its fields, not in both.');
  }
  const sink = normalizeSinkBase(split.base);
  if (!sink) throw sinkConfigError(`"${split.base.slice(0, 80)}" is not a destination that Loop knows (an https address, origin:, api:, conn:, stdio: or hub:).`);
  const allowedMethods = normalizeSinkMethods(split.methods ?? methodsRaw);
  const allowedPathPrefixes = normalizeSinkPathPrefixes(split.prefixes ?? prefixesRaw);
  if ((allowedMethods || allowedPathPrefixes) && !/^(?:origin|api|conn):/.test(sink)) {
    throw sinkConfigError(`Method and path limits apply to a web destination only, not to "${sink.slice(0, 80)}".`);
  }
  return { sink, allowedMethods, allowedPathPrefixes };
}

function formatSinkEntry({ sink, allowedMethods, allowedPathPrefixes }) {
  return `${sink}${allowedMethods ? `|m=${allowedMethods.join(',')}` : ''}${allowedPathPrefixes ? `|p=${allowedPathPrefixes.join(',')}` : ''}`;
}

/**
 * The parts of an allowedSinks entry: its destination and its request limits (null: no limit).
 * null for an entry that is not valid.
 * @returns {{ sink: string, allowedMethods: string[]|null, allowedPathPrefixes: string[]|null }|null}
 */
export function parseAllowedSinkEntry(raw) {
  try {
    return parseSinkEntryStrict(raw);
  } catch {
    return null;
  }
}

// Normalizes an allowedSinks entry (a string, or an object with allowedMethods and allowedPathPrefixes)
// into its one stored text, or null for an entry that is not valid.
export function normalizeAllowedSinkEntry(raw) {
  const parsed = parseAllowedSinkEntry(raw);
  if (!parsed) return null;
  const text = formatSinkEntry(parsed);
  return text.length <= MAX_SINK_ENTRY_CHARS ? text : null;
}

export function normalizeAllowedSinks(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const norm = normalizeAllowedSinkEntry(item);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

/**
 * Sink config validation for a write of allowedSinks: every entry must be valid. normalizeAllowedSinks
 * drops an entry that is not valid, and an item whose only entry is dropped has no binding at all; a
 * caller that takes a binding from a person checks it here first. Throws 400 VAULT_SINK_INVALID.
 * @returns {string[]} the entries in their stored form
 */
export function validateAllowedSinks(list) {
  if (!Array.isArray(list)) throw sinkConfigError('allowedSinks must be a list.');
  const out = [];
  for (const item of list) {
    const text = formatSinkEntry(parseSinkEntryStrict(item));
    if (text.length > MAX_SINK_ENTRY_CHARS) throw sinkConfigError('A destination entry is too long.');
    if (!out.includes(text)) out.push(text);
  }
  return out;
}

// The destination keys that name a connection: its sink key, its origin, and its id.
function destinationKeysOf(conn) {
  const key = sinkKey(conn);
  const connTag = conn?.id ? `conn:${conn.id}` : null;
  const s = sinkOf(conn);
  const originKey = s.origin && s.transport !== 'stdio' && s.transport !== 'hub'
    ? `origin:${s.origin.toLowerCase()}`
    : null;
  return new Set([key, originKey, connTag].filter(Boolean));
}

// The entries of a binding whose destination is this connection.
function entriesFor(conn, allowedSinks) {
  if (!Array.isArray(allowedSinks) || allowedSinks.length === 0) return [];
  const keys = destinationKeysOf(conn);
  const out = [];
  for (const entry of allowedSinks) {
    const parsed = parseAllowedSinkEntry(entry);
    if (parsed && keys.has(parsed.sink)) out.push(parsed);
  }
  return out;
}

// Checks whether a connection matches a secret's allowedSinks list. An "origin:" entry allows every
// connection at that origin, a web API connection too (the owner bound the item to the whole site).
// The request limits of an entry are not read here: see sinkRequestRefusal.
export function connectionMatchesAllowedSinks(conn, allowedSinks) {
  return entriesFor(conn, allowedSinks).length > 0;
}

function apiSinkOriginKey(sink) {
  if (typeof sink !== 'string' || !sink.startsWith('api:')) return null;
  const m = /^api:(https?:\/\/[^/|#?\s]+)/i.exec(sink);
  if (!m) return null;
  const origin = normalizedOriginOf(m[1]);
  return origin ? `origin:${origin}` : null;
}

/**
 * Adds `additions` to `existing` without letting an unlimited entry erase method or path limits
 * that already cover the same destination or connection.
 * @returns {string[]}
 */
export function mergeAllowedSinks(existing, additions, conn = null) {
  const out = normalizeAllowedSinks(existing);
  const seen = new Set(out);
  const coveredBases = new Set();
  for (const entry of out) {
    const parsed = parseAllowedSinkEntry(entry);
    if (parsed) coveredBases.add(parsed.sink);
  }
  const connKeys = conn ? destinationKeysOf(conn) : null;
  const connCovered = Boolean(conn && connectionMatchesAllowedSinks(conn, out));
  for (const raw of Array.isArray(additions) ? additions : []) {
    const parsed = parseAllowedSinkEntry(raw);
    if (!parsed) continue;
    const text = formatSinkEntry(parsed);
    if (text.length > MAX_SINK_ENTRY_CHARS || seen.has(text)) continue;
    const unlimited = !parsed.allowedMethods && !parsed.allowedPathPrefixes;
    if (unlimited) {
      const originKey = apiSinkOriginKey(parsed.sink);
      if (
        coveredBases.has(parsed.sink) ||
        (originKey && coveredBases.has(originKey)) ||
        (connCovered && connKeys?.has(parsed.sink))
      ) {
        continue;
      }
    }
    seen.add(text);
    coveredBases.add(parsed.sink);
    out.push(text);
  }
  return out;
}

// True when `pathname` is the prefix or is below it, by whole segments. A path that could mean another
// path to a server (an encoded slash, backslash or dot; a dot segment; a backslash) matches no prefix.
export function pathUnderPrefix(pathname, prefix) {
  const path = typeof pathname === 'string' && pathname ? pathname : '/';
  if (!path.startsWith('/') || path.includes('\\') || ENCODED_PATH_BREAK_RE.test(path)) return false;
  if (path.split('/').some((seg) => seg === '.' || seg === '..')) return false;
  if (prefix === '/') return true;
  return path === prefix || path.startsWith(`${prefix}/`);
}

/**
 * The request that a call sends to a connection, for the request limits of a binding:
 * { methods, path }, where every method of `methods` is one the call can use. null when Loop cannot
 * tell (a local program, a hub, a REST or OpenAPI connection without the tool and its arguments).
 * An MCP server over HTTP gets POST, GET and DELETE at the path of its address.
 */
export function sinkRequestOfCall(conn, toolName = null, args = null) {
  const transport = resolveTransportLoose(conn);
  let base;
  try {
    base = new URL(String(conn?.url || '').trim());
  } catch {
    return null;
  }
  const basePath = base.pathname.replace(/\/+$/, '');
  const a = args && typeof args === 'object' ? args : {};
  if (transport === 'http') return { methods: ['POST', 'GET', 'DELETE'], path: base.pathname };
  if (transport === 'sse') return { methods: ['GET', 'POST'], path: base.pathname };
  if (transport === 'graphql') return { methods: ['POST'], path: basePath || '/' };
  if (transport === 'rest') {
    let method = null;
    if (toolName === 'rest_delete') method = 'DELETE';
    else if (toolName === 'rest_read') method = String(a.method || 'GET').trim().toUpperCase();
    else if (toolName === 'rest_write') method = String(a.method || '').trim().toUpperCase();
    if (!method || typeof a.path !== 'string') return null;
    const rel = a.path.split('?')[0];
    return { methods: [method], path: `${basePath}${!rel || rel === '/' ? '' : (rel.startsWith('/') ? rel : `/${rel}`)}` || '/' };
  }
  if (transport === 'openapi') {
    const op = toolName && conn?.apiOperations && Object.hasOwn(conn.apiOperations, toolName) ? conn.apiOperations[toolName] : null;
    if (!op) return null;
    let rel = String(op.path || '');
    for (const name of op.pathParams || []) {
      if (a[name] === undefined || a[name] === null) continue;
      rel = rel.replaceAll(`{${name}}`, encodeURIComponent(String(a[name])));
    }
    return {
      methods: [String(op.method || 'GET').toUpperCase()],
      path: `${basePath}${!rel || rel === '/' ? '' : (rel.startsWith('/') ? rel : `/${rel}`)}` || '/',
    };
  }
  return null;
}

/**
 * Why the request limits of a binding refuse a request to a connection, or null when they allow it.
 * A binding allows a request when one of its entries for this destination has no limits, or has limits
 * that take the method (every method of `request.methods`) and the path. `request` is
 * { method | methods, path }, or null when the caller cannot tell the request: then a binding with
 * limits refuses.
 * `dimension` names the part of the destination that the request is outside of.
 * @returns {{ dimension: 'method'|'path'|'request', reason: string, allowedMethods: string[],
 *   allowedPathPrefixes: string[] }|null}
 */
export function sinkRequestRefusal(conn, allowedSinks, request) {
  const entries = entriesFor(conn, allowedSinks);
  if (entries.length === 0 || entries.some((e) => !e.allowedMethods && !e.allowedPathPrefixes)) return null;
  const allMethods = SINK_METHODS.filter((m) => entries.some((e) => !e.allowedMethods || e.allowedMethods.includes(m)));
  const allPrefixes = [...new Set(entries.flatMap((e) => e.allowedPathPrefixes || ['/']))].sort();
  const methods = (Array.isArray(request?.methods) ? request.methods : [request?.method])
    .map((m) => String(m || '').trim().toUpperCase())
    .filter(Boolean);
  if (!request || methods.length === 0 || typeof request.path !== 'string') {
    return {
      dimension: 'request',
      reason: 'has limits on the HTTP methods or the paths it may go with, and Loop cannot check them for this kind of call',
      allowedMethods: allMethods,
      allowedPathPrefixes: allPrefixes,
    };
  }
  const methodOk = (e) => !e.allowedMethods || methods.every((m) => e.allowedMethods.includes(m));
  const pathOk = (e) => !e.allowedPathPrefixes || e.allowedPathPrefixes.some((prefix) => pathUnderPrefix(request.path, prefix));
  if (entries.some((e) => methodOk(e) && pathOk(e))) return null;
  const forMethod = entries.filter(methodOk);
  if (forMethod.length === 0) {
    return {
      dimension: 'method',
      reason: `may go with ${allMethods.join(', ')} requests only, not with ${methods.join(', ')}`,
      allowedMethods: allMethods,
      allowedPathPrefixes: allPrefixes,
    };
  }
  const prefixes = [...new Set(forMethod.flatMap((e) => e.allowedPathPrefixes || []))].sort();
  return {
    dimension: 'path',
    reason: `may go to paths under ${prefixes.join(', ')} only, and this request goes to another path`,
    allowedMethods: allMethods,
    allowedPathPrefixes: prefixes,
  };
}

/**
 * The entries of a binding after its connection moved to `sink`: the request limits of the old
 * entries stay on the new destination, so a move never makes a binding wider. A binding without
 * limits becomes [sink].
 * @returns {string[]}
 */
export function rebaseSinkLimits(previousEntries, sink) {
  const base = parseAllowedSinkEntry(sink);
  if (!base) return [];
  const limited = (Array.isArray(previousEntries) ? previousEntries : [])
    .map(parseAllowedSinkEntry)
    .filter((e) => e && (e.allowedMethods || e.allowedPathPrefixes));
  if (limited.length === 0 || !/^(?:origin|api|conn):/.test(base.sink)) return [formatSinkEntry(base)];
  return [...new Set(limited.map((e) => formatSinkEntry({ ...e, sink: base.sink })))];
}

// True when an item has a binding (allowedSinks) and the connection is not one of its destinations.
export function bindingRefuses(meta, conn) {
  const allowed = Array.isArray(meta?.allowedSinks) ? meta.allowedSinks : [];
  return allowed.length > 0 && !connectionMatchesAllowedSinks(conn, allowed);
}

/**
 * The use-time rules of connection credentials for one connection, read once from the Vault. Throws 403
 * VAULT_SINK_MISMATCH when an item is bound and its binding does not cover the destination of the
 * connection. The result checks each request against the request limits of the bindings:
 * `assertRequest({ method | methods, path })` throws the same 403 VAULT_SINK_MISMATCH, with `dimension`
 * ("method", "path", or "request" when Loop cannot tell the request) and a message that names the limit.
 * A request outside the methods or the paths of a binding is outside its destination, so every caller
 * that knows VAULT_SINK_MISMATCH (Loop did not send the request) handles it. `limitedKeys` are the items
 * that have limits here.
 * @param {{ getMeta?: Function } | null} vault
 * @param {object} conn
 * @param {string[]} keys
 * @returns {Promise<{ limitedKeys: string[], assertRequest: (request: object|null) => void }>}
 */
export async function secretsGuardFor(vault, conn, keys) {
  const limited = [];
  if (vault && typeof vault.getMeta === 'function') {
    for (const key of [...new Set(Array.isArray(keys) ? keys : [])]) {
      const meta = await vault.getMeta(key).catch(() => null);
      if (!meta) continue;
      if (bindingRefuses(meta, conn)) {
        throw Object.assign(
          new Error(`Vault item "${key}" is bound to another destination, so Loop does not send it to ${sinkDisplay(conn)}. The owner can change its binding in the Vault.`),
          { status: 403, code: 'VAULT_SINK_MISMATCH', keys: [key] },
        );
      }
      const allowed = Array.isArray(meta.allowedSinks) ? meta.allowedSinks : [];
      // A request of any kind passes when one entry for this destination has no limits.
      if (sinkRequestRefusal(conn, allowed, null)) limited.push({ key, allowed });
    }
  }
  return {
    limitedKeys: limited.map((item) => item.key),
    assertRequest(request) {
      for (const { key, allowed } of limited) {
        const refusal = sinkRequestRefusal(conn, allowed, request);
        if (!refusal) continue;
        throw Object.assign(
          new Error(`Vault item "${key}" ${refusal.reason}, so Loop does not send it to ${sinkDisplay(conn)}. The owner can change its binding in the Vault.`),
          {
            status: 403,
            code: 'VAULT_SINK_MISMATCH',
            dimension: refusal.dimension,
            keys: [key],
            allowedMethods: refusal.allowedMethods,
            allowedPathPrefixes: refusal.allowedPathPrefixes,
          },
        );
      }
    },
  };
}

/**
 * The one use-time rule for connection credentials, for every transport: Loop does not fill a Vault item into
 * a connection (URL, headers, env, args) when the item is bound and its binding does not cover the connection's
 * destination (403 VAULT_SINK_MISMATCH), or when the request limits of the binding refuse the request.
 * `request` is { method | methods, path }. Without it, Loop uses the request that the transport of the
 * connection sends (sinkRequestOfCall); a binding with limits refuses when that is not known.
 * @param {{ getMeta?: Function } | null} vault
 * @param {object} conn
 * @param {string[]} keys
 * @param {{ method?: string, methods?: string[], path: string }} [request]
 */
export async function assertSecretsMayGoTo(vault, conn, keys, request = undefined) {
  const guard = await secretsGuardFor(vault, conn, keys);
  if (guard.limitedKeys.length > 0) guard.assertRequest(request === undefined ? sinkRequestOfCall(conn) : request);
}
