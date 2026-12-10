// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The execution of an API tool call for the OpenAPI, GraphQL, and origin-locked REST transports:
// outbound SSRF checks, Vault credential resolution, request locks, and secret redaction.
// The other parts are in lib/yaml-spec.mjs, lib/openapi-compile.mjs, and lib/api-import.mjs.
//
// One request builder (target, query, headers, body) and one response reader serve all three transports,
// so every lock applies to each of them.

import { randomBytes } from 'node:crypto';
import { createRedactor, findSecretRefs, readSecrets, fillSecretRefs } from './secret-refs.mjs';
import { createOutboundPolicy } from './outbound-policy.mjs';
import { ensureFreshOAuthAccess, persistRefreshedGrant, sameOAuthGrant } from './oauth.mjs';
import { UPSTREAM_HTTP_STATUS, UPSTREAM_RETRY_AFTER } from './upstream-gate.mjs';
import { API_HTTP_STATUS, apiError, normalizeEncodedVaultRefs } from './api-common.mjs';
import { loopError } from './error-codes.mjs';
import { IDEMPOTENCY_KEY_HEADER, buildIdempotencyKey } from './idempotency-key.mjs';
import { secretsGuardFor } from './sink.mjs';

export { parseYamlOrJson } from './yaml-spec.mjs';
export { compileOpenApiSpec } from './openapi-compile.mjs';
export { GRAPHQL_INTROSPECTION_QUERY, compileGraphqlTools, compileRestTools, importApiConnection } from './api-import.mjs';

const SAFE_PATH_SEGMENT_RE = /^(?!\.{1,2}$)[A-Za-z0-9._~:@!$&'()*+,;=-]{1,256}$/;
export const API_REQUEST_TIMEOUT_MS = 30_000;
export const API_MAX_RESULT_BYTES = 256 * 1024;
const MAX_REDIRECTS = 3;
const MAX_QUERY_DEPTH = 4;

// Headers that Loop never sends for an agent or a specification: credentials, the connection itself, the
// routing of proxies (a path or a client address that a server can trust in place of the request line), the
// method (an override turns a POST into a DELETE past a tool that the owner turned off), and the form of the
// answer (a range or an encoding of the body could carry a copy of a key past the masking).
const NEVER_SENT_HEADERS = new Set([
  'authorization', 'proxy-authorization', 'host', 'cookie', 'cookie2', 'set-cookie',
  'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade', 'te', 'trailer', 'expect',
  'forwarded', 'via', 'x-real-ip', 'true-client-ip', 'x-client-ip', 'x-cluster-client-ip', 'client-ip',
  'x-original-url', 'x-rewrite-url', 'x-original-uri', 'x-original-host', 'x-host', 'x-http-host-override',
  'x-http-method-override', 'x-http-method', 'x-method-override', 'x-original-method',
  'range', 'if-range', 'accept-encoding', 'accept-charset', 'origin', 'referer',
]);

function headerNeverSent(lower) {
  return NEVER_SENT_HEADERS.has(lower) ||
    lower.startsWith('x-forwarded') ||
    lower.startsWith('proxy-') ||
    lower.startsWith('sec-') ||
    lower.startsWith('cookie');
}

// The headers that an agent may set on a REST request: content negotiation, conditional requests, idempotency,
// and API version headers. Anything else could change routing, identity or the form of the answer.
const AGENT_HEADER_ALLOWLIST = new Set([
  'accept', 'accept-language', 'content-type', 'content-language',
  'if-match', 'if-none-match', 'if-modified-since', 'if-unmodified-since',
  'idempotency-key', 'x-idempotency-key', 'prefer', 'cache-control', 'x-request-id',
]);
const VERSION_HEADER_RE = /^(?:[a-z0-9]+-){0,3}version$/;

export function agentHeaderAllowed(name) {
  const lower = String(name || '').trim().toLowerCase();
  if (!lower || headerNeverSent(lower)) return false;
  return AGENT_HEADER_ALLOWLIST.has(lower) || VERSION_HEADER_RE.test(lower);
}

// The response headers that a tool result shows (values masked): where a new item is, paging, versions,
// limits, and the type of the body.
const SHOWN_RESPONSE_HEADERS = new Set([
  'location', 'content-location', 'link', 'etag', 'last-modified', 'retry-after', 'content-type',
  'content-length', 'x-request-id', 'request-id', 'x-total-count', 'ratelimit', 'ratelimit-policy',
]);
function responseHeaderShown(lower) {
  return SHOWN_RESPONSE_HEADERS.has(lower) ||
    lower.startsWith('ratelimit-') ||
    lower.startsWith('x-ratelimit-') ||
    lower.startsWith('x-rate-limit-');
}

function tokenizeGraphqlDocument(src) {
  const tokens = [];
  let i = 0;
  const len = src.length;
  while (i < len) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === ',' || ch === '\ufeff') {
      i += 1;
      continue;
    }
    if (ch === '#') {
      i += 1;
      while (i < len && src[i] !== '\n' && src[i] !== '\r') i += 1;
      continue;
    }
    if (ch === '"' && src[i + 1] === '"' && src[i + 2] === '"') {
      i += 3;
      let closed = false;
      while (i < len) {
        if (src[i] === '\\' && src[i + 1] === '"' && src[i + 2] === '"' && src[i + 3] === '"') {
          i += 4;
          continue;
        }
        if (src[i] === '"' && src[i + 1] === '"' && src[i + 2] === '"') {
          i += 3;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) throw apiError('Unterminated GraphQL block string literal.', 400, 'GRAPHQL_INVALID_QUERY');
      tokens.push({ type: 'string' });
      continue;
    }
    if (ch === '"') {
      i += 1;
      let closed = false;
      while (i < len) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === '\n' || src[i] === '\r') {
          throw apiError('Unterminated GraphQL string literal.', 400, 'GRAPHQL_INVALID_QUERY');
        }
        if (src[i] === '"') {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) throw apiError('Unterminated GraphQL string literal.', 400, 'GRAPHQL_INVALID_QUERY');
      tokens.push({ type: 'string' });
      continue;
    }
    if (ch === '.' && src[i + 1] === '.' && src[i + 2] === '.') {
      tokens.push({ type: 'punct', value: '...' });
      i += 3;
      continue;
    }
    if ('{}()[]:=@!$&|'.includes(ch)) {
      tokens.push({ type: 'punct', value: ch });
      i += 1;
      continue;
    }
    if (/[_A-Za-z]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < len && /[_0-9A-Za-z]/.test(src[i])) i += 1;
      tokens.push({ type: 'name', value: src.slice(start, i) });
      continue;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = i;
      if (ch === '-') i += 1;
      if (i >= len || src[i] < '0' || src[i] > '9') {
        throw apiError('Invalid GraphQL numeric literal.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      while (i < len && src[i] >= '0' && src[i] <= '9') i += 1;
      if (src[i] === '.') {
        i += 1;
        while (i < len && src[i] >= '0' && src[i] <= '9') i += 1;
      }
      if (src[i] === 'e' || src[i] === 'E') {
        i += 1;
        if (src[i] === '+' || src[i] === '-') i += 1;
        while (i < len && src[i] >= '0' && src[i] <= '9') i += 1;
      }
      tokens.push({ type: 'number', value: src.slice(start, i) });
      continue;
    }
    throw apiError(`Unexpected character in GraphQL document: ${JSON.stringify(ch)}.`, 400, 'GRAPHQL_INVALID_QUERY');
  }
  return tokens;
}

export function assertReadOnlyGraphqlDocument(query, operationName = null) {
  const tokens = tokenizeGraphqlDocument(String(query || ''));
  const operations = [];
  let idx = 0;

  const skipBalanced = (openCh, closeCh) => {
    if (tokens[idx]?.type !== 'punct' || tokens[idx].value !== openCh) {
      throw apiError(`Expected "${openCh}" in GraphQL document.`, 400, 'GRAPHQL_INVALID_QUERY');
    }
    let depth = 0;
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.type === 'punct' && tok.value === openCh) depth += 1;
      else if (tok.type === 'punct' && tok.value === closeCh) {
        depth -= 1;
        if (depth === 0) {
          idx += 1;
          return;
        }
      }
      idx += 1;
    }
    throw apiError(`Unclosed "${openCh}" in GraphQL document.`, 400, 'GRAPHQL_INVALID_QUERY');
  };

  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok.type === 'punct' && tok.value === '{') {
      operations.push({ type: 'query', name: null });
      skipBalanced('{', '}');
      continue;
    }
    if (tok.type !== 'name') {
      throw apiError('GraphQL query contains unsupported top-level syntax.', 400, 'GRAPHQL_INVALID_QUERY');
    }
    if (tok.value === 'mutation' || tok.value === 'subscription') {
      throw apiError(
        `graphql_query only allows read-only queries (${tok.value} is not allowed). Use graphql_mutation for mutations.`,
        400,
        'GRAPHQL_NON_QUERY_BLOCKED',
      );
    }
    if (tok.value === 'query') {
      idx += 1;
      let opName = null;
      if (tokens[idx]?.type === 'name') {
        opName = tokens[idx].value;
        idx += 1;
      }
      while (idx < tokens.length) {
        const next = tokens[idx];
        if (next.type === 'punct' && next.value === '(') {
          skipBalanced('(', ')');
          continue;
        }
        if (next.type === 'punct' && next.value === '@') {
          idx += 1;
          if (tokens[idx]?.type !== 'name') {
            throw apiError('Invalid GraphQL directive.', 400, 'GRAPHQL_INVALID_QUERY');
          }
          idx += 1;
          if (tokens[idx]?.type === 'punct' && tokens[idx].value === '(') {
            skipBalanced('(', ')');
          }
          continue;
        }
        if (next.type === 'punct' && next.value === '{') break;
        throw apiError('Invalid GraphQL query header.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      if (idx >= tokens.length || tokens[idx].type !== 'punct' || tokens[idx].value !== '{') {
        throw apiError('GraphQL query is missing a selection set.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      skipBalanced('{', '}');
      operations.push({ type: 'query', name: opName });
      continue;
    }
    if (tok.value === 'fragment') {
      idx += 1;
      if (tokens[idx]?.type !== 'name' || tokens[idx].value === 'on') {
        throw apiError('Invalid GraphQL fragment definition.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      idx += 1;
      if (tokens[idx]?.type !== 'name' || tokens[idx].value !== 'on') {
        throw apiError('GraphQL fragment missing "on" type condition.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      idx += 1;
      if (tokens[idx]?.type !== 'name') {
        throw apiError('GraphQL fragment missing type name.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      idx += 1;
      while (idx < tokens.length && tokens[idx].type === 'punct' && tokens[idx].value === '@') {
        idx += 1;
        if (tokens[idx]?.type !== 'name') {
          throw apiError('Invalid GraphQL fragment directive.', 400, 'GRAPHQL_INVALID_QUERY');
        }
        idx += 1;
        if (tokens[idx]?.type === 'punct' && tokens[idx].value === '(') {
          skipBalanced('(', ')');
        }
      }
      if (idx >= tokens.length || tokens[idx].type !== 'punct' || tokens[idx].value !== '{') {
        throw apiError('GraphQL fragment is missing a selection set.', 400, 'GRAPHQL_INVALID_QUERY');
      }
      skipBalanced('{', '}');
      continue;
    }
    throw apiError(`Unsupported top-level GraphQL definition "${tok.value}" in graphql_query.`, 400, 'GRAPHQL_INVALID_QUERY');
  }

  if (operations.length === 0) {
    throw apiError('GraphQL document must contain at least one query operation.', 400, 'GRAPHQL_INVALID_QUERY');
  }
  const cleanOpName = typeof operationName === 'string' && operationName.trim() ? operationName.trim() : null;
  if (operations.length > 1) {
    if (operations.some((op) => !op.name)) {
      throw apiError('Anonymous GraphQL query cannot be combined with multiple operations.', 400, 'GRAPHQL_INVALID_QUERY');
    }
    if (!cleanOpName || !operations.some((op) => op.name === cleanOpName)) {
      throw apiError('operationName must match one of the named query operations in the document.', 400, 'GRAPHQL_INVALID_QUERY');
    }
  } else if (cleanOpName && operations[0].name !== cleanOpName) {
    throw apiError(`Unknown GraphQL operationName "${cleanOpName}".`, 400, 'GRAPHQL_INVALID_QUERY');
  }
  return operations;
}

function resolveUrlPathAndQuerySecrets(baseUrl, secretMap) {
  if (
    normalizeEncodedVaultRefs(baseUrl.protocol).includes('{{vault:') ||
    normalizeEncodedVaultRefs(baseUrl.host).includes('{{vault:')
  ) {
    throw apiError('Vault placeholders are not allowed in the connection scheme or host.', 400, 'OPENAPI_PATH_ESCAPE');
  }
  const u = new URL(baseUrl.href);
  const rawPathname = normalizeEncodedVaultRefs(u.pathname);
  if (rawPathname.includes('{{vault:')) {
    u.pathname = fillSecretRefs(rawPathname, secretMap);
  }
  const secretQueryParams = new Set();
  const nextParams = new URLSearchParams();
  for (const [k, v] of u.searchParams.entries()) {
    const decodedVal = normalizeEncodedVaultRefs(v);
    if (decodedVal.includes('{{vault:')) {
      secretQueryParams.add(k);
      nextParams.append(k, fillSecretRefs(decodedVal, secretMap));
    } else {
      nextParams.append(k, v);
    }
  }
  u.search = nextParams.toString();
  if (u.origin !== baseUrl.origin) {
    throw apiError('Resolved connection URL escaped its configured origin.', 400, 'OPENAPI_PATH_ESCAPE');
  }
  return { url: u, secretQueryParams };
}

const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$/;
const HEADER_VALUE_INVALID_RE = /[\r\n\0]|[^\u0000-ÿ]/;

// ---------------------------------------------------------------------------------------------------------
// Request builder: path, query, headers, body. Every transport uses these, with its own error codes.

// One segment of a path, checked as a server or a proxy could read it: decoded up to three times (a server
// can decode twice), in NFKC form (fullwidth dots are dots on some servers), and with ";…" path parameters
// cut off (Tomcat, Jetty and Spring read "/..;/" as "/../"). A segment made only of dots, or empty before a
// ";", is refused, and so is a slash or a backslash that decoding makes.
function assertSafePathSegment(segment, code) {
  let current = segment;
  for (let round = 0; round < 3; round += 1) {
    const text = current.normalize('NFKC');
    if (text.includes('/') || text.includes('\\') || CONTROL_RE.test(text)) {
      throw apiError('The path has characters that could leave the configured base path.', 400, code);
    }
    const core = text.split(';')[0];
    if (/^[.\s]*$/.test(core) && (core.length > 0 || text.includes(';'))) {
      throw apiError('The path cannot have a segment of dots ("..", "..;", "...") or an empty segment before ";".', 400, code);
    }
    let decoded;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      if (round === 0) throw apiError('The path has malformed percent-encoding.', 400, code);
      return;
    }
    if (decoded === current) return;
    current = decoded;
  }
}

function assertSafePath(pathText, code) {
  for (const segment of pathText.split('/')) {
    if (segment) assertSafePathSegment(segment, code);
  }
}

// The URL of a request: the base path of the connection and then `relPath`. The result stays on the origin
// and under the base path, or the call is refused.
function joinUnderBase(resolvedBaseUrl, relPath, code) {
  const basePrefix = resolvedBaseUrl.pathname.replace(/\/+$/, '');
  const suffix = !relPath || relPath === '/' ? '' : (relPath.startsWith('/') ? relPath : `/${relPath}`);
  const target = new URL(`${basePrefix}${suffix}` || '/', resolvedBaseUrl.origin);
  assertUnderBase(target, resolvedBaseUrl, code);
  return target;
}

function assertUnderBase(target, resolvedBaseUrl, code) {
  const basePrefix = resolvedBaseUrl.pathname.replace(/\/+$/, '');
  if (target.origin !== resolvedBaseUrl.origin) {
    throw apiError('The request left the configured origin.', 400, code);
  }
  if (basePrefix && target.pathname !== basePrefix && !target.pathname.startsWith(`${basePrefix}/`)) {
    throw apiError('The request left the configured base path.', 400, code);
  }
}

// The name of a query parameter the way a server can read it: without letter case, without "[…]" at its end
// (PHP and Rails read "key[]" as "key"), and with "." and spaces as "_" (PHP).
export function queryNameKey(name) {
  let text = String(name);
  try {
    text = decodeURIComponent(text);
  } catch {
    // Keep the raw name.
  }
  return text
    .normalize('NFKC')
    .trim()
    .toLowerCase()
    .replace(/(?:\[[^\]]*\])+$/, '')
    .replace(/\[.*$/, '')
    .replace(/[.\s]/g, '_');
}

function isScalar(value) {
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean';
}

// The query of a request: the parameters of the agent (or of the operation) first, then the parameters of the
// connection, so that a server that reads the last copy of a name reads the one that the owner configured.
function buildQuery({ target, resolvedBaseUrl, secretQueryParams, inlineQuery = '', entries = [], codes }) {
  const configured = [...resolvedBaseUrl.searchParams.entries()];
  const configuredKeys = new Set(configured.map(([k]) => queryNameKey(k)));
  const secretKeys = new Set([...secretQueryParams].map((k) => queryNameKey(k)));
  const assertName = (name) => {
    const key = queryNameKey(name);
    if (key === '_method') {
      throw apiError('Query parameter "_method" is not allowed. Use the tool for that HTTP method.', 400, codes.method);
    }
    if (secretKeys.has(key)) {
      throw apiError(`Query parameter "${name}" cannot override a configured credential parameter.`, 400, codes.query);
    }
    if (configuredKeys.has(key)) {
      throw apiError(`Query parameter "${name}" is set by the connection and cannot be changed.`, 400, codes.query);
    }
  };
  const out = [];
  if (inlineQuery) {
    for (const [k, v] of new URLSearchParams(inlineQuery).entries()) {
      assertName(k);
      out.push([k, v]);
    }
  }
  for (const [name, value, { replace = false } = {}] of entries) {
    assertName(name);
    if (replace) {
      for (let i = out.length - 1; i >= 0; i -= 1) if (out[i][0] === name) out.splice(i, 1);
    }
    out.push([name, value]);
  }
  const params = new URLSearchParams();
  for (const [k, v] of out) params.append(k, v);
  for (const [k, v] of configured) params.append(k, v);
  target.search = params.toString();
}

// Bracket form of an object value: name[key]=value, name[key][]=item. Depth is limited.
function bracketEntries(name, value, codes, depth = 0) {
  if (depth > MAX_QUERY_DEPTH) throw apiError(`Query parameter "${name}" is nested too deeply.`, 400, codes.query);
  if (value === undefined || value === null) return [];
  if (isScalar(value)) return [[name, String(value)]];
  if (Array.isArray(value)) {
    return value.flatMap((item) => (item === undefined || item === null ? [] : bracketEntries(`${name}[]`, item, codes, depth + 1)));
  }
  if (typeof value === 'object') {
    return Object.entries(value).flatMap(([k, v]) => bracketEntries(`${name}[${k}]`, v, codes, depth + 1));
  }
  throw apiError(`Query parameter "${name}" has a value that Loop cannot send.`, 400, codes.query);
}

// The query entries of one parameter. `style` follows OpenAPI (form, spaceDelimited, pipeDelimited,
// deepObject; explode). Without a style, an array repeats the name and an object takes the bracket form.
function queryParamEntries(name, value, style, codes) {
  if (value === undefined || value === null) return [];
  if (isScalar(value)) return [[name, String(value), { replace: true }]];
  if (Array.isArray(value)) {
    if (!value.every((item) => item === undefined || item === null || isScalar(item))) {
      if (!style) return bracketEntries(name, value, codes);
      throw apiError(`Query parameter "${name}" must be a list of plain values.`, 400, codes.query);
    }
    const items = value.filter((item) => item !== undefined && item !== null).map(String);
    if (!style || style.explode !== false) return items.map((item) => [name, item]);
    const sep = style.style === 'spaceDelimited' ? ' ' : style.style === 'pipeDelimited' ? '|' : ',';
    return [[name, items.join(sep), { replace: true }]];
  }
  if (typeof value === 'object') {
    if (style?.style === 'form' && style.explode !== false) {
      return Object.entries(value).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => {
        if (!isScalar(v)) throw apiError(`Query parameter "${name}.${k}" must be a plain value.`, 400, codes.query);
        return [k, String(v)];
      });
    }
    if (style?.style === 'form') {
      const flat = Object.entries(value).filter(([, v]) => v !== undefined && v !== null).flatMap(([k, v]) => {
        if (!isScalar(v)) throw apiError(`Query parameter "${name}.${k}" must be a plain value.`, 400, codes.query);
        return [k, String(v)];
      });
      return [[name, flat.join(','), { replace: true }]];
    }
    return bracketEntries(name, value, codes);
  }
  throw apiError(`Query parameter "${name}" has a value that Loop cannot send.`, 400, codes.query);
}

// A case-insensitive header list: one entry for each name.
function createHeaderList() {
  const map = new Map();
  return {
    set(name, value) { map.set(String(name).toLowerCase(), [String(name), String(value)]); },
    has(name) { return map.has(String(name).toLowerCase()); },
    get(name) { return map.get(String(name).toLowerCase())?.[1]; },
    delete(name) { map.delete(String(name).toLowerCase()); },
    toObject() { return Object.fromEntries([...map.values()]); },
  };
}

function assertHeaderText(name, value, code) {
  if (!HEADER_NAME_RE.test(name) || HEADER_VALUE_INVALID_RE.test(value) || value.length > 8192) {
    throw apiError(`Invalid header "${String(name).slice(0, 80)}".`, 400, code);
  }
}

// Agent and specification headers, then the connection's own headers, then the headers that Loop fixes:
// the body comes as it is (no compression), so the masking sees the bytes the agent would see.
function buildHeaders({ resolvedHeaders, extra = [], codes, allowAgentHeader }) {
  const headers = createHeaderList();
  headers.set('Accept', 'application/json');
  const configured = new Set(Object.keys(resolvedHeaders).map((k) => k.toLowerCase()));
  for (const [rawName, rawValue] of extra) {
    if (rawValue === undefined || rawValue === null) continue;
    const name = String(rawName).trim();
    const value = String(rawValue);
    assertHeaderText(name, value, codes.invalidHeader);
    const lower = name.toLowerCase();
    if (configured.has(lower) || headerNeverSent(lower) || (allowAgentHeader && !allowAgentHeader(lower))) {
      throw apiError(
        `Header "${name}" cannot be sent: it is a protected or configured header, or not one an agent may set (allowed: Accept, Accept-Language, Content-Type, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, Idempotency-Key, Prefer, Cache-Control, X-Request-Id, and *-Version headers).`,
        400,
        codes.header,
      );
    }
    headers.set(name, value);
  }
  for (const [k, v] of Object.entries(resolvedHeaders)) headers.set(k, v);
  headers.set('Accept-Encoding', 'identity');
  return headers;
}

const JSON_TYPE_RE = /^application\/(?:[\w.+-]+\+)?json\b|^text\/json\b/i;
const FORM_TYPE_RE = /^application\/x-www-form-urlencoded\b/i;
const MULTIPART_TYPE_RE = /^multipart\/form-data\b/i;

// A "_method" field turns a POST into a DELETE on Rails, Laravel and Symfony, past a tool that the owner turned
// off. Loop refuses it in an object body and in a string body of any type (JSON, form, multipart).
function assertNoMethodOverride(body, code) {
  const refuse = () => {
    throw apiError('Body field "_method" is not allowed. Use the tool for that HTTP method.', 400, code);
  };
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    if (Object.keys(body).some((k) => queryNameKey(k) === '_method')) refuse();
    return;
  }
  if (typeof body !== 'string') return;
  let parsed = null;
  try {
    parsed = JSON.parse(body);
  } catch {
    // Not JSON.
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Object.keys(parsed).some((k) => queryNameKey(k) === '_method')) refuse();
  for (const key of new URLSearchParams(body.trim()).keys()) {
    if (queryNameKey(key) === '_method') refuse();
  }
  if (/name\s*=\s*["']?\s*_method\b/i.test(body)) refuse();
}

function formEntries(value, codes) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw apiError('A form body must be an object of fields.', 400, codes.body);
  }
  return Object.entries(value).flatMap(([k, v]) => bracketEntries(k, v, codes));
}

function multipartBody(value, codes) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw apiError('A multipart body must be an object of fields.', 400, codes.body);
  }
  const boundary = `----LoopFormBoundary${randomBytes(12).toString('hex')}`;
  let out = '';
  for (const [name, raw] of Object.entries(value)) {
    const items = Array.isArray(raw) ? raw : [raw];
    for (const item of items) {
      if (item === undefined || item === null) continue;
      if (/[\r\n"]/.test(name)) throw apiError(`Form field name "${name.slice(0, 40)}" is not allowed.`, 400, codes.body);
      const text = isScalar(item) ? String(item) : JSON.stringify(item);
      if (text.includes(`--${boundary}`)) throw apiError('A form field holds the form boundary.', 400, codes.body);
      out += `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${text}\r\n`;
    }
  }
  out += `--${boundary}--\r\n`;
  return { body: out, contentType: `multipart/form-data; boundary=${boundary}` };
}

// The body of a request in the form of its content type: JSON (and every +json type), form, multipart, or a
// string sent as it is for another type.
function buildBody({ value, contentType, codes }) {
  assertNoMethodOverride(value, codes.method);
  const type = String(contentType || 'application/json').trim();
  if (FORM_TYPE_RE.test(type)) {
    if (typeof value === 'string') return { body: value, contentType: type };
    const params = new URLSearchParams();
    for (const [k, v] of formEntries(value, codes)) params.append(k, v);
    return { body: params.toString(), contentType: type };
  }
  if (MULTIPART_TYPE_RE.test(type)) {
    if (typeof value === 'string') {
      if (!/boundary=/i.test(type)) throw apiError('A multipart string body needs a Content-Type with its boundary.', 400, codes.body);
      return { body: value, contentType: type };
    }
    return multipartBody(value, codes);
  }
  if (JSON_TYPE_RE.test(type)) {
    return { body: typeof value === 'string' ? value : JSON.stringify(value), contentType: type };
  }
  if (typeof value !== 'string') {
    throw apiError(`A body of type "${type.slice(0, 60)}" must be a string.`, 400, codes.body);
  }
  return { body: value, contentType: type };
}

// ---------------------------------------------------------------------------------------------------------
// Response reader.

async function readLimitedBody(res, maxBytes, signal) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = typeof res.text === 'function' ? await res.text() : '';
    const buf = Buffer.from(text, 'utf8');
    return { bytes: buf.subarray(0, maxBytes), total: buf.length, truncated: buf.length > maxBytes };
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  const onAbort = () => { reader.cancel().catch(() => {}); };
  signal?.addEventListener?.('abort', onAbort, { once: true });
  try {
    for (;;) {
      if (signal?.aborted) throw signal.reason instanceof Error ? signal.reason : new Error('The API call was stopped.');
      const { value, done } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      chunks.push(chunk);
      total += chunk.length;
      if (total > maxBytes) {
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
    }
  } finally {
    signal?.removeEventListener?.('abort', onAbort);
  }
  if (signal?.aborted && !truncated) {
    throw signal.reason instanceof Error ? signal.reason : new Error('The API call was stopped.');
  }
  const all = Buffer.concat(chunks);
  return { bytes: all.subarray(0, maxBytes), total, truncated };
}

const BINARY_TYPE_RE = /^(?:image|audio|video|font)\/|^application\/(?:octet-stream|pdf|zip|gzip|x-gzip|x-tar|x-7z-compressed|wasm|vnd\.)/i;

// The text of a body, or null when it is not text Loop can mask: a compressed body, a binary type, a charset
// that Loop does not know, bytes that are not valid in the charset, or text with NUL characters (UTF-16 that
// the server did not name, which the masking would not match).
function decodeBody(bytes, { contentType, contentEncoding, truncated }) {
  if (contentEncoding && !/^\s*identity\s*$/i.test(contentEncoding)) return null;
  if (BINARY_TYPE_RE.test(contentType || '')) return null;
  const charsetMatch = /charset\s*=\s*"?([^";\s]+)/i.exec(contentType || '');
  const charset = charsetMatch ? charsetMatch[1].toLowerCase() : 'utf-8';
  let text;
  try {
    text = new TextDecoder(charset, { fatal: true }).decode(bytes, { stream: truncated });
  } catch {
    return null;
  }
  if (text.includes('\u0000')) return null;
  return text;
}

function shownHeaders(res, redactor) {
  const out = {};
  const headers = res.headers;
  if (!headers || typeof headers.forEach !== 'function') return out;
  headers.forEach((value, name) => {
    const lower = String(name).toLowerCase();
    if (!responseHeaderShown(lower)) return;
    out[lower] = redactor.redact(String(value).slice(0, 2000));
  });
  return out;
}

function finishResult(result, status, retryAfter) {
  Object.defineProperty(result, API_HTTP_STATUS, { value: status });
  if (status === 429) {
    // For the pause of lib/upstream-gate.mjs. Symbol keys stay out of the JSON that an agent gets.
    Object.defineProperty(result, UPSTREAM_HTTP_STATUS, { value: 429 });
    Object.defineProperty(result, UPSTREAM_RETRY_AFTER, { value: retryAfter ?? null });
  }
  return result;
}

export const API_HTTP_META = 'loop/http';

// One tool result for every transport. The body (masked, at most API_MAX_RESULT_BYTES) is the one text part,
// and a JSON object body is also structuredContent, as before (row rules, read checks and batch picks read it).
// The status, the shown headers and the flags are in _meta["loop/http"]; when there is no body to show (an empty
// answer, a binary or cut body) the text tells them too.
async function readApiResponse(res, { redactor, secretValues, method, signal, graphql = false }) {
  const status = res.status;
  const headers = shownHeaders(res, redactor);
  const contentType = res.headers?.get?.('content-type') || '';
  const contentEncoding = res.headers?.get?.('content-encoding') || '';
  const noBody = method === 'HEAD' || status === 204 || status === 205 || status === 304;
  let bodyText = '';
  let binary = false;
  let truncated = false;
  let totalBytes = 0;
  if (!noBody) {
    const read = await readLimitedBody(res, API_MAX_RESULT_BYTES, signal);
    truncated = read.truncated;
    totalBytes = read.total;
    const decoded = read.bytes.length ? decodeBody(read.bytes, { contentType, contentEncoding, truncated }) : '';
    if (decoded === null) {
      binary = true;
    } else {
      let text = decoded;
      if (truncated && secretValues.length) {
        // A key cut in two at the end of the shown part would not match the masking: drop that end.
        const guard = Math.max(...secretValues.map((v) => String(v).length)) * 4 + 16;
        text = text.slice(0, Math.max(0, text.length - guard));
      }
      bodyText = redactor.redact(text);
    }
  } else if (typeof res.body?.cancel === 'function') {
    await res.body.cancel().catch(() => {});
  }
  const ok = status >= 200 && status < 300;
  const meta = {
    status,
    ok,
    headers,
    ...(truncated ? { truncated: true, shownBytes: API_MAX_RESULT_BYTES } : {}),
    ...(binary ? { binary: true, bytes: totalBytes } : {}),
  };
  let text = bodyText;
  if (binary) {
    text = `[The API answered HTTP ${status} with ${truncated ? 'more than ' : ''}${totalBytes} bytes of ${contentEncoding ? `${contentEncoding}-encoded ` : ''}${contentType || 'unknown'} data that is not text Loop can show.] ${JSON.stringify({ http: meta })}`;
  } else if (!text) {
    text = `HTTP ${status} ${JSON.stringify({ http: meta })}`;
  } else if (truncated) {
    text = `${text}\n[Loop cut this answer at ${API_MAX_RESULT_BYTES} bytes of ${totalBytes > API_MAX_RESULT_BYTES ? 'more than that' : totalBytes}. ${JSON.stringify({ http: meta })}]`;
  }
  let parsed = null;
  if (!binary && !truncated && bodyText) {
    try { parsed = JSON.parse(bodyText); } catch { /* not JSON */ }
  }
  let isError = !ok;
  if (graphql && Array.isArray(parsed?.errors) && parsed.errors.length > 0) isError = true;
  const result = {
    content: [{ type: 'text', text }],
    ...(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? { structuredContent: parsed } : {}),
    _meta: { [API_HTTP_META]: meta },
    isError,
  };
  return finishResult(result, status, res.headers?.get?.('retry-after') ?? null);
}

function redirectResult(res, { redactor, reason }) {
  const status = res.status;
  const headers = shownHeaders(res, redactor);
  const location = headers.location || '';
  const meta = { status, ok: false, redirect: true, headers };
  const text = `The API answered HTTP ${status}, a redirect${location ? ` to ${location}` : ''}. Loop did not follow it: ${reason} ${JSON.stringify({ http: meta })}`;
  if (typeof res.body?.cancel === 'function') res.body.cancel().catch(() => {});
  return finishResult({
    content: [{ type: 'text', text }],
    _meta: { [API_HTTP_META]: meta },
    isError: true,
  }, status, null);
}

// ---------------------------------------------------------------------------------------------------------

// A connection credential goes only to a destination its Vault item allows (lib/sink.mjs): an item with a
// binding (allowedSinks) that does not name this connection is refused, whatever wrote the connection.
const REST_CODES = {
  path: 'REST_PATH_ESCAPE', query: 'REST_QUERY_BLOCKED', method: 'REST_METHOD_BLOCKED', header: 'REST_HEADER_BLOCKED',
  invalidHeader: 'REST_INVALID_HEADERS', body: 'REST_INVALID_BODY',
};
const OPENAPI_CODES = {
  path: 'OPENAPI_PATH_ESCAPE', query: 'OPENAPI_QUERY_BLOCKED', method: 'OPENAPI_METHOD_BLOCKED', header: 'OPENAPI_HEADER_BLOCKED',
  invalidHeader: 'OPENAPI_HEADER_BLOCKED', body: 'OPENAPI_INVALID_BODY',
};
const GRAPHQL_CODES = {
  path: 'GRAPHQL_PATH_ESCAPE', query: 'GRAPHQL_QUERY_BLOCKED', method: 'GRAPHQL_METHOD_BLOCKED', header: 'GRAPHQL_HEADER_BLOCKED',
  invalidHeader: 'GRAPHQL_HEADER_BLOCKED', body: 'GRAPHQL_INVALID_BODY',
};

function restMethodOf(toolName, args, conn) {
  if (toolName === 'rest_read') {
    const method = String(args.method || 'GET').trim().toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      throw apiError(`rest_read only allows GET or HEAD (${method} is not allowed). Use rest_write or rest_delete.`, 400, 'REST_METHOD_BLOCKED');
    }
    return method;
  }
  if (toolName === 'rest_write') {
    const method = String(args.method || '').trim().toUpperCase();
    if (method !== 'POST' && method !== 'PUT' && method !== 'PATCH') {
      throw apiError(`rest_write only allows POST, PUT, or PATCH (${method || 'missing'} is not allowed).`, 400, 'REST_METHOD_BLOCKED');
    }
    return method;
  }
  if (toolName === 'rest_delete') return 'DELETE';
  throw apiError(`Unknown REST tool "${toolName}" on "${conn.id}".`, 404);
}

// The REST request of one call: { method, target, headers, body }.
function buildRestRequest({ toolName, args, conn, resolvedBaseUrl, secretQueryParams, resolvedHeaders }) {
  const method = restMethodOf(toolName, args, conn);
  const rawPath = args.path;
  if (typeof rawPath !== 'string') throw apiError('REST "path" argument must be a string.', 400, 'REST_INVALID_PATH');
  if (
    CONTROL_RE.test(rawPath) ||
    rawPath.includes('\\') ||
    rawPath.includes('#') ||
    /%5c/i.test(rawPath) ||
    /%00/i.test(rawPath) ||
    rawPath.startsWith('//') ||
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath)
  ) {
    throw apiError('REST path must be a relative path without a scheme, host, fragment, or backslashes.', 400, 'REST_PATH_ESCAPE');
  }
  const qIdx = rawPath.indexOf('?');
  const pathPart = qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);
  const inlineQuery = qIdx === -1 ? '' : rawPath.slice(qIdx + 1);
  assertSafePath(pathPart, REST_CODES.path);
  const target = joinUnderBase(resolvedBaseUrl, pathPart, REST_CODES.path);

  const entries = [];
  if (args.query !== undefined && args.query !== null) {
    if (typeof args.query !== 'object' || Array.isArray(args.query)) {
      throw apiError('REST "query" argument must be an object.', 400, 'REST_INVALID_QUERY');
    }
    for (const [k, v] of Object.entries(args.query)) entries.push(...queryParamEntries(k, v, null, REST_CODES));
  }
  buildQuery({ target, resolvedBaseUrl, secretQueryParams, inlineQuery, entries, codes: REST_CODES });

  let extra = [];
  if (args.headers !== undefined && args.headers !== null) {
    if (typeof args.headers !== 'object' || Array.isArray(args.headers)) {
      throw apiError('REST "headers" argument must be an object.', 400, 'REST_INVALID_HEADERS');
    }
    extra = Object.entries(args.headers);
  }
  const headers = buildHeaders({ resolvedHeaders, extra, codes: REST_CODES, allowAgentHeader: agentHeaderAllowed });

  let body;
  if (args.body !== undefined && args.body !== null && method !== 'GET' && method !== 'HEAD') {
    const built = buildBody({ value: args.body, contentType: headers.get('content-type'), codes: REST_CODES });
    body = built.body;
    headers.set('Content-Type', built.contentType);
  }
  return { method, target, headers: headers.toObject(), body, codes: REST_CODES };
}

function buildOpenApiRequest({ toolName, args, conn, resolvedBaseUrl, secretQueryParams, resolvedHeaders }) {
  const op = conn.apiOperations?.[toolName];
  if (!op || !Object.hasOwn(conn.apiOperations, toolName)) {
    throw apiError(`Unknown OpenAPI operation "${toolName}" on "${conn.id}".`, 404);
  }
  const method = String(op.method || 'GET').toUpperCase();
  let resolvedPath = String(op.path || '');
  for (const paramName of op.pathParams || []) {
    const val = args[paramName];
    if (val === undefined || val === null || val === '') {
      throw apiError(`Missing required path parameter "${paramName}".`, 400);
    }
    const strVal = String(val);
    if (!SAFE_PATH_SEGMENT_RE.test(strVal) || strVal.includes('/') || strVal.includes('\\') || strVal.includes('..') || /%2[ef]/i.test(strVal)) {
      throw apiError(`Path parameter "${paramName}" contains disallowed path-escape characters.`, 400, 'OPENAPI_PATH_ESCAPE');
    }
    try {
      assertSafePathSegment(strVal, 'OPENAPI_PATH_ESCAPE');
    } catch {
      throw apiError(`Path parameter "${paramName}" contains disallowed path-escape characters.`, 400, 'OPENAPI_PATH_ESCAPE');
    }
    resolvedPath = resolvedPath.replaceAll(`{${paramName}}`, encodeURIComponent(strVal));
  }
  assertSafePath(resolvedPath, OPENAPI_CODES.path);
  const target = joinUnderBase(resolvedBaseUrl, resolvedPath, OPENAPI_CODES.path);

  const styles = op.queryStyles && typeof op.queryStyles === 'object' ? op.queryStyles : {};
  const entries = [];
  for (const qName of op.queryParams || []) {
    if (args[qName] === undefined || args[qName] === null) continue;
    const style = Object.hasOwn(styles, qName) ? styles[qName] : null;
    entries.push(...queryParamEntries(qName, args[qName], style, OPENAPI_CODES));
  }
  buildQuery({ target, resolvedBaseUrl, secretQueryParams, entries, codes: OPENAPI_CODES });

  const extra = (op.headerParams || []).map((hName) => [hName, args[hName]]);
  const headers = buildHeaders({ resolvedHeaders, extra, codes: OPENAPI_CODES });

  let body;
  if (op.hasBody && args.body !== undefined && args.body !== null && method !== 'GET' && method !== 'HEAD') {
    const built = buildBody({ value: args.body, contentType: op.bodyContentType || 'application/json', codes: OPENAPI_CODES });
    body = built.body;
    headers.set('Content-Type', built.contentType);
  }
  return { method, target, headers: headers.toObject(), body, codes: OPENAPI_CODES };
}

function buildGraphqlRequest({ toolName, args, resolvedBaseUrl, secretQueryParams, resolvedHeaders }) {
  const query = String(args.query || '').trim();
  if (!query) throw apiError('GraphQL "query" argument is required.', 400);
  if (toolName === 'graphql_query') assertReadOnlyGraphqlDocument(query, args.operationName);
  if (args.variables !== undefined && args.variables !== null && (typeof args.variables !== 'object' || Array.isArray(args.variables))) {
    throw apiError('GraphQL "variables" must be an object.', 400, 'GRAPHQL_INVALID_QUERY');
  }
  const target = new URL(resolvedBaseUrl.href);
  assertUnderBase(target, resolvedBaseUrl, GRAPHQL_CODES.path);
  buildQuery({ target, resolvedBaseUrl, secretQueryParams, codes: GRAPHQL_CODES });
  const headers = buildHeaders({ resolvedHeaders, codes: GRAPHQL_CODES });
  const built = buildBody({
    value: {
      query,
      ...(args.variables ? { variables: args.variables } : {}),
      ...(args.operationName ? { operationName: args.operationName } : {}),
    },
    contentType: 'application/json',
    codes: GRAPHQL_CODES,
  });
  headers.set('Content-Type', built.contentType);
  return { method: 'POST', target, headers: headers.toObject(), body: built.body, codes: GRAPHQL_CODES };
}

// A same-origin redirect of a GET or HEAD is followed when its target keeps every lock: under the base path,
// with safe segments, and with the query parameters of the connection.
function redirectTarget(res, request, resolvedBaseUrl) {
  const location = res.headers?.get?.('location');
  if (!location) return { reason: 'the answer has no Location.' };
  if (request.method !== 'GET' && request.method !== 'HEAD') return { reason: `Loop follows a redirect of GET or HEAD only, not of ${request.method}.` };
  let next;
  try {
    next = new URL(location, request.target);
  } catch {
    return { reason: 'its Location is not a valid address.' };
  }
  if (next.origin !== resolvedBaseUrl.origin) return { reason: 'it goes to another origin.' };
  try {
    assertSafePath(next.pathname, request.codes.path);
    assertUnderBase(next, resolvedBaseUrl, request.codes.path);
  } catch {
    return { reason: 'it leaves the configured base path.' };
  }
  next.hash = '';
  for (const [k, v] of resolvedBaseUrl.searchParams.entries()) {
    if (!next.searchParams.getAll(k).includes(v)) next.searchParams.append(k, v);
  }
  return { url: next };
}

// ---------------------------------------------------------------------------------------------------------
// Retry identity for the API: Idempotency-Key (lib/idempotency-key.mjs).

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

// ---------------------------------------------------------------------------------------------------------
// The OAuth grant of a web API connection (a provider of lib/oauth-providers.mjs, or a discovered server).

function oauthAccessFor({ conn, vault, policy, options }) {
  const store = options?.store && typeof options.store.updateIf === 'function' ? options.store : null;
  const origin = (() => {
    try { return new URL(conn.url).origin.toLowerCase(); } catch { return null; }
  })();
  const mark = async (patch) => {
    if (!store) return;
    await store.updateIf(conn.id, (latest) => sameOAuthGrant(latest, conn.oauth, origin), patch).catch(() => null);
  };
  return {
    signInRequired: () => mark({ authRequired: true, lastError: 'Sign in required.' }),
    // force: the API refused the access token that Loop has, so renew it whatever its end time says.
    get: (force = false) => ensureFreshOAuthAccess(conn, vault, {
      store,
      network: options?.network || policy.oauthNetwork(conn.url),
      selfIdentity: options?.selfIdentity ?? policy.selfIdentity ?? null,
      force,
      now: options?.now,
      env: options?.env,
      deploymentOAuthApps: options?.deploymentOAuthApps,
      persist: store
        ? (refreshed) => persistRefreshedGrant(store, vault, conn, refreshed)
        : (typeof options?.onRefreshed === 'function' ? options.onRefreshed : undefined),
      onRevoked: () => mark({ authRequired: true, lastError: 'Sign in required.' }),
      onClientRejected: () => mark({
        authRequired: true,
        lastError: 'The service refused Loop’s OAuth client. Sign in again to register a fresh client.',
      }),
    }),
  };
}

// A caller can give its own fetch, and the rules of the outbound policy hold for it too: the address of each request,
// no redirect that it follows by itself, and the origin of each answer. (A redirect comes back as it is: redirectTarget.)
function fetchUnderPolicy(fetchImpl, policy, baseUrl) {
  return async (href, init) => {
    const url = policy.assertConnectionUrl(href);
    if (url.origin !== baseUrl.origin) throw apiError('Outbound request must stay on the allowed origin.', 403, 'API_ORIGIN_BLOCKED');
    const res = await fetchImpl(url.href, { ...init, redirect: 'manual' });
    // A fetch that followed a redirect went around the checks of each hop, also when it stayed on the origin.
    const answeredElsewhere = res?.redirected === true || (Boolean(res?.url) && !sameOrigin(res.url, baseUrl));
    if (answeredElsewhere) {
      await Promise.resolve(res.body?.cancel?.()).catch(() => {});
      throw apiError('The request was sent on to another address, so Loop did not read the answer.', 403, 'API_ORIGIN_BLOCKED');
    }
    return res;
  };
}

function sameOrigin(href, baseUrl) {
  try { return new URL(href).origin === baseUrl.origin; } catch { return false; }
}

function vaultSealedError(conn) {
  return loopError(`Loop cannot open its Vault now, so the call of "${conn.name || conn.id}" did not run.`, {
    code: 'VAULT_SEALED',
    status: 503,
    recovery: { action: 'ask_user', instructions: 'Nothing was sent. Tell the user that the Vault of this Loop is sealed: the person who runs the server must set its key-encryption key.' },
  });
}

// The saved keys of a connection, or an error and no request: with a key that is not there, the API would get the
// text "{{vault:KEY}}" in place of the key.
async function connectionSecrets(conn, vault, keys) {
  let values;
  try {
    values = vault ? await readSecrets(vault, keys, { forConnection: true }) : new Map();
  } catch (err) {
    throw err?.code === 'VAULT_SEALED' ? vaultSealedError(conn) : err;
  }
  await assertSecretsResolved(conn, vault, keys, values);
  return values;
}

async function assertSecretsResolved(conn, vault, keys, values) {
  const missing = keys.filter((key) => !values.has(key));
  if (missing.length === 0) return;
  // readSecrets takes a Vault that it cannot open for a Vault without the key: ask the Vault which one it is.
  for (const key of missing) {
    const sealed = Boolean(vault) && await Promise.resolve()
      .then(() => (typeof vault.getForConnection === 'function' ? vault.getForConnection(key) : vault.get(key)))
      .then(() => false, (err) => err?.code === 'VAULT_SEALED');
    if (sealed) throw vaultSealedError(conn);
  }
  throw loopError(`The saved key ${missing.map((key) => `"${key}"`).join(', ')} of "${conn.name || conn.id}" is not in the Loop Vault, so the call did not run.`, {
    code: 'VAULT_SECRET_MISSING',
    status: 409,
    keys: missing,
    recovery: { action: 'ask_user', instructions: 'Nothing was sent. Ask the user to add the key again on the page of this connection in Loop, then call again.' },
  });
}

/**
 * Runs one tool call of a web API connection (REST, OpenAPI, GraphQL).
 *
 * `oauth`: how to keep the OAuth grant of the connection: { store } saves a renewed grant in the
 * connection record (or onRefreshed(refreshed) does); `network`, `selfIdentity`, `env` and
 * `deploymentOAuthApps` go to lib/oauth.mjs. Without it a renewed token is still used and kept in the Vault.
 * `operationId`: the operation ID of the caller (retry identity). With it, a REST or OpenAPI request
 * that writes (POST, PUT, PATCH, DELETE) gets an Idempotency-Key header, unless the caller set one.
 * Its scope is `idempotencyScope`, else the ID of `agent`, else "owner".
 */
export async function executeApiTransportTool({
  conn,
  toolName,
  args = {},
  vault = null,
  outboundPolicy = null,
  extraSecrets = [],
  signal = null,
  fetchImpl = null,
  timeoutMs = API_REQUEST_TIMEOUT_MS, // for tests; callers keep the default
  oauth = null,
  operationId = null,
  idempotencyScope = undefined,
  agent = null,
} = {}) {
  const policy = outboundPolicy || createOutboundPolicy({ personal: false });
  const baseUrl = policy.assertConnectionUrl(conn.url);
  const safeFetch = fetchImpl
    ? fetchUnderPolicy(fetchImpl, policy, baseUrl)
    : policy.createFetchForUrl(baseUrl, {
        allowedOrigin: baseUrl.origin,
        returnRedirect: true,
        // Loop reads at most API_MAX_RESULT_BYTES and stops the body after that.
        maxResponseBytes: 0,
      });

  // Resolve only configured connection credentials (headers/url). Never resolve
  // {{vault:...}} placeholders from untrusted runtime tool arguments here; the
  // authorized MCP gateway handles argument secret grants, sinks, and Guard checks.
  const normalizedConnUrl = normalizeEncodedVaultRefs(conn.url || '');
  const secretKeys = [...new Set([
    ...findSecretRefs(conn.headers || {}),
    ...findSecretRefs(normalizedConnUrl),
  ])];
  // The destination of each item is checked here; the method and the path of each request below.
  const secretsGuard = await secretsGuardFor(vault, conn, secretKeys);
  const secretMap = await connectionSecrets(conn, vault, secretKeys);
  const resolvedHeaders = fillSecretRefs(conn.headers || {}, secretMap);
  const { url: resolvedBaseUrl, secretQueryParams } = resolveUrlPathAndQuerySecrets(baseUrl, secretMap);
  const resolvedArgs = args && typeof args === 'object' ? args : {};
  const secretValues = [...secretMap.values(), ...(Array.isArray(extraSecrets) ? extraSecrets : [])]
    .filter((v) => typeof v === 'string' && v.length > 0);
  let redactor = createRedactor(secretValues);
  const maskMore = (values) => {
    const fresh = values.filter((v) => typeof v === 'string' && v.length > 0 && !secretValues.includes(v));
    if (!fresh.length) return;
    secretValues.push(...fresh);
    redactor = createRedactor(secretValues);
  };

  // The OAuth grant of the connection gives the Authorization header, unless the owner configured one.
  const hasOwnAuthorization = Object.keys(resolvedHeaders).some((k) => k.toLowerCase() === 'authorization' && Boolean(resolvedHeaders[k]));
  const oauthAccess = !hasOwnAuthorization && conn.oauth?.accessTokenVaultKey && vault
    ? oauthAccessFor({ conn, vault, policy, options: oauth })
    : null;
  let sentOAuthToken = false;
  if (oauthAccess) {
    const access = await oauthAccess.get(false);
    maskMore(access.secrets);
    if (access.state === 'ready') {
      for (const k of Object.keys(resolvedHeaders)) if (k.toLowerCase() === 'authorization') delete resolvedHeaders[k];
      resolvedHeaders.Authorization = `Bearer ${access.accessToken}`;
      sentOAuthToken = true;
    } else if (access.state === 'expired') {
      await oauthAccess.signInRequired();
      throw apiError(`The sign-in of "${conn.name || conn.id}" is at its end and Loop could not renew it. Sign in again in Loop.`, 401, 'OAUTH_SIGN_IN_REQUIRED');
    } else if (access.state === 'changed') {
      throw apiError(`The sign-in of "${conn.name || conn.id}" changed during this call. Try the call again.`, 409, 'OAUTH_GRANT_CHANGED');
    }
  }

  // One deadline for the whole call (redirects and the body too), also when the caller passes its own signal.
  const limitMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, API_REQUEST_TIMEOUT_MS) : API_REQUEST_TIMEOUT_MS;
  const deadline = AbortSignal.timeout(limitMs);
  const callSignal = signal ? AbortSignal.any([signal, deadline]) : deadline;

  try {
    const input = { toolName, args: resolvedArgs, conn, resolvedBaseUrl, secretQueryParams, resolvedHeaders };
    const request = conn.transport === 'graphql'
      ? buildGraphqlRequest(input)
      : conn.transport === 'rest'
        ? buildRestRequest(input)
        : buildOpenApiRequest(input);

    const cleanOperationId = typeof operationId === 'string' && operationId.trim() ? operationId.trim() : null;
    if (
      cleanOperationId &&
      conn.transport !== 'graphql' &&
      MUTATING_METHODS.has(request.method) &&
      !Object.keys(request.headers).some((k) => k.toLowerCase() === IDEMPOTENCY_KEY_HEADER.toLowerCase())
    ) {
      request.headers[IDEMPOTENCY_KEY_HEADER] = buildIdempotencyKey(
        idempotencyScope ?? (agent?.id || 'owner'),
        cleanOperationId,
      );
    }

    let url = request.target;
    let renewedAfterRefusal = false;
    for (let hop = 0; ; hop += 1) {
      // A Vault item with request limits goes only with the methods and to the paths of its binding.
      secretsGuard.assertRequest({ method: request.method, path: url.pathname });
      const res = await safeFetch(url.href, {
        method: request.method,
        headers: request.headers,
        ...(request.body !== undefined ? { body: request.body } : {}),
        redirect: 'manual',
        signal: callSignal,
      });
      // The API refused the access token before its end time (a clock that differs, a token taken back):
      // renew it once and send the request again. A 401 means that the API did not do the request.
      if (res.status === 401 && sentOAuthToken && !renewedAfterRefusal) {
        renewedAfterRefusal = true;
        const access = await oauthAccess.get(true);
        maskMore(access.secrets);
        if (access.state === 'ready' && access.refreshed) {
          if (typeof res.body?.cancel === 'function') await res.body.cancel().catch(() => {});
          request.headers.Authorization = `Bearer ${access.accessToken}`;
          hop -= 1;
          continue;
        }
      }
      if (res.status >= 300 && res.status < 400 && res.status !== 304) {
        const next = redirectTarget(res, { ...request, target: url }, resolvedBaseUrl);
        if (next.url && hop < MAX_REDIRECTS) {
          if (typeof res.body?.cancel === 'function') await res.body.cancel().catch(() => {});
          url = next.url;
          continue;
        }
        return redirectResult(res, { redactor, reason: next.reason || `more than ${MAX_REDIRECTS} redirects.` });
      }
      return await readApiResponse(res, {
        redactor,
        secretValues,
        method: request.method,
        signal: callSignal,
        graphql: conn.transport === 'graphql',
      });
    }
  } catch (err) {
    const timedOut = deadline.aborted && !(signal?.aborted);
    const message = timedOut
      ? `The API did not finish its answer within ${Math.round(limitMs / 100) / 10} seconds.`
      : String(err?.message || 'API request failed.');
    throw Object.assign(new Error(redactor.redact(message)), {
      status: err?.status || (timedOut ? 504 : 502),
      code: err?.code && typeof err.code === 'string' && !/^E[A-Z]+$/.test(err.code) ? err.code : (timedOut ? 'API_TIMEOUT' : 'API_EXEC_ERROR'),
      // Which part of a Vault binding refused the request (lib/sink.mjs): "method", "path" or "request".
      ...(typeof err?.dimension === 'string' ? { dimension: err.dimension } : {}),
    });
  }
}
