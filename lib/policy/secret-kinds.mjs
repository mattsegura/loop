// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Two kinds of Vault item (docs/arch-v2/PLAN.md, step 1.7):
//
// - connection_auth: a credential in the settings of a Connection (a header, an environment value,
//   the URL). Only the adapter of the Connection reads it. It never goes into a tool argument, so an
//   agent cannot copy it into, for example, the text of a public issue on the same service.
// - explicit_arg_secret: a value that an agent can put into a tool argument with {{vault:KEY}}. Loop
//   fills it at once only where the owner bound it: one destination, one tool, one argument path.
//   Any other place needs the approval of the owner for each call. It never goes into the settings
//   of a Connection.
//
// An item without a kind (made before the kinds) is a connection_auth item when a Connection uses it,
// and an explicit_arg_secret item when no Connection uses it.

export const SECRET_KINDS = Object.freeze(['connection_auth', 'explicit_arg_secret']);
export const MAX_ARG_BINDINGS = 32;
const MAX_TOOL_CHARS = 200;
const MAX_PATH_CHARS = 512;
const MAX_SINK_CHARS = 2048;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const PLACEHOLDER_RE = /\{\{vault:([A-Za-z0-9_.-]{1,100})(?::code)?\}\}/g;

function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 });
}

/** A kind from user input: one of SECRET_KINDS, or null for "no kind". Other text is refused. */
export function normalizeSecretKind(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  const kind = String(raw).trim();
  if (!SECRET_KINDS.includes(kind)) {
    throw badRequest(`A Vault item kind is "connection_auth" or "explicit_arg_secret".`);
  }
  return kind;
}

/** The kind that Loop applies to an item. `usedByConnection`: a Connection setting refers to it. */
export function secretKindOf(meta, usedByConnection) {
  if (meta?.kind === 'connection_auth' || meta?.kind === 'explicit_arg_secret') return meta.kind;
  return usedByConnection ? 'connection_auth' : 'explicit_arg_secret';
}

const escapePointer = (part) => String(part).replaceAll('~', '~0').replaceAll('/', '~1');

/**
 * The places of Vault references in tool arguments: [{ key, path }], with `path` a JSON pointer
 * (RFC 6901) to the string that holds the reference.
 */
export function findSecretRefPaths(value) {
  const found = [];
  const seen = new Set();
  const visit = (node, path) => {
    if (typeof node === 'string') {
      if (!node.includes('{{vault:')) return;
      const keys = new Set([...node.matchAll(PLACEHOLDER_RE)].map((m) => m[1]));
      for (const key of keys) found.push({ key, path });
      return;
    }
    if (!node || typeof node !== 'object' || seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      node.forEach((item, i) => visit(item, `${path}/${i}`));
      return;
    }
    for (const [k, v] of Object.entries(node)) visit(v, `${path}/${escapePointer(k)}`);
  };
  visit(value, '');
  return found;
}

const ARRAY_INDEX_SEGMENT_RE = /^(?:0|[1-9]\d*)$/;

function validPointer(path) {
  return typeof path === 'string' &&
    path.startsWith('/') &&
    path.length <= MAX_PATH_CHARS &&
    !CONTROL_RE.test(path) &&
    !/~[^01]|~$/.test(path);
}

// Normalizes numeric array segments in a JSON Pointer to `*` (for example `/items/0/card` -> `/items/*/card`),
// while keeping every object property name exact so same-sink field confusion stays impossible.
export function wildcardArrayPointer(pointer) {
  if (!validPointer(pointer)) return null;
  const parts = pointer.split('/');
  for (let i = 1; i < parts.length; i += 1) {
    if (ARRAY_INDEX_SEGMENT_RE.test(parts[i])) parts[i] = '*';
  }
  return parts.join('/');
}

/**
 * True when a stored argument-binding pointer permits `callPath`:
 * - Exact string match (`bindingPath === callPath`), OR
 * - Same length and identical non-numeric segments, where `*` or a numeric array index in
 *   `bindingPath` matches a numeric array index in `callPath`.
 * Never matches across different object keys or different depths.
 */
export function argPointerMatches(bindingPath, callPath) {
  if (bindingPath === callPath) return true;
  if (!validPointer(bindingPath) || !validPointer(callPath)) return false;
  const bp = bindingPath.split('/');
  const cp = callPath.split('/');
  if (bp.length !== cp.length) return false;
  for (let i = 1; i < bp.length; i += 1) {
    if (bp[i] === cp[i]) continue;
    const bindingIsArraySlot = bp[i] === '*' || ARRAY_INDEX_SEGMENT_RE.test(bp[i]);
    if (bindingIsArraySlot && ARRAY_INDEX_SEGMENT_RE.test(cp[i])) continue;
    return false;
  }
  return true;
}

const BINDING_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * The HTTP path of a request of a REST tool, in the form a binding holds: the path without its query,
 * one slash at the start, no slash at the end, and no empty segments. null when it is not a usable path.
 */
export function normalizeRequestPath(raw) {
  if (typeof raw !== 'string') return null;
  const q = raw.indexOf('?');
  const pathOnly = (q === -1 ? raw : raw.slice(0, q)).trim();
  if (pathOnly.length > MAX_PATH_CHARS || CONTROL_RE.test(pathOnly) || pathOnly.includes('#')) return null;
  const segments = pathOnly.split('/').filter(Boolean);
  return `/${segments.join('/')}`;
}

/**
 * Argument bindings from stored data or from the owner: [{ sink, tool, path, connectionId?, method?, requestPath? }].
 * `method` and `requestPath` bind an item to one HTTP request of a REST tool (rest_read, rest_write, rest_delete).
 * `sink` is the sink key of the destination (lib/policy/sink.mjs). Duplicates go; bad entries are refused.
 */
export function normalizeArgBindings(raw) {
  if (raw === null || raw === undefined) return [];
  if (!Array.isArray(raw)) throw badRequest('Argument bindings must be a list.');
  const out = [];
  const seen = new Set();
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw badRequest('Each argument binding must be an object.');
    const sink = typeof entry.sink === 'string' ? entry.sink.trim() : '';
    const tool = typeof entry.tool === 'string' ? entry.tool.trim() : '';
    const path = typeof entry.path === 'string' ? entry.path : '';
    if (!sink || sink.length > MAX_SINK_CHARS || CONTROL_RE.test(sink)) throw badRequest('An argument binding needs a destination.');
    if (!tool || tool.length > MAX_TOOL_CHARS || CONTROL_RE.test(tool)) throw badRequest('An argument binding needs a tool name.');
    if (!validPointer(path)) throw badRequest('An argument path is a JSON pointer such as "/card/number".');
    const id = `${sink}\n${tool}\n${path}`;
    const connectionId = typeof entry.connectionId === 'string' && entry.connectionId.trim() && entry.connectionId.length <= 200
      ? entry.connectionId.trim()
      : null;
    let method = null;
    if (entry.method !== undefined && entry.method !== null && entry.method !== '') {
      method = String(entry.method).trim().toUpperCase();
      if (!BINDING_METHODS.has(method)) throw badRequest('An argument binding method is GET, HEAD, POST, PUT, PATCH or DELETE.');
    }
    let requestPath = null;
    if (entry.requestPath !== undefined && entry.requestPath !== null && entry.requestPath !== '') {
      requestPath = normalizeRequestPath(entry.requestPath);
      if (!requestPath) throw badRequest('An argument binding request path is a path such as "/v1/charges".');
    }
    const fullId = `${id}\n${method || ''}\n${requestPath || ''}`;
    if (seen.has(fullId)) continue;
    seen.add(fullId);
    out.push({
      sink,
      tool,
      path,
      ...(connectionId ? { connectionId } : {}),
      ...(method ? { method } : {}),
      ...(requestPath ? { requestPath } : {}),
    });
  }
  if (out.length > MAX_ARG_BINDINGS) throw badRequest(`A Vault item can have at most ${MAX_ARG_BINDINGS} argument bindings.`);
  return out;
}

/**
 * True when one of the bindings allows this destination, tool and argument path. `request` ({ method, path })
 * is given for a REST tool, whose one tool name covers every endpoint: then only a binding that names this
 * HTTP method and path matches, so a binding never lets the value go to another endpoint of the same site.
 */
export function argBindingMatches(bindings, { sink, tool, path, request = null }) {
  if (!Array.isArray(bindings) || !sink || !tool) return false;
  const reqMethod = request ? String(request.method || '').toUpperCase() : null;
  const reqPath = request ? normalizeRequestPath(request.path) : null;
  if (request && (!reqMethod || !reqPath)) return false;
  return bindings.some((b) => {
    if (!b || b.sink !== sink || b.tool !== tool || !argPointerMatches(b.path, path)) return false;
    if (request) return b.method === reqMethod && b.requestPath === reqPath;
    return !b.method && !b.requestPath;
  });
}

/**
 * The places where a call puts these secrets, as the bindings that would allow each of them: [{ key, …binding }].
 * The gateway keeps them with its question: an "Always" of the owner makes them real.
 */
export function argBindingsOfCall({ keys, sink, connectionId, tool, args, request = null }) {
  if (!sink || !tool) return [];
  const requestPath = request ? normalizeRequestPath(request.path) : null;
  if (request && (!request.method || !requestPath)) return [];
  return findSecretRefPaths(args)
    .filter((place) => keys.includes(place.key))
    .map(({ key, path }) => ({ key, sink, connectionId, tool, path, ...(request ? { method: request.method, requestPath } : {}) }));
}

/** The error for an item for tool arguments that a Connection setting refers to. */
export function argOnlyError(key) {
  return Object.assign(
    new Error(`Vault item "${key}" is for tool arguments only, so a Connection setting cannot use it. In the Vault, the owner can take away the places where Loop does not ask about it.`),
    { status: 400, code: 'VAULT_ARG_ONLY' },
  );
}
