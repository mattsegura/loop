// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// OAuth scopes of upstream tools: what a sign-in granted, what a tool says it needs, and how an
// upstream says "this token may not do that" (RFC 6750 `insufficient_scope`).
//
// Pure functions only, so lib/store.mjs can use them without an import cycle. The answer that an
// agent gets for a refused call is built in lib/mcp/scope-step-up.mjs.

export const MAX_SCOPES = 100;
const MAX_SCOPE_CHARS = 200;
// RFC 6749 section 3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E )
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// A list of scope tokens from a list or from the space-separated text of OAuth. Order is kept.
export function normalizeScopeList(raw) {
  const parts = Array.isArray(raw)
    ? raw.flatMap((item) => (typeof item === 'string' ? item.split(/[\s,]+/) : []))
    : typeof raw === 'string'
      ? raw.split(/[\s,]+/)
      : [];
  const out = [];
  const seen = new Set();
  for (const part of parts) {
    const scope = part.trim();
    if (!scope || scope.length > MAX_SCOPE_CHARS || !SCOPE_TOKEN.test(scope) || seen.has(scope)) continue;
    seen.add(scope);
    out.push(scope);
    if (out.length >= MAX_SCOPES) break;
  }
  return out;
}

export function unionScopes(...lists) {
  return normalizeScopeList(lists.flatMap((list) => normalizeScopeList(list)));
}

/* ---------------- What a tool needs ---------------- */

function firstScopeList(...candidates) {
  for (const candidate of candidates) {
    const list = normalizeScopeList(candidate);
    if (list.length > 0) return list;
  }
  return [];
}

// Reads the scopes of a tool as the upstream listed it. Known places:
//   securitySchemes: [{ type: "oauth2", scopes: [...] }]   on the tool or in its _meta
//   _meta.requiredScopes / required_scopes / scopes, annotations.requiredScopes
//   _meta.acceptedScopes / accepted_scopes: any one of these is enough (a wider scope that
//     includes the required one, as in github/github-mcp-server).
// A tool with a `noauth` scheme needs no scope.
export function toolScopeMetadata(rawTool) {
  if (!isPlainObject(rawTool)) return {};
  const meta = isPlainObject(rawTool._meta) ? rawTool._meta : {};
  const annotations = isPlainObject(rawTool.annotations) ? rawTool.annotations : {};
  const schemes = [rawTool.securitySchemes, meta.securitySchemes].find(Array.isArray) || [];
  if (schemes.some((s) => isPlainObject(s) && s.type === 'noauth')) return {};
  const fromSchemes = schemes.find((s) => isPlainObject(s) && s.type === 'oauth2' && normalizeScopeList(s.scopes).length > 0);
  const requiredScopes = firstScopeList(
    meta.requiredScopes,
    meta.required_scopes,
    meta['loop/requiredScopes'],
    annotations.requiredScopes,
    fromSchemes?.scopes,
    meta.scopes,
  );
  if (requiredScopes.length === 0) return {};
  const acceptedScopes = firstScopeList(meta.acceptedScopes, meta.accepted_scopes, annotations.acceptedScopes);
  return { requiredScopes, ...(acceptedScopes.length > 0 ? { acceptedScopes } : {}) };
}

/* ---------------- What a sign-in granted ---------------- */

// The scopes of the Connection's OAuth grant, or null when Loop does not know them (a key in a
// header, a sign-in from before Loop recorded scopes, a server that grants without naming scopes).
export function grantedScopesOf(conn) {
  const granted = conn?.oauth?.grantedScopes;
  return Array.isArray(granted) ? normalizeScopeList(granted) : null;
}

// The scopes a tool needs that the sign-in did not grant. Empty when the tool names none, when
// Loop does not know what was granted, or when one accepted scope was granted.
export function missingScopesFor(conn, tool) {
  const required = normalizeScopeList(tool?.requiredScopes);
  if (required.length === 0) return [];
  const granted = grantedScopesOf(conn);
  if (!granted) return [];
  const have = new Set(granted);
  if (normalizeScopeList(tool?.acceptedScopes).some((scope) => have.has(scope))) return [];
  return required.filter((scope) => !have.has(scope));
}

// For tool rows: the scopes to ask for, with the reason. Null when nothing is missing.
export function toolScopeFlag(conn, tool) {
  const missing = missingScopesFor(conn, tool);
  if (missing.length === 0) return null;
  return {
    missingScopes: missing,
    scopeNote: 'The sign-in of this connection did not grant these permissions. A call asks the user to sign in again with them.',
  };
}

// LOOP_HIDE_UNGRANTED_SCOPE_TOOLS=1 leaves such tools out of tool search instead of marking them.
export function hidesUngrantedScopeTools(env = process.env) {
  return env?.LOOP_HIDE_UNGRANTED_SCOPE_TOOLS === '1';
}

/* ---------------- The question an upstream asks ---------------- */

export function normalizeScopeChallenge(raw) {
  if (!isPlainObject(raw)) return null;
  const scopes = normalizeScopeList(raw.scopes);
  const tool = typeof raw.tool === 'string' ? raw.tool.replace(/[\x00-\x1f\x7f]+/g, '').slice(0, 200) : '';
  const at = typeof raw.at === 'string' && raw.at ? raw.at.slice(0, 40) : new Date().toISOString();
  // An upstream may refuse without naming the scopes; the question is still worth keeping.
  return { scopes, ...(tool ? { tool } : {}), at };
}

function authParam(header, name) {
  const match = new RegExp(`(?:^|[\\s,])${name}\\s*=\\s*(?:"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"|([^\\s,;"]+))`, 'i').exec(header);
  const raw = match?.[1] ?? match?.[2] ?? '';
  return raw.replace(/\\(.)/g, '$1').trim();
}

// `WWW-Authenticate: Bearer error="insufficient_scope", scope="a b"` -> { error, scopes, description }.
export function parseScopeChallengeHeader(wwwAuthenticate) {
  if (typeof wwwAuthenticate !== 'string' || !wwwAuthenticate.trim()) return null;
  const header = wwwAuthenticate.slice(0, 4000);
  const error = authParam(header, 'error').toLowerCase();
  if (!error) return null;
  return {
    error,
    scopes: normalizeScopeList(authParam(header, 'scope')),
    description: authParam(header, 'error_description').slice(0, 300),
  };
}

const INSUFFICIENT = /\binsufficient[_\s-]?scope\b/i;

function scopesInObject(obj) {
  if (!isPlainObject(obj)) return [];
  return firstScopeList(
    obj.requiredScopes, obj.required_scopes, obj.scopes, obj.scope,
    obj.missingScopes, obj.missing_scopes,
  );
}

const KNOWN_SINGLE_WORD_SCOPES = new Set([
  'repo', 'gist', 'user', 'notifications', 'workflow', 'openid', 'email', 'profile',
  'identify', 'read', 'write', 'admin', 'channels', 'chat', 'files', 'users',
  'search', 'groups', 'im', 'mpim', 'dnd', 'reactions', 'pins', 'stars', 'reminders',
  'team', 'calls', 'links', 'calendar', 'contacts', 'drive', 'mail', 'issues',
]);

function scopesInText(text) {
  if (typeof text !== 'string') return [];
  const quoted = /\bscope\s*=\s*"([^"]{1,1000})"/i.exec(text);
  if (quoted) return normalizeScopeList(quoted[1].replace(/["']/g, ' '));
  const labeled = /\b(?:required|missing)[_\s]scopes?\s*[:=]\s*\[?([^\]\n.;]{1,600})/i.exec(text);
  if (!labeled) return [];
  // Keep structured scope identifiers (e.g. `channels:read`, `mail.send`, `repo_read`) and standard single-word OAuth scopes.
  const tokens = normalizeScopeList(labeled[1].replace(/["']/g, ' '));
  return tokens.filter((s) => /[:./_-]/.test(s) || KNOWN_SINGLE_WORD_SCOPES.has(s.toLowerCase()));
}

// An error from a call: the pool marks one that came with a WWW-Authenticate challenge
// (`err.scopeChallenge`); other upstreams say it in a JSON-RPC error.
export function scopeChallengeOfError(err) {
  if (!err || typeof err !== 'object') return null;
  if (isPlainObject(err.scopeChallenge)) {
    return { scopes: normalizeScopeList(err.scopeChallenge.scopes), source: 'www-authenticate' };
  }
  const data = isPlainObject(err.data) ? err.data : null;
  const message = String(err.message || '');
  const named = data && [data.error, data.code, data.reason].some((v) => typeof v === 'string' && INSUFFICIENT.test(v));
  if (!named && !INSUFFICIENT.test(message)) return null;
  const scopes = firstScopeList(scopesInObject(data), scopesInText(message));
  return { scopes, source: 'error' };
}

// A tool result that reports the same thing as data. Only an error result counts, and only a short
// one: a long text that happens to hold the words is the output of a tool, not a refusal.
export function scopeChallengeOfResult(result) {
  if (!result || result.isError !== true) return null;
  const structured = isPlainObject(result.structuredContent) ? result.structuredContent : null;
  if (structured && [structured.error, structured.code].some((v) => typeof v === 'string' && INSUFFICIENT.test(v))) {
    return { scopes: scopesInObject(structured), source: 'result' };
  }
  const texts = (Array.isArray(result.content) ? result.content : [])
    .filter((item) => item?.type === 'text' && typeof item.text === 'string')
    .map((item) => item.text);
  if (texts.length !== 1 || texts[0].length > 2000 || !INSUFFICIENT.test(texts[0])) return null;
  let parsed = null;
  if (texts[0].trimStart().startsWith('{')) {
    try { parsed = JSON.parse(texts[0]); } catch { parsed = null; }
  }
  return { scopes: firstScopeList(scopesInObject(parsed), scopesInObject(parsed?.error), scopesInText(texts[0])), source: 'result' };
}

// The scope text of the next sign-in. Without a question from the upstream it is what discovery
// gives, as before. After `insufficient_scope` it is also what was granted before and what the
// upstream asked for: nothing is taken away, so a step-up never loses a permission.
export function signInScope(discoveredScope, conn, separator = ' ') {
  const discovered = typeof discoveredScope === 'string' ? discoveredScope : '';
  const asked = normalizeScopeList(conn?.scopeChallenge?.scopes);
  if (asked.length === 0) return discovered;
  return unionScopes(discovered, grantedScopesOf(conn) || [], asked).join(separator || ' ');
}
