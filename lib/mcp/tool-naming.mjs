// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { VERIFIED_ROUTE } from '../connector-verification.mjs';
import { normalizeProfileTag, projectToolConnection } from '../profiles.mjs';
import { rowsJson } from '../search-rows.mjs';
import { findSecretRefs } from '../secret-refs.mjs';
import { isToolEnabled } from '../store.mjs';
import { isBuiltinToolRef } from '../reserved-names.mjs';

export { RESERVED_NAMESPACES, connectionInReservedNamespace, isBuiltinToolRef, isReservedNamespace, namespaceKey, reservedNameMessage } from '../reserved-names.mjs';

// Set on an approval answer that Loop itself made, so that no upstream text can look like one.
export const APPROVAL_STATE = Symbol('approval state');
// Set on sign-in or setup pauses that Loop itself made, so upstream JSON cannot spoof a batch pause.
export const LOOP_PAUSE_STATE = Symbol('loop pause state');

// One typed state for each answer about an approval (lib/mcp/execution-gateway.mjs: enforceApproval). `status` stays
// "approval_required" while the owner can still decide (the documented contract); each answer after that has its own
// status. `retryable`: the same call with the same approvalId can still work.
const APPROVAL_STATES = Object.freeze({
  pending: Object.freeze({ status: 'approval_required', state: 'approval_pending', retryable: true }),
  denied: Object.freeze({ status: 'approval_denied', state: 'approval_denied', retryable: false }),
  expired: Object.freeze({ status: 'approval_expired', state: 'approval_expired', retryable: false }),
  not_found: Object.freeze({ status: 'approval_expired', state: 'approval_expired', retryable: false }),
  consumed: Object.freeze({ status: 'approval_used', state: 'approval_used', retryable: false }),
  mismatch: Object.freeze({ status: 'approval_mismatch', state: 'approval_mismatch', retryable: false }),
  // The approval belongs to another agent, or the rule became Guard after the yes: it does not fit this call.
  forbidden: Object.freeze({ status: 'approval_mismatch', state: 'approval_mismatch', retryable: false }),
  guard: Object.freeze({ status: 'approval_mismatch', state: 'approval_mismatch', retryable: false }),
  // Loop could not record the use (or stopped while it waited): the approval still stands.
  unavailable: Object.freeze({ status: 'approval_retry', state: 'approval_retry', retryable: true }),
  closed: Object.freeze({ status: 'approval_retry', state: 'approval_retry', retryable: true }),
});

/** The typed state of an approval code of the queue (pending, denied, expired, consumed, mismatch, ...). */
export function approvalStateOf(code) {
  return APPROVAL_STATES[code] || APPROVAL_STATES.expired;
}

export function tagLoopPause(result, status, { pending = false } = {}) {
  if (result && typeof result === 'object') {
    Object.defineProperty(result, LOOP_PAUSE_STATE, { value: { status, pending } });
  }
  return result;
}

// The Loop tools that an update removed, each with what does its job now. An app that started before the update
// keeps its old tool list, so its agent still calls these names. "Unknown tool" alone made the agent tell the
// user that Loop was broken.
const REMOVED_LOOP_TOOLS = new Map([
  ['loop__find_capability', 'Use loop__search({ query }): one call finds tools, skills and Memory.'],
  ['loop__request_credential', 'Use loop__handoff({ action: "capture_secret", secretType: "api_key", label: "<label>" }): Loop asks the user for the value in a secure form. secretType can also be "login", "payment", or "note".'],
  ['loop__show', 'Loop no longer draws cards. Give the user the result as text.'],
  ['loop__app', 'Loop no longer draws cards or apps. Give the user the result as text.'],
  ['loop__work', 'Loop no longer has Tasks or hand-offs between agents, so nothing was saved or sent. If the user asked for that, tell them.'],
  ['loop__send_feedback', 'Loop no longer takes feedback through a tool, so nothing was sent. Continue with the task.'],
  ['loop__turn_recall', 'Loop no longer recalls Memory at each turn. Use loop__search({ type: "memory", query }).'],
]);
export const LOOP_TOOL_LIST_NOTE = 'Loop has 6 tools: loop__search, loop__inspect, loop__run, loop__resume, loop__write, loop__handoff.';

export function isRemovedLoopTool(name) {
  return typeof name === 'string' && REMOVED_LOOP_TOOLS.has(name);
}

// The answer for a call to a removed tool; '' for each other name.
export function removedLoopToolNote(name) {
  if (!isRemovedLoopTool(name)) return '';
  return `Loop removed the tool ${name} in an update. ${REMOVED_LOOP_TOOLS.get(name)} ${LOOP_TOOL_LIST_NOTE} Your app has an old tool list: load it again if you can.`;
}

export function rpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

export function rpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

export function textResult(data, isError = false) {
  return {
    isError,
    content: [
      {
        type: 'text',
        text: typeof data === 'string' ? data : JSON.stringify(data, null, 2),
      },
    ],
  };
}

// Set by Loop on an answer of a call that Loop did not send to the service (dispatchResult with `dispatched: false`).
// A service cannot set it: its answer comes as JSON, and the body of a REST answer is `structuredContent` as it
// is. The limit of a card reads this mark, never the field (cardDebitReleased in lib/mcp/execution-gateway.mjs).
export const NEVER_DISPATCHED = Symbol('never dispatched');

/**
 * An answer that says in fields too (`structuredContent`) what Loop knows about the call: `dispatched` says if
 * Loop sent this call to the service, `mayHaveWritten` if the service can have done the work. The text is the
 * same data.
 */
export function dispatchResult(data, { isError = false, dispatched, mayHaveWritten }) {
  const payload = { ...data, dispatched: Boolean(dispatched), mayHaveWritten: Boolean(mayHaveWritten) };
  const result = { ...textResult(payload, isError), structuredContent: payload };
  if (!payload.dispatched) Object.defineProperty(result, NEVER_DISPATCHED, { value: true });
  return result;
}

export function searchResult(payload, depth = 1, isError = false) {
  return textResult(rowsJson(payload, depth), isError);
}

export function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function safeLabel(str, max = 80) {
  return String(str ?? '')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

export function normalizeProfile(raw) {
  if (typeof raw !== 'string') return '';
  return normalizeProfileTag(raw);
}

export const VALID_HOST_SCOPES = new Set(['all', 'connections', 'skills']);

export function normalizeScope(raw) {
  const clean = typeof raw === 'string' ? raw.trim().toLowerCase() : 'all';
  return clean === 'connections' || clean === 'skills' ? clean : 'all';
}

export const SYNC_CONCURRENCY = 5;

export async function mapWithConcurrency(items, limit, fn) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) return [];
  const maxWorkers = Math.max(1, Number.isInteger(limit) && limit > 0 ? limit : SYNC_CONCURRENCY);
  const results = new Array(list.length);
  let nextIndex = 0;
  const workerCount = Math.min(maxWorkers, list.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const current = nextIndex;
      nextIndex += 1;
      if (current >= list.length) break;
      results[current] = await fn(list[current], current);
    }
  });
  await Promise.all(workers);
  return results;
}

export function countEnabledToolsForProfile(conns, profile = 'all', allowedConnections = null) {
  if (!Array.isArray(conns)) return 0;
  const cleanProfile = normalizeProfile(profile) || 'all';
  let count = 0;
  for (const raw of conns) {
    const conn = projectToolConnection(raw, cleanProfile);
    if (!conn?.enabled) continue;
    if (allowedConnections && !allowedConnections.has(conn.id)) continue;
    const tools = Array.isArray(conn.tools) ? conn.tools : [];
    for (const tool of tools) {
      if (!tool || typeof tool.name !== 'string' || !tool.name) continue;
      if (isToolEnabled(conn, tool.name)) count += 1;
    }
  }
  return count;
}

export function estimateToolsSchemaBytes(conns, profile = 'all', allowedConnections = null) {
  if (!Array.isArray(conns)) return 0;
  const cleanProfile = normalizeProfile(profile) || 'all';
  let total = 0;
  for (const raw of conns) {
    const conn = projectToolConnection(raw, cleanProfile);
    if (!conn?.enabled) continue;
    if (allowedConnections && !allowedConnections.has(conn.id)) continue;
    const tools = Array.isArray(conn.tools) ? conn.tools : [];
    for (const tool of tools) {
      if (!tool || typeof tool.name !== 'string' || !tool.name) continue;
      if (!isToolEnabled(conn, tool.name)) continue;
      total +=
        conn.id.length +
        tool.name.length +
        String(tool.description || '').length +
        JSON.stringify(tool.inputSchema || {}).length +
        48;
    }
  }
  return total;
}

export function splitNamespaced(fullName) {
  if (typeof fullName !== 'string') return null;
  const sep = fullName.indexOf('__');
  if (sep <= 0 || sep + 2 >= fullName.length) return null;
  return {
    connId: fullName.slice(0, sep),
    itemName: fullName.slice(sep + 2),
  };
}

const SAFE_TOOL_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;
// A host puts its own prefix before the name of a tool (`mcp__loop__` in Claude Code), and many hosts take at
// most 64 characters in all. So Loop gives names of at most 44 characters (docs/arch-v2/PLAN.md 2.6a).
export const TOOL_NAME_MAX = 44;
// The longest name that Loop gave before 2.6a. `tools/call` still takes those names: a client can keep a list.
const LEGACY_TOOL_NAME_MAX = 64;
// The part of a name for its Connection, when the whole name does not fit.
const TOOL_NAME_SLOT_MAX = 12;
// The end of each name of a Connection that coexists with a tool of the app (GLOSSARY.md: Mount).
export const COEXIST_SUFFIX = '_loop';

export function isReservedGatewayToolName(name) {
  return typeof name !== 'string' || !name || name.startsWith('loop__') || name.startsWith('loop_host__');
}

export function sanitizeToolBase(connId, rawToolName) {
  const cleanConn =
    String(connId || '')
      .replace(/[^A-Za-z0-9_-]+/g, '_')
      .replace(/_+/g, '_')
      .replace(/^_+|_+$/g, '') || 'conn';
  const cleanTool =
    String(rawToolName || '')
      .replace(/[^A-Za-z0-9_-]+/g, '_')
      .replace(/_+/g, '_')
      .replace(/^_+|_+$/g, '') || 'tool';
  let base = `${cleanConn}__${cleanTool}`;
  if (isReservedGatewayToolName(base)) {
    base = `ext_${base}`;
  }
  return base;
}

// Keep provider arguments intact when an upstream tool also has a field named _approvalId.
export function approvalArgumentPrefix(tool) {
  const properties = tool?.inputSchema?.properties || {};
  let prefix = '_';
  while (['approvalId', 'waitForApproval', 'waitForApprovalSeconds'].some((name) => Object.hasOwn(properties, prefix + name))) {
    prefix += '_';
  }
  return prefix;
}

export function grantedToolSchema({ exposedName, tool }) {
  const schema = tool.inputSchema || { type: 'object' };
  const prefix = approvalArgumentPrefix(tool);
  return {
    name: exposedName,
    description: tool.description || tool.name,
    inputSchema: {
      ...schema,
      properties: {
        ...schema.properties,
        [prefix + 'approvalId']: { type: 'string', description: 'Continue a previous Loop approval using its returned ID.' },
        [prefix + 'waitForApproval']: { type: 'boolean', description: 'Wait for the decision on that approval.' },
      },
    },
    ...(tool.title ? { title: tool.title } : {}),
    ...(tool.annotations ? { annotations: tool.annotations } : {}),
  };
}

function cleanNamePart(text, fallback) {
  return String(text || '')
    .replace(/[^A-Za-z0-9_-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '') || fallback;
}

function toolNameHash(conn, tool) {
  return createHash('sha256').update(`${conn.id}\0${tool.name}`).digest('hex').slice(0, 6);
}

// Names of at most TOOL_NAME_MAX: `<connection>__<tool>` when it fits and no other tool has it, else
// `<connection, at most 12>__<the start of the tool>_<6 hex of the Connection id and the raw tool name>`.
// `endOf(conn)` gives the end of each name of a Connection (COEXIST_SUFFIX or ''), inside the limit. A name
// is never the raw name or an old name of another tool (`aliases`): with the tools `start` and `start_loop`,
// `x__start_loop` must keep running `start_loop`.
function shortToolNames(items, { endOf = () => '', aliases = new Map() } = {}) {
  const wanted = (item) => item.base + endOf(item.conn);
  const counts = new Map();
  for (const item of items) counts.set(wanted(item), (counts.get(wanted(item)) || 0) + 1);
  const used = new Set();
  const names = new Map();
  for (const item of items) {
    const { conn, tool, rawName } = item;
    const end = endOf(conn);
    const base = wanted(item);
    const taken = (name) => used.has(name) || (aliases.has(name) && aliases.get(name) !== item);
    let name = base;
    const fits = base.length <= TOOL_NAME_MAX && SAFE_TOOL_NAME_RE.test(base) && !isReservedGatewayToolName(base);
    if (!fits || counts.get(base) !== 1 || taken(base)) {
      const hash = toolNameHash(conn, tool);
      let slot = cleanNamePart(conn.id, 'conn').slice(0, TOOL_NAME_SLOT_MAX).replace(/[_-]+$/g, '') || 'conn';
      if (isReservedGatewayToolName(`${slot}__x`)) slot = `ext_${slot}`.slice(0, TOOL_NAME_SLOT_MAX).replace(/[_-]+$/g, '');
      const toolPart = cleanNamePart(tool.name, 'tool');
      const named = (suffix) => `${slot}__${toolPart.slice(0, TOOL_NAME_MAX - slot.length - 2 - suffix.length).replace(/[_-]+$/g, '') || 't'}${suffix}`;
      name = named(`_${hash}${end}`);
      for (let n = 2; taken(name); n += 1) name = named(`_${hash}${n}${end}`);
    }
    used.add(name);
    names.set(rawName, name);
  }
  return names;
}

// The names that Loop gave before 2.6a (at most 64 characters), so that a call with one still resolves.
function legacyToolNames(items) {
  const baseCounts = new Map();
  for (const item of items) {
    const key = item.base.slice(0, LEGACY_TOOL_NAME_MAX);
    baseCounts.set(key, (baseCounts.get(key) || 0) + 1);
  }
  const used = new Set();
  const names = new Map();
  for (const { conn, tool, rawName, base } of items) {
    const hash = toolNameHash(conn, tool);
    const truncatedKey = base.slice(0, LEGACY_TOOL_NAME_MAX);
    let exposedName;
    if (
      base.length <= LEGACY_TOOL_NAME_MAX &&
      SAFE_TOOL_NAME_RE.test(base) &&
      !isReservedGatewayToolName(base) &&
      (baseCounts.get(truncatedKey) || 0) === 1 &&
      !used.has(base)
    ) {
      exposedName = base;
    } else {
      const prefix = base.slice(0, LEGACY_TOOL_NAME_MAX - 7).replace(/_+$/g, '') || 'tool';
      exposedName = `${prefix}_${hash}`;
      if (isReservedGatewayToolName(exposedName)) {
        exposedName = `ext_${exposedName}`.slice(0, LEGACY_TOOL_NAME_MAX - 7) + `_${hash}`;
      }
      let counter = 2;
      while (used.has(exposedName) || isReservedGatewayToolName(exposedName) || !SAFE_TOOL_NAME_RE.test(exposedName)) {
        const suffix = `_${hash}${counter++}`;
        const p = base.slice(0, Math.max(1, LEGACY_TOOL_NAME_MAX - suffix.length)).replace(/_+$/g, '') || 'tool';
        exposedName = `${p}${suffix}`;
      }
    }
    used.add(exposedName);
    names.set(rawName, exposedName);
  }
  return names;
}

// Deterministic client-safe tool name mapper for Direct-mode & pinned tools (G3b-10).
// Every exposed tool name matches /^[A-Za-z0-9_-]{1,44}$/, never collides with loop__* or
// loop_host__* or another tool, and supports deterministic forward + reverse lookup. `resolve` also
// takes the raw `<connection id>__<tool>` and the names of up to 64 characters that Loop gave before.
// Rules, policies, selected actions and activity stay keyed by the Connection id and the raw tool name.
// `coexist`: the ids of the Connections that coexist with a tool of the app, for this caller. Their names
// end with COEXIST_SUFFIX, so the map of a caller must get the same set for its list and for its calls.
export function buildSafeToolMap(connections = [], { coexist = null } = {}) {
  const byRaw = new Map();
  const byExposed = new Map();
  const byLegacy = new Map();
  const items = [];

  for (const conn of Array.isArray(connections) ? connections : []) {
    if (!conn || !conn.id) continue;
    const tools = Array.isArray(conn.tools) ? conn.tools : [];
    for (const tool of tools) {
      if (!tool || typeof tool.name !== 'string' || !tool.name) continue;
      if (!isToolEnabled(conn, tool.name)) continue;
      const rawName = `${conn.id}__${tool.name}`;
      if (byRaw.has(rawName)) continue;
      const exactValid = SAFE_TOOL_NAME_RE.test(rawName) && !isReservedGatewayToolName(rawName);
      const base = exactValid ? rawName : sanitizeToolBase(conn.id, tool.name);
      items.push({ conn, tool, rawName, base });
      byRaw.set(rawName, null);
    }
  }

  const legacy = legacyToolNames(items);
  const aliases = new Map();
  for (const item of items) aliases.set(item.rawName, item);
  for (const item of items) {
    const old = legacy.get(item.rawName);
    if (old && !aliases.has(old)) aliases.set(old, item);
  }
  const endOf = (conn) => (coexist?.has?.(conn.id) ? COEXIST_SUFFIX : '');
  const names = shortToolNames(items, { endOf, aliases });
  for (const { conn, tool, rawName } of items) {
    const entry = { exposedName: names.get(rawName), rawName, conn, tool };
    byRaw.set(rawName, entry);
    byExposed.set(entry.exposedName, entry);
    const old = legacy.get(rawName);
    if (old && old !== entry.exposedName) byLegacy.set(old, entry);
  }

  return {
    byRaw,
    byExposed,
    byLegacy,
    resolve(name) {
      if (typeof name !== 'string' || !name) return null;
      return byExposed.get(name) || byRaw.get(name) || byLegacy.get(name) || null;
    },
  };
}

const QUERY_STOPWORDS = new Set([
  'a', 'an', 'the', 'and', 'or', 'for', 'of', 'in', 'on', 'to', 'by', 'with',
  'from', 'is', 'are', 'what', 'how', 'my', 'get', 'find', 'show', 'list',
  'top', 'latest', 'best',
]);

export function tokenizeQuery(query) {
  const all = String(query || '')
    .toLowerCase()
    .split(/[^a-z0-9._-]+/u)
    .filter(Boolean);
  const meaningful = all.filter((t) => !QUERY_STOPWORDS.has(t));
  return meaningful.length > 0 ? meaningful : all;
}

export function scoreStrictQuery(haystack, query) {
  if (!query) return 1;
  const lower = String(haystack || '').toLowerCase();
  if (lower.includes(query)) return 100;
  const tokens = tokenizeQuery(query);
  if (tokens.length > 0 && tokens.every((t) => lower.includes(t))) {
    return 60 + tokens.length * 10;
  }
  return 0;
}

export function scorePartialQuery(haystack, query) {
  if (!query) return 1;
  const tokens = tokenizeQuery(query).filter((t) => t.length >= 3);
  if (tokens.length < 2) return 0;
  const lower = String(haystack || '').toLowerCase();
  let hits = 0;
  for (const t of tokens) {
    if (lower.includes(t)) hits += 1;
  }
  return hits > 0 ? hits * 20 : 0;
}

export function searchAndRankByQuery(items, query, getHaystack) {
  if (!query) return { items, matchMode: 'all' };
  const strict = [];
  for (let i = 0; i < items.length; i += 1) {
    const score = scoreStrictQuery(getHaystack(items[i]), query);
    if (score > 0) strict.push({ item: items[i], score, idx: i });
  }
  if (strict.length > 0) {
    strict.sort((a, b) => b.score - a.score || a.idx - b.idx);
    return { items: strict.map((entry) => entry.item), matchMode: 'strict' };
  }
  const partial = [];
  for (let i = 0; i < items.length; i += 1) {
    const score = scorePartialQuery(getHaystack(items[i]), query);
    if (score > 0) partial.push({ item: items[i], score, idx: i });
  }
  partial.sort((a, b) => b.score - a.score || a.idx - b.idx);
  return {
    items: partial.map((entry) => entry.item),
    matchMode: partial.length > 0 ? 'partial' : 'none',
  };
}

export function matchesQuery(haystack, query) {
  return scoreStrictQuery(haystack, query) > 0;
}

/* ---------------- Batch Run ($from, pick, summary) Helpers ---------------- */

export function parseBatchTextPart(text) {
  const trimmed = text.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      return JSON.parse(trimmed);
    } catch {
      // Keep original text intact when it is not valid JSON.
    }
  }
  return text;
}

export function detectBatchPause(res, isError) {
  const approvalState = res?.[APPROVAL_STATE];
  if (approvalState && typeof approvalState === 'object') {
    const typed = approvalStateOf(approvalState.status);
    return { status: typed.status, pending: !isError && approvalState.status === 'pending', approval: true, approvalId: approvalState.id || null };
  }
  const loopPause = res?.[LOOP_PAUSE_STATE];
  if (loopPause && typeof loopPause === 'object' && typeof loopPause.status === 'string') {
    return { status: loopPause.status, pending: Boolean(loopPause.pending) };
  }
  return null;
}

const FORBIDDEN_BATCH_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const FIELD_PATH_FORMS = 'Accepted forms: rows[0].n, rows.0.n, versions["5.3.0"].dependencies, versions[\'5.3.0\'] (a key with a dot or a space goes in quotes inside brackets).';

// One step of a field path, in the form that parseBatchFieldPath reads: `a`, `a.b`, `a[0]`, `a["5.3.0"]`.
// grep on a stored result prints its paths with this, so a printed path is always a path that pick takes.
export function fieldPathSegment(parent, key) {
  if (typeof key === 'number') return `${parent}[${key}]`;
  if (/^[A-Za-z_$][\w$-]*$/.test(key)) return parent ? `${parent}.${key}` : key;
  return `${parent}[${JSON.stringify(key)}]`;
}

export function formatFieldPath(parts) {
  return parts.reduce((path, part) => fieldPathSegment(path, part), '');
}

// `rows[0].n`, `rows.0.n`, `[0].id`, `versions["5.3.0"].dependencies`, `versions['5.3.0']`. A quoted key is
// taken as it is, dots included. Returns { ok, parts } or { ok: false, error } that says what is wrong.
export function parseBatchFieldPath(rawPath) {
  const path = String(rawPath ?? '').trim();
  if (!path) return { ok: false, error: `Empty field path. ${FIELD_PATH_FORMS}` };
  const parts = [];
  let i = 0;
  const fail = (what) => ({ ok: false, error: `Invalid path "${path}": ${what} (at character ${i + 1}). ${FIELD_PATH_FORMS}` });
  while (i < path.length) {
    if (path[i] === '[') {
      const quote = path[i + 1];
      if (quote === '"' || quote === "'") {
        let end = i + 2;
        while (end < path.length && path[end] !== quote) end += path[end] === '\\' ? 2 : 1;
        if (end >= path.length) return fail(`the quoted key has no closing ${quote}`);
        const inner = path.slice(i + 2, end);
        let key;
        if (quote === '"') {
          try { key = JSON.parse(`"${inner}"`); } catch { return fail('the quoted key has an invalid escape'); }
        } else {
          key = inner.replace(/\\(.)/g, '$1');
        }
        if (path[end + 1] !== ']') { i = end + 1; return fail('a quoted key must be followed by ]'); }
        parts.push(key);
        i = end + 2;
      } else {
        const close = path.indexOf(']', i);
        const index = close < 0 ? '' : path.slice(i + 1, close);
        if (close < 0 || !/^\d+$/.test(index)) return fail('brackets hold an index like [0] or a quoted key like ["a.b"]');
        parts.push(index);
        i = close + 1;
      }
    } else {
      let end = i;
      while (end < path.length && path[end] !== '.' && path[end] !== '[') end += 1;
      const name = path.slice(i, end);
      if (!name) return fail('a field name is empty');
      if (/[\]"']/.test(name)) return fail(`the field "${name}" has a bracket or quote outside ["..."]`);
      parts.push(name);
      i = end;
    }
    if (i >= path.length) break;
    if (path[i] === '.') {
      i += 1;
      if (i >= path.length || path[i] === '.' || path[i] === '[') return fail('a field name is empty');
    } else if (path[i] !== '[') {
      return fail(`expected . or [ after a key, found "${path[i]}"`);
    }
  }
  const forbidden = parts.find((part) => FORBIDDEN_BATCH_KEYS.has(part));
  if (forbidden !== undefined) return { ok: false, error: `Invalid path "${path}": the field "${forbidden}" is not allowed.` };
  return { ok: true, parts };
}

export function availableFieldsHint(obj) {
  if (Array.isArray(obj)) return `Available indices: 0..${Math.max(0, obj.length - 1)} (array length ${obj.length}).`;
  if (obj && typeof obj === 'object') {
    const keys = Object.keys(obj);
    return keys.length ? `Available fields: ${keys.slice(0, 15).join(', ')}.` : 'Object has no fields.';
  }
  return '';
}

export function readBatchPath(root, pathExpr) {
  const m = /^calls\[(\d+)\]\.(output|structuredContent)(?:(\.|\[)(.+))?$/.exec(String(pathExpr || '').trim());
  if (!m) {
    return {
      ok: false,
      error: `Invalid $from reference "${pathExpr}". Use calls[N].output, calls[N].output.<field>, calls[N].output[<i>] `
        + '(a result with several text parts is an array of them), or calls[N].structuredContent.<field>.',
    };
  }
  const idx = Number(m[1]);
  const slot = root[idx];
  if (!slot || !slot.ok) return { ok: false, error: `Referenced call calls[${idx}] did not succeed.` };
  if (slot.paths) return slot.paths[pathExpr] ?? { ok: false, error: 'Missing frozen batch reference.' };
  let cur = m[2] === 'structuredContent' ? (slot.structuredContent ?? slot.output) : slot.output;
  const fieldTail = m[3] ? (m[3] === '[' ? `[${m[4]}` : m[4]) : '';
  if (!fieldTail) return { ok: true, value: cur };
  const parsed = parseBatchFieldPath(fieldTail);
  if (!parsed.ok) return { ok: false, error: parsed.error };
  for (const part of parsed.parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') {
      return { ok: false, error: `Field "${fieldTail}" not found at "${part}" in calls[${idx}].${m[2]}.` };
    }
    if (Array.isArray(cur) && /^\d+$/.test(part)) {
      const n = Number(part);
      if (n < 0 || n >= cur.length) {
        return { ok: false, error: `Index ${n} out of range for "${fieldTail}" in calls[${idx}].${m[2]}. ${availableFieldsHint(cur)}` };
      }
      cur = cur[n];
    } else if (!Array.isArray(cur) && Object.hasOwn(cur, part)) {
      cur = cur[part];
    } else {
      const hint = availableFieldsHint(cur);
      return { ok: false, error: `Field "${fieldTail}" not found at "${part}" in calls[${idx}].${m[2]}.${hint ? ` ${hint}` : ''}` };
    }
  }
  return { ok: true, value: cur };
}

export function hasFromRef(value) {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(hasFromRef);
  if (Object.keys(value).length === 1 && typeof value.$from === 'string') return true;
  return Object.values(value).some(hasFromRef);
}

// Collect all call indexes referenced by `$from` expressions (pushes NaN for malformed `$from` strings).
export function fromRefIndexes(value, out = []) {
  if (!value || typeof value !== 'object') return out;
  if (Array.isArray(value)) {
    for (const item of value) fromRefIndexes(item, out);
    return out;
  }
  const keys = Object.keys(value);
  if (keys.length === 1 && typeof value.$from === 'string') {
    const m = /^calls\[(\d+)\]\.(?:output|structuredContent)(?:[.\[].*)?$/.exec(value.$from.trim());
    out.push(m ? Number(m[1]) : NaN);
    return out;
  }
  for (const v of Object.values(value)) fromRefIndexes(v, out);
  return out;
}

export function resolveBatchFromRefs(value, priorResults) {
  if (!value || typeof value !== 'object') return { ok: true, value };
  if (Array.isArray(value)) {
    const out = [];
    for (const item of value) {
      const r = resolveBatchFromRefs(item, priorResults);
      if (!r.ok) return r;
      out.push(r.value);
    }
    return { ok: true, value: out };
  }
  const keys = Object.keys(value);
  if (keys.length === 1 && typeof value.$from === 'string') {
    const resolved = readBatchPath(priorResults, value.$from);
    if (!resolved.ok) return resolved;
    const injectedRefs = findSecretRefs(resolved.value);
    if (injectedRefs.length > 0) {
      return {
        ok: false,
        error: `Stopped: untrusted $from output from "${value.$from}" contains Vault secret reference(s) and cannot be interpolated into tool arguments.`,
      };
    }
    return resolved;
  }
  const out = {};
  for (const k of keys) {
    if (FORBIDDEN_BATCH_KEYS.has(k)) continue;
    const r = resolveBatchFromRefs(value[k], priorResults);
    if (!r.ok) return r;
    out[k] = r.value;
  }
  return { ok: true, value: out };
}

export function extractPickPath(cur, parts, idx = 0) {
  if (idx >= parts.length) return { found: true, value: cur };
  if (cur === null || cur === undefined || typeof cur !== 'object') return { found: false };
  const p = parts[idx];
  if (Array.isArray(cur)) {
    if (/^\d+$/.test(p)) {
      const n = Number(p);
      if (n < 0 || n >= cur.length) return { found: false };
      return extractPickPath(cur[n], parts, idx + 1);
    }
    // Map a named field across array elements (e.g. "items.title"), preserving positional alignment with null
    // for elements that omit the field so parallel columns (items.id, items.name) never shift out of sync.
    const mapped = [];
    let anyFound = false;
    for (const el of cur) {
      const r = extractPickPath(el, parts, idx);
      if (r.found) {
        anyFound = true;
        mapped.push(r.value);
      } else {
        mapped.push(null);
      }
    }
    return anyFound ? { found: true, value: mapped } : { found: false };
  }
  if (Object.hasOwn(cur, p)) return extractPickPath(cur[p], parts, idx + 1);
  return { found: false };
}

// The fields of one value as pick names them: the index range of an array (and the keys of its first
// record), or the keys of an object, quoted in brackets when they need it.
function fieldsOf(value) {
  const keyForm = (key) => fieldPathSegment('', key);
  if (Array.isArray(value)) {
    if (value.length === 0) return [];
    const range = `[0..${value.length - 1}]`;
    const first = value[0];
    return first && typeof first === 'object' && !Array.isArray(first)
      ? [range, ...Object.keys(first).slice(0, 15).map(keyForm)]
      : [range];
  }
  if (value && typeof value === 'object') return Object.keys(value).slice(0, 20).map(keyForm);
  return [];
}

// How far a path reaches into a value: the deepest step that exists, and what is there.
function deepestMatch(root, parts) {
  let cur = root;
  let depth = 0;
  for (const part of parts) {
    if (cur === null || typeof cur !== 'object') break;
    let next;
    if (Array.isArray(cur)) {
      if (/^\d+$/.test(part)) {
        if (Number(part) >= cur.length) break;
        next = cur[Number(part)];
      } else {
        // A field named across the records of an array: look into the first record that has it.
        const record = cur.find((el) => el && typeof el === 'object' && !Array.isArray(el) && Object.hasOwn(el, part));
        if (!record) break;
        next = record[part];
      }
    } else if (Object.hasOwn(cur, part)) {
      next = cur[part];
    } else {
      break;
    }
    cur = next;
    depth += 1;
  }
  return { at: formatFieldPath(parts.slice(0, depth)), value: cur };
}

// pick on one JSON value. `value` is an object of the matched paths, or undefined when no path matched:
// a pick that misses gives no unprojected body. `unmatched` names each path that did not match;
// `availableFields` (with `availableAt`, the deepest step of the first unmatched path that exists) says
// what is there; `pickErrors` gives the parse error of each path that is not a path.
export function applyBatchPickDetailed(output, pick) {
  if (!Array.isArray(pick) || pick.length === 0 || !output || typeof output !== 'object') {
    return { value: output, matchedCount: 0, noMatch: false, unmatched: [], availableFields: null, availableAt: '', pickErrors: [] };
  }
  const projected = {};
  const unmatched = [];
  const pickErrors = [];
  let firstMiss = null;
  let matchedCount = 0;
  for (const rawPath of pick.slice(0, 50)) {
    if (typeof rawPath !== 'string' || !rawPath.trim()) continue;
    const cleanPath = rawPath.trim();
    const parsed = parseBatchFieldPath(cleanPath);
    if (!parsed.ok) {
      unmatched.push(cleanPath);
      pickErrors.push(parsed.error);
      continue;
    }
    const res = extractPickPath(output, parsed.parts, 0);
    if (res.found) {
      projected[cleanPath] = res.value;
      matchedCount += 1;
    } else {
      unmatched.push(cleanPath);
      firstMiss ??= parsed.parts;
    }
  }
  let availableFields = null;
  let availableAt = '';
  if (unmatched.length > 0) {
    const deepest = deepestMatch(output, firstMiss || []);
    availableFields = fieldsOf(deepest.value);
    availableAt = deepest.at;
  }
  const noMatch = matchedCount === 0 && unmatched.length > 0;
  return { value: noMatch ? undefined : projected, matchedCount, noMatch, unmatched, availableFields, availableAt, pickErrors };
}

// The fields that tell an agent why a pick missed and what to do next. `retry` is the exact next step.
export function unmatchedPickFields(picked, retry) {
  if (!picked?.unmatched?.length) return {};
  return {
    unmatchedPick: picked.unmatched,
    ...(picked.pickErrors?.length ? { pickErrors: picked.pickErrors } : {}),
    ...(picked.availableFields ? { availableFields: picked.availableFields } : {}),
    ...(picked.availableAt ? { availableAt: picked.availableAt } : {}),
    ...(retry ? { nextStep: `${picked.noMatch ? 'No pick path matched, so nothing is shown. ' : ''}${retry}` } : {}),
  };
}

// A Loop note that the gateway adds beside the result of a tool. It is not a part of the output.
const LOOP_NOTE_PREFIX = 'Note from Loop:';

// FastMCP and similar servers put the same answer in `content` and in `structuredContent`, sometimes
// wrapped as `{ result: X }`. Such a copy adds bytes and nothing else.
export function structuredDuplicatesOutput(structured, output) {
  if (structured === undefined || output === undefined) return false;
  try {
    const out = JSON.stringify(output);
    if (JSON.stringify(structured) === out) return true;
    const wrapped = structured && typeof structured === 'object' && !Array.isArray(structured)
      && Object.keys(structured).length === 1 && Object.hasOwn(structured, 'result');
    if (!wrapped) return false;
    const inner = structured.result;
    if (JSON.stringify(inner) === out) return true;
    // The inner value is JSON text of the output, or the output is the JSON text of the inner value.
    if (typeof inner === 'string') return JSON.stringify(parseBatchTextPart(inner)) === out;
    return typeof output === 'string' && JSON.stringify(parseBatchTextPart(output)) === JSON.stringify(inner);
  } catch {
    return false;
  }
}

// pick paths are relative to the output; `output[0]` and `output.x` (the $from form) mean `[0]` and `x`.
function pickPaths(target, pick) {
  const ownOutput = target && typeof target === 'object' && !Array.isArray(target) && Object.hasOwn(target, 'output');
  return pick.map((raw) => {
    const path = typeof raw === 'string' ? raw.trim() : raw;
    if (ownOutput || typeof path !== 'string') return { path, as: path };
    const m = /^output(?:\.|(?=\[))(.+)$/.exec(path);
    return { path: m ? m[1] : path, as: path };
  });
}

// pick on one value: { value, matched: Set of paths, unmatched, detailed, text }. Text has no fields: `text`
// is true and the value stays as it is. A JSON value that no path matched has no value.
function pickTarget(target, pick) {
  const rows = pickPaths(target, pick).filter((row) => typeof row.path === 'string' && row.path);
  if (!target || typeof target !== 'object') {
    return { value: target, matched: new Set(), unmatched: rows.map((row) => row.as), detailed: null, text: true };
  }
  const detailed = applyBatchPickDetailed(target, rows.map((row) => row.path));
  const missing = new Set(detailed.unmatched);
  const matched = new Set(rows.filter((row) => !missing.has(row.path)).map((row) => row.as));
  // Name each picked value as the agent wrote its path.
  const value = matched.size === 0
    ? undefined
    : Object.fromEntries(rows.filter((row) => matched.has(row.as)).map((row) => [row.as, detailed.value[row.path]]));
  return { value, matched, unmatched: rows.filter((row) => !matched.has(row.as)).map((row) => row.as), detailed, text: false };
}

export const PICK_ON_TEXT = 'this result is text: use grep, or offset and limit';

// One batch item as the agent sees it. Text parts are `output`: the one part, or an array of all parts
// when there are several (a part that is JSON is parsed). Loop notes go to `loopNotes`. `ref` keeps the
// whole unpicked output for `$from` (calls[N].output, calls[N].output[0].field).
export function summarizeBatchItem(index, requestedTool, res, attachmentsOut, nextContentIndex, pick = null) {
  const blocks = Array.isArray(res?.content) ? res.content : [];
  const textParts = [];
  const itemAttachments = [];
  for (const block of blocks) {
    if (block && block.type === 'text' && typeof block.text === 'string') {
      textParts.push(block.text);
    } else if (block && typeof block === 'object') {
      const contentIndex = nextContentIndex();
      attachmentsOut.push(block);
      itemAttachments.push({
        contentIndex,
        type: block.type || 'unknown',
        ...(block.mimeType ? { mimeType: block.mimeType } : {}),
        ...(block.uri ? { uri: block.uri } : {}),
        ...(block.name ? { name: block.name } : {}),
      });
    }
  }
  const isNote = (text) => text.startsWith(LOOP_NOTE_PREFIX);
  const dataParts = textParts.some((text) => !isNote(text)) ? textParts.filter((text) => !isNote(text)) : textParts;
  const loopNotes = dataParts === textParts ? [] : textParts.filter(isNote);
  const parsedParts = dataParts.map(parseBatchTextPart);
  const output = parsedParts.length === 1 ? parsedParts[0] : parsedParts.length > 1 ? parsedParts : undefined;
  const isError = Boolean(res?.isError);
  const pause = detectBatchPause(res, isError);
  const ok = !isError && !pause;

  let structured = res?.structuredContent ?? undefined;
  if (structuredDuplicatesOutput(structured, output)) structured = undefined;

  let shownOutput = output;
  let pickFields = {};
  if (ok && Array.isArray(pick) && pick.length > 0) {
    const targets = [
      ...(output !== undefined ? [{ key: 'output', pick: pickTarget(output, pick) }] : []),
      ...(structured !== undefined ? [{ key: 'structuredContent', pick: pickTarget(structured, pick) }] : []),
    ];
    const jsonTargets = targets.filter((t) => !t.pick.text);
    if (targets.length > 0 && jsonTargets.length === 0) {
      // Only text: pick has no fields to take. The text stays; the answer says pick did nothing.
      pickFields = { pickIgnored: 'this output is text: pick takes fields of JSON only. The whole text is shown.' };
    } else {
      // A target that no path matched is left out: pick asked for less, and a miss gives no unprojected body.
      for (const t of targets) {
        const value = t.pick.matched.size > 0 ? t.pick.value : undefined;
        if (t.key === 'output') shownOutput = value;
        else structured = value;
      }
      const matchedAnywhere = new Set(targets.flatMap((t) => [...t.pick.matched]));
      const unmatchedPick = targets.length === 0
        ? pick.filter((path) => typeof path === 'string' && path.trim()).map((path) => path.trim())
        : [...new Set(jsonTargets.flatMap((t) => t.pick.unmatched))].filter((path) => !matchedAnywhere.has(path));
      if (unmatchedPick.length > 0) {
        const detailed = jsonTargets.find((t) => t.pick.detailed?.unmatched.length)?.pick.detailed || {};
        pickFields = unmatchedPickFields(
          { ...detailed, unmatched: unmatchedPick, noMatch: matchedAnywhere.size === 0 },
          'Fix the path (see availableFields) and run the call again; $from in a later call of this batch still reads the whole output.',
        );
      }
    }
  }
  const entry = {
    index,
    tool: requestedTool,
    ok,
    ...(pause ? { status: pause.status } : {}),
    ...(isError ? { isError: true } : {}),
    ...(shownOutput !== undefined ? { output: shownOutput } : {}),
    ...pickFields,
    ...(structured !== undefined ? { structuredContent: structured } : {}),
    ...(loopNotes.length > 0 ? { loopNotes } : {}),
    ...(res?._meta?.[VERIFIED_ROUTE] ? { verifiedRoute: res._meta[VERIFIED_ROUTE] } : {}),
    ...(itemAttachments.length > 0 ? { attachments: itemAttachments } : {}),
  };
  const ref = {
    ok,
    ...(output !== undefined ? { output } : {}),
    ...(res?.structuredContent !== undefined ? { structuredContent: res.structuredContent } : {}),
  };
  return { entry, ok, isError, pause, ref };
}

export function applyPickToToolResult(res, pick) {
  if (!res || typeof res !== 'object' || !Array.isArray(pick) || pick.length === 0) return res;
  const isError = Boolean(res.isError);
  if (isError || detectBatchPause(res, isError)) return res;
  const blocks = Array.isArray(res.content) ? res.content : [];
  let targetBlockIdx = -1;
  let parsedTarget = null;
  for (let i = 0; i < blocks.length; i += 1) {
    const b = blocks[i];
    if (b && b.type === 'text' && typeof b.text === 'string') {
      const parsed = parseBatchTextPart(b.text);
      if (parsed !== null && typeof parsed === 'object') {
        targetBlockIdx = i;
        parsedTarget = parsed;
        break;
      }
    }
  }
  const pickText = targetBlockIdx >= 0 ? applyBatchPickDetailed(parsedTarget, pick) : null;
  const pickStruct = res.structuredContent !== undefined && res.structuredContent !== null && typeof res.structuredContent === 'object'
    ? applyBatchPickDetailed(res.structuredContent, pick)
    : null;
  if (!pickText && !pickStruct) {
    // Text only: pick has no fields to take. The text stays, and the answer says that pick did nothing.
    const pickIgnored = 'this result is text: pick takes fields of JSON only. The whole text is shown.';
    return {
      ...res,
      content: [...blocks, { type: 'text', text: `${LOOP_NOTE_PREFIX} pick ignored: ${pickIgnored}` }],
      _meta: { ...(res._meta || {}), pickIgnored },
    };
  }
  const picks = [pickText, pickStruct].filter(Boolean);
  const matchedAnywhere = new Set(picks.flatMap((p) => Object.keys(p.value || {})));
  const unmatchedPick = [...new Set(picks.flatMap((p) => p.unmatched))].filter((path) => !matchedAnywhere.has(path));
  const noMatch = matchedAnywhere.size === 0;
  // A target that no path matched is left out: a pick that misses gives no unprojected body.
  const nextContent = noMatch
    ? []
    : pickText
      ? blocks.flatMap((b, idx) => {
        if (idx !== targetBlockIdx) return [b];
        return pickText.noMatch ? [] : [{ ...b, text: JSON.stringify(pickText.value, null, 2) }];
      })
      : blocks;
  const missed = picks.find((p) => p.unmatched.length) || {};
  const pickFields = unmatchedPick.length > 0
    ? unmatchedPickFields({ ...missed, unmatched: unmatchedPick, noMatch }, 'Fix the path (see availableFields) and run the tool again.')
    : {};
  const nextMeta = unmatchedPick.length > 0 ? { ...(res._meta || {}), ...pickFields } : res._meta;
  // Also a visible note, as hosts often strip `_meta`.
  const finalContent = unmatchedPick.length > 0
    ? [...nextContent, { type: 'text', text: `${LOOP_NOTE_PREFIX} ${JSON.stringify(pickFields)}` }]
    : nextContent;
  const { structuredContent: _structured, ...rest } = res;
  return {
    ...rest,
    content: finalContent,
    ...(pickStruct ? (pickStruct.noMatch ? {} : { structuredContent: pickStruct.value }) : res.structuredContent !== undefined ? { structuredContent: res.structuredContent } : {}),
    ...(nextMeta !== undefined ? { _meta: nextMeta } : {}),
  };
}
