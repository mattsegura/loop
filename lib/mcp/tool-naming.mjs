// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { VERIFIED_ROUTE } from '../connector-verification.mjs';
import { normalizeProfileTag, projectToolConnection } from '../profiles.mjs';
import { rowsJson } from '../search-rows.mjs';
import { findSecretRefs } from '../secret-refs.mjs';
import { isToolEnabled } from '../store.mjs';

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
  ['loop__request_credential', 'Use loop__save({ type: "api_key", action: "capture", id: "<label>" }): Loop asks the user for the value in a secure form. The type can also be "login", "payment" or "note".'],
  ['loop__show', 'Loop no longer draws cards. Give the user the result as text.'],
  ['loop__app', 'Loop no longer draws cards or apps. Give the user the result as text.'],
  ['loop__work', 'Loop no longer has Tasks or hand-offs between agents, so nothing was saved or sent. If the user asked for that, tell them.'],
  ['loop__send_feedback', 'Loop no longer takes feedback through a tool, so nothing was sent. Continue with the task.'],
  ['loop__turn_recall', 'Loop no longer recalls Memory at each turn. Use loop__search({ type: "memory", query }).'],
]);
export const LOOP_TOOL_LIST_NOTE = 'Loop has 4 tools: loop__search, loop__inspect, loop__run, loop__save.';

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

export function parseBatchFieldPath(rawPath) {
  const trimmed = String(rawPath || '').trim();
  if (!trimmed) return { ok: false, error: 'Empty field path.' };
  // Support both dot indices (`rows.0.n`) and bracket indices (`rows[0].n`, `[0].id`).
  const normalized = trimmed.replace(/\[(\d+)\]/g, '.$1').replace(/^\./, '');
  if (/[\[\]]/.test(normalized)) {
    return { ok: false, error: `Invalid index syntax in field path "${trimmed}". Use numeric indices like rows[0].n or rows.0.n.` };
  }
  const parts = normalized.split('.');
  for (const part of parts) {
    if (!part || FORBIDDEN_BATCH_KEYS.has(part)) {
      return { ok: false, error: `Invalid field "${part}" in path "${trimmed}".` };
    }
  }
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
  if (!m) return { ok: false, error: `Invalid $from reference "${pathExpr}". Expected calls[N].output.<field>.` };
  const idx = Number(m[1]);
  const slot = root[idx];
  if (!slot || !slot.ok) return { ok: false, error: `Referenced call calls[${idx}] did not succeed.` };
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
    // Map a named field across array elements (e.g. "items.title").
    const mapped = [];
    let anyFound = false;
    for (const el of cur) {
      const r = extractPickPath(el, parts, idx);
      if (r.found) {
        anyFound = true;
        mapped.push(r.value);
      }
    }
    return anyFound ? { found: true, value: mapped } : { found: false };
  }
  if (Object.hasOwn(cur, p)) return extractPickPath(cur[p], parts, idx + 1);
  return { found: false };
}

export function applyBatchPickDetailed(output, pick) {
  if (!Array.isArray(pick) || pick.length === 0 || !output || typeof output !== 'object') {
    return { value: output, unmatched: [], availableFields: null };
  }
  const projected = {};
  const unmatched = [];
  let matchedCount = 0;
  for (const rawPath of pick.slice(0, 50)) {
    if (typeof rawPath !== 'string' || !rawPath.trim()) continue;
    const cleanPath = rawPath.trim();
    const parsed = parseBatchFieldPath(cleanPath);
    if (!parsed.ok) {
      unmatched.push(cleanPath);
      continue;
    }
    const res = extractPickPath(output, parsed.parts, 0);
    if (res.found) {
      projected[cleanPath] = res.value;
      matchedCount += 1;
    } else {
      unmatched.push(cleanPath);
    }
  }
  if (matchedCount === 0 && unmatched.length > 0) {
    // Keep the original output when no pick path matched so the caller does not get a silent `{}`.
    const availableFields = Array.isArray(output) ? [`[0..${Math.max(0, output.length - 1)}]`] : Object.keys(output).slice(0, 20);
    return { value: output, unmatched, availableFields };
  }
  return { value: projected, unmatched, availableFields: null };
}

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
  const parsedParts = textParts.map(parseBatchTextPart);
  const isError = Boolean(res?.isError);
  const pause = detectBatchPause(res, isError);
  const ok = !isError && !pause;
  const jsonPartIndex = parsedParts.findIndex((p) => p !== null && typeof p === 'object');
  const hasPick = Array.isArray(pick) && pick.length > 0;
  const pickOut = ok
    ? (parsedParts.length === 1
        ? applyBatchPickDetailed(parsedParts[0], pick)
        : parsedParts.length > 1 && hasPick && jsonPartIndex >= 0
          ? applyBatchPickDetailed(parsedParts[jsonPartIndex], pick)
          : null)
    : null;
  const singleOutput = parsedParts.length === 1
    ? (pickOut ? pickOut.value : parsedParts[0])
    : undefined;
  const multiOutputs = parsedParts.length > 1
    ? (pickOut ? parsedParts.map((p, idx) => (idx === jsonPartIndex ? pickOut.value : p)) : parsedParts)
    : undefined;
  const pickStruct = ok && res?.structuredContent !== undefined ? applyBatchPickDetailed(res.structuredContent, pick) : null;
  let structured = res?.structuredContent !== undefined ? (pickStruct ? pickStruct.value : res.structuredContent) : undefined;
  const unmatchedPick = pickOut?.unmatched?.length
    ? pickOut.unmatched
    : pickStruct?.unmatched?.length
      ? pickStruct.unmatched
      : [];
  const availableFields = pickOut?.availableFields || pickStruct?.availableFields || null;
  // F14: Do not store the same JSON payload twice in both `output` and `structuredContent`.
  if (structured !== undefined && singleOutput !== undefined) {
    try {
      if (JSON.stringify(singleOutput) === JSON.stringify(structured)) {
        structured = undefined;
      }
    } catch {
      // Keep both if comparison fails.
    }
  }
  const entry = {
    index,
    tool: requestedTool,
    ok,
    ...(pause ? { status: pause.status } : {}),
    ...(isError ? { isError: true } : {}),
    ...(parsedParts.length === 1
      ? { output: singleOutput }
      : parsedParts.length > 1
        ? { outputs: multiOutputs }
        : {}),
    ...(unmatchedPick.length > 0 ? { unmatchedPick, ...(availableFields ? { availableFields } : {}) } : {}),
    ...(structured !== undefined ? { structuredContent: structured } : {}),
    ...(res?._meta?.[VERIFIED_ROUTE] ? { verifiedRoute: res._meta[VERIFIED_ROUTE] } : {}),
    ...(itemAttachments.length > 0 ? { attachments: itemAttachments } : {}),
  };
  // `pick` only trims what the agent sees. Later $from references read the full unspilled output,
  // including when JSON is one of several text parts.
  const refOutput = parsedParts.length === 1
    ? parsedParts[0]
    : jsonPartIndex >= 0
      ? parsedParts[jsonPartIndex]
      : undefined;
  const ref = {
    ok,
    ...(refOutput !== undefined ? { output: refOutput } : {}),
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
  if (!pickText && !pickStruct) return res;
  const nextContent = pickText
    ? blocks.map((b, idx) => (idx === targetBlockIdx ? { ...b, text: JSON.stringify(pickText.value, null, 2) } : b))
    : blocks;
  const unmatchedPick = pickText?.unmatched?.length
    ? pickText.unmatched
    : pickStruct?.unmatched?.length
      ? pickStruct.unmatched
      : [];
  const availableFields = pickText?.availableFields || pickStruct?.availableFields || null;
  const nextMeta = unmatchedPick.length > 0
    ? { ...(res._meta || {}), unmatchedPick, ...(availableFields ? { availableFields } : {}) }
    : res._meta;
  return {
    ...res,
    content: nextContent,
    ...(pickStruct ? { structuredContent: pickStruct.value } : {}),
    ...(nextMeta !== undefined ? { _meta: nextMeta } : {}),
  };
}
