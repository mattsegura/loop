// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Configurable policy & approval engine: persistent policies.json, canonical SHA-256 argument
// fingerprinting, and a bounded single-use ApprovalQueue.
//
// Three modes say where the owner's yes comes from:
//   'auto'       Allow: no question; Loop keeps a log.
//   'always_ask' Ask: a yes in the chat, by text or in Loop.
//   'guard'      Guard: only on the Loop page, with the Vault PIN, one time per use. An
//                agent's own app answers a chat card, so a chat yes is no proof of the person.
//
// A run collects every rule that applies to it, and the strictest one decides:
//   deny > ask (Guard, then Ask) > allow.
// Two groups of rules take part:
//   - The place rule: the nearest setting of the tool, its connection, then the
//     default. This is one setting that a narrower place takes over from a wider one ('inherit'),
//     so only the nearest one counts.
//   - The locks: argument rules, the Vault item (the item, else its type), and the tool kinds.
//     A lock only makes a run stricter. No `auto` on a tool or a connection opens a
//     lock: "Allow" on a connection does not cancel "ask before a tool that can delete".
// evaluateRun gives the decision and `matched`, the list of all the rules that took part.
//
// "Tool kind" is what a tool says about itself in its MCP annotations (read / write /
// destructive, or nothing at all). An agent that reaches tools through `loop__run` gives its
// own app one tool to allow, so that app cannot ask per tool; Loop asks instead, before a tool
// that can delete or that does not say what it does. A tool kind rule stays until the owner
// changes it in the Vault's Tools section: "Always allow" on one tool does not turn it off.
//
// "Payment" is a tool kind of its own: a tool that moves money (see paymentToolSignal). It is on
// Ask by default, whatever Vault item the tool uses, so a Stripe tool with an `api_key` item
// also asks.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { atomicWriteFile, createWriteQueue, readJsonWithBackup } from '../base/json-file-store.mjs';
import { VAULT_TYPES, defaultDataDir } from './vault.mjs';
import { importJsonFileOnce } from '../storage/json-import.mjs';
import { openUnifiedWorkspaceDb, runWorkspaceTransaction, workspaceDbPath } from '../storage/workspace-db.mjs';
import { NeedsYou } from './needs-you.mjs';

export const DEFAULT_POLICIES = Object.freeze({
  default: 'auto', // 'auto' | 'always_ask' | 'guard'
  vaultTypes: Object.freeze({
    payment: 'always_ask',
    login: 'always_ask',
    api_key: 'auto',
    note: 'auto',
  }),
  connections: Object.freeze({}), // connId -> 'inherit' or a mode
  tools: Object.freeze({}), // `${connId}__${toolName}` -> 'inherit' or a mode
  agentTools: Object.freeze({}), // agentToolKey(): one tool, for one agent -> a mode
  // By what the tool says about itself (see toolKindOf). Escalation only: 'auto' here means
  // "no extra question", and the rules below it (the default) still apply. Read-only tools
  // have no entry: they always follow the default.
  // Off by default: agents run tools without extra questions. The owner can turn asking on per
  // kind in the Vault's Tools section (for example destructive: 'always_ask').
  toolKinds: Object.freeze({
    write: 'auto', // changes data, says it does not delete or overwrite
    destructive: 'auto', // says it can delete or overwrite
    unmarked: 'auto', // does not say either way
    payment: 'always_ask', // moves money (paymentToolSignal); a tool can be this and one of the above
  }),
  actions: Object.freeze({
    cleanup: 'always_ask',
    organize: 'always_ask',
    delete: 'always_ask',
    add_local: 'always_ask',
    repoint: 'always_ask',
    schedule_tool: 'always_ask',
  }),
  argRules: Object.freeze([]),
  leases: Object.freeze([]),
  taintStepUp: false,
});

export const MAX_LEASE_MINUTES = 1440;
export const DEFAULT_LEASE_MINUTES = 30;
const MAX_ACTIVE_LEASES = 100;
const LEASE_ID_RE = /^lease_[A-Za-z0-9_-]{8,48}$/;

export const MAX_PENDING_PER_AGENT = 20;
export const MAX_PENDING_TOTAL = 200;

const DECISION_MODES = new Set(['auto', 'always_ask', 'guard']);
const ARG_RULE_DECISIONS = new Set(['always_ask', 'guard', 'deny']);
const ARG_RULE_OPS = new Set(['gt', 'gte', 'lt', 'lte', 'eq', 'neq', 'in', 'not_in', 'contains', 'regex']);
const MODE_RANK = Object.freeze({ auto: 0, always_ask: 1, guard: 2, deny: 3 });

function readDottedArg(obj, dottedPath) {
  if (!obj || typeof obj !== 'object' || typeof dottedPath !== 'string') return undefined;
  let cur = obj;
  for (const part of dottedPath.split('.')) {
    if (!part || FORBIDDEN_KEYS.has(part) || cur === null || typeof cur !== 'object' || !Object.hasOwn(cur, part)) {
      return undefined;
    }
    cur = cur[part];
  }
  return cur;
}

function normalizeArgRule(raw, idx = 0) {
  if (!isPlainObject(raw)) return null;
  const tool = typeof raw.tool === 'string' ? raw.tool.trim().slice(0, 160) : '';
  const argPath = typeof raw.path === 'string' ? raw.path.trim().slice(0, 120) : '';
  const op = typeof raw.op === 'string' ? raw.op.trim().toLowerCase() : '';
  const decision = typeof raw.decision === 'string' ? raw.decision.trim().toLowerCase() : '';
  if (!tool || !argPath || !ARG_RULE_OPS.has(op) || !ARG_RULE_DECISIONS.has(decision)) return null;
  if (argPath.split('.').some((p) => !p || FORBIDDEN_KEYS.has(p))) return null;
  const id = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim().slice(0, 64) : `arg_${idx + 1}`;
  const reason = typeof raw.reason === 'string' ? raw.reason.trim().slice(0, 200) : '';
  const examples = normalizeArgRuleExamples(raw.examples);
  return { id, tool, path: argPath, op, value: raw.value, decision, ...(reason ? { reason } : {}), ...(examples ? { examples } : {}) };
}

const MAX_RULE_EXAMPLES = 20;
const MAX_EXAMPLE_BYTES = 4096;

/** The examples of a rule that have the correct form (the others are dropped), or null when none remain. */
function normalizeArgRuleExamples(raw) {
  if (!isPlainObject(raw)) return null;
  const clean = (list) => (Array.isArray(list) ? list : [])
    .filter((ex) => isPlainObject(ex) && JSON.stringify(ex).length <= MAX_EXAMPLE_BYTES)
    .slice(0, MAX_RULE_EXAMPLES);
  const match = clean(raw.match);
  const notMatch = clean(raw.notMatch ?? raw.not_match);
  if (match.length === 0 && notMatch.length === 0) return null;
  return { ...(match.length ? { match } : {}), ...(notMatch.length ? { notMatch } : {}) };
}

function argRuleError(message, extra = {}) {
  return Object.assign(new Error(message), { status: 400, code: 'ARG_RULE_INVALID', ...extra });
}

/**
 * Checks the examples of the argument rules of a change, before Loop saves it. An example is the arguments of a
 * call: each one in `match` must trigger its rule, and each one in `notMatch` must not. A rule that does not do
 * what its examples say is a wrong rule, so the change is refused (status 400), with the rule and the example.
 * A rule with no examples is not checked here.
 */
export function assertArgRuleExamples(list) {
  if (!Array.isArray(list)) return;
  list.forEach((raw, idx) => {
    if (!isPlainObject(raw) || raw.examples === undefined || raw.examples === null) return;
    const label = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim().slice(0, 64) : `arg_${idx + 1}`;
    const where = `Argument rule "${label}"`;
    const rule = normalizeArgRule({ ...raw, examples: undefined }, idx);
    if (!rule) {
      throw argRuleError(`${where} is not a correct rule, so Loop cannot check its examples. It needs tool, path, op and decision.`, { rule: label });
    }
    if (!isPlainObject(raw.examples)) {
      throw argRuleError(`${where}: "examples" must be an object with "match" and "notMatch" lists.`, { rule: label });
    }
    const lists = [['match', raw.examples.match], ['notMatch', raw.examples.notMatch ?? raw.examples.not_match]];
    for (const [name, examples] of lists) {
      if (examples === undefined || examples === null) continue;
      if (!Array.isArray(examples) || examples.length > MAX_RULE_EXAMPLES) {
        throw argRuleError(`${where}: examples.${name} must be a list of at most ${MAX_RULE_EXAMPLES} examples.`, { rule: label });
      }
      examples.forEach((example, i) => {
        const at = { rule: label, example: { list: name, index: i } };
        if (!isPlainObject(example)) {
          throw argRuleError(`${where}: examples.${name}[${i}] must be an object (the arguments of a call).`, at);
        }
        const text = JSON.stringify(example);
        if (text.length > MAX_EXAMPLE_BYTES) {
          throw argRuleError(`${where}: examples.${name}[${i}] is too large (at most ${MAX_EXAMPLE_BYTES} characters).`, at);
        }
        const matches = argRuleMatches(rule, example);
        if (matches !== (name === 'match')) {
          const want = name === 'match' ? 'must match the rule, but it does not' : 'must not match the rule, but it does';
          throw argRuleError(
            `${where}: examples.${name}[${i}] ${text.slice(0, 200)} ${want} (${rule.path} ${rule.op} ${JSON.stringify(rule.value)}).`,
            { ...at, code: 'ARG_RULE_EXAMPLE_FAILED' },
          );
        }
      });
    }
  });
}

function normalizeArgRules(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (let i = 0; i < list.length && out.length < 100; i += 1) {
    const r = normalizeArgRule(list[i], i);
    if (r) out.push(r);
  }
  return out;
}

function leaseError(message, extra = {}) {
  return Object.assign(new Error(message), { status: 400, code: 'LEASE_INVALID', ...extra });
}

function normalizeLeaseScopeString(raw, { max = 120, allowNull = true, label = 'value' } = {}) {
  if (raw === undefined || raw === null) {
    if (allowNull) return null;
    throw leaseError(`Lease requires a non-empty ${label}.`);
  }
  if (typeof raw !== 'string') {
    throw leaseError(`Lease ${label} must be a string.`);
  }
  const clean = raw.trim();
  if (!clean) {
    if (allowNull) return null;
    throw leaseError(`Lease requires a non-empty ${label}.`);
  }
  if (clean.length > max || !isSafeKey(clean)) {
    throw leaseError(`Lease ${label} is invalid.`);
  }
  return clean;
}

function leaseTupleKey(lease) {
  return `${lease.agentId ?? ''}\0${lease.connId}\0${lease.toolName ?? ''}`;
}

function normalizeLease(raw, now = Date.now()) {
  if (!isPlainObject(raw)) return null;
  const id = typeof raw.id === 'string' ? raw.id.trim() : '';
  if (!LEASE_ID_RE.test(id)) return null;
  const connId = typeof raw.connId === 'string' ? raw.connId.trim() : '';
  if (!connId || connId.length > 120 || !isSafeKey(connId)) return null;
  const agentId =
    raw.agentId === null || raw.agentId === undefined
      ? null
      : typeof raw.agentId === 'string' && raw.agentId.trim()
        ? raw.agentId.trim().slice(0, 120)
        : null;
  const toolName =
    raw.toolName === null || raw.toolName === undefined
      ? null
      : typeof raw.toolName === 'string' && raw.toolName.trim()
        ? raw.toolName.trim().slice(0, 120)
        : null;
  if (raw.mode !== 'auto') return null;
  const createdMs = typeof raw.createdAt === 'string' ? Date.parse(raw.createdAt) : NaN;
  const expiresMs = typeof raw.expiresAt === 'string' ? Date.parse(raw.expiresAt) : NaN;
  if (!Number.isFinite(createdMs) || !Number.isFinite(expiresMs)) return null;
  if (expiresMs <= now) return null;
  const reason = typeof raw.reason === 'string' ? raw.reason.trim().slice(0, 200) : '';
  return {
    id,
    agentId,
    connId,
    toolName,
    mode: 'auto',
    createdAt: new Date(createdMs).toISOString(),
    expiresAt: new Date(expiresMs).toISOString(),
    ...(reason ? { reason } : {}),
  };
}

function normalizeLeases(list, now = Date.now()) {
  if (!Array.isArray(list) || list.length === 0) return [];
  const byTuple = new Map();
  for (const item of list) {
    const clean = normalizeLease(item, now);
    if (!clean) continue;
    const key = leaseTupleKey(clean);
    const prev = byTuple.get(key);
    if (!prev || Date.parse(clean.expiresAt) >= Date.parse(prev.expiresAt)) {
      byTuple.set(key, clean);
    }
  }
  const active = [...byTuple.values()];
  if (active.length > MAX_ACTIVE_LEASES) {
    active.sort((a, b) => Date.parse(b.expiresAt) - Date.parse(a.expiresAt) || Date.parse(b.createdAt) - Date.parse(a.createdAt));
    active.length = MAX_ACTIVE_LEASES;
  }
  active.sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return active;
}

function argRuleMatches(rule, args) {
  const actual = readDottedArg(args, rule.path);
  if (actual === undefined) return false;
  switch (rule.op) {
    case 'gt': return typeof actual === 'number' && typeof rule.value === 'number' && actual > rule.value;
    case 'gte': return typeof actual === 'number' && typeof rule.value === 'number' && actual >= rule.value;
    case 'lt': return typeof actual === 'number' && typeof rule.value === 'number' && actual < rule.value;
    case 'lte': return typeof actual === 'number' && typeof rule.value === 'number' && actual <= rule.value;
    case 'eq': return actual === rule.value;
    case 'neq': return actual !== rule.value;
    case 'in': return Array.isArray(rule.value) && rule.value.includes(actual);
    case 'not_in': return Array.isArray(rule.value) && !rule.value.includes(actual);
    case 'contains': return typeof actual === 'string' && typeof rule.value === 'string' && actual.toLowerCase().includes(rule.value.toLowerCase());
    case 'regex': {
      if (typeof actual !== 'string' || typeof rule.value !== 'string' || rule.value.length > 160) return false;
      try { return new RegExp(rule.value, 'i').test(actual); } catch { return false; }
    }
    default: return false;
  }
}
const VAULT_TYPE_SET = new Set(VAULT_TYPES);
const TOOL_KIND_SET = new Set(Object.keys(DEFAULT_POLICIES.toolKinds));

/**
 * What a tool says about itself, from its MCP annotations:
 *   'read'        readOnlyHint: true
 *   'destructive' destructiveHint: true
 *   'write'       destructiveHint: false (changes things, says it does not delete or overwrite)
 *   'unmarked'    says neither (MCP's own default for such a tool is "may be destructive")
 * Annotations are the upstream server's word, not a guarantee; they only decide whether
 * Loop asks first, never what a tool is allowed to do.
 */
export function toolKindOf(annotations) {
  const a = annotations !== null && typeof annotations === 'object' && !Array.isArray(annotations) ? annotations : null;
  if (a?.destructiveHint === true) return 'destructive';
  if (a?.readOnlyHint === true) return 'read';
  if (a?.destructiveHint === false) return 'write';
  return 'unmarked';
}

const TOOL_KIND_REASONS = Object.freeze({
  write: 'changes data',
  destructive: 'says it can delete or overwrite data',
  unmarked: 'does not say whether it can delete or overwrite data',
  payment: 'can move money',
});

// A name that starts with one of these is a read: it shows data and moves no money.
const READ_VERBS = new Set([
  'get', 'list', 'search', 'read', 'fetch', 'find', 'retrieve', 'describe', 'view', 'show', 'count', 'lookup',
  'query', 'check', 'verify', 'validate', 'preview', 'estimate', 'quote', 'export', 'download', 'inspect',
  'summarize', 'calculate',
]);
// Words that say "this moves money" in each connection.
const PAYMENT_WORDS = new Set([
  'pay', 'pays', 'payment', 'payments', 'payout', 'payouts', 'charge', 'charges', 'refund', 'refunds',
  'purchase', 'purchases', 'buy',
]);
// Words that say it only in a connection for commerce or finance ("transfer" is also a file transfer,
// "checkout" is also git checkout).
const MONEY_WORDS = new Set([
  'checkout', 'transfer', 'transfers', 'withdraw', 'withdrawal', 'withdrawals', 'deposit', 'deposits', 'order', 'orders',
  'invoice', 'invoices', 'subscription', 'subscriptions', 'capture', 'wire', 'swap', 'trade', 'sell', 'donate',
  'tip', 'topup', 'money', 'funds', 'transaction', 'transactions',
]);
// A connection for commerce or finance, by its own words. This was the "Commerce & Finance" category. The
// categories went away in the revamp; the rule that its money tools ask first did not.
const MONEY_CONNECTION_RE = /\b(shopify|stripe|okx|wallet|payment|financial|billing|cost-management|commerce|trade|btc|crypto|invoice|checkout)\b/i;
// The same services by the name of one tool: a hub (Composio, treg) has the tools of many services in one
// connection, and the service is the first part of the tool name (STRIPE_CREATE_TRANSFER).
const MONEY_SERVICE_WORDS = new Set(['shopify', 'stripe', 'okx', 'wallet', 'btc', 'crypto']);

/** True for a connection for commerce or finance: its id, name, description, address or program says so. */
export function isMoneyConnection(conn) {
  if (!isPlainObject(conn)) return false;
  const text = [conn.id, conn.name, conn.description, conn.url, conn.command, ...(Array.isArray(conn.args) ? conn.args : [])]
    .filter((part) => typeof part === 'string' && part)
    .join(' ');
  return MONEY_CONNECTION_RE.test(text);
}

function nameWords(name) {
  return String(name || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** What the manifest of a tool says about payment: true, false, or null when it says nothing. */
function paymentMark(tool, annotations) {
  const sources = [annotations, tool?.annotations, tool?._meta, tool].filter(isPlainObject);
  for (const src of sources) {
    if (src.paymentHint === true) return true;
    const kind = src['x-loop-kind'];
    if (typeof kind === 'string' && kind.trim()) return kind.trim().toLowerCase() === 'payment';
  }
  return sources.some((src) => src.paymentHint === false) ? false : null;
}

/**
 * Is this a tool that moves money? The answer is the sign that says so, or '' when none does:
 *   'annotation'  the manifest says it: `paymentHint: true` or `x-loop-kind: payment` (in the annotations, in
 *                 `_meta`, or on the tool)
 *   'name'        the name has a payment word (pay, charge, refund, payout, purchase, buy)
 *   'connection'  the name has a money word (transfer, withdraw, order, checkout, swap, ...) and the tool is
 *                 of a commerce or finance connection (`conn`), or its name starts with such a service
 * A tool that says it only reads (`readOnlyHint: true`, or a name that starts with get, list, search, ...) is not
 * a payment tool by its name. A manifest that says `paymentHint: false`, or names a different `x-loop-kind`, turns
 * the name sign off. Like all annotations, this is the word of the upstream: it decides only if Loop
 * asks first.
 */
export function paymentToolSignal({ toolName, tool = null, annotations, conn = null } = {}) {
  const notes = annotations !== undefined ? annotations : tool?.annotations;
  const mark = paymentMark(tool, notes);
  if (mark === true) return 'annotation';
  if (mark === false) return '';
  if (isPlainObject(notes) && notes.readOnlyHint === true && notes.destructiveHint !== true) return '';
  const words = nameWords(toolName || tool?.name);
  if (words.length === 0 || READ_VERBS.has(words[0]) || (words.length >= 2 && READ_VERBS.has(words[1]))) return '';
  if (words.some((w) => PAYMENT_WORDS.has(w))) return 'name';
  if (words.some((w) => MONEY_WORDS.has(w)) && (isMoneyConnection(conn) || words.some((w) => MONEY_SERVICE_WORDS.has(w)))) {
    return 'connection';
  }
  return '';
}

/**
 * The tools that a call runs inside a hub. The "execute" tool of a hub takes the name of the real tool in its
 * arguments (Composio: `tool_slug`, or `tools: [{ tool_slug }]` for several), so the name of the call itself
 * (`composio_execute_tool`) says nothing about what runs.
 */
export function hubInnerToolNames(args) {
  if (!isPlainObject(args)) return [];
  const names = [];
  const add = (value) => {
    if (typeof value === 'string' && value.trim() && names.length < 20) names.push(value.trim().slice(0, 120));
  };
  add(args.tool_slug);
  for (const key of ['tools', 'calls']) {
    if (!Array.isArray(args[key])) continue;
    for (const item of args[key].slice(0, 20)) if (isPlainObject(item)) add(item.tool_slug);
  }
  return names;
}

/** The `source` of the payment rule in the answer of evaluateRun. */
export const PAYMENT_RULE_SOURCE = 'paymentTool';

const PAYMENT_SIGNAL_REASONS = Object.freeze({
  annotation: 'says it is a payment tool',
  name: 'has a payment name',
  connection: 'is a money tool of a commerce or finance connection',
});
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DEFAULT_TTL_MS = 10 * 60 * 1000;
const MAX_RETAINED_TERMINAL = 1000;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isSafeKey(key) {
  return typeof key === 'string' && key.length > 0 && !FORBIDDEN_KEYS.has(key);
}

function normalizeDecision(raw) {
  if (typeof raw !== 'string') return null;
  const clean = raw.trim().toLowerCase();
  return DECISION_MODES.has(clean) ? clean : null;
}

/**
 * The result callers see. Guard is an ask that only the owner can answer on the Loop page, so
 * `decision` stays 'always_ask' and `guard` says which kind of ask it is.
 */
function ruleResult(mode, reason, source) {
  return mode === 'guard'
    ? { decision: 'always_ask', guard: true, reason, source }
    : { decision: mode, reason, source };
}

function ruleReason(mode, subject) {
  if (mode === 'guard') return `${subject} is on Guard`;
  return mode === 'always_ask' ? `${subject} requires approval` : `${subject} is set to auto-approve`;
}

const RECOVERY_RULE = Object.freeze({
  mode: 'always_ask',
  reason: 'Policy recovered from backup. Owner approval is required.',
  source: 'policyRecovery',
});

function applyRecoveryFloor(policies, rule) {
  if (policies.recovered && (!rule || rule.decision === 'auto')) {
    return ruleResult(RECOVERY_RULE.mode, RECOVERY_RULE.reason, RECOVERY_RULE.source);
  }
  return rule;
}

/** The owner's own rule for an action, when there is one. Unlike evaluateAction, no default. */
export function ownActionRule(policies, action) {
  const mode = normalizeDecision(policies?.actions?.[action]);
  return applyRecoveryFloor(policies, mode ? ruleResult(mode, ruleReason(mode, `Action "${action}"`), `action:${action}`) : null);
}

/** The stricter of two evaluated rules; the first one on a tie. Either can be null. */
export function stricterRule(a, b) {
  if (!a || !b) return a || b || null;
  const rank = (r) => (r.decision === 'deny' ? 3 : r.decision === 'always_ask' ? (r.guard ? 2 : 1) : 0);
  return rank(b) > rank(a) ? b : a;
}

/** The mode a Vault item follows: its own, else its type's. */
export function vaultItemMode(policies, { type, approval } = {}) {
  return normalizeDecision(approval) || normalizeDecision(policies?.vaultTypes?.[type]) || 'auto';
}

/** True when a change takes a Vault item off Guard. */
export function vaultItemLeavesGuard(policies, before, after) {
  return vaultItemMode(policies, before) === 'guard' && vaultItemMode(policies, after) !== 'guard';
}

/**
 * Whether "always allow" may follow a yes. "Always allow" puts `auto` on the tool or on its
 * connection, which changes the place rule only. A card or a login that asks, an argument rule and
 * a tool kind rule are locks: they keep their own rule, so `auto` on the tool would change nothing
 * there. Guard asks every time.
 */
const ALWAYS_ALLOW_RULE_PREFIXES = ['tool:', 'connection:'];

/** The key of the rule that one agent has for one tool (`target` is `${connId}__${toolName}`). */
export const agentToolKey = (agentId, target) => `${agentId}/${target}`;

export function canAlwaysAllow(approval) {
  if (approval?.kind !== 'run' || approval.guard) return false;
  const rule = String(approval?.detail?.rule || '');
  return rule === 'default' || ALWAYS_ALLOW_RULE_PREFIXES.some((prefix) => rule.startsWith(prefix));
}

// Loop management actions the owner can switch to Auto right from an approval card.
// add_local, repoint, and schedule_tool stay excluded so risky host/sink changes still ask.
export const ALWAYS_ALLOW_ACTION_NAMES = Object.freeze(['delete']);
const ALWAYS_ALLOW_ACTION_SET = new Set(ALWAYS_ALLOW_ACTION_NAMES);

export function alwaysAllowActionName(approval) {
  if (!approval || approval.guard) return null;
  const rule = String(approval?.detail?.rule || '');
  if (!rule.startsWith('action:')) return null;
  const action = rule.slice('action:'.length);
  return ALWAYS_ALLOW_ACTION_SET.has(action) ? action : null;
}

export function canAlwaysAllowAction(approval) {
  return alwaysAllowActionName(approval) !== null;
}

/** A change that takes something off Guard without owner confirmation. */
export function guardPasswordError() {
  return Object.assign(new Error('Confirm on the Loop web page to take this off Guard.'), {
    status: 403,
    code: 'guard_password',
  });
}

/** True when a policy change puts anything on Guard. */
export function patchSetsGuard(patch) {
  if (!isPlainObject(patch)) return false;
  if (Array.isArray(patch.argRules) && patch.argRules.some((r) => normalizeDecision(r?.decision) === 'guard')) {
    return true;
  }
  return Object.values(patch).some((value) => (isPlainObject(value)
    ? Object.values(value).some((mode) => normalizeDecision(mode) === 'guard')
    : normalizeDecision(value) === 'guard'));
}

function argRuleSignature(rule) {
  if (!rule || typeof rule !== 'object') return '';
  return JSON.stringify([
    String(rule.tool || ''),
    String(rule.path || ''),
    String(rule.op || ''),
    rule.value ?? null,
    String(rule.decision || ''),
  ]);
}

/**
 * True when new policies let something run that Guard held before. `connections` (with their
 * tools) makes it exact for a rule on one tool or connection; without it, or for one Loop does
 * not know, a broader Guard that could apply counts.
 */
export function policiesLeaveGuard(before, after, connections = null) {
  const RULE_MAPS = ['vaultTypes', 'connections', 'tools', 'agentTools', 'toolKinds', 'actions'];
  if (before.default === 'guard' && after.default !== 'guard') return true;
  for (const map of RULE_MAPS) {
    for (const [key, mode] of Object.entries(before[map] || {})) {
      if (mode === 'guard' && after[map]?.[key] !== 'guard') return true;
    }
  }
  const beforeArgGuards = (Array.isArray(before.argRules) ? before.argRules : [])
    .filter((r) => r && r.decision === 'guard');
  if (beforeArgGuards.length > 0) {
    const afterArgSigs = new Set(
      (Array.isArray(after.argRules) ? after.argRules : [])
        .filter((r) => r && (r.decision === 'guard' || r.decision === 'deny'))
        .map((r) => argRuleSignature({ ...r, decision: 'guard' })),
    );
    for (const rule of beforeArgGuards) {
      if (!afterArgSigs.has(argRuleSignature(rule))) return true;
    }
  }
  // A new rule for one tool or connection that replaces a broader Guard.
  const looser = (map) => Object.keys(after[map] || {}).filter((key) => {
    const mode = normalizeDecision(after[map][key]);
    return mode && mode !== 'guard' && !normalizeDecision(before[map]?.[key]);
  });
  const conns = new Map((Array.isArray(connections) ? connections : []).map((c) => [c.id, c]));
  const isGuard = (mode) => mode === 'guard';
  const kindGuards = (tools) => (tools
    ? tools.some((t) => isGuard(before.toolKinds?.[toolKindOf(t?.annotations)]))
    : Object.values(before.toolKinds || {}).some(isGuard));
  const toolsOf = (connId) => (Array.isArray(conns.get(connId)?.tools) ? conns.get(connId).tools : null);
  for (const key of looser('tools')) {
    const sep = key.indexOf('__');
    const connId = sep > 0 ? key.slice(0, sep) : '';
    const connRule = normalizeDecision(before.connections?.[connId]);
    if (isGuard(connRule)) return true;
    if (connRule) continue;
    const tool = toolsOf(connId)?.find((t) => t?.name === key.slice(sep + 2));
    if (isGuard(before.default) || kindGuards(tool ? [tool] : null)) return true;
  }
  for (const connId of looser('connections')) {
    if (isGuard(before.default) || kindGuards(toolsOf(connId))) return true;
  }
  return false;
}

function isClearOverride(raw) {
  if (raw === null) return true;
  if (typeof raw !== 'string') return false;
  const clean = raw.trim().toLowerCase();
  return clean === '' || clean === 'inherit';
}

function sanitizeDecisionMap(raw, { allowedKeys = null, lowercaseKeys = false } = {}) {
  const out = {};
  if (!isPlainObject(raw)) return out;
  for (const [k, v] of Object.entries(raw)) {
    const key = lowercaseKeys ? String(k).trim().toLowerCase() : String(k).trim();
    if (!isSafeKey(key)) continue;
    if (allowedKeys && !allowedKeys.has(key)) continue;
    const decision = normalizeDecision(v);
    if (decision) out[key] = decision;
  }
  return out;
}

function applyMapPatch(target, patchMap, { allowedKeys = null, lowercaseKeys = false } = {}) {
  if (!isPlainObject(patchMap)) return;
  for (const [k, v] of Object.entries(patchMap)) {
    const key = lowercaseKeys ? String(k).trim().toLowerCase() : String(k).trim();
    if (!isSafeKey(key)) continue;
    if (allowedKeys && !allowedKeys.has(key)) continue;
    if (isClearOverride(v)) {
      delete target[key];
      continue;
    }
    const decision = normalizeDecision(v);
    if (decision) target[key] = decision;
  }
}

function defaultRule(policies) {
  const mode = normalizeDecision(policies.default) || DEFAULT_POLICIES.default;
  return {
    mode,
    reason: {
      auto: 'Allowed by global default policy',
      always_ask: 'Global default policy requires approval',
      guard: 'Every tool call is on Guard',
    }[mode],
    source: 'default',
  };
}

export class PolicyStore {
  /** `listConnections` (async) gives the connections with their tools; see policiesLeaveGuard. */
  constructor(dir = defaultDataDir(), { listConnections = null, onChange = null } = {}) {
    this.dir = dir;
    this.file = path.join(dir, 'policies.json');
    this.listConnections = typeof listConnections === 'function' ? listConnections : null;
    this.onChange = typeof onChange === 'function' ? onChange : null;
    this._enqueue = createWriteQueue();
    this._inRecovery = false;
  }

  _withLock(fn) {
    return this._enqueue(fn);
  }

  async _readStored(now = Date.now()) {
    const { data: parsed, missing, recoveredFromBackup, primaryError } = await readJsonWithBackup(this.file, {
      validate: (candidate) => {
        if (!isPlainObject(candidate)) {
          throw new Error(`Invalid policies file "${this.file}": expected a JSON object.`);
        }
        for (const field of ['vaultTypes', 'categories', 'connections', 'tools', 'agentTools', 'toolKinds', 'actions']) {
          if (candidate[field] !== undefined && !isPlainObject(candidate[field])) {
            throw new Error(
              `Invalid policies file "${this.file}": "${field}" must be a JSON object.`,
            );
          }
        }
        return true;
      },
      strictMissingBackup: true,
    });

    if (recoveredFromBackup && !this._inRecovery) {
      console.warn(`Policy recovery started for "${this.file}" (${primaryError?.code || primaryError?.name || 'primary unavailable'}).`);
    }
    this._inRecovery = recoveredFromBackup || parsed?.recovered === true;

    if (missing || !parsed) {
      return {
        vaultTypes: {},
        connections: {},
        tools: {},
        agentTools: {},
        toolKinds: {},
        actions: {},
        leases: [],
        taintStepUp: false,
      };
    }

    const stored = { recovered: this._inRecovery };
    const def = normalizeDecision(parsed.default);
    if (def) stored.default = def;
    stored.vaultTypes = sanitizeDecisionMap(parsed.vaultTypes, {
      allowedKeys: VAULT_TYPE_SET,
      lowercaseKeys: true,
    });
    // Category rules were removed in the revamp, and with them the record of which connections each rule was
    // for (a rule on "commerce-finance" was for the Stripe connection, and so on). So that no ask or Guard goes
    // away, the strictest old category rule becomes the default when it is stricter. The owner then sets the
    // rule on the connection and puts the default back. Only a direct call of the API could set a category
    // rule: no page of the dashboard did.
    for (const mode of Object.values(sanitizeDecisionMap(parsed.categories)).map(normalizeDecision)) {
      if (mode && (MODE_RANK[mode] ?? 0) > (MODE_RANK[stored.default || DEFAULT_POLICIES.default] ?? 0)) {
        stored.default = mode;
      }
    }
    stored.connections = sanitizeDecisionMap(parsed.connections);
    stored.tools = sanitizeDecisionMap(parsed.tools);
    stored.agentTools = sanitizeDecisionMap(parsed.agentTools);
    stored.toolKinds = sanitizeDecisionMap(parsed.toolKinds, {
      allowedKeys: TOOL_KIND_SET,
      lowercaseKeys: true,
    });
    stored.actions = sanitizeDecisionMap(parsed.actions);
    stored.argRules = normalizeArgRules(parsed.argRules);
    stored.leases = normalizeLeases(parsed.leases, now);
    stored.taintStepUp = parsed.taintStepUp === true;
    return stored;
  }

  _normalize(stored = {}, now = Date.now()) {
    return {
      ...(stored.recovered ? { recovered: true } : {}),
      default: stored.default || DEFAULT_POLICIES.default,
      vaultTypes: {
        ...DEFAULT_POLICIES.vaultTypes,
        ...(stored.vaultTypes || {}),
      },
      connections: { ...(stored.connections || {}) },
      tools: { ...(stored.tools || {}) },
      agentTools: { ...(stored.agentTools || {}) },
      toolKinds: {
        ...DEFAULT_POLICIES.toolKinds,
        ...(stored.toolKinds || {}),
      },
      actions: {
        ...DEFAULT_POLICIES.actions,
        ...(stored.actions || {}),
      },
      argRules: normalizeArgRules(stored.argRules),
      leases: normalizeLeases(stored.leases, now),
      taintStepUp: stored.taintStepUp === true,
    };
  }

  async _writeStored(stored, { allowRecoveredUpdate = false, clearRecovery = false, now = Date.now() } = {}) {
    if (stored.recovered && !allowRecoveredUpdate) {
      throw new Error('Save the recovered policy before removing its rules.');
    }
    const activeLeases = normalizeLeases(stored.leases, now);
    const payload = {
      version: 1,
      ...(stored.recovered && !clearRecovery ? { recovered: true } : {}),
      ...(stored.default ? { default: stored.default } : {}),
      vaultTypes: stored.vaultTypes || {},
      connections: stored.connections || {},
      tools: stored.tools || {},
      ...(Object.keys(stored.agentTools || {}).length > 0 ? { agentTools: stored.agentTools } : {}),
      toolKinds: stored.toolKinds || {},
      actions: stored.actions || {},
      ...(Array.isArray(stored.argRules) && stored.argRules.length > 0 ? { argRules: stored.argRules } : {}),
      ...(activeLeases.length > 0 ? { leases: activeLeases } : {}),
      ...(stored.taintStepUp === true ? { taintStepUp: true } : {}),
    };
    await atomicWriteFile(this.file, JSON.stringify(payload, null, 2) + '\n', {
      mode: 0o600,
      backup: !stored.recovered,
    });
  }

  async get() {
    const stored = await this._readStored();
    return this._normalize(stored);
  }

  /**
   * Takes nothing off Guard unless `ownerConfirmed` says the owner's password was checked, so
   * no "always allow" from a chat, a text or an agent can lower it. Only exits fail-closed
   * backup recovery when `clearRecovery` is explicitly `true` (authenticated owner policy save).
   */
  async update(patch, { ownerConfirmed = false, clearRecovery = false } = {}) {
    if (!isPlainObject(patch)) {
      throw new Error('Policy patch must be an object.');
    }
    // A rule that is not saved must not get the answer "saved".
    if (isPlainObject(patch.categories) && Object.keys(patch.categories).length > 0) {
      throw Object.assign(
        new Error('Category rules were removed from Loop. Set the rule on the connection ("connections") or on the tool ("tools").'),
        { status: 400, code: 'CATEGORY_RULES_REMOVED' },
      );
    }

    return this._withLock(async () => {
      const stored = await this._readStored();
      const before = this._normalize(structuredClone(stored));

      if (Object.hasOwn(patch, 'default')) {
        if (isClearOverride(patch.default)) {
          delete stored.default;
        } else {
          const def = normalizeDecision(patch.default);
          if (def) stored.default = def;
        }
      }

      if (Object.hasOwn(patch, 'vaultTypes')) {
        applyMapPatch(stored.vaultTypes, patch.vaultTypes, {
          allowedKeys: VAULT_TYPE_SET,
          lowercaseKeys: true,
        });
      }

      if (Object.hasOwn(patch, 'connections')) {
        applyMapPatch(stored.connections, patch.connections);
      }

      if (Object.hasOwn(patch, 'tools')) {
        applyMapPatch(stored.tools, patch.tools);
      }

      if (Object.hasOwn(patch, 'agentTools')) {
        applyMapPatch(stored.agentTools, patch.agentTools);
      }

      if (Object.hasOwn(patch, 'toolKinds')) {
        applyMapPatch(stored.toolKinds, patch.toolKinds, {
          allowedKeys: TOOL_KIND_SET,
          lowercaseKeys: true,
        });
      }

      if (Object.hasOwn(patch, 'actions')) {
        applyMapPatch(stored.actions, patch.actions);
      }

      if (Object.hasOwn(patch, 'argRules')) {
        // A rule that does not agree with its own examples is refused, and nothing is saved.
        assertArgRuleExamples(patch.argRules);
        stored.argRules = normalizeArgRules(patch.argRules);
      }

      if (Object.hasOwn(patch, 'taintStepUp')) {
        if (isClearOverride(patch.taintStepUp) || patch.taintStepUp === false) {
          stored.taintStepUp = false;
        } else if (patch.taintStepUp === true) {
          stored.taintStepUp = true;
        }
      }

      const after = this._normalize(stored);
      if (ownerConfirmed !== true && policiesLeaveGuard(before, after)) {
        // A second look with the real tools, only when a Guard rule is in the way.
        const rawConns = this.listConnections ? await this.listConnections().catch(() => null) : null;
        const connections = rawConns;
        if (!connections || policiesLeaveGuard(before, after, connections)) throw guardPasswordError();
      }

      await this._writeStored(stored, { allowRecoveredUpdate: true, clearRecovery: clearRecovery === true });
      if (clearRecovery === true) {
        delete after.recovered;
        this._inRecovery = false;
      }
      try { this.onChange?.({ before, after, ownerConfirmed: ownerConfirmed === true }); } catch { /* ignore */ }
      return after;
    });
  }

  async deleteConnection(connId) {
    const cleanId = typeof connId === 'string' ? connId.trim() : '';
    if (!cleanId || !isSafeKey(cleanId)) {
      return this.get();
    }

    return this._withLock(async () => {
      const stored = await this._readStored();
      let changed = false;

      if (Object.hasOwn(stored.connections, cleanId)) {
        delete stored.connections[cleanId];
        changed = true;
      }

      const prefix = `${cleanId}__`;
      for (const toolKey of Object.keys(stored.tools)) {
        if (toolKey.startsWith(prefix)) {
          delete stored.tools[toolKey];
          changed = true;
        }
      }

      for (const key of Object.keys(stored.agentTools)) {
        if (key.slice(key.indexOf('/') + 1).startsWith(prefix)) {
          delete stored.agentTools[key];
          changed = true;
        }
      }

      const prevLeases = Array.isArray(stored.leases) ? stored.leases : [];
      const keptLeases = prevLeases.filter((lease) => lease.connId !== cleanId);
      if (keptLeases.length !== prevLeases.length) {
        stored.leases = keptLeases;
        changed = true;
      }

      if (changed) {
        await this._writeStored(stored);
      }
      return this._normalize(stored);
    });
  }

  /** The rules of an agent that is removed go with it: a new agent can get its id. */
  async deleteAgent(agentId) {
    return this._withLock(async () => {
      const stored = await this._readStored();
      const keys = Object.keys(stored.agentTools).filter((key) => key.startsWith(agentToolKey(agentId, '')));
      for (const key of keys) delete stored.agentTools[key];
      const cleanAgentId = typeof agentId === 'string' && agentId.trim() ? agentId.trim() : null;
      const prevLeases = Array.isArray(stored.leases) ? stored.leases : [];
      const keptLeases = cleanAgentId ? prevLeases.filter((lease) => lease.agentId !== cleanAgentId) : prevLeases;
      const leasesChanged = keptLeases.length !== prevLeases.length;
      if (leasesChanged) stored.leases = keptLeases;
      if (keys.length > 0 || leasesChanged) await this._writeStored(stored);
      return this._normalize(stored);
    });
  }

  /**
   * Grants a bounded timed auto-approval lease for a connection (optionally scoped to one agent
   * and/or one tool). Deduplicates matching (agentId, connId, toolName) tuples by replacing/extending.
   */
  async grantLease({
    agentId = null,
    connId,
    toolName = null,
    minutes = DEFAULT_LEASE_MINUTES,
    reason = '',
    now = Date.now(),
  } = {}) {
    const cleanConnId = normalizeLeaseScopeString(connId, { allowNull: false, label: 'connId' });
    const cleanAgentId = normalizeLeaseScopeString(agentId, { allowNull: true, label: 'agentId' });
    const cleanToolName = normalizeLeaseScopeString(toolName, { allowNull: true, label: 'toolName' });

    const rawMinutes = minutes === undefined || minutes === null ? DEFAULT_LEASE_MINUTES : Number(minutes);
    if (!Number.isFinite(rawMinutes) || rawMinutes < 1) {
      throw leaseError(`Lease minutes must be an integer between 1 and ${MAX_LEASE_MINUTES}.`);
    }
    const cleanMinutes = Math.min(MAX_LEASE_MINUTES, Math.max(1, Math.floor(rawMinutes)));
    const cleanReason = typeof reason === 'string' ? reason.trim().slice(0, 200) : '';
    const nowMs = Number.isFinite(Number(now)) ? Number(now) : Date.now();

    return this._withLock(async () => {
      const stored = await this._readStored(nowMs);
      const before = this._normalize(structuredClone(stored), nowMs);
      const active = normalizeLeases(stored.leases, nowMs);

      const lease = {
        id: `lease_${randomBytes(8).toString('hex')}`,
        agentId: cleanAgentId,
        connId: cleanConnId,
        toolName: cleanToolName,
        mode: 'auto',
        createdAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + cleanMinutes * 60_000).toISOString(),
        ...(cleanReason ? { reason: cleanReason } : {}),
      };

      const targetKey = leaseTupleKey(lease);
      const filtered = active.filter((item) => leaseTupleKey(item) !== targetKey);
      if (filtered.length >= MAX_ACTIVE_LEASES) {
        // Evict soonest-expiring leases so the newly granted lease is always retained within the cap.
        filtered.splice(0, filtered.length - (MAX_ACTIVE_LEASES - 1));
      }
      filtered.push(lease);
      stored.leases = normalizeLeases(filtered, nowMs);

      await this._writeStored(stored, { now: nowMs });
      const after = this._normalize(stored, nowMs);
      try { this.onChange?.({ before, after, ownerConfirmed: true }); } catch { /* ignore */ }
      return { ...lease };
    });
  }

  /** Returns active (non-expired) timed leases sorted soonest-expiring first. */
  async listLeases({ now = Date.now() } = {}) {
    const nowMs = Number.isFinite(Number(now)) ? Number(now) : Date.now();
    const stored = await this._readStored(nowMs);
    return normalizeLeases(stored.leases, nowMs);
  }

  /** Revokes a timed lease by id and persists atomically. Returns true if removed. */
  async revokeLease(id, { now = Date.now() } = {}) {
    const cleanId = typeof id === 'string' ? id.trim() : '';
    if (!cleanId) return false;
    const nowMs = Number.isFinite(Number(now)) ? Number(now) : Date.now();
    return this._withLock(async () => {
      const stored = await this._readStored(nowMs);
      const before = this._normalize(structuredClone(stored), nowMs);
      const active = normalizeLeases(stored.leases, nowMs);
      const next = active.filter((lease) => lease.id !== cleanId);
      if (next.length === active.length) return false;
      stored.leases = next;
      await this._writeStored(stored, { allowRecoveredUpdate: true, now: nowMs });
      const after = this._normalize(stored, nowMs);
      try { this.onChange?.({ before, after, ownerConfirmed: true }); } catch { /* ignore */ }
      return true;
    });
  }

  /**
   * Finds the most specific non-expired matching lease for (agentId, connId, toolName), or null.
   */
  async activeLeaseFor({ agentId = null, connId, toolName = null, now = Date.now() } = {}) {
    const cleanConnId = typeof connId === 'string' ? connId.trim() : '';
    if (!cleanConnId || !isSafeKey(cleanConnId)) return null;
    const cleanAgentId = typeof agentId === 'string' && agentId.trim() ? agentId.trim() : null;
    const cleanToolName = typeof toolName === 'string' && toolName.trim() ? toolName.trim() : null;
    const leases = await this.listLeases({ now });

    let best = null;
    let bestScore = -1;
    let bestExp = -1;
    for (const lease of leases) {
      if (lease.connId !== cleanConnId) continue;
      if (lease.toolName && lease.toolName !== cleanToolName) continue;
      if (lease.agentId && lease.agentId !== cleanAgentId) continue;
      const score = (lease.agentId ? 2 : 0) + (lease.toolName ? 1 : 0);
      const exp = Date.parse(lease.expiresAt);
      if (score > bestScore || (score === bestScore && exp > bestExp)) {
        best = lease;
        bestScore = score;
        bestExp = exp;
      }
    }
    return best ? { ...best } : null;
  }

  /**
   * The decision for one run, and every rule that took part in it.
   *
   * `toolAnnotations` is the tool's MCP annotations when the caller has them; otherwise they
   * are looked up in `conn.tools`. A tool Loop has no record of counts as unmarked. `tool` is
   * the tool itself, when it is not in `conn.tools` (for the payment marks of its manifest).
   * `agentId` is the agent of the owner that makes the call (ruledAgentId in lib/mcp/access-control.mjs).
   *
   * The answer has `decision`, `reason` and `source` of the strictest rule (and `guard: true`
   * for Guard), and `matched`: all the rules that took part, each `{ source, decision, reason }`
   * with `decision` one of 'auto', 'always_ask', 'guard', 'deny'. The decision is always the
   * strictest one in `matched`; on a tie, the first one in the list.
   */
  async evaluateRun({ conn, toolName, toolAnnotations, tool = null, referencedSecrets = [], args = null, agentId = '' } = {}) {
    const policies = await this.get();
    const connId = typeof conn === 'string' ? conn.trim() : String(conn?.id || '').trim();
    const connLabel =
      (conn && typeof conn === 'object' && typeof conn.name === 'string' && conn.name.trim()) ||
      connId ||
      'connection';
    const cleanTool = String(toolName || '').trim();
    const toolKey = connId && cleanTool ? `${connId}__${cleanTool}` : cleanTool;

    // Every rule that applies is collected first; nothing returns early. The strictest one decides
    // (deny > guard > always_ask > auto), and the order of the list only breaks a tie.
    const rules = [];

    const knownTool =
      tool && typeof tool === 'object'
        ? tool
        : (conn && typeof conn === 'object' && Array.isArray(conn.tools)
            ? conn.tools.find((t) => t && t.name === cleanTool) || null
            : null);
    const annotations = toolAnnotations !== undefined ? toolAnnotations : knownTool?.annotations;

    const kind = toolKindOf(annotations);
    if (policies.recovered) {
      rules.push(RECOVERY_RULE);
    }

    // Lock: argument-value rules (e.g. amount > 50, recipient not in allowlist).
    if (args && typeof args === 'object' && Array.isArray(policies.argRules) && policies.argRules.length > 0) {
      for (const ar of policies.argRules) {
        const matchesTool = ar.tool === '*' || ar.tool === toolKey || ar.tool === cleanTool || (connId && ar.tool === `${connId}__*`);
        if (!matchesTool) continue;
        if (!argRuleMatches(ar, args)) continue;
        const reason = ar.reason || `Argument "${ar.path}" matched policy rule (${ar.op} ${JSON.stringify(ar.value)})`;
        rules.push({ mode: ar.decision, reason, source: `argRule:${ar.id}` });
      }
    }

    // The place rule: the nearest setting of the tool for this agent, the tool, the connection, then the
    // default. A narrower place takes the setting over from a wider one, so only one of them is a
    // rule of this run. It is pushed at its place in the tie order below.
    const toolDecision = toolKey ? normalizeDecision(policies.tools[toolKey]) : null;
    const connDecision = connId ? normalizeDecision(policies.connections[connId]) : null;
    // What one agent may do takes nothing off Guard, and opens no block. For Guard the nearest place decides, as
    // for every agent: a nearer rule under a wider Guard needed the PIN (policiesLeaveGuard). A block counts on
    // each of the three places. No place can hold 'deny' today (DECISION_MODES; only an argument rule blocks, and
    // that rule wins below as the strictest one): if a place gets it, "Always" for one agent does not open it.
    const places = [toolDecision, connDecision, normalizeDecision(policies.default)];
    const locked = places.find(Boolean) === 'guard' || places.includes('deny');
    const agentDecision = agentId && toolKey && !locked ? normalizeDecision(policies.agentTools?.[agentToolKey(agentId, toolKey)]) : null;

    if (agentDecision) {
      rules.push({
        mode: agentDecision,
        reason: ruleReason(agentDecision, `Tool "${toolKey}" for this agent`),
        source: `agentTool:${toolKey}`,
      });
    } else if (toolDecision) {
      rules.push({
        mode: toolDecision,
        reason: ruleReason(toolDecision, `Tool "${toolKey}"`),
        source: `tool:${toolKey}`,
      });
    }

    const secrets = (Array.isArray(referencedSecrets) ? referencedSecrets : [])
      .filter((s) => s && typeof s === 'object' && typeof s.key === 'string' && s.key)
      .map((s) => {
        const rawApproval =
          typeof s.approval === 'string' ? s.approval.trim().toLowerCase() : 'inherit';
        return {
          key: s.key,
          type:
            typeof s.type === 'string' && VAULT_TYPE_SET.has(s.type.trim().toLowerCase())
              ? s.type.trim().toLowerCase()
              : 'api_key',
          approval: DECISION_MODES.has(rawApproval) ? rawApproval : 'inherit',
        };
      });

    // Lock: Vault items only make a run stricter, so their 'auto' is never a rule here.
    const askModes = (s) => s.approval === 'always_ask' || s.approval === 'guard';
    for (const s of secrets.filter(askModes)) {
      rules.push({
        mode: s.approval,
        reason: ruleReason(s.approval, `Vault secret "${s.key}"`),
        source: `secret:${s.key}`,
      });
    }

    if (connDecision && !toolDecision && !agentDecision) {
      rules.push({
        mode: connDecision,
        reason: ruleReason(connDecision, `Connection "${connLabel}"`),
        source: `connection:${connId}`,
      });
    }

    // Lock: the type of a Vault item. An item with a mode of its own does not follow its type.
    for (const s of secrets.filter((x) => x.approval === 'inherit')) {
      const mode = normalizeDecision(policies.vaultTypes[s.type]);
      if (mode !== 'always_ask' && mode !== 'guard') continue;
      rules.push({
        mode,
        reason: ruleReason(mode, `Vault ${s.type} secret "${s.key}"`),
        source: `vaultType:${s.type}`,
      });
    }

    // Lock: what the tool is (skipped when no tool is named, as when a caller asks for a
    // connection's own rule). These rules apply also when the tool or its connection
    // is on `auto`. Payment comes first: on a tie, the answer names the payment rule.
    if (cleanTool && policies.toolKinds) {
      const paymentDecision = normalizeDecision(policies.toolKinds.payment);
      if (paymentDecision && paymentDecision !== 'auto') {
        let signal = paymentToolSignal({ toolName: cleanTool, tool: knownTool, annotations, conn });
        // A refund through the execute tool of a hub is a payment too: read the tool that really runs.
        let inner = '';
        if (!signal) {
          for (const name of hubInnerToolNames(args)) {
            signal = paymentToolSignal({ toolName: name });
            if (signal) {
              inner = name.replace(/[^A-Za-z0-9_.:-]/g, '').slice(0, 80);
              break;
            }
          }
        }
        if (signal) {
          rules.push({
            mode: paymentDecision,
            reason: `Tool "${toolKey}" ${inner ? `runs "${inner}", which ` : ''}${PAYMENT_SIGNAL_REASONS[signal]}, and payment tools ${paymentDecision === 'guard' ? 'are on Guard' : 'require approval'}`,
            // Not a `toolKind:` source: the gateway can hand a `toolKind:` ask to the app of an agent
            // (hostApprovalDelegation "low_risk_ask"), and a payment is never a low-risk ask.
            source: PAYMENT_RULE_SOURCE,
          });
        }
      }

      const kindDecision = normalizeDecision(policies.toolKinds[kind]);
      if (kindDecision && kindDecision !== 'auto') {
        rules.push({
          mode: kindDecision,
          reason: `Tool "${toolKey}" ${TOOL_KIND_REASONS[kind]}`,
          source: `toolKind:${kind}`,
        });
      }
    }

    if (!agentDecision && !toolDecision && !connDecision) rules.push(defaultRule(policies));

    let best = rules[0];
    for (const rule of rules) if (MODE_RANK[rule.mode] > MODE_RANK[best.mode]) best = rule;
    return {
      ...ruleResult(best.mode, best.reason, best.source),
      matched: rules.map((rule) => ({ source: rule.source, decision: rule.mode, reason: rule.reason })),
    };
  }

  async evaluateAction({ action, vaultType = null, itemApproval = 'inherit' } = {}) {
    const policies = await this.get();

    const rules = [];

    // 1. Explicit item approval
    const itemDecision = normalizeDecision(itemApproval);
    if (itemDecision) {
      rules.push({
        mode: itemDecision,
        reason: {
          auto: 'Item approval policy allows auto-approval',
          always_ask: 'Item approval policy requires approval',
          guard: 'This item is on Guard',
        }[itemDecision],
        source: 'item',
      });
    }

    // 2. Action policy override
    const cleanAction = typeof action === 'string' ? action.trim() : '';
    const actionDecision = cleanAction ? normalizeDecision(policies.actions[cleanAction]) : null;
    if (actionDecision) {
      rules.push({
        mode: actionDecision,
        reason: ruleReason(actionDecision, `Action "${cleanAction}"`),
        source: `action:${cleanAction}`,
      });
    }

    // 3. Vault type policy (when applicable; an item with a mode of its own does not follow it)
    const cleanType = typeof vaultType === 'string' ? vaultType.trim().toLowerCase() : '';
    const typeDecision = cleanType && !itemDecision ? normalizeDecision(policies.vaultTypes[cleanType]) : null;
    if (typeDecision) {
      rules.push({
        mode: typeDecision,
        reason: {
          auto: `Vault ${cleanType} policy allows auto-approval`,
          always_ask: `Vault ${cleanType} policy requires approval`,
          guard: `Vault ${cleanType} items are on Guard`,
        }[typeDecision],
        source: `vaultType:${cleanType}`,
      });
    }

    // 4. Global default (applies whenever no explicit item or action rule matched and default is stricter than vaultType,
    // and a global Guard default still protects actions unless Guard is already matched)
    if (
      rules.length === 0 ||
      (!itemDecision && !actionDecision && (MODE_RANK[normalizeDecision(policies.default)] ?? 0) > (MODE_RANK[typeDecision] ?? 0)) ||
      (normalizeDecision(policies.default) === 'guard' && !rules.some((r) => r.mode === 'guard'))
    ) {
      rules.push(defaultRule(policies));
    }

    // When an explicit per-item approval is set, it overrides non-Guard action/type rules
    // (Guard and Deny rules still win). Otherwise, the strictest applicable rule wins by MODE_RANK
    // so e.g. actions.save = 'auto' never downgrades vaultTypes.payment = 'always_ask'.
    let rule;
    if (itemDecision) {
      let strictestHard = null;
      for (const r of rules) {
        if ((MODE_RANK[r.mode] ?? 0) >= MODE_RANK.guard) {
          if (!strictestHard || (MODE_RANK[r.mode] ?? 0) > (MODE_RANK[strictestHard.mode] ?? 0)) {
            strictestHard = r;
          }
        }
      }
      rule = strictestHard && (MODE_RANK[strictestHard.mode] ?? 0) > (MODE_RANK[rules[0].mode] ?? 0)
        ? strictestHard
        : rules[0];
    } else {
      rule = rules[0];
      for (const r of rules) {
        if ((MODE_RANK[r.mode] ?? 0) > (MODE_RANK[rule.mode] ?? 0)) rule = r;
      }
    }
    return applyRecoveryFloor(policies, ruleResult(rule.mode, rule.reason, rule.source));
  }
}

/* ---------------- Canonical Argument Fingerprinting ---------------- */

function canonicalize(value, seen = new Set()) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value !== 'object') {
    return null;
  }
  if (seen.has(value)) {
    throw new TypeError('Cannot compute approval fingerprint for circular structure.');
  }
  if (typeof value.toJSON === 'function') {
    return canonicalize(value.toJSON(), seen);
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => (item === undefined ? null : canonicalize(item, seen)));
    }
    const sorted = Object.create(null);
    const entries = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    for (const [key, val] of entries) {
      if (val === undefined) continue;
      Object.defineProperty(sorted, key, {
        value: canonicalize(val, seen),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

// The key of the approval fingerprints: an HMAC, so that no client can compute or guess a fingerprint from the
// arguments of a call. useApprovalFingerprintKey() loads the key that the server keeps in its data folder; until
// then (tests, tools) a key for this process only is used.
let approvalFingerprintKey = randomBytes(32);

/** Reads `<dataDir>/approval-fingerprint.key`, or makes it (32 random bytes, mode 0600). Server start only. */
export function useApprovalFingerprintKey(dataDir) {
  const file = path.join(dataDir, 'approval-fingerprint.key');
  try {
    const hex = readFileSync(file, 'utf8').trim();
    if (/^[0-9a-f]{64}$/.test(hex)) {
      approvalFingerprintKey = Buffer.from(hex, 'hex');
      return;
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const key = randomBytes(32);
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  writeFileSync(file, `${key.toString('hex')}\n`, { mode: 0o600, flag: 'w' });
  approvalFingerprintKey = key;
}

export function approvalFingerprint(payload = {}) {
  const input = {
    kind: payload?.kind ?? null,
    target: payload?.target ?? null,
    args: payload?.args === undefined ? null : payload.args,
  };
  if (payload && payload.sink !== undefined && payload.sink !== null) {
    input.sink = payload.sink;
  }
  const canonical = canonicalize(input);
  return createHmac('sha256', approvalFingerprintKey).update(JSON.stringify(canonical), 'utf8').digest('hex');
}

/* ---------------- Single-Use Approval Queue (Optional Disk Persistence) ---------------- */

const PERSISTABLE_STATUSES = new Set(['pending', 'approved', 'denied', 'consumed']);

// Approvals of a workspace in workspace.db (arch-v2 step 1.8). The queue in memory is the source of
// truth inside the process; each change writes the changed rows at once, in one transaction. So a
// use of an approval (consumed) is on disk before the call runs, and survives a crash.
const APPROVALS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL,
  status TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  record TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approval_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;

function makeNotFoundWaitResult() {
  const res = { status: 'not_found', approval: null };
  Object.defineProperty(res, 'decided', {
    value: false,
    enumerable: false,
    configurable: true,
  });
  return res;
}

function normalizeAgentId(raw) {
  if (raw === null || raw === undefined) return null;
  const clean = String(raw).trim();
  return clean ? clean : null;
}

function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function cloneDetail(detail) {
  if (detail === undefined || detail === null) return null;
  if (typeof detail === 'object') return structuredClone(detail);
  return detail;
}

export class ApprovalQueue {
  constructor(options = {}) {
    const opts = typeof options === 'number' ? { ttlMs: options } : options || {};
    this.ttlMs =
      typeof opts.ttlMs === 'number' && Number.isFinite(opts.ttlMs) && opts.ttlMs >= 0
        ? opts.ttlMs
        : DEFAULT_TTL_MS;
    this.consumeTtlMs =
      typeof opts.consumeTtlMs === 'number' &&
      Number.isFinite(opts.consumeTtlMs) &&
      opts.consumeTtlMs >= 0
        ? opts.consumeTtlMs
        : this.ttlMs;
    this.maxPendingPerAgent =
      typeof opts.maxPendingPerAgent === 'number' &&
      Number.isInteger(opts.maxPendingPerAgent) &&
      opts.maxPendingPerAgent > 0
        ? opts.maxPendingPerAgent
        : MAX_PENDING_PER_AGENT;
    this.maxPendingTotal =
      typeof opts.maxPendingTotal === 'number' &&
      Number.isInteger(opts.maxPendingTotal) &&
      opts.maxPendingTotal > 0
        ? opts.maxPendingTotal
        : MAX_PENDING_TOTAL;
    this._usesSystemClock = typeof opts.now !== 'function';
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this.dir = typeof opts.dir === 'string' && opts.dir.trim() ? opts.dir.trim() : null;
    // The file of an older Loop: imported once into workspace.db, then kept as approvals.json.migrated.
    this.file = this.dir ? path.join(this.dir, 'approvals.json') : null;
    this._persisted = new Map(); // id -> the row text that the database holds
    this._persistedSeq = null;
    this._closed = false;
    this._records = new Map();
    this._listeners = new Set();
    this._eventListeners = new Set();
    this._onTelemetry = typeof opts.onTelemetry === 'function' ? opts.onTelemetry : null;
    this._waiters = new Map(); // approvalId -> Set<{ onRecordChange, onClose }>
    this._inWindow = new Set(); // ids of the questions that the agent's own program shows now, too
    this._seq = 0;
    this._coordinator = opts.coordinator && typeof opts.coordinator === 'object' ? opts.coordinator : null;
    this._workspaceId =
      typeof opts.workspaceId === 'string' && opts.workspaceId.trim()
        ? opts.workspaceId.trim()
        : 'local';
    this._coordChannel = `ws:${this._workspaceId}:approvals`;
    this._queueOriginId = randomBytes(8).toString('hex');
    this._coordUnsub = null;
    this._coordSubPromise = null;
    this._coordSubGen = 0;

    if (typeof opts.onChange === 'function') {
      this._listeners.add(opts.onChange);
    }

    if (this.dir) {
      this._loadFromDb();
    }
    // The other questions of the "Needs you" list (lib/policy/needs-you.mjs). A change sends the same live event as an
    // approval, so the page reads one list again.
    this.needsYou = this.dir
      ? new NeedsYou(this.dir, { now: () => this._now(), onChange: () => this._notify(this._now()) })
      : null;

    if (this._coordinator && typeof this._coordinator.subscribe === 'function') {
      void this._ensureCoordinatorSubscription();
    }
  }

  _ensureCoordinatorSubscription() {
    if (!this._coordinator || typeof this._coordinator.subscribe !== 'function' || this._closed) {
      return Promise.resolve();
    }
    if (this._coordUnsub) return Promise.resolve();
    if (this._coordSubPromise) return this._coordSubPromise;
    const gen = ++this._coordSubGen;
    let subCall;
    try {
      subCall = this._coordinator.subscribe(this._coordChannel, (msg) => {
        this._handleCoordinatorMessage(msg);
      });
    } catch {
      return Promise.resolve();
    }
    const p = Promise.resolve(subCall)
      .then((unsub) => {
        if (this._closed || gen !== this._coordSubGen) {
          return Promise.resolve(unsub?.()).catch(() => {});
        }
        this._coordUnsub = unsub;
        return undefined;
      })
      .catch(() => {})
      .finally(() => {
        if (this._coordSubPromise === p) this._coordSubPromise = null;
      });
    this._coordSubPromise = p;
    return p;
  }

  async _releaseCoordinatorSubscription() {
    this._coordSubGen += 1;
    const pending = this._coordSubPromise;
    this._coordSubPromise = null;
    const unsub = this._coordUnsub;
    this._coordUnsub = null;
    if (unsub) {
      await Promise.resolve(unsub()).catch(() => {});
    }
    if (pending) {
      await pending.catch(() => {});
    }
  }

  _publishCoordinatorEvent(payload) {
    if (!this._coordinator || typeof this._coordinator.publish !== 'function' || this._closed) return;
    try {
      const p = this._coordinator.publish(this._coordChannel, {
        origin: this._coordinator.instanceId || this._queueOriginId,
        queueId: this._queueOriginId,
        ...payload,
      });
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch {
      // Coordinator publish failures must never break local approval transitions.
    }
  }

  _reloadRecordFromDb(id) {
    if (!this.dir || typeof id !== 'string' || !id) return null;
    let row;
    try {
      const db = this._db();
      row = db.prepare('SELECT id, status, record FROM approvals WHERE id = ?').get(id);
    } catch {
      return null;
    }
    if (!row || typeof row.record !== 'string') return null;
    let parsed;
    try {
      parsed = JSON.parse(row.record);
    } catch {
      return null;
    }
    this._persisted.set(row.id, row.record);
    const existing = this._records.get(id);
    if (parsed && typeof parsed === 'object' && (parsed.status === 'consumed' || parsed.status === 'denied' || parsed.status === 'expired')) {
      if (existing) {
        existing.status = parsed.status;
        if (typeof parsed.decidedAt === 'string' && parsed.decidedAt) existing.decidedAt = parsed.decidedAt;
        if (typeof parsed.consumedAt === 'string' && parsed.consumedAt) existing.consumedAt = parsed.consumedAt;
        if (parsed.resolution && typeof parsed.resolution === 'object') existing.resolution = cloneDetail(parsed.resolution);
        return existing;
      }
    }
    this._hydrate({ seq: this._seq, records: [parsed] });
    return this._records.get(id) || null;
  }

  _handleCoordinatorMessage(msg) {
    if (this._closed || !msg || typeof msg !== 'object') return;
    if (msg.queueId && msg.queueId === this._queueOriginId) return;
    if (!msg.queueId && msg.origin && this._coordinator?.instanceId && msg.origin === this._coordinator.instanceId) {
      return;
    }
    const id = typeof msg.id === 'string' ? msg.id.trim() : '';
    if (!id) return;

    const nowMs = this._now();

    if (msg.type === 'created' && isPlainObject(msg.record)) {
      if (!this._records.has(id)) {
        this._hydrate({ seq: this._seq, records: [msg.record] });
        if (this._records.has(id)) {
          this._notify(nowMs);
        }
      }
      return;
    }

    if (msg.type === 'updated' && isPlainObject(msg.record)) {
      const existing = this._records.get(id);
      if (existing && existing.status === 'pending') {
        existing.guard = msg.record.guard === true;
        existing.reason = String(msg.record.reason ?? existing.reason);
        existing.uiSpec = msg.record.uiSpec && typeof msg.record.uiSpec === 'object'
          ? cloneDetail(msg.record.uiSpec)
          : null;
        this._persist();
        this._notify(nowMs);
      } else if (!existing) {
        this._hydrate({ seq: this._seq, records: [msg.record] });
        if (this._records.has(id)) {
          this._notify(nowMs);
        }
      }
      return;
    }

    if (msg.type === 'consumed') {
      const existing = this._records.get(id);
      if (existing && existing.status !== 'consumed') {
        existing.status = 'consumed';
        existing.consumedAt = typeof msg.consumedAt === 'string' && msg.consumedAt
          ? msg.consumedAt
          : new Date(nowMs).toISOString();
        this._settleWaitersForRecord(existing);
        this._persist();
        this._notify(nowMs);
      }
      return;
    }

    const rawDecision = msg.decision !== undefined ? msg.decision : msg.status;
    let nextStatus = null;
    if (rawDecision === true || rawDecision === 'approved' || rawDecision === 'approve') {
      nextStatus = 'approved';
    } else if (rawDecision === false || rawDecision === 'denied' || rawDecision === 'deny') {
      nextStatus = 'denied';
    } else if (rawDecision === 'expired') {
      nextStatus = 'expired';
    }
    if (!nextStatus) return;

    const record = this._records.get(id);
    if (!record || record.status !== 'pending') return;

    record.status = nextStatus;
    record.decidedAt =
      typeof msg.decidedAt === 'string' && msg.decidedAt
        ? msg.decidedAt
        : new Date(nowMs).toISOString();
    if (msg.resolution && typeof msg.resolution === 'object') {
      record.resolution = cloneDetail(msg.resolution);
    }
    if (nextStatus === 'approved') {
      const nextExpMs =
        typeof msg.expiresAtMs === 'number' && Number.isFinite(msg.expiresAtMs)
          ? msg.expiresAtMs
          : typeof msg.expiresAt === 'string' && Number.isFinite(Date.parse(msg.expiresAt))
            ? Date.parse(msg.expiresAt)
            : nowMs + this.consumeTtlMs;
      record._expiresAtMs = nextExpMs;
      record.expiresAt =
        typeof msg.expiresAt === 'string' && Number.isFinite(Date.parse(msg.expiresAt))
          ? msg.expiresAt
          : new Date(nextExpMs).toISOString();
    }
    this._settleWaitersForRecord(record);
    this._persist();
    this._notify(nowMs);
  }

  _db() {
    return openUnifiedWorkspaceDb(this.dir, { initSql: APPROVALS_SCHEMA_SQL });
  }

  _loadFromDb() {
    try {
      importJsonFileOnce({
        dbFile: workspaceDbPath(this.dir),
        file: this.file,
        initSql: APPROVALS_SCHEMA_SQL,
        validate: (d) => isPlainObject(d) && Array.isArray(d.records),
        apply: (db, data) => {
          this._hydrate(data);
          this._writeChanges(db);
        },
      });
    } catch {
      // Loop starts with the rows that the database holds; the next start tries the import again.
    }
    let rows;
    let seq;
    try {
      const db = this._db();
      rows = db.prepare('SELECT id, record FROM approvals ORDER BY seq ASC').all();
      seq = Number(db.prepare("SELECT value FROM approval_meta WHERE key = 'seq'").get()?.value) || 0;
    } catch {
      return;
    }
    const records = [];
    this._persisted = new Map();
    for (const row of rows) {
      this._persisted.set(row.id, row.record);
      try {
        records.push(JSON.parse(row.record));
      } catch {
        // A damaged row goes at the next write.
      }
    }
    this._persistedSeq = seq;
    this._hydrate({ seq, records });
  }

  // Puts stored approvals ({ seq, records }) into memory. Expired ones are left out.
  _hydrate(parsed) {
    if (!isPlainObject(parsed) || !Array.isArray(parsed.records)) {
      return;
    }

    const nowMs = this._now();
    let maxSeq =
      typeof parsed.seq === 'number' && Number.isInteger(parsed.seq) && parsed.seq >= 0
        ? parsed.seq
        : 0;

    for (const entry of parsed.records) {
      if (!isPlainObject(entry)) continue;
      const id = typeof entry.id === 'string' ? entry.id.trim() : '';
      if (!id) continue;
      const status = typeof entry.status === 'string' ? entry.status : '';
      if (!PERSISTABLE_STATUSES.has(status)) continue;
      if (entry.fingerprint !== undefined && typeof entry.fingerprint !== 'string') continue;

      const createdAtMs =
        typeof entry._createdAtMs === 'number' && Number.isFinite(entry._createdAtMs)
          ? entry._createdAtMs
          : typeof entry.createdAtMs === 'number' && Number.isFinite(entry.createdAtMs)
            ? entry.createdAtMs
            : Date.parse(entry.createdAt);
      const expiresAtMs =
        typeof entry._expiresAtMs === 'number' && Number.isFinite(entry._expiresAtMs)
          ? entry._expiresAtMs
          : typeof entry.expiresAtMs === 'number' && Number.isFinite(entry.expiresAtMs)
            ? entry.expiresAtMs
            : Date.parse(entry.expiresAt);
      if (!Number.isFinite(createdAtMs) || !Number.isFinite(expiresAtMs)) continue;

      const seq =
        typeof entry._seq === 'number' && Number.isInteger(entry._seq) && entry._seq >= 0
          ? entry._seq
          : typeof entry.seq === 'number' && Number.isInteger(entry.seq) && entry.seq >= 0
            ? entry.seq
            : 0;
      if (seq > maxSeq) maxSeq = seq;

      // Skip expired records on reload.
      if (nowMs >= expiresAtMs) continue;

      const record = {
        id,
        kind: String(entry.kind ?? ''),
        target: String(entry.target ?? ''),
        title: String(entry.title ?? ''),
        detail: cloneDetail(entry.detail),
        reason: String(entry.reason ?? ''),
        agentId: normalizeAgentId(entry.agentId),
        agentName:
          entry.agentName !== null && entry.agentName !== undefined && String(entry.agentName).trim()
            ? String(entry.agentName).trim()
            : null,
        fingerprint: typeof entry.fingerprint === 'string' ? entry.fingerprint : '',
        uiSpec: entry.uiSpec && typeof entry.uiSpec === 'object' ? cloneDetail(entry.uiSpec) : null,
        resolution: entry.resolution && typeof entry.resolution === 'object' ? cloneDetail(entry.resolution) : null,
        guard: entry.guard === true,
        status,
        createdAt:
          typeof entry.createdAt === 'string' && Number.isFinite(Date.parse(entry.createdAt))
            ? entry.createdAt
            : new Date(createdAtMs).toISOString(),
        expiresAt:
          typeof entry.expiresAt === 'string' && Number.isFinite(Date.parse(entry.expiresAt))
            ? entry.expiresAt
            : new Date(expiresAtMs).toISOString(),
        decidedAt: typeof entry.decidedAt === 'string' && entry.decidedAt ? entry.decidedAt : null,
        consumedAt: typeof entry.consumedAt === 'string' && entry.consumedAt ? entry.consumedAt : null,
        _createdAtMs: createdAtMs,
        _expiresAtMs: expiresAtMs,
        _seq: seq,
      };
      this._records.set(id, record);
    }

    if (maxSeq > this._seq) {
      this._seq = maxSeq;
    }
  }

  _diskShape(record) {
    return {
      id: record.id,
      kind: record.kind,
      target: record.target,
      title: record.title,
      detail: cloneDetail(record.detail),
      reason: record.reason,
      agentId: record.agentId,
      agentName: record.agentName,
      fingerprint: record.fingerprint,
      ...(record.uiSpec ? { uiSpec: cloneDetail(record.uiSpec) } : {}),
      ...(record.resolution ? { resolution: cloneDetail(record.resolution) } : {}),
      ...(record.guard ? { guard: true } : {}),
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      decidedAt: record.decidedAt,
      consumedAt: record.consumedAt,
      createdAtMs: record._createdAtMs,
      expiresAtMs: record._expiresAtMs,
      seq: record._seq,
    };
  }

  // Writes the difference between the approvals in memory and the rows in the database. Returns what
  // the database holds after the write; it counts only when the transaction commits.
  _writeChanges(db) {
    const nowMs = this._now();
    const next = new Map();
    for (const record of this._records.values()) {
      if (!PERSISTABLE_STATUSES.has(record.status)) continue;
      if (nowMs >= record._expiresAtMs) continue;
      next.set(record.id, { record, text: JSON.stringify(this._diskShape(record)) });
    }
    const remove = db.prepare('DELETE FROM approvals WHERE id = ? AND expires_at_ms <= ?');
    const upsert = db.prepare(`
      INSERT INTO approvals (id, seq, status, expires_at_ms, record) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, status = excluded.status,
        expires_at_ms = excluded.expires_at_ms, record = excluded.record
      WHERE approvals.status NOT IN ('consumed', 'denied', 'expired')
        AND NOT (approvals.status = 'approved' AND excluded.status = 'pending')
    `);
    for (const id of this._persisted.keys()) {
      if (!next.has(id)) remove.run(id, nowMs);
    }
    const persisted = new Map();
    for (const [id, { record, text }] of next) {
      if (this._persisted.get(id) !== text) upsert.run(id, record._seq, record.status, record._expiresAtMs, text);
      persisted.set(id, text);
    }
    if (this._persistedSeq !== this._seq) {
      db.prepare(
        "INSERT INTO approval_meta (key, value) VALUES ('seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      ).run(String(this._seq));
    }
    return { persisted, seq: this._seq };
  }

  // Atomically transitions `record.id` from `expectedStatus` to `record.status` in SQLite.
  // Returns { ok: true } on commit, { ok: false, conflicted: true } when another replica already changed it,
  // or { ok: false, unavailable: true } when SQLite could not be written.
  _persistAtomicTransition(record, expectedStatus) {
    if (!this.dir) return { ok: true };
    try {
      this._db();
      const nextText = JSON.stringify(this._diskShape(record));
      const outcome = runWorkspaceTransaction(this.dir, (db) => {
        const currentRow = db.prepare('SELECT status FROM approvals WHERE id = ?').get(record.id);
        if (currentRow) {
          const res = db.prepare(
            'UPDATE approvals SET seq = ?, status = ?, expires_at_ms = ?, record = ? WHERE id = ? AND status = ?',
          ).run(record._seq, record.status, record._expiresAtMs, nextText, record.id, expectedStatus);
          if (!res || res.changes !== 1) {
            return { conflicted: true };
          }
        } else {
          const res = db.prepare(
            'INSERT OR IGNORE INTO approvals (id, seq, status, expires_at_ms, record) VALUES (?, ?, ?, ?, ?)',
          ).run(record.id, record._seq, record.status, record._expiresAtMs, nextText);
          if (!res || res.changes !== 1) {
            return { conflicted: true };
          }
        }
        const { persisted, seq } = this._writeChanges(db);
        persisted.set(record.id, nextText);
        return { conflicted: false, persisted, seq };
      });
      if (outcome.conflicted) {
        return { ok: false, conflicted: true };
      }
      this._persisted = outcome.persisted;
      this._persistedSeq = outcome.seq;
      return { ok: true };
    } catch {
      return { ok: false, unavailable: true };
    }
  }

  /** Writes the changes now. False when the write failed (the queue in memory still works). */
  _persist() {
    if (!this.dir) return true;
    try {
      this._db();
      const { persisted, seq } = runWorkspaceTransaction(this.dir, (db) => this._writeChanges(db));
      this._persisted = persisted;
      this._persistedSeq = seq;
      return true;
    } catch {
      // The next change writes this one too: the difference to the database only grows.
      return false;
    }
  }

  /** Each change is written at once; this tries once more after a failed write. */
  async flush() {
    if (this.dir) this._persist();
  }

  async close() {
    this._closed = true;
    await this._releaseCoordinatorSubscription();
    for (const [id, set] of [...this._waiters.entries()]) {
      const record = this._records.get(id) || null;
      for (const waiter of [...set]) {
        waiter.onClose(record);
      }
    }
    this._waiters.clear();
    await this.flush();
  }

  subscribe(fn) {
    if (typeof fn !== 'function') {
      throw new TypeError('ApprovalQueue subscriber must be a function.');
    }
    this._listeners.add(fn);
    return () => {
      this._listeners.delete(fn);
    };
  }

  onEvent(fn) {
    if (typeof fn !== 'function') {
      throw new TypeError('ApprovalQueue event listener must be a function.');
    }
    this._eventListeners.add(fn);
    return () => {
      this._eventListeners.delete(fn);
    };
  }

  _emitEvent(eventType, record) {
    if (this._eventListeners.size === 0 || !record) return;
    const pub = this._publicRecord(record);
    for (const fn of [...this._eventListeners]) {
      try {
        fn(eventType, pub);
      } catch {
        // Event listener errors must not break approval queue transitions.
      }
    }
  }

  _isExpired(record, nowMs = this._now()) {
    return nowMs >= record._expiresAtMs;
  }

  _makeTerminalWaitResult(record) {
    return {
      decided: record.status === 'approved' || record.status === 'denied',
      status: record.status,
      approval: this._publicRecord(record),
    };
  }

  _settleWaitersForRecord(record) {
    if (!record || record.status === 'pending') return;
    const set = this._waiters.get(record.id);
    if (!set || set.size === 0) return;
    for (const waiter of [...set]) {
      waiter.onRecordChange(record);
    }
  }

  _pruneExpired(nowMs = this._now()) {
    const expiredRecords = [];
    for (const record of this._records.values()) {
      if ((record.status === 'pending' || record.status === 'approved') && this._isExpired(record, nowMs)) {
        record.status = 'expired';
        expiredRecords.push(record);
      }
    }
    // Bound memory if many terminal records accumulate over a long session.
    if (this._records.size > MAX_RETAINED_TERMINAL) {
      for (const [id, record] of this._records) {
        if (
          record.status !== 'pending' &&
          record.status !== 'approved' &&
          this._records.size > MAX_RETAINED_TERMINAL
        ) {
          this._records.delete(id);
        }
      }
    }
    if (expiredRecords.length > 0) {
      for (const record of expiredRecords) {
        this._settleWaitersForRecord(record);
        try { this._onTelemetry?.('approval.expired', this._publicRecord(record)); } catch { /* ignore */ }
      }
      this._persist();
    }
    return expiredRecords.length > 0;
  }

  _publicRecord(record) {
    const out = {
      id: record.id,
      kind: record.kind,
      target: record.target,
      title: record.title,
      detail: cloneDetail(record.detail),
      reason: record.reason,
      agentId: record.agentId,
      agentName: record.agentName,
      fingerprint: record.fingerprint,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
    };
    if (record.uiSpec) out.uiSpec = cloneDetail(record.uiSpec);
    if (record.resolution) out.resolution = cloneDetail(record.resolution);
    if (record.guard) out.guard = true;
    if (this._inWindow.has(record.id)) out.inWindow = true;
    if (record.decidedAt) out.decidedAt = record.decidedAt;
    if (record.consumedAt) out.consumedAt = record.consumedAt;
    return out;
  }

  /** The agent's own program asks the owner this question, too: from now (`on`), or no more. */
  setInWindow(id, on) {
    if (on) this._inWindow.add(id);
    else if (!this._inWindow.delete(id)) return;
    this._notify();
  }

  _buildPendingList(nowMs = this._now(), { prune = true } = {}) {
    if (prune) this._pruneExpired(nowMs);
    const pending = [];
    for (const record of this._records.values()) {
      if (record.status === 'pending') pending.push(record);
    }
    pending.sort((a, b) => b._createdAtMs - a._createdAtMs || b._seq - a._seq);
    return pending.map((r) => this._publicRecord(r));
  }

  _notify(nowMs = this._now()) {
    if (this._listeners.size === 0) return;
    const pending = this._buildPendingList(nowMs, { prune: false });
    for (const fn of [...this._listeners]) {
      try {
        fn(pending);
      } catch {
        // Subscriber errors must not break approval queue transitions.
      }
    }
  }

  _generateId() {
    let id;
    do {
      id = `apr_${randomBytes(6).toString('hex')}`;
    } while (this._records.has(id));
    return id;
  }

  create({
    kind = '',
    target = '',
    title = '',
    detail = null,
    reason = '',
    agentId = null,
    agentName = null,
    fingerprint = '',
    uiSpec = null,
    guard = false,
    ttlMs = null,
    maxPending = this.maxPendingPerAgent, // a caller that Loop trusts less can have a lower limit
  } = {}) {
    const nowMs = this._now();
    this._pruneExpired(nowMs);

    const cleanAgentId = normalizeAgentId(agentId);
    const cleanFingerprint = typeof fingerprint === 'string' ? fingerprint : '';
    const cleanUiSpec = uiSpec && typeof uiSpec === 'object' ? cloneDetail(uiSpec) : null;

    // Deduplicate identical active pending approval for the same agent and fingerprint
    if (cleanFingerprint) {
      for (const existing of this._records.values()) {
        if (
          existing.status === 'pending' &&
          existing.agentId === cleanAgentId &&
          safeEqualStrings(existing.fingerprint, cleanFingerprint)
        ) {
          // The owner changed the rule while the question was open: the open question follows it.
          if (existing.guard !== (guard === true)) {
            existing.guard = guard === true;
            existing.reason = String(reason ?? '');
            existing.uiSpec = cleanUiSpec;
            this._persist();
            this._notify(nowMs);
            this._publishCoordinatorEvent({
              type: 'updated',
              id: existing.id,
              record: this._diskShape(existing),
            });
          }
          return this._publicRecord(existing);
        }
      }
    }

    // Enforce bounded pending queue caps (per-agent and global)
    let totalPending = 0;
    let agentPending = 0;
    for (const existing of this._records.values()) {
      if (existing.status !== 'pending') continue;
      totalPending += 1;
      if (existing.agentId === cleanAgentId) {
        agentPending += 1;
      }
    }
    if (agentPending >= Math.min(maxPending, this.maxPendingPerAgent) || totalPending >= this.maxPendingTotal) {
      throw Object.assign(
        new Error('Too many pending approval requests. Wait for existing approvals to be decided.'),
        { status: 429 },
      );
    }

    const MAX_RECORD_TTL_MS = 24 * 60 * 60 * 1000;
    const MIN_RECORD_TTL_MS = 10_000;
    const effectiveTtlMs =
      typeof ttlMs === 'number' && Number.isFinite(ttlMs) && ttlMs > 0
        ? Math.min(Math.max(ttlMs, MIN_RECORD_TTL_MS), MAX_RECORD_TTL_MS)
        : this.ttlMs;

    const id = this._generateId();
    const record = {
      id,
      kind: String(kind ?? ''),
      target: String(target ?? ''),
      title: String(title ?? ''),
      detail: cloneDetail(detail),
      reason: String(reason ?? ''),
      agentId: cleanAgentId,
      agentName:
        agentName !== null && agentName !== undefined && String(agentName).trim()
          ? String(agentName).trim()
          : null,
      fingerprint: cleanFingerprint,
      uiSpec: cleanUiSpec,
      resolution: null,
      guard: guard === true,
      status: 'pending',
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + effectiveTtlMs).toISOString(),
      decidedAt: null,
      consumedAt: null,
      _createdAtMs: nowMs,
      _expiresAtMs: nowMs + effectiveTtlMs,
      _seq: ++this._seq,
    };

    this._records.set(id, record);
    this._persist();
    this._notify(nowMs);
    this._emitEvent('approval.requested', record);
    this._publishCoordinatorEvent({
      type: 'created',
      id: record.id,
      record: this._diskShape(record),
    });
    return this._publicRecord(record);
  }

  listPending() {
    return this._buildPendingList(this._now(), { prune: true });
  }

  /**
   * The open question (pending) or the unused yes (approved) of this exact call: the same agent and the
   * same fingerprint (agent, arguments and destination). An agent that repeats the call attaches to it
   * with no approval id. An approved record comes before a pending one; of each, the newest.
   */
  findActive({ agentId = null, fingerprint = '' } = {}) {
    const cleanFingerprint = typeof fingerprint === 'string' ? fingerprint : '';
    if (!cleanFingerprint) return null;
    const cleanAgentId = normalizeAgentId(agentId);
    const nowMs = this._now();
    this._pruneExpired(nowMs);
    let best = null;
    const rank = (r) => (r.status === 'approved' ? 1 : 0);
    for (const record of this._records.values()) {
      if (record.status !== 'pending' && record.status !== 'approved') continue;
      if (record.agentId !== cleanAgentId) continue;
      if (!safeEqualStrings(record.fingerprint, cleanFingerprint)) continue;
      if (this._isExpired(record, nowMs)) continue;
      if (
        !best ||
        rank(record) > rank(best) ||
        (rank(record) === rank(best) && (record._createdAtMs > best._createdAtMs || (record._createdAtMs === best._createdAtMs && record._seq > best._seq)))
      ) {
        best = record;
      }
    }
    return best ? this._publicRecord(best) : null;
  }

  get(id) {
    if (typeof id !== 'string' || !id) return null;
    const record = this._records.get(id) || this._reloadRecordFromDb(id);
    if (!record) return null;
    if ((record.status === 'pending' || record.status === 'approved') && this._isExpired(record)) {
      record.status = 'expired';
      this._settleWaitersForRecord(record);
      this._persist();
    }
    return this._publicRecord(record);
  }

  /**
   * A Guard question takes a yes only with `ownerConfirmed`: the caller checked the owner's
   * password on the Loop page. A no is always fine.
   */
  decideApproval(id, decision, resolution = null, { ownerConfirmed = false } = {}) {
    let approved;
    if (typeof decision === 'boolean') {
      approved = decision;
    } else if (decision === 'approved' || decision === 'approve') {
      approved = true;
    } else if (decision === 'denied' || decision === 'deny') {
      approved = false;
    } else {
      throw new TypeError('Approval decision must be boolean or "approved" / "denied".');
    }

    if (typeof id !== 'string' || !id) {
      return {
        ok: false,
        status: 404,
        reason: 'not_found',
        approval: null,
        error: 'Approval request not found.',
      };
    }

    const record = this._records.get(id) || this._reloadRecordFromDb(id);
    if (!record) {
      return {
        ok: false,
        status: 404,
        reason: 'not_found',
        approval: null,
        error: 'Approval request not found.',
      };
    }

    const nowMs = this._now();
    if (record.status === 'pending' && this._isExpired(record, nowMs)) {
      record.status = 'expired';
      this._pruneExpired(nowMs);
      this._settleWaitersForRecord(record);
      this._persist();
      this._notify(nowMs);
      return {
        ok: false,
        status: 410,
        reason: 'expired',
        approval: this._publicRecord(record),
        error: 'Approval request has expired.',
      };
    }

    if (record.status === 'approved' && this._isExpired(record, nowMs)) {
      record.status = 'expired';
      this._settleWaitersForRecord(record);
      this._persist();
    }

    if (record.status === 'expired' && !record.decidedAt) {
      return {
        ok: false,
        status: 410,
        reason: 'expired',
        approval: this._publicRecord(record),
        error: 'Approval request has expired.',
      };
    }

    if (record.status !== 'pending') {
      const error =
        record.status === 'approved'
          ? 'Approval request has already been approved.'
          : record.status === 'denied'
            ? 'Approval request has already been denied.'
            : record.status === 'consumed'
              ? 'Approval request has already been used.'
              : 'Approval request was already decided and has expired.';
      return {
        ok: false,
        status: 409,
        reason: 'already_decided',
        approval: this._publicRecord(record),
        error,
      };
    }

    if (approved && record.guard && ownerConfirmed !== true) {
      return {
        ok: false,
        status: 403,
        reason: 'guard',
        approval: this._publicRecord(record),
        error: 'This request is on Guard. Open Loop in your browser to approve it.',
      };
    }

    const prevSnapshot = {
      status: record.status,
      decidedAt: record.decidedAt,
      resolution: record.resolution,
      _expiresAtMs: record._expiresAtMs,
      expiresAt: record.expiresAt,
    };
    record.status = approved ? 'approved' : 'denied';
    record.decidedAt = new Date(nowMs).toISOString();
    if (resolution && typeof resolution === 'object') {
      record.resolution = cloneDetail(resolution);
    }
    if (approved) {
      record._expiresAtMs = nowMs + this.consumeTtlMs;
      record.expiresAt = new Date(record._expiresAtMs).toISOString();
    }
    const persisted = this._persistAtomicTransition(record, 'pending');
    if (!persisted.ok) {
      record.status = prevSnapshot.status;
      record.decidedAt = prevSnapshot.decidedAt;
      record.resolution = prevSnapshot.resolution;
      record._expiresAtMs = prevSnapshot._expiresAtMs;
      record.expiresAt = prevSnapshot.expiresAt;
      if (persisted.conflicted) {
        const fresh = this._reloadRecordFromDb(id) || record;
        if (fresh.status !== 'pending') this._settleWaitersForRecord(fresh);
        this._notify(nowMs);
        const error =
          fresh.status === 'approved'
            ? 'Approval request has already been approved.'
            : fresh.status === 'denied'
              ? 'Approval request has already been denied.'
              : fresh.status === 'consumed'
                ? 'Approval request has already been used.'
                : 'Approval request has already been decided.';
        return {
          ok: false,
          status: fresh.status === 'expired' && !fresh.decidedAt ? 410 : 409,
          reason: fresh.status === 'expired' && !fresh.decidedAt ? 'expired' : 'already_decided',
          approval: this._publicRecord(fresh),
          error,
        };
      }
      return {
        ok: false,
        status: 503,
        reason: 'unavailable',
        approval: this._publicRecord(record),
        error: 'Loop could not record this approval decision. Try again.',
      };
    }
    this._pruneExpired(nowMs);
    this._settleWaitersForRecord(record);
    this._notify(nowMs);
    this._emitEvent('approval.decided', record);
    this._publishCoordinatorEvent({
      type: 'decided',
      id: record.id,
      decision: record.status,
      status: record.status,
      decidedAt: record.decidedAt,
      expiresAt: record.expiresAt,
      expiresAtMs: record._expiresAtMs,
      ...(record.resolution ? { resolution: cloneDetail(record.resolution) } : {}),
      approval: this._publicRecord(record),
    });
    return {
      ok: true,
      status: 200,
      reason: record.status,
      approval: this._publicRecord(record),
      error: null,
    };
  }

  resolve(id, decision, resolution = null, options = {}) {
    return this.decideApproval(id, decision, resolution, options);
  }

  approve(id, resolution = null, options = {}) {
    return this.decideApproval(id, 'approved', resolution, options);
  }

  deny(id, resolution = null) {
    return this.decideApproval(id, 'denied', resolution);
  }

  decide(id, approved) {
    const res = this.decideApproval(id, Boolean(approved));
    return res.ok ? res.approval : null;
  }

  /**
   * After a no, or after no answer in time, the owner lets exactly that call through: one time, when the agent makes
   * it again in the next 10 minutes. A question that is over stays over, so the yes is a new record. When the agent
   * asks the same again now, the yes is for that question. Guard needs `ownerConfirmed`, as in decideApproval().
   */
  letOnce(id, { ownerConfirmed = false } = {}) {
    const over = this.get(id);
    if (!over) return { ok: false, status: 404, approval: null, error: 'Approval request not found.' };
    if (!['denied', 'expired'].includes(over.status) || !over.fingerprint) {
      return { ok: false, status: 409, approval: over, error: 'Loop cannot let this request through.' };
    }
    const now = this.findActive(over);
    if (now?.status === 'approved') return { ok: true, status: 200, approval: now };
    if (now) return this.approve(now.id, null, { ownerConfirmed });
    if (over.guard && ownerConfirmed !== true) {
      return { ok: false, status: 403, approval: over, error: 'This request is on Guard. Open Loop in your browser to approve it.' };
    }
    const nowMs = this._now();
    const at = new Date(nowMs).toISOString();
    const record = {
      ...over,
      id: this._generateId(),
      resolution: null,
      uiSpec: null,
      guard: over.guard === true,
      status: 'approved',
      createdAt: at,
      decidedAt: at,
      expiresAt: new Date(nowMs + this.consumeTtlMs).toISOString(),
      consumedAt: null,
      _createdAtMs: nowMs,
      _expiresAtMs: nowMs + this.consumeTtlMs,
      _seq: ++this._seq,
    };
    this._records.set(record.id, record);
    this._persist();
    this._notify(nowMs);
    this._publishCoordinatorEvent({ type: 'created', id: record.id, record: this._diskShape(record) });
    return { ok: true, status: 200, approval: this._publicRecord(record) };
  }

  async waitForDecision(
    id,
    { agentId = null, timeoutMs = 45_000, signal = null, unref = false } = {},
  ) {
    if (typeof id !== 'string' || !id) {
      return makeNotFoundWaitResult();
    }

    const nowMs = this._now();
    this._pruneExpired(nowMs);
    const record = this._records.get(id) || this._reloadRecordFromDb(id);
    if (!record) {
      return makeNotFoundWaitResult();
    }

    const callerAgentId = normalizeAgentId(agentId);
    if (record.agentId !== callerAgentId) {
      return makeNotFoundWaitResult();
    }

    if (record.status !== 'pending') {
      return this._makeTerminalWaitResult(record);
    }

    if (this._coordinator && typeof this._coordinator.subscribe === 'function') {
      await this._ensureCoordinatorSubscription();
      if (record.status !== 'pending') {
        return this._makeTerminalWaitResult(record);
      }
    }

    if (this._closed) {
      return {
        decided: false,
        closed: true,
        status: record.status,
        approval: this._publicRecord(record),
      };
    }

    if (signal?.aborted) {
      return {
        decided: false,
        aborted: true,
        timedOut: true,
        status: record.status,
        approval: this._publicRecord(record),
      };
    }

    const cleanTimeoutMs =
      typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs >= 0
        ? timeoutMs
        : 45_000;
    const remainingUntilExpiry = Math.max(0, record._expiresAtMs - nowMs);

    if (cleanTimeoutMs === 0) {
      const checkNow = this._now();
      if (record.status === 'pending' && this._isExpired(record, checkNow)) {
        record.status = 'expired';
        this._pruneExpired(checkNow);
        this._settleWaitersForRecord(record);
        this._persist();
        this._notify(checkNow);
        return this._makeTerminalWaitResult(record);
      }
      return {
        decided: false,
        timedOut: true,
        status: record.status,
        approval: this._publicRecord(record),
      };
    }

    const waitMs = Math.min(Math.max(1, cleanTimeoutMs), Math.max(1, remainingUntilExpiry));
    const wallStart = Date.now();
    const waitingForExpiry = cleanTimeoutMs > remainingUntilExpiry;

    return new Promise((resolve) => {
      let settled = false;
      let timer = null;

      const waiter = {
        onRecordChange: (updated) => {
          if (updated && updated.status !== 'pending') {
            finish(this._makeTerminalWaitResult(updated));
          }
        },
        onClose: (current) => {
          finish({
            decided: false,
            closed: true,
            status: current ? current.status : 'closed',
            approval: current ? this._publicRecord(current) : null,
          });
        },
      };

      const finish = (result) => {
        if (settled) return;
        settled = true;
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        const set = this._waiters.get(id);
        if (set) {
          set.delete(waiter);
          if (set.size === 0) {
            this._waiters.delete(id);
          }
        }
        if (signal && typeof signal.removeEventListener === 'function') {
          signal.removeEventListener('abort', onAbort);
        }
        resolve(result);
      };

      const onAbort = () => {
        const current = this._records.get(id);
        if (!current) {
          finish(makeNotFoundWaitResult());
          return;
        }
        const checkNow = this._now();
        if (current.status === 'pending' && this._isExpired(current, checkNow)) {
          current.status = 'expired';
          this._pruneExpired(checkNow);
          this._settleWaitersForRecord(current);
          this._persist();
          this._notify(checkNow);
        }
        if (current.status !== 'pending') {
          finish(this._makeTerminalWaitResult(current));
          return;
        }
        finish({
          decided: false,
          aborted: true,
          timedOut: true,
          status: current.status,
          approval: this._publicRecord(current),
        });
      };

      const scheduleTimer = (delayMs) => {
        timer = setTimeout(onTimeout, delayMs);
        if (unref) {
          timer.unref?.();
        }
      };

      const onTimeout = () => {
        timer = null;
        const current = this._records.get(id);
        if (!current) {
          finish(makeNotFoundWaitResult());
          return;
        }
        const checkNow = this._now();
        if (current.status === 'pending' && this._isExpired(current, checkNow)) {
          current.status = 'expired';
          this._pruneExpired(checkNow);
          this._settleWaitersForRecord(current);
          this._persist();
          this._notify(checkNow);
        }
        if (current.status !== 'pending') {
          finish(this._makeTerminalWaitResult(current));
          return;
        }
        // Guard against 1ms early setTimeout jitter when waiting on real-clock expiry.
        if (
          this._usesSystemClock &&
          waitingForExpiry &&
          checkNow < current._expiresAtMs &&
          Date.now() - wallStart < cleanTimeoutMs
        ) {
          const nextDelay = Math.max(
            1,
            Math.min(current._expiresAtMs - checkNow, cleanTimeoutMs - (Date.now() - wallStart)),
          );
          scheduleTimer(nextDelay);
          return;
        }
        finish({
          decided: false,
          timedOut: true,
          status: current.status,
          approval: this._publicRecord(current),
        });
      };

      let set = this._waiters.get(id);
      if (!set) {
        set = new Set();
        this._waiters.set(id, set);
      }
      set.add(waiter);

      if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      scheduleTimer(waitMs);
    });
  }

  consume(id, fingerprint, options = {}) {
    if (typeof id !== 'string' || !id) {
      return { ok: false, status: 'not_found', error: 'Approval request not found.' };
    }
    let record = this._records.get(id) || this._reloadRecordFromDb(id);
    if (record && this.dir && record.status === 'pending') {
      // Refresh from SQLite in case another replica approved or denied this request before pub/sub arrived.
      record = this._reloadRecordFromDb(id) || record;
    }
    if (!record) {
      return { ok: false, status: 'not_found', error: 'Approval request not found.' };
    }

    const callerAgentId = normalizeAgentId(options?.agentId);
    if (record.agentId !== callerAgentId) {
      return {
        ok: false,
        status: 'forbidden',
        error: 'Approval belongs to a different agent.',
      };
    }

    if (record.status === 'consumed') {
      return { ok: false, status: 'consumed', error: 'Approval has already been used.' };
    }
    if (record.status === 'denied') {
      return { ok: false, status: 'denied', error: 'Approval request was denied.' };
    }

    const nowMs = this._now();
    if (record.status === 'expired' || this._isExpired(record, nowMs)) {
      const wasPending = record.status === 'pending';
      const changed = record.status !== 'expired';
      record.status = 'expired';
      if (changed) {
        this._settleWaitersForRecord(record);
        this._persist();
      }
      if (wasPending) {
        this._pruneExpired(nowMs);
        this._notify(nowMs);
      }
      return { ok: false, status: 'expired', error: 'Approval request has expired.' };
    }

    if (record.status === 'pending') {
      return { ok: false, status: 'pending', error: 'Approval request is still pending.' };
    }
    if (record.status !== 'approved') {
      return { ok: false, status: record.status, error: `Approval request is ${record.status}.` };
    }

    if (!safeEqualStrings(record.fingerprint, fingerprint)) {
      return {
        ok: false,
        status: 'mismatch',
        error: 'Approval does not match the requested arguments.',
      };
    }

    // The rule became Guard after a plain yes: that yes is not enough any more.
    if (options?.guard === true && !record.guard) {
      return {
        ok: false,
        status: 'guard',
        error: 'This is on Guard now. The owner must confirm it on the Loop page.',
      };
    }

    record.status = 'consumed';
    record.consumedAt = new Date(nowMs).toISOString();
    const transition = this._persistAtomicTransition(record, 'approved');
    if (!transition.ok) {
      // One approval allows one call, also across replicas and restarts: without an atomic DB transition,
      // Loop refuses it. Reload from DB on conflict so we return the real terminal state.
      record.status = 'approved';
      record.consumedAt = null;
      if (transition.conflicted) {
        const fresh = this._reloadRecordFromDb(id) || record;
        if (fresh.status !== 'pending') this._settleWaitersForRecord(fresh);
        this._notify(nowMs);
        if (fresh.status === 'consumed') {
          return { ok: false, status: 'consumed', error: 'Approval has already been used.' };
        }
        if (fresh.status === 'denied') {
          return { ok: false, status: 'denied', error: 'Approval request was denied.' };
        }
        if (fresh.status === 'expired') {
          return { ok: false, status: 'expired', error: 'Approval request has expired.' };
        }
        return { ok: false, status: fresh.status || 'conflict', error: `Approval request is ${fresh.status || 'no longer approved'}.` };
      }
      return { ok: false, status: 'unavailable', error: 'Loop could not record the use of this approval. Try again.' };
    }
    this._pruneExpired(nowMs);
    this._settleWaitersForRecord(record);
    this._notify(nowMs);
    this._publishCoordinatorEvent({
      type: 'consumed',
      id: record.id,
      consumedAt: record.consumedAt,
    });
    try { this._onTelemetry?.('approval.consumed', this._publicRecord(record)); } catch { /* ignore */ }
    return { ok: true, ...(record.resolution ? { resolution: cloneDetail(record.resolution) } : {}) };
  }
}
