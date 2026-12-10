// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Service grouping, multi-account selection, and Access Sets (v3 hybrid contract).
// A Project organizes items; an Access Set and accountChoice limit what an Agent can run.

import path from 'node:path';
import { toolKindOf } from './policies.mjs';
import { connectionReadiness } from './connection-readiness.mjs';
import { connectionMatchesProfile } from './profiles.mjs';
import { isApiTransport } from './transports.mjs';

export const BUILTIN_ACCESS_SET_IDS = Object.freeze(['everything', 'read-only']);
export const AGENT_APPROVAL_MODES = Object.freeze(['ask', 'allow', 'guard']);
const ACCESS_SET_ID_RE = /^[a-z0-9](?:[a-z0-9_-]{0,46}[a-z0-9])?$/;
const MAX_ACCESS_SETS = 64;

const VAULT_PLACEHOLDER_KEY_RE = /\{\{\s*vault:[^}]+\}\}|%7b%7b(?:%20|\s)*vault:[^%/]+%7d%7d/gi;

function normalizeServiceVaultRefs(str) {
  return String(str || '').replace(VAULT_PLACEHOLDER_KEY_RE, '{{vault:*}}');
}

// Before API connections had a key of their own, a REST, OpenAPI or GraphQL connection had the key of an
// MCP server at the same address. An agent's account choice saved then still holds under that key.
export function legacyServiceKeyOf(conn) {
  if (!conn || typeof conn !== 'object' || !isApiTransport(conn.transport)) return null;
  // An account that the owner put in a connection by hand never had the old address key.
  if (explicitServiceKeyOf(conn)) return null;
  return derivedServiceKeyOf({ ...conn, transport: 'http' });
}

// A saved connection (a name the owner made, with or without accounts) has the key `svc:<id>`.
export const SAVED_SERVICE_KEY_PREFIX = 'svc:';
const MAX_SERVICE_KEY_LENGTH = 200;

// A saved connection: a name the owner keeps in the workspace config (`savedServices`), with or without
// accounts. Its accounts carry `serviceKey: "svc:<id>"`. Agents never see a saved connection itself.
const SAVED_SERVICE_ID_RE = /^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$/;
export const MAX_SAVED_SERVICES = 500;

export function savedServiceKey(id) {
  return `${SAVED_SERVICE_KEY_PREFIX}${id}`;
}

export function cleanSavedServiceName(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80).trim();
}

export function cleanSavedServiceCategory(raw) {
  if (typeof raw !== 'string') return null;
  const clean = raw.replace(/[\x00-\x1f\x7f]+/g, '').trim().slice(0, 80).trim();
  return clean || null;
}

export function normalizeSavedService(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const id = typeof raw.id === 'string' ? raw.id.trim().toLowerCase() : '';
  if (!SAVED_SERVICE_ID_RE.test(id)) return null;
  const name = cleanSavedServiceName(raw.name);
  if (!name) return null;
  const createdAt = typeof raw.createdAt === 'string' && Number.isFinite(Date.parse(raw.createdAt)) ? raw.createdAt : null;
  return { id, key: savedServiceKey(id), name, category: cleanSavedServiceCategory(raw.category), createdAt };
}

export function normalizeSavedServices(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (out.length >= MAX_SAVED_SERVICES) break;
    const clean = normalizeSavedService(item);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    out.push(clean);
  }
  return out;
}

// The service an account was put in by hand (`serviceKey` on the record), or '' when it has none.
export function explicitServiceKeyOf(conn) {
  if (!conn || typeof conn !== 'object' || typeof conn.serviceKey !== 'string') return '';
  return normalizeServiceKeyValue(conn.serviceKey);
}

// The stored form of a service key: no control characters, trimmed, at most 200 characters ('' when empty).
export function normalizeServiceKeyValue(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f]+/g, '').trim().slice(0, MAX_SERVICE_KEY_LENGTH).trim();
}

// The service of an account: the one the owner chose (`serviceKey`), else the one its address gives.
export function serviceKeyOf(conn) {
  if (!conn || typeof conn !== 'object') return 'unknown';
  return explicitServiceKeyOf(conn) || derivedServiceKeyOf(conn);
}

// The service that the address, command or hub app of an account gives, whatever the owner chose.
export function derivedServiceKeyOf(conn) {
  if (!conn || typeof conn !== 'object') return 'unknown';
  // An API and an MCP server at one address are different services: neither is an account of the other.
  if (isApiTransport(conn.transport)) {
    return `${String(conn.transport).toLowerCase()}:${derivedServiceKeyOf({ ...conn, transport: 'http' })}`;
  }
  const transport = String(conn.transport || '').toLowerCase();
  if (transport === 'hub') {
    const provider = String(conn.hubProvider || 'hub').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '') || 'hub';
    const app = String(conn.hubApp || conn.id || 'app').trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '_') || 'app';
    return `hub:${provider}:${app}`;
  }
  if (transport === 'stdio') {
    // The command and its arguments name the server: "npx" alone is shared by many different servers.
    const cmd = typeof conn.command === 'string' ? conn.command.trim() : '';
    if (!cmd) return `local:${String(conn.id || 'local')}`;
    const args = Array.isArray(conn.args)
      ? conn.args.filter((a) => typeof a === 'string').map((a) => normalizeServiceVaultRefs(a.trim())).filter(Boolean)
      : [];
    return `local:${[path.basename(cmd), ...args].join(' ').toLowerCase().slice(0, 180)}`;
  }
  const rawUrl = typeof conn.url === 'string' ? conn.url.trim() : '';
  if (rawUrl) {
    try {
      const u = new URL(normalizeServiceVaultRefs(rawUrl));
      const pathname = normalizeServiceVaultRefs(u.pathname.replace(/\/+$/, ''));
      return `${u.host.toLowerCase()}${pathname}`;
    } catch {
      // Fallback below.
    }
  }
  return `conn:${String(conn.id || 'unknown')}`;
}

const SECRET_QUERY_KEY_RE = /(key|token|secret|passw|pwd|auth|credential|bearer|cookie|session|private|signature|jwt)|^(?:sig|pass|pat)$/i;

// Like serviceKeyOf, but preserves non-secret query options (for example ?project_ref=appB or ?read_only=true)
// so two scoped endpoints on one service group on Home without colliding on creation.
export function serviceEndpointKeyOf(conn) {
  // An endpoint is an address: the connection the owner put the account in does not change it.
  const base = derivedServiceKeyOf(conn);
  if (!conn || typeof conn !== 'object') return base;
  const transport = String(conn.transport || '').toLowerCase();
  if (transport === 'stdio') return base;
  if (transport === 'hub') {
    const parent = String(conn.parentConnectionId || '').trim().toLowerCase();
    const acct = String(conn.hubAccountId || conn.accountLabel || '').trim().toLowerCase();
    const parts = [parent ? `parent=${parent}` : '', acct ? `account=${acct}` : ''].filter(Boolean);
    return parts.length ? `${base}?${parts.join('&')}` : base;
  }
  const rawUrl = typeof conn.url === 'string' ? conn.url.trim() : '';
  if (!rawUrl) return base;
  try {
    const u = new URL(rawUrl);
    const kept = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lk = String(k || '').trim().toLowerCase();
      if (!lk || SECRET_QUERY_KEY_RE.test(lk)) continue;
      const sv = String(v ?? '').trim();
      if (sv.includes('{{vault:')) continue;
      kept.push(`${lk}=${sv}`);
    }
    if (!kept.length) return base;
    kept.sort();
    return `${base}?${kept.join('&')}`;
  } catch {
    return base;
  }
}

export function serviceNameOf(conn, catalog = []) {
  const key = serviceKeyOf(conn);
  if (Array.isArray(catalog)) {
    for (const item of catalog) {
      if (!item?.url) continue;
      if (serviceKeyOf({ transport: 'http', url: item.url }) === key && item.name) {
        return String(item.name);
      }
    }
  }
  return String(conn?.name || conn?.id || 'Service');
}

export function slugifyAccessSetId(name, existingIds = new Set()) {
  const raw = String(name || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 44);
  const base = raw && !BUILTIN_ACCESS_SET_IDS.includes(raw) ? raw : 'custom-set';
  let id = base;
  let n = 2;
  while (existingIds.has(id) || BUILTIN_ACCESS_SET_IDS.includes(id)) {
    id = `${base}-${n++}`;
  }
  return id;
}

export function normalizeAccessSet(raw, existingIds = new Set()) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const name = String(raw.name || '').replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80);
  if (!name) return null;
  let id = typeof raw.id === 'string' ? raw.id.trim().toLowerCase() : '';
  if (!id || !ACCESS_SET_ID_RE.test(id) || BUILTIN_ACCESS_SET_IDS.includes(id)) {
    id = slugifyAccessSetId(name, existingIds);
  }
  const connections = {};
  if (raw.connections && typeof raw.connections === 'object' && !Array.isArray(raw.connections)) {
    for (const [connId, tools] of Object.entries(raw.connections)) {
      if (typeof connId !== 'string' || !connId.trim() || connId === '__proto__' || connId === 'constructor' || connId === 'prototype') continue;
      if (!Array.isArray(tools)) continue;
      const cleanTools = [...new Set(tools.filter((t) => typeof t === 'string' && t.trim()).map((t) => t.trim().slice(0, 120)))].slice(0, 500);
      connections[connId.trim()] = cleanTools;
    }
  }
  const services = {};
  if (raw.services && typeof raw.services === 'object' && !Array.isArray(raw.services)) {
    for (const [svcKey, tools] of Object.entries(raw.services)) {
      if (typeof svcKey !== 'string' || !svcKey.trim() || svcKey === '__proto__' || svcKey === 'constructor' || svcKey === 'prototype') continue;
      if (!Array.isArray(tools)) continue;
      const cleanTools = [...new Set(tools.filter((t) => typeof t === 'string' && t.trim()).map((t) => t.trim().slice(0, 120)))].slice(0, 500);
      services[svcKey.trim().slice(0, 200)] = cleanTools;
    }
  }
  const skills = Array.isArray(raw.skills)
    ? [...new Set(raw.skills.filter((s) => typeof s === 'string' && s.trim()).map((s) => s.trim().slice(0, 120)))].slice(0, 200)
    : [];
  return {
    id,
    name,
    connections,
    ...(Object.keys(services).length ? { services } : {}),
    skills,
  };
}

export function normalizeAccessSets(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (out.length >= MAX_ACCESS_SETS) break;
    const normalized = normalizeAccessSet(item, seen);
    if (!normalized || seen.has(normalized.id)) continue;
    seen.add(normalized.id);
    out.push(normalized);
  }
  return out;
}

export function builtinAccessSets() {
  return [
    { id: 'everything', name: 'Everything', builtin: true, kind: 'all', connections: {}, skills: [] },
    { id: 'read-only', name: 'Read-only', builtin: true, kind: 'read_only', connections: {}, skills: [] },
  ];
}

export function listAllAccessSets(customSets = [], agents = []) {
  const agentList = Array.isArray(agents) ? agents : [];
  const usersOf = (setId) =>
    agentList
      .filter((a) => (a?.accessSet || null) === setId)
      .map((a) => ({ id: a.id, name: a.name }));

  const builtins = builtinAccessSets().map((s) => ({
    ...s,
    agents: usersOf(s.id),
  }));
  const customs = normalizeAccessSets(customSets).map((s) => ({
    ...s,
    builtin: false,
    kind: 'custom',
    agents: usersOf(s.id),
  }));
  return [...builtins, ...customs];
}

export function resolveAccessSetRecord(accessSetId, customSets = []) {
  if (!accessSetId) return null;
  if (accessSetId === 'everything') return { id: 'everything', name: 'Everything', builtin: true, kind: 'all', connections: {}, skills: [] };
  if (accessSetId === 'read-only') return { id: 'read-only', name: 'Read-only', builtin: true, kind: 'read_only', connections: {}, skills: [] };
  const found = normalizeAccessSets(customSets).find((s) => s.id === accessSetId);
  return found ? { ...found, builtin: false, kind: 'custom' } : { id: accessSetId, name: accessSetId, builtin: false, kind: 'missing', connections: {}, skills: [] };
}

export function connectionAllowedByAccessSet(setRecord, conn) {
  if (!setRecord || setRecord.kind === 'all') return true;
  if (setRecord.kind === 'missing') return false;
  if (setRecord.kind === 'read_only') {
    const tools = Array.isArray(conn?.tools) ? conn.tools : [];
    // If tools have not synced yet, keep connection visible only if it can carry read tools.
    if (tools.length === 0) return true;
    return tools.some((t) => toolKindOf(t.annotations) === 'read');
  }
  const allowedTools = conn?.id && Object.hasOwn(setRecord.connections || {}, conn.id)
    ? setRecord.connections[conn.id]
    : null;
  if (Array.isArray(allowedTools) && allowedTools.length > 0) return true;
  if (setRecord.services && typeof setRecord.services === 'object') {
    const svcKey = serviceKeyOf(conn);
    const svcTools = Object.hasOwn(setRecord.services, svcKey) ? setRecord.services[svcKey] : null;
    if (Array.isArray(svcTools) && svcTools.length > 0) return true;
  }
  return false;
}

export function toolAllowedByAccessSet(setRecord, connId, tool, conn = null) {
  if (!setRecord || setRecord.kind === 'all') return { allowed: true };
  if (setRecord.kind === 'missing') {
    return { allowed: false, reason: `Stopped: access set "${setRecord.name}" does not exist.` };
  }
  if (setRecord.kind === 'read_only') {
    const kind = toolKindOf(tool?.annotations);
    if (kind !== 'read') {
      return { allowed: false, reason: `Stopped: the ${setRecord.name} set allows reads only.` };
    }
    return { allowed: true };
  }
  const allowedTools = Object.hasOwn(setRecord.connections || {}, connId) ? setRecord.connections[connId] : null;
  if (Array.isArray(allowedTools) && (allowedTools.includes('*') || allowedTools.includes(tool?.name))) {
    return { allowed: true };
  }
  if (conn && setRecord.services && typeof setRecord.services === 'object') {
    const svcKey = serviceKeyOf(conn);
    const svcTools = Object.hasOwn(setRecord.services, svcKey) ? setRecord.services[svcKey] : null;
    if (Array.isArray(svcTools) && (svcTools.includes('*') || svcTools.includes(tool?.name))) {
      return { allowed: true };
    }
  }
  return { allowed: false, reason: `Stopped: the ${setRecord.name} set does not allow this tool.` };
}

export function skillAllowedByAccessSet(setRecord, skillId) {
  if (!setRecord || setRecord.kind === 'all' || setRecord.kind === 'read_only') return true;
  if (setRecord.kind === 'missing') return false;
  return Array.isArray(setRecord.skills) && setRecord.skills.includes(skillId);
}

// An Agent's accountChoice maps a service key to the one Connection (account) it uses there.
// ANY_ACCOUNT means every account of that service; a missing key means the same.
export const ANY_ACCOUNT = '*';
// ACCOUNT_NONE means no account of that service. It can never be a connection id (ids are [a-z0-9_]), and no
// automatic step turns it into a default: it stays until the owner chooses an account for that agent.
export const ACCOUNT_NONE = '!none';

export function connectionAllowedByAccountChoice(accountChoice, conn) {
  // A friend's account (Connect Link) is never used by an agent until the owner explicitly
  // selects that agent, including agents set to "Any account" (*).
  if (conn?.explicitAgentsOnly) {
    if (!accountChoice || typeof accountChoice !== 'object') return false;
    let svcKey = serviceKeyOf(conn);
    if (!Object.hasOwn(accountChoice, svcKey)) {
      const legacy = legacyServiceKeyOf(conn);
      if (!legacy || !Object.hasOwn(accountChoice, legacy)) return false;
      svcKey = legacy;
    }
    return accountChoice[svcKey] === conn.id;
  }
  if (!accountChoice || typeof accountChoice !== 'object') return true;
  let svcKey = serviceKeyOf(conn);
  if (!Object.hasOwn(accountChoice, svcKey)) {
    // A choice saved under the old key of an API connection still holds: a new key never widens an agent.
    const legacy = legacyServiceKeyOf(conn);
    if (!legacy || !Object.hasOwn(accountChoice, legacy)) return true;
    svcKey = legacy;
  }
  const chosenId = accountChoice[svcKey];
  if (chosenId === ACCOUNT_NONE) return false;
  if (!chosenId || chosenId === ANY_ACCOUNT) return true;
  return conn?.id === chosenId;
}

// Multi-account safety (GLOSSARY.md: Account). `matches` are the Connections that one name in a call means. When
// they are accounts of one service and the call names none of them, Loop uses the account that the agent chose for
// the service, else the account with `defaultAccount`, else it does not guess: `ambiguous` lists the accounts, for
// accountChoiceRefusal. Names that mean several different services are not accounts: the caller handles them.
export function pickServiceAccount(matches, accountChoice = null) {
  const list = (Array.isArray(matches) ? matches : []).filter((c) => c?.id);
  if (list.length < 2) return { conn: list[0] || null, ambiguous: false };
  const keys = new Set(list.map(serviceKeyOf));
  if (keys.size !== 1) return { conn: null, ambiguous: false };
  const [key] = keys;
  const chosenId = accountChoice && typeof accountChoice === 'object' && Object.hasOwn(accountChoice, key) ? accountChoice[key] : null;
  const chosen = chosenId && chosenId !== ANY_ACCOUNT ? list.find((c) => c.id === chosenId) : null;
  if (chosen) return { conn: chosen, ambiguous: false, by: 'choice' };
  const defaults = list.filter((c) => c.defaultAccount === true);
  if (defaults.length === 1) return { conn: defaults[0], ambiguous: false, by: 'default' };
  return { conn: null, ambiguous: true, accounts: list };
}

// The account that a call names in `account`: its id, label or name (case and separators do not count).
export function findAccountByRef(accounts, ref) {
  const fold = (v) => String(v ?? '').trim().toLowerCase().replace(/[\s_-]+/g, '');
  const wanted = fold(ref);
  if (!wanted) return null;
  const list = Array.isArray(accounts) ? accounts : [];
  return list.find((c) => c.id === String(ref).trim())
    || list.find((c) => fold(c.accountLabel) === wanted)
    || list.find((c) => fold(c.id) === wanted)
    || list.find((c) => fold(c.name) === wanted)
    || null;
}

// The one-line answer when a call does not say which account: each account with its label, id and Place.
// `placeOf(conn)` gives the Place in words (lib/mcp/capability-digest.mjs: connectionPlaceLabel).
// `conflict` is for a call by an id that is also the name of the service, when the default is another account:
// `{ named, chosen }` are the account with that id and the default account. `inArguments` is for a tool that has
// an input of its own with the name "account": the account for Loop then goes beside "arguments".
export function accountChoiceRefusal(accounts, { name = '', toolName = '', placeOf = null, conflict = null, inArguments = false } = {}) {
  const clean = (v, max) => String(v ?? '').replace(/[\x00-\x1f\x7f"]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
  const service = clean(name || accounts[0]?.name || accounts[0]?.id, 60);
  const labelOf = (c) => clean(c.accountLabel || c.name || c.id, 40);
  const rows = accounts.slice(0, 8).map((c) => {
    const place = typeof placeOf === 'function' ? placeOf(c) : '';
    return `"${clean(c.accountLabel || c.name || c.id, 40)}" (${c.id}${place ? `, ${place}` : ''})`;
  });
  const more = accounts.length > rows.length ? ` and ${accounts.length - rows.length} more` : '';
  // Not "<first id>__tool": the first account often has the name of the service as its id, and that call
  // is the one that gets this answer.
  const beside = inArguments ? ' beside "arguments": { ... } (the tool has an input of its own with the name "account")' : '';
  const example = toolName ? ` Call again with account: "<label or id>"${beside}` : ` Pass account: "<label or id>"${beside}`;
  if (conflict?.named?.id && conflict?.chosen?.id) {
    return `"${service}" has ${accounts.length} accounts: ${rows.join(', ')}${more}. "${conflict.named.id}" is the id of the account "${labelOf(conflict.named)}" and also the name of the service, and the default account is "${labelOf(conflict.chosen)}" (${conflict.chosen.id}), so Loop does not guess.${example}.`;
  }
  return `"${service}" has ${accounts.length} accounts and no default: ${rows.join(', ')}${more}.${example}; the owner can mark one as the default in Loop.`;
}

/**
 * A friend's account (Connect Link) is for an agent only after the owner selects it for that agent. An agent with
 * no account choice at all has no such selection, and callers skip connectionAllowedByAccountChoice for an empty
 * choice ("no choice: every account"). This is the check for that case: true when `conn` is a friend's account
 * and `accountChoice` holds nothing. Use it for an agent only; the owner's own session has no account choice.
 */
export function friendAccountNeedsChoice(conn, accountChoice) {
  if (conn?.explicitAgentsOnly !== true) return false;
  return !(accountChoice && typeof accountChoice === 'object' && Object.keys(accountChoice).length > 0);
}

// The Connections that share a service with conn, in the order the workspace lists them (conn included).
export function accountsOfService(connections, key) {
  return (Array.isArray(connections) ? connections : []).filter((c) => c?.id && serviceKeyOf(c) === key);
}

// A new account never widens an Agent silently: every Agent without a choice for this service stays on
// the account that was there first (within that Agent's profile). Returns the Agents it changed.
// A friend's account (Connect Link, `explicitAgentsOnly`) is never the default an automatic step pins an
// Agent to: only the owner gives it to an Agent.
export function pinAgentsToDefaultAccount(agents, key, defaultId, { connections = null } = {}) {
  const changed = [];
  if (!key || !defaultId) return changed;
  const siblings = Array.isArray(connections)
    ? connections.filter((c) => c?.id && serviceKeyOf(c) === key && !c.explicitAgentsOnly)
    : null;
  let defaultTarget = defaultId;
  if (siblings && !siblings.some((c) => c.id === defaultId)) defaultTarget = siblings[0]?.id || null;
  if (!defaultTarget) return changed;
  for (const agent of Array.isArray(agents) ? agents : []) {
    const choice = agent?.accountChoice && typeof agent.accountChoice === 'object' ? agent.accountChoice : {};
    if (Object.hasOwn(choice, key)) continue;
    let targetId = defaultTarget;
    const agentProfile = typeof agent?.profile === 'string' && agent.profile.trim() ? agent.profile.trim() : 'all';
    if (siblings && agentProfile !== 'all') {
      const inProfile = siblings.find((c) => connectionMatchesProfile(c, agentProfile, { requireEnabled: false }));
      if (!inProfile) continue;
      targetId = inProfile.id;
    }
    // A pin never gives an account. An Agent that may not use the target now keeps its value: its value under
    // the old key of a web API (legacyServiceKeyOf) is ACCOUNT_NONE or another account.
    const target = siblings ? siblings.find((c) => c.id === targetId) : null;
    if (target && !connectionAllowedByAccountChoice(choice, target)) continue;
    agent.accountChoice = { ...choice, [key]: targetId };
    changed.push(agent);
  }
  return changed;
}

// A new Agent inherits an explicit `defaultAccount: true` for each multi-account service (inside its profile).
// When the owner has not marked a default account, leave the service unset so Loop refuses to silently guess.
export function defaultAccountChoice(connections, existing = {}, { profile = 'all' } = {}) {
  const given = existing && typeof existing === 'object' ? existing : {};
  const out = { ...given };
  const activeProfile = typeof profile === 'string' && profile.trim() ? profile.trim() : 'all';
  const defaultsByKey = new Map();
  const countByKey = new Map();
  for (const conn of Array.isArray(connections) ? connections : []) {
    if (!conn?.id) continue;
    const key = serviceKeyOf(conn);
    countByKey.set(key, (countByKey.get(key) || 0) + 1);
    // A friend's account (Connect Link) is never a default.
    if (conn.defaultAccount === true && !conn.explicitAgentsOnly && connectionMatchesProfile(conn, activeProfile, { requireEnabled: false })) {
      const list = defaultsByKey.get(key) || [];
      list.push(conn.id);
      defaultsByKey.set(key, list);
    }
  }
  for (const [key, n] of countByKey) {
    const marked = defaultsByKey.get(key);
    if (n > 1 && !Object.hasOwn(out, key) && marked && marked.length === 1) {
      // A default never gives an account. A choice that the Agent starts with can keep it off this account by the
      // old key of a web API (legacyServiceKeyOf).
      const target = (Array.isArray(connections) ? connections : []).find((c) => c?.id === marked[0]);
      if (target && !connectionAllowedByAccountChoice(given, target)) continue;
      out[key] = marked[0];
    }
  }
  return out;
}

// An account was removed: Agents on it move to the first account left, or lose the choice when none is left.
export function repinAgentsAfterRemove(agents, key, removedId, nextId) {
  const changed = [];
  for (const agent of Array.isArray(agents) ? agents : []) {
    const choice = agent?.accountChoice;
    if (!choice || typeof choice !== 'object' || choice[key] !== removedId) continue;
    const next = { ...choice };
    if (nextId) next[key] = nextId;
    else delete next[key];
    agent.accountChoice = next;
    changed.push(agent);
  }
  return changed;
}

const isChoiceObject = (value) => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

function allowedAccountIds(choice, conns) {
  const out = new Set();
  for (const conn of conns) {
    if (connectionAllowedByAccountChoice(choice, conn)) out.add(conn.id);
  }
  return out;
}

const isSubsetOf = (a, b) => [...a].every((id) => b.has(id));

function sameChoice(a, b) {
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  return ka.length === kb.length && ka.every((k, i) => k === kb[i] && a[k] === b[k]);
}

// The value of one key (one service) for one Agent after a move: of the values that give no account the
// Agent could not use before, the first that gives exactly the ones it could (keep the value, then
// ANY_ACCOUNT, no choice, ACCOUNT_NONE, a pin), else the one that gives the most (ties: in that order,
// pins first inside the Agent's profile, then in the order of the workspace, so the default comes first).
// `freshSide`: the service had no account before the move (only the moved one is there now).
function chooseSideValue(choice, key, sideConns, allowedBefore, agent, { freshSide = false } = {}) {
  const preferNoChoice = freshSide;
  const has = Object.hasOwn(choice, key);
  const current = has ? choice[key] : undefined;
  if (sideConns.length === 0) {
    // No account is left there: drop the choice, but keep "no account".
    if (!has || current === ACCOUNT_NONE) return choice;
    const next = { ...choice };
    delete next[key];
    return next;
  }
  const target = new Set(sideConns.filter((c) => allowedBefore.has(c.id)).map((c) => c.id));
  const sideIds = new Set(sideConns.map((c) => c.id));
  const trials = [];
  // A pin to an account that is not in this service any more is not kept.
  const stalePin = typeof current === 'string' && current !== ANY_ACCOUNT && current !== ACCOUNT_NONE && !sideIds.has(current);
  // An Agent that may use no account here gets "no account": on a service that had none, at once; else
  // unless its own value already gives none.
  if (target.size === 0 && freshSide) return { ...choice, [key]: ACCOUNT_NONE };
  if (!stalePin) trials.push(choice);
  if (target.size === 0) trials.push({ ...choice, [key]: ACCOUNT_NONE });
  const withoutKey = { ...choice };
  delete withoutKey[key];
  const anyAccount = { ...choice, [key]: ANY_ACCOUNT };
  trials.push(...(preferNoChoice ? [withoutKey, anyAccount] : [anyAccount, withoutKey]));
  trials.push({ ...choice, [key]: ACCOUNT_NONE });
  const profile = typeof agent?.profile === 'string' && agent.profile.trim() ? agent.profile.trim() : 'all';
  const inProfile = sideConns.filter((c) => connectionMatchesProfile(c, profile, { requireEnabled: false }));
  const pinOrder = [...inProfile, ...sideConns.filter((c) => !inProfile.includes(c))];
  for (const conn of pinOrder) trials.push({ ...choice, [key]: conn.id });
  let best = null;
  let bestSize = -1;
  for (const trial of trials) {
    const got = allowedAccountIds(trial, sideConns);
    if (!isSubsetOf(got, target)) continue;
    if (got.size === target.size) return trial;
    if (got.size > bestSize) {
      best = trial;
      bestSize = got.size;
    }
  }
  return best || { ...choice, [key]: ACCOUNT_NONE };
}

// Both keys together, for an Agent whose two values (chooseSideValue) do not give exactly the accounts of
// before. An account can read a key that is not the key of its service: a web API reads the key of an MCP
// server at its address while the Agent has no value for the API's own key (legacyServiceKeyOf), and the two
// steps do not see that account. Every value of each key is tried (the present one first, then every account
// and no choice, ACCOUNT_NONE, a pin to each account that reads the key), with the real check over every
// account that reads one of the two keys. `exact`: the pair gives exactly the accounts of before. Else
// `choice` is the pair that gives the most of them and no other account.
function chooseBothValues(original, oldKey, newKey, afterConns, allowedBefore, agent, { freshNew = false } = {}) {
  const profile = typeof agent?.profile === 'string' && agent.profile.trim() ? agent.profile.trim() : 'all';
  const valuesOf = (key, fresh) => {
    const readers = afterConns.filter((c) => serviceKeyOf(c) === key || legacyServiceKeyOf(c) === key);
    const inProfile = readers.filter((c) => connectionMatchesProfile(c, profile, { requireEnabled: false }));
    const ids = [...inProfile, ...readers.filter((c) => !inProfile.includes(c))].map((c) => c.id);
    const current = Object.hasOwn(original, key) ? original[key] : undefined;
    // A pin to an account that does not read this key is not kept: ACCOUNT_NONE says the same.
    const keep = current === undefined || current === ANY_ACCOUNT || current === ACCOUNT_NONE || ids.includes(current);
    return [...new Set([
      ...(keep ? [current] : []),
      ...(fresh ? [undefined, ANY_ACCOUNT] : [ANY_ACCOUNT, undefined]),
      ACCOUNT_NONE,
      ...ids,
    ])];
  };
  const oldValues = valuesOf(oldKey, false);
  const newValues = valuesOf(newKey, freshNew);
  let best = null;
  let bestSize = -1;
  for (const oldValue of oldValues) {
    for (const newValue of newValues) {
      const trial = { ...original };
      if (oldValue === undefined) delete trial[oldKey];
      else trial[oldKey] = oldValue;
      if (newValue === undefined) delete trial[newKey];
      else trial[newKey] = newValue;
      const got = allowedAccountIds(trial, afterConns);
      if (!isSubsetOf(got, allowedBefore)) continue;
      if (got.size === allowedBefore.size) return { choice: trial, exact: true };
      if (got.size > bestSize) {
        best = trial;
        bestSize = got.size;
      }
    }
  }
  // "No account" under both keys gives no account that reads them, so there is always a pair.
  return { choice: best || { ...original, [oldKey]: ACCOUNT_NONE, [newKey]: ACCOUNT_NONE }, exact: false };
}

// One account's service key went from `oldKey` to `newKey`: the owner moved it to another connection, cleared
// it back to its own address, or its address changed. For each Agent, BEFORE is the set of accounts of both
// services it may use before the change and AFTER the set after it, both found with the real check
// (connectionAllowedByAccountChoice) over `before` and `after` (the connections before and after). The new
// choices keep AFTER ⊆ BEFORE always, and AFTER = BEFORE whenever one value for each key can say it: a move
// never widens what an Agent can use, and narrows only when no value can say the exact set. Because a
// friend's account (`explicitAgentsOnly`) is in BEFORE only when the owner gave it, no step here gives it.
// Changes the Agents in place and returns the ones it changed.
export function rechooseAccountsAfterKeyChange({ agents, before, after, oldKey, newKey }) {
  const changed = [];
  if (!oldKey || !newKey || oldKey === newKey || !Array.isArray(agents) || agents.length === 0) return changed;
  const keys = new Set([oldKey, newKey]);
  // The accounts that read either key: by their own key, or (an API connection) by their old key.
  const readsKey = (c) => Boolean(c?.id) && (keys.has(serviceKeyOf(c)) || keys.has(legacyServiceKeyOf(c)));
  const beforeConns = (Array.isArray(before) ? before : []).filter(readsKey);
  const afterConns = (Array.isArray(after) ? after : []).filter(readsKey);
  const oldSide = afterConns.filter((c) => serviceKeyOf(c) === oldKey);
  const newSide = afterConns.filter((c) => serviceKeyOf(c) === newKey);
  const newSideWasEmpty = newSide.every((c) => !beforeConns.some((b) => b.id === c.id && serviceKeyOf(b) === newKey));
  for (const agent of agents) {
    if (!agent || typeof agent !== 'object') continue;
    const original = isChoiceObject(agent.accountChoice) ? agent.accountChoice : {};
    const allowedBefore = allowedAccountIds(original, beforeConns);
    let choice = chooseSideValue({ ...original }, oldKey, oldSide, allowedBefore, agent);
    choice = chooseSideValue(choice, newKey, newSide, allowedBefore, agent, { freshSide: newSideWasEmpty });
    // The whole result, with the real check over every account that reads one of the two keys. When it is not
    // exactly the accounts of before, both keys are chosen together (chooseBothValues): an exact pair wins;
    // a result that gives an account the Agent could not use before is never kept.
    const got = allowedAccountIds(choice, afterConns);
    const safe = isSubsetOf(got, allowedBefore);
    if (!safe || got.size !== allowedBefore.size) {
      const both = chooseBothValues(original, oldKey, newKey, afterConns, allowedBefore, agent, { freshNew: newSideWasEmpty });
      if (both.exact || !safe) choice = both.choice;
    }
    if (!sameChoice(choice, original)) {
      agent.accountChoice = choice;
      changed.push(agent);
    }
  }
  return changed;
}

// `savedServices`: the saved connections of the workspace; each is listed, with `accounts: []` and
// `blank: true` when it has none, and its name and category win over the ones its accounts give.
// `describeAccount(conn)`: more fields for each account (the dashboard adds kind and place).
// `categoryOf(conn | null, { name })`: the category of a service that has no saved category.
export function buildServicesView({
  connections = [],
  agents = [],
  catalog = [],
  savedServices = [],
  describeAccount = null,
  categoryOf = null,
} = {}) {
  const groups = new Map();
  const saved = normalizeSavedServices(savedServices);
  const savedByKey = new Map(saved.map((s) => [s.key, s]));
  const newGroup = (key, name) => ({
    key,
    id: savedByKey.get(key)?.id || null,
    saved: savedByKey.has(key),
    name: savedByKey.get(key)?.name || name,
    accounts: [],
    tools: [],
    agents: [],
    _rawConns: [],
  });
  for (const s of saved) groups.set(s.key, newGroup(s.key, s.name));
  for (const conn of connections) {
    const key = serviceKeyOf(conn);
    let group = groups.get(key);
    if (!group) {
      group = newGroup(key, serviceNameOf(conn, catalog));
      groups.set(key, group);
    }
    group._rawConns.push(conn);
    const readiness = connectionReadiness(conn);
    let extra = {};
    if (typeof describeAccount === 'function') {
      try {
        extra = describeAccount(conn) || {};
      } catch {
        extra = {};
      }
    }
    group.accounts.push({
      connectionId: conn.id,
      name: conn.name,
      accountLabel: conn.accountLabel || '',
      label: conn.accountLabel || conn.agentLogin?.username || conn.name,
      note: conn.agentNote || '',
      status: readiness.state || (conn.enabled === false ? 'off' : 'ready'),
      ready: readiness.ready === true,
      enabled: conn.enabled !== false,
      needsSignIn: readiness.action === 'sign_in',
      readinessAction: readiness.action || null,
      hasAuth: Boolean(
        conn.oauth?.accessTokenVaultKey ||
        conn.oauth?.accessToken ||
        Object.keys(conn.headers || {}).length > 0 ||
        conn.agentLogin,
      ),
      transport: conn.transport,
      ...extra,
    });
  }

  const services = [];
  for (const group of groups.values()) {
    group.blank = group._rawConns.length === 0;
    let category = savedByKey.get(group.key)?.category || null;
    if (!category && typeof categoryOf === 'function') {
      try {
        category = categoryOf(group._rawConns[0] || null, { name: group.name }) || null;
      } catch {
        category = null;
      }
    }
    group.category = category;
    if (group.blank) {
      // A saved connection with no account: nothing to run, so no tools and no agents.
      group.defaultConnectionId = null;
      delete group._rawConns;
      services.push(group);
      continue;
    }
    const readyConn = group._rawConns.find((c) => c.enabled !== false && connectionReadiness(c).ready) || group._rawConns[0];
    group.tools = (Array.isArray(readyConn?.tools) ? readyConn.tools : []).map((t) => ({
      name: t.name,
      description: t.description || '',
      kind: toolKindOf(t.annotations),
    }));
    const connIds = new Set(group._rawConns.map((c) => c.id));
    // Only an account with the mark is the default: the first place in the list is not a default. A friend's
    // account (Connect Link) is never the default: only the agents that the owner selects use it.
    group.defaultConnectionId = group._rawConns.find((c) => c.defaultAccount === true && !c.explicitAgentsOnly)?.id || null;
    const onlyAccount = group._rawConns.length === 1 ? group._rawConns[0] : null;
    const onlyIsFriends = onlyAccount?.explicitAgentsOnly === true;
    for (const ag of agents) {
      const raw = ag?.accountChoice && Object.hasOwn(ag.accountChoice, group.key) ? ag.accountChoice[group.key] : null;
      const chosen = raw && raw !== ANY_ACCOUNT && connIds.has(raw) ? raw : null;
      // The only account is a friend's, and the owner did not select it for this agent: the agent has no account
      // here (lib/mcp/access-control.mjs refuses the call).
      const noAccount = raw === ACCOUNT_NONE || (onlyIsFriends && chosen !== onlyAccount.id);
      const allowedList = Array.isArray(ag?.allowedConnections) ? ag.allowedConnections : null;
      const reaches = allowedList ? group._rawConns.some((c) => allowedList.includes(c.id)) : true;
      if (reaches || chosen) {
        group.agents.push({
          id: ag.id,
          name: ag.name,
          kind: ag.kind || null,
          accessSet: ag.accessSet || null,
          approvalMode: ag.approvalMode || null,
          connectionId: noAccount ? null : chosen || (group._rawConns.length === 1 ? group._rawConns[0].id : null),
          // 'any' when the agent may use every account, 'account' when it is held to one, 'none' when the
          // owner keeps it off every account of this connection (ACCOUNT_NONE).
          choice: noAccount ? 'none' : chosen || group._rawConns.length === 1 ? 'account' : 'any',
        });
      }
    }
    delete group._rawConns;
    services.push(group);
  }

  services.sort((a, b) => a.name.localeCompare(b.name));
  return { services };
}
