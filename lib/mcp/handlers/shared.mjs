// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared leaf helpers for Loop MCP tool and JSON-RPC handlers.
// Never imports lib/mcp-server.mjs or sibling handler modules.

import { connectionReadiness } from '../../connection-readiness.mjs';
import { checkCredentialUse, credentialCallerOf, credentialsOfCall } from '../../credential-modes.mjs';
import { skillNeedsStatus, skillNotReadyText } from '../../skill-needs.mjs';
import { verifySkillFileContent } from '../../mcp-skills.mjs';
import {
  ACCOUNT_NONE,
  connectionAllowedByAccountChoice,
  legacyServiceKeyOf,
  serviceKeyOf,
} from '../../services.mjs';
import { MASK, connectionSecretKeys, createRedactor, maskSecrets, readSecrets } from '../../secret-refs.mjs';
import { DEFAULT_POLICIES, PolicyStore } from '../../policies.mjs';
import { APPROVAL_MODES, VAULT_TYPES } from '../../vault.mjs';
import { isAgentsComputer, isRelayConnection, relayAccountName, relayCatalogView, relayComputerName, relayOffTextOf } from '../../loop-connect.mjs';
import { effectivePinnedTools, isToolEnabled } from '../../store.mjs';
import { isApiTransport } from '../../transports.mjs';
import { connectionPurpose, summarizeInstructions } from '../../connection-chart.mjs';
import { closestNames, refKey } from '../../item-refs.mjs';
import {
  PROFILE_ID_MAX,
  connectionMatchesProfile,
  itemMatchesProfile,
  listNamedProjects,
  normalizeProfileTag,
  profileRepositoryUrls,
} from '../../profiles.mjs';
import { coexistIds } from '../surface-compiler.mjs';
import {
  APPROVAL_STATE,
  LOOP_PAUSE_STATE,
  buildSafeToolMap,
  isBuiltinToolRef,
  isPlainObject,
  safeLabel,
} from '../tool-naming.mjs';
import {
  buildConnectionForAgentUrl,
  callerConnections,
  connectionAllowedForAccess,
  legacyRowRulesClose,
  memoryView,
  namePendingRefusal,
  skillAllowedForAccess,
  toolVisibleForAccess,
} from '../access-control.mjs';
import { discoveryRoute, isTokenRejected } from '../sign-in.mjs';
import { readSecretMetas, secretsToMask } from '../execution-gateway.mjs';
import { SEARCH_TYPES } from '../surface-registry.mjs';

export { SEARCH_TYPES };

export const DEFAULT_SEARCH_LIMIT = 50;
export const MAX_SEARCH_LIMIT = 200;
export const VAULT_TYPE_SET = new Set(VAULT_TYPES);
export const APPROVAL_MODE_SET = new Set(APPROVAL_MODES);

export const PROJECT_ROWS = 40;
export const PROJECT_SCOPE_NOTE =
  'A profile organizes: it says what you work on and where new items go. Memory and Skill searches default to this profile and global items (pass profile: "all" for other profiles); every other item in the workspace stays available.';
const MAX_PROJECTS_IN_ERROR = 20;

// Search names a list ("skills"), save and inspect name one item ("skill"). Either word works in each. "project" is
// the old word for "profile" and still works.
export const ITEM_TYPES = {
  tools: 'tool',
  connections: 'connection',
  skills: 'skill',
  projects: 'project',
  profiles: 'profile',
  agents: 'agent',
  memories: 'memory',
  results: 'result',
};
export const LIST_TYPES = {
  ...Object.fromEntries(Object.entries(ITEM_TYPES).map(([list, item]) => [item, list])),
  memory: 'memory',
  memories: 'memory',
  project: 'profiles',
  projects: 'profiles',
  app: 'catalog',
  apps: 'catalog',
  activities: 'activity',
  log: 'activity',
  logs: 'activity',
};
const INSPECT_ONLY_ITEM_ALIASES = Object.freeze({
  computers: 'computer',
  devices: 'computer',
  device: 'computer',
  calls: 'call',
  limit: 'limits',
});
// Lists that also take several queries, and the field with their rows.
export const LOOKUP_ROWS = {
  connections: 'connections',
  catalog: 'apps',
  memory: 'memories',
  vault: 'secrets',
  profiles: 'profiles',
};

export function cleanType(raw) {
  return typeof raw === 'string' ? raw.trim().toLowerCase() : '';
}

export function searchTypeOf(raw) {
  const type = cleanType(raw);
  return Object.hasOwn(LIST_TYPES, type) ? LIST_TYPES[type] : type;
}

export function itemTypeOf(raw) {
  const type = cleanType(raw);
  if (Object.hasOwn(ITEM_TYPES, type)) return ITEM_TYPES[type];
  if (Object.hasOwn(INSPECT_ONLY_ITEM_ALIASES, type)) return INSPECT_ONLY_ITEM_ALIASES[type];
  return type;
}

export function quotedList(words) {
  return words.map((w, i) => `${i === 0 ? '' : i === words.length - 1 ? ', or ' : ', '}"${w}"`).join('');
}

export function isToolPinned(conn, toolName) {
  return effectivePinnedTools(conn).includes(toolName);
}

// Rank favorites first on browse; for a query this is input order only, so the
// search index still ranks by relevance and uses this order to resolve ties.
export function favoritesFirst(items, project, isFavorite) {
  if (!project) return items;
  const favorites = [], others = [];
  for (const item of items) (isFavorite(item, project) ? favorites : others).push(item);
  return favorites.concat(others);
}

// An agent that may manage Connections can turn one on again, so it is told which one is off.
// A connection that this agent would see, but its account choice keeps it on another account of the same
// service: say so, and name that account, instead of "not found".
// Only for web APIs: an MCP address can be somebody's lent share, whose other records stay unknown.
export async function otherAccountMessage(store, conn, access) {
  if (!conn || conn.enabled === false || !access?.accountChoice || !isApiTransport(conn.transport)) return '';
  if (connectionAllowedByAccountChoice(access.accountChoice, conn)) return '';
  if (!connectionAllowedForAccess(conn, { ...access, accountChoice: null })) return '';
  const key = serviceKeyOf(conn);
  const legacy = legacyServiceKeyOf(conn);
  const chosenId = Object.hasOwn(access.accountChoice, key) ? access.accountChoice[key] : legacy ? access.accountChoice[legacy] : null;
  const label = (c) => `"${safeLabel(c.name || c.id, 60)}"${c.accountLabel ? ` (${safeLabel(c.accountLabel, 40)})` : ''}`;
  if (chosenId === ACCOUNT_NONE) {
    return `Connection ${label(conn)} (${conn.id}): this agent may not use any account of this service. The owner can let this agent use ${conn.id} in the agent's settings in Loop.`;
  }
  const chosen = chosenId ? await store.get(chosenId).catch(() => null) : null;
  const usedText = chosen && connectionAllowedForAccess(chosen, access)
    ? `This agent uses the account ${label(chosen)} (${chosen.id}) of this service; call its tools instead.`
    : 'This agent is set to another account of this service.';
  return `Connection ${label(conn)} (${conn.id}) is another account of the same service. ${usedText} The owner can let this agent use ${conn.id} in the agent's settings in Loop.`;
}

export function offMessage(conn, access) {
  if (!conn || conn.enabled || !access.canManage || !connectionAllowedForAccess(conn, access, { requireEnabled: false })) return '';
  const base = `Connection "${safeLabel(conn.name || conn.id, 60)}" is off. If the user wants it, turn it on: loop__write({ type: "connection", id: "${conn.id}", data: { enabled: true } }).`;
  // The owner can also turn it on and allow this agent in one click. No link for a guest's agent.
  if (access.memberAgent || access.ownerSession || !access.agent?.id) return base;
  return `${base} Or give the user this link to turn it on for this agent: ${buildConnectionForAgentUrl(access, conn.id)}`;
}

export function onlyInProfile(item, profile) {
  return item.profiles?.length === 1 && item.profiles[0] === profile;
}

// A memory by id or key. Keys are unique in a workspace: one that another scope already had gets a
// number, and its memory still answers to the key it was saved with inside its own scope.
// A Memory note by id or key that this caller may see (lib/memory.mjs).
export async function findMemory(memoryStore, access, ref) {
  const view = memoryView(access);
  const item = await memoryStore.get(ref, view);
  return { item: item || null, matches: item ? [item] : [] };
}

// A report leaves the workspace, so it never holds a value of the workspace's Vault. Short values that
// can be ordinary words stay.
export async function vaultCover(vault) {
  if (typeof vault?.list !== 'function') return undefined;
  const keys = (await vault.list({ includeInternal: true })).map((item) => item.key);
  const values = [...(await readSecrets(vault, keys, { allowInternal: true, known: true })).values()]
    .filter((v) => typeof v === 'string' && v.length > 0);
  const redactor = createRedactor(values);
  return (text) => redactor.redact(text).replaceAll(MASK, '[secret]');
}

export async function enforceUpstreamProtocolReadPolicy({
  conn,
  opName,
  callArgs = null,
  access = null,
  vault = null,
  policyStore = null,
}) {
  if (isRelayConnection(conn) && !isAgentsComputer(conn)) {
    if (conn.remoteAccess === 'local_only') {
      return relayOffTextOf(conn);
    }
    if (conn.remoteAccess === 'ask_approval') {
      return `${relayAccountName(conn)} is on ${relayComputerName(conn)}, and Other computers is Ask. ${opName} cannot wait for the owner, so it is blocked from a different computer.`;
    }
  }
  // An app that another agent added and the owner has not approved: a read cannot wait for the owner's approval.
  const pendingRefusal = access ? namePendingRefusal(conn, access, opName) : null;
  if (pendingRefusal) return pendingRefusal;
  const referencedSecrets = await readSecretMetas(vault, connectionSecretKeys(conn));
  if (access) {
    const credUse = checkCredentialUse(credentialCallerOf(access), credentialsOfCall(conn, referencedSecrets));
    if (!credUse.ok) {
      return credUse.message || `Credential on "${conn.name || conn.id}" cannot be used by this caller.`;
    }
    if (credUse.stepUp) {
      return `${credUse.stepUp} needs the yes of the owner on the Loop web page for each use, and is blocked on ${opName}.`;
    }
  }
  if (policyStore && typeof policyStore.evaluateRun === 'function') {
    const evalRes = await policyStore.evaluateRun({
      conn,
      toolName: opName,
      toolAnnotations: { readOnlyHint: true },
      referencedSecrets,
      ...(callArgs && typeof callArgs === 'object' ? { args: callArgs } : {}),
    });
    if (evalRes.decision !== 'auto') {
      return `Blocked by policy on "${conn.name || conn.id}": ${evalRes.reason || evalRes.decision}.`;
    }
  }
  return null;
}

export async function readPartnerSkillFile({
  conn,
  skill,
  relPath,
  uri,
  pool,
  vault,
  signal = null,
  access = null,
  policyStore = null,
}) {
  if (access && legacyRowRulesClose(conn, access)) {
    return { ok: false, code: -32602, error: `The resources of "${conn?.name || conn?.id}" are closed to this agent.`, policyBlocked: true };
  }
  if (access || policyStore || isRelayConnection(conn)) {
    const policyBlocked = await enforceUpstreamProtocolReadPolicy({
      conn,
      opName: 'resources/read',
      access,
      vault,
      policyStore,
    });
    if (policyBlocked) {
      return { ok: false, code: -32602, error: policyBlocked, policyBlocked: true };
    }
  }
  if (!pool || typeof pool.readResource !== 'function') {
    return { ok: false, code: -32603, error: 'Upstream connection pool is unavailable.' };
  }
  let targetUpstreamUri = null;
  let manifestEntry = null;
  if (Array.isArray(skill.resources)) {
    manifestEntry = skill.resources.find((r) => r && r.relPath === relPath) || null;
    if (!manifestEntry) {
      return { ok: false, code: -32602, error: 'Skill resource not found or unavailable.' };
    }
    targetUpstreamUri = manifestEntry.upstreamUri;
  } else if (skill.resources === 'dynamic') {
    if (relPath === 'SKILL.md') {
      targetUpstreamUri = skill.upstreamUri;
    } else {
      const lastSlash = String(skill.upstreamUri || '').lastIndexOf('/');
      if (lastSlash <= 0) {
        return { ok: false, code: -32602, error: 'Skill resource not found or unavailable.' };
      }
      targetUpstreamUri = `${skill.upstreamUri.slice(0, lastSlash + 1)}${relPath}`;
    }
  } else {
    return { ok: false, code: -32602, error: 'Skill resource not found or unavailable.' };
  }

  let upstreamRes;
  try {
    upstreamRes = signal
      ? await pool.readResource(conn.id, targetUpstreamUri, { signal })
      : await pool.readResource(conn.id, targetUpstreamUri);
  } catch (err) {
    const mask = await secretsToMask(vault, conn);
    const safeErr = maskSecrets(String(err?.message || 'Failed to read upstream skill resource.'), mask);
    return { ok: false, code: -32603, error: safeErr };
  }

  const contents = Array.isArray(upstreamRes?.contents) ? upstreamRes.contents : [];
  if (contents.length === 0) {
    return { ok: false, code: -32603, error: 'Upstream skill resource returned empty contents.' };
  }
  const verified = [];
  for (const item of contents) {
    const check = verifySkillFileContent(item, manifestEntry);
    if (!check.ok) {
      return { ok: false, code: -32603, error: `Upstream skill file failed integrity verification (${check.reason}).` };
    }
    verified.push({ ...item, uri });
  }
  const mask = await secretsToMask(vault, conn);
  const cover = await vaultCover(vault);
  const maskedPayload = maskSecrets({ contents: verified }, mask);
  if (cover && Array.isArray(maskedPayload?.contents)) {
    for (const item of maskedPayload.contents) {
      if (typeof item?.text === 'string') item.text = cover(item.text);
    }
  }
  return { ok: true, payload: maskedPayload };
}

export async function projectRecords(store) {
  const records = typeof store?.listProfileRecords === 'function' ? await store.listProfileRecords() : [];
  return Array.isArray(records) ? records : [];
}

// Named projects across the workspace, as far as this caller may see items (a paired computer's
// included, as in search). The caller still has to be allowed to use the one it picks.
export async function findWorkspaceProjects({ store, pool, skillStore, access }) {
  const everywhere = { ...access, profile: 'all', ownerProjectFocus: false };
  const [records, conns, skills] = await Promise.all([
    projectRecords(store),
    relayCatalogView(store, pool?.relayDispatcher).list({ clone: false }),
    typeof skillStore?.list === 'function' ? skillStore.list({ profile: 'all' }).catch(() => []) : [],
  ]);
  return listNamedProjects(records, [
    ...conns.filter((c) => connectionAllowedForAccess(c, everywhere)),
    ...skills.filter((s) => skillAllowedForAccess(s, everywhere)),
  ]);
}

// An exact id wins; a display name is accepted when only one project has it.
export function matchProject(projects, wanted) {
  const id = normalizeProfileTag(wanted);
  if (!id || id === 'all') return null;
  const byId = projects.find((p) => p.id === id);
  if (byId) return byId;
  const byName = projects.filter((p) => normalizeProfileTag(p.name) === id);
  return byName.length === 1 ? byName[0] : null;
}

// The id may arrive as "id" or inside "data", like for every other saved type.
export function projectArg(args) {
  for (const value of [args?.id, args?.data?.id, args?.data?.profile, args?.data?.project, args?.data?.name]) {
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
}

// Git repo URL(s) passed to `loop__write` / `loop__save` action "enter".
export function repoArgs(args) {
  const out = [];
  const data = args?.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) return out;
  if (typeof data.repositoryUrl === 'string' && data.repositoryUrl.trim()) out.push(data.repositoryUrl.trim());
  if (Array.isArray(data.repositoryUrls)) {
    for (const item of data.repositoryUrls) {
      if (typeof item === 'string' && item.trim()) out.push(item.trim());
    }
  }
  return out;
}

// Whole Connections and exact tools an agent wants in a project, in the one form the store takes.
export function projectToolSelection(data) {
  const exact = data?.tools ?? [], whole = data?.connections ?? [];
  if (!Array.isArray(exact) || !Array.isArray(whole) || exact.length + whole.length === 0) return null;
  return [
    ...exact.map((t) => (isPlainObject(t) ? { ...t, ...(t.toolName === undefined ? { toolName: '*' } : {}) } : null)),
    ...whole.map((connectionId) => ({ connectionId, toolName: '*' })),
  ];
}

// "design", or "design-2", "design-3", … when projects already have the id.
export function freeProjectId(base, projects) {
  const taken = new Set(projects.map((p) => p.id));
  let candidate = base;
  for (let n = 2; taken.has(candidate); n += 1) candidate = `${base.slice(0, PROFILE_ID_MAX - 4)}-${n}`;
  return candidate;
}

export function resolveOriginFromAccess(access) {
  if (typeof access?.dashboardUrl === 'string' && access.dashboardUrl) {
    try {
      return new URL(access.dashboardUrl).origin;
    } catch {
      // fall through
    }
  }
  return 'http://127.0.0.1:8799';
}

export function buildProfileConnectUrls(access, profileId) {
  const origin = resolveOriginFromAccess(access);
  const encoded = encodeURIComponent(profileId);
  const mcpUrl = `${origin}/mcp?project=${encoded}`;
  const dashboardUrl = `${origin}/?project=${encoded}`;
  return {
    origin,
    mcpUrl,
    dashboardUrl,
    connectSnippets: {
      claudeCode: `claude mcp add --transport http --scope user loop-${profileId} ${mcpUrl}`,
      primeAgent: `prime-agent mcp add loop-${profileId} --url ${mcpUrl} --oauth`,
      mcpJson: JSON.stringify({ mcpServers: { [`loop-${profileId}`]: { url: mcpUrl } } }, null, 2),
    },
  };
}

// What a profile holds, for the agent that enters or looks at it. `workspace` is for a caller that
// may use the whole workspace; others see what they may use.
export async function describeProject({
  id, store, pool, skillStore, memoryStore = null, access, workspace,
  // loop__inspect of one Profile asks for its portable bundle (lib/profile-export.mjs). Only a caller that
  // can manage the workspace gets a bundle, and every item inside it is filtered through the caller's grants.
  withBundle = false, withVersions = false, vault = null, policyStore = null, outboundPolicy = null, listPlaces = null,
}) {
  const viewer = workspace ? { ...access, profile: 'all', ownerProjectFocus: false } : access;
  const allowMemory = access.memoryAccess !== 'none' && access.memoryEnabled !== false && access.modules?.memory !== false;
  const [projects, conns, skills, notes, storedProfile, jobDefaults] = await Promise.all([
    findWorkspaceProjects({ store, pool, skillStore, access }),
    callerConnections(store, viewer),
    typeof skillStore?.list === 'function' ? skillStore.list({ profile: 'all' }).catch(() => []) : [],
    allowMemory && typeof memoryStore?.list === 'function' ? memoryStore.list({ profile: id, includeGlobal: false }).catch(() => []) : [],
    typeof store.getProfile === 'function' && id && id !== 'all' ? store.getProfile(id).catch(() => null) : null,
    typeof store.listJobDefaults === 'function' ? store.listJobDefaults({ profile: id || 'all' }).catch(() => []) : [],
  ]);
  const record = projects.find((p) => p.id === id) || { id, name: id, description: '' };
  const members = conns.flatMap((c) => {
    if (connectionMatchesProfile(c, id)) return [{ id: c.id, name: c.name || c.id }];
    const chosen = c.projectToolGrants?.[id]?.length || 0;
    return chosen > 0 ? [{ id: c.id, name: c.name || c.id, chosenTools: chosen }] : [];
  });
  const projectSkills = skills.filter((s) => itemMatchesProfile(s, id) && skillAllowedForAccess(s, viewer));
  const urls = id && id !== 'all' ? buildProfileConnectUrls(access, id) : null;
  let exported = null;
  const canExportBundle = Boolean(
    withBundle
    && workspace
    && (access.ownerSession || access.canManage === true)
    && id
    && id !== 'all'
    && vault
    && typeof skillStore?.list === 'function',
  );
  if (canExportBundle) {
    const { buildProfileBundle, localNames } = await import('../../profile-export.mjs');
    const [rawConns, rawSkills, rawSecrets, allDefaults, policies, redact, places] = await Promise.all([
      access.modules?.connections === false ? [] : store.list(),
      access.modules?.skills === false ? [] : skillStore.list({ includeContent: true }).catch(() => []),
      access.modules?.vault === false ? [] : vault.list().catch(() => []),
      typeof store.listJobDefaults === 'function' ? store.listJobDefaults().catch(() => []) : [],
      policyStore ? policyStore.get().catch(() => null) : null,
      vaultCover(vault).catch(() => undefined),
      typeof listPlaces === 'function' ? Promise.resolve().then(() => listPlaces()).catch(() => null) : null,
    ]);
    const allowedConns = rawConns.filter((c) => connectionAllowedForAccess(c, viewer));
    const allowedSkills = rawSkills.filter((s) => skillAllowedForAccess(s, viewer));
    const secretGrant = access.agent && !access.ownerSession && Array.isArray(access.secrets) ? new Set(access.secrets) : null;
    const allowedSecrets = secretGrant ? rawSecrets.filter((s) => secretGrant.has(s.key)) : rawSecrets;
    exported = await buildProfileBundle({
      profile: { ...record, ...(storedProfile || {}) },
      connections: allowedConns,
      skills: allowedSkills,
      secrets: allowedSecrets,
      jobDefaults: allDefaults,
      policies,
      redact,
      names: localNames(places),
      policy: outboundPolicy,
    }).catch((err) => ({ error: err?.message || 'Export stopped.' }));
  }
  const mounts = access.agent?.mounts && typeof access.agent.mounts === 'object' && Object.keys(access.agent.mounts).length > 0
    ? { ...access.agent.mounts }
    : null;
  let childAgents = null;
  if ((access.ownerSession || access.canManage) && access.agent?.id && typeof store.listAgents === 'function') {
    const allAgents = await store.listAgents().catch(() => []);
    const mine = allAgents
      .filter((a) => a && a.parentAgentId === access.agent.id)
      .map((a) => ({ id: a.id, name: a.name || a.id, profile: a.profile || 'all', enabled: a.enabled !== false }));
    if (mine.length > 0) childAgents = mine;
  }
  let versions = null;
  if (withVersions && id && id !== 'all' && typeof store?.history?.list === 'function') {
    const rawHistory = await Promise.resolve().then(() => store.history.list(id)).catch(() => []);
    versions = (Array.isArray(rawHistory) ? rawHistory : []).slice(0, 25).map((entry) => ({
      id: entry.id,
      at: entry.at,
      ...(entry.by ? { by: entry.by } : {}),
      ...(entry.say ? { say: entry.say } : {}),
      ...(entry.change ? { change: entry.change } : {}),
    }));
  }
  const repos = profileRepositoryUrls(storedProfile || record);
  return {
    id: record.id,
    name: record.name || record.id,
    ...(record.description ? { description: record.description } : {}),
    ...(storedProfile?.instructions ? { instructions: storedProfile.instructions } : {}),
    ...(repos.length ? { repositoryUrl: repos[0], repositoryUrls: repos } : {}),
    ...(urls ? { mcpUrl: urls.mcpUrl, dashboardUrl: urls.dashboardUrl } : {}),
    counts: {
      connections: members.length,
      skills: projectSkills.length,
      ...(allowMemory ? { memories: notes.length } : {}),
    },
    connections: members.slice(0, PROJECT_ROWS),
    skills: projectSkills.slice(0, PROJECT_ROWS).map((s) => ({ id: s.id, name: s.name || s.id })),
    ...(Array.isArray(jobDefaults) && jobDefaults.length > 0 ? { jobDefaults } : {}),
    ...(mounts ? { mounts } : {}),
    ...(childAgents ? { childAgents } : {}),
    ...(versions
      ? {
          versions,
          versionsNote: 'Read-only version history. Only the owner can restore a prior version on the Loop dashboard.',
        }
      : {}),
    ...(exported?.bundle ? { bundle: exported.bundle, receipt: exported.receipt } : {}),
    ...(exported?.error ? { bundleError: exported.error } : {}),
  };
}

export function projectNotFoundMessage(projects, wanted) {
  const label = safeLabel(wanted, 60);
  const start = label ? `No project matches ${JSON.stringify(label)}.` : 'Pass the project id in "id".';
  if (projects.length === 0) {
    return `${start} This workspace has no named projects. Create one with loop__write({ type: "profile", id, data: { name } }) when the user asks for it.`;
  }
  const names = projects.slice(0, MAX_PROJECTS_IN_ERROR).map((p) => (p.name === p.id ? p.id : `${p.id} (${safeLabel(p.name, 60)})`));
  const more = projects.length > names.length ? `, and ${projects.length - names.length} more (loop__search({ type: "projects" }))` : '';
  return `${start} Available projects: ${names.join(', ')}${more}. Retry with one of these ids.`;
}

export function normalizeSkillKey(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

export function buildSkillLookup(skills = [], profile = 'all') {
  const map = new Map();
  for (const s of skills) {
    if (!s || typeof s !== 'object') continue;
    if (!itemMatchesProfile(s, profile)) continue;
    for (const candidate of [s.id, s.name]) {
      const key = normalizeSkillKey(candidate);
      if (key && !map.has(key)) map.set(key, s);
    }
  }
  return map;
}

export function findMatchingSkill(conn, skillsByKey, profile = 'all') {
  if (!conn || !skillsByKey || skillsByKey.size === 0) return null;
  for (const candidate of [conn.name, conn.id]) {
    const key = normalizeSkillKey(candidate);
    if (key && skillsByKey.has(key)) {
      const hit = skillsByKey.get(key);
      if (itemMatchesProfile(hit, profile)) return hit;
    }
  }
  return null;
}

export function resolveConnectionBrief(conn, enabledTools, skillsByKey = null, maxLen = 150, { toolNames = true } = {}) {
  const explicit = summarizeInstructions(conn?.description || '', maxLen);
  if (explicit) return explicit;
  const fromServer = summarizeInstructions(conn?.serverInstructions || '', maxLen);
  if (fromServer) return fromServer;
  const matchedSkill = findMatchingSkill(conn, skillsByKey);
  if (matchedSkill?.description) {
    const fromSkill = summarizeInstructions(matchedSkill.description, maxLen);
    if (fromSkill) return fromSkill;
  }
  return connectionPurpose(conn, enabledTools, { toolNames });
}

// A hub search tool (GLOSSARY.md; `catalogTools` in an answer) finds operations that an agent can then run, as an API
// directory does. Searching a catalog of products, media or files is an ordinary job, so "catalog" alone says nothing.
const OPERATIONS = '(?:apis|endpoints|tools|integrations|connectors|mcp servers)';
const NAMES_OPERATIONS_RE = new RegExp(`\\b${OPERATIONS}\\b`, 'i');
const FINDS_OPERATIONS_RE = new RegExp(`^(?:search|find|discover|browse|explore)\\b[^.\\n]{0,60}\\b${OPERATIONS}\\b`, 'i');
const FINDER_NAME_RE = /\b(?:search|find|discover) (?:apis|endpoints|tools)$/i;
const CATALOG_NAME_RE = /\b(?:catalog search|search catalog)$/i;

export function isCatalogDiscoveryTool(tool) {
  if (!tool || typeof tool.name !== 'string') return false;
  const name = tool.name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[^a-z0-9]+/gi, ' ').trim();
  const description = typeof tool.description === 'string' ? tool.description.trim() : '';
  return (
    FINDS_OPERATIONS_RE.test(description) ||
    FINDER_NAME_RE.test(name) ||
    (CATALOG_NAME_RE.test(name) && NAMES_OPERATIONS_RE.test(description))
  );
}

export function findCatalogTools(conns, skillsByKey = null, access = null) {
  const catalogTools = [];
  for (const conn of conns) {
    if (!conn || !conn.enabled || !connectionReadiness(conn).ready) continue;
    const tools = (Array.isArray(conn.tools) ? conn.tools : []).filter((t) =>
      access ? toolVisibleForAccess(conn, t, access) : isToolEnabled(conn, t.name),
    );
    const brief = resolveConnectionBrief(conn, tools, skillsByKey, 160);
    for (const tool of tools) {
      if (!isCatalogDiscoveryTool(tool)) continue;
      catalogTools.push({
        tool: `${conn.id}__${tool.name}`,
        connection: conn.name,
        connectionId: conn.id,
        purpose: 'discover_options', route: discoveryRoute(conn),
        connectionDescription: brief,
        description: summarizeInstructions(tool.description || '', 240) || brief,
      });
    }
  }
  return catalogTools;
}

// A connected catalog reaches many apps through one sign-in, so an agent looks there before it adds
// a server for one app. `catalogTools` comes from findCatalogTools. Loop cannot know which catalog
// has the app, so it names each one (one tool for each Connection).
const CATALOGS_NAMED = 3;
export function catalogStep(catalogTools) {
  const catalogs = [];
  for (const tool of Array.isArray(catalogTools) ? catalogTools : []) {
    if (catalogs.length < CATALOGS_NAMED && !catalogs.some((c) => c.connectionId === tool.connectionId)) catalogs.push(tool);
  }
  if (catalogs.length === 0) return '';
  const [first] = catalogs;
  if (catalogs.length === 1) {
    return `${safeLabel(first.connection, 40)} is connected and reaches many apps: look for the app there first with loop__run({ tool: "${safeLabel(first.tool, 96)}" }).`;
  }
  const names = catalogs.map((c) => safeLabel(c.connection, 40));
  const tools = catalogs.map((c) => `"${safeLabel(c.tool, 96)}"`).join(', ');
  return `${names.slice(0, -1).join(', ')} and ${names.at(-1)} are connected and reach many apps: look for the app in each of them first with loop__run (tools ${tools}).`;
}

export async function ensureSyncedIfFresh(pool, conn, store) {
  if (!conn) return conn;
  if (typeof pool?.shouldSkipAutoSync === 'function' && pool.shouldSkipAutoSync(conn.id)) {
    return conn;
  }
  if (
    pool &&
    typeof pool.sync === 'function' &&
    (!Array.isArray(conn.tools) || conn.tools.length === 0) &&
    !conn.lastSyncAt &&
    !conn.lastError
  ) {
    try {
      const synced = await pool.sync(conn.id);
      if (synced) return store ? await store.get(conn.id) : synced;
    } catch {
      // Leave connection as-is; errors are persisted by pool.sync.
    }
  }
  return conn;
}

export function createMemoryPolicyFallback() {
  return {
    async get() {
      return {
        default: DEFAULT_POLICIES.default,
        vaultTypes: { ...DEFAULT_POLICIES.vaultTypes },
        connections: {},
        tools: {},
        toolKinds: { ...DEFAULT_POLICIES.toolKinds },
        actions: { ...DEFAULT_POLICIES.actions },
      };
    },
    async update() {
      return this.get();
    },
    async evaluateRun(opts) {
      return PolicyStore.prototype.evaluateRun.call(this, opts);
    },
    async evaluateAction(opts) {
      return PolicyStore.prototype.evaluateAction.call(this, opts);
    },
  };
}

export function isCompletedToolSuccess(res) {
  if (!res || res.isError) return false;
  if (res[APPROVAL_STATE] || res[LOOP_PAUSE_STATE]) return false;
  return true;
}

// The Connections that a Skill needs (lib/skill-needs.mjs), as this caller sees them: only the
// Connections that it may use count. null when the Skill names none.
export function skillNeedsFor(skill, conns, access) {
  if (!Array.isArray(skill?.needs) || skill.needs.length === 0) return null;
  // The same Connections that search and inspect show this caller: an agent that cannot manage Loop does not
  // see one that is off.
  const usable = (Array.isArray(conns) ? conns : []).filter((c) => connectionAllowedForAccess(c, access, { requireEnabled: !access?.canManage }));
  return skillNeedsStatus(skill.needs, usable, (c) => connectionReadiness(c, {
    tokenRejected: isTokenRejected(c),
    personal: Boolean(access?.personal),
    localPrograms: access?.localPrograms === true,
  }));
}

// A Skill with what it needs: `notReady` tells the agent what stops it. Rows of other Skills stay as they are.
export function withSkillNeeds(skill, conns, access) {
  const status = skillNeedsFor(skill, conns, access);
  if (!status || status.ready) return skill;
  return { ...skill, notReady: skillNotReadyText(status) };
}

export async function resolveToolTarget(store, accessOrProfile, fullName) {
  // `loop__...` names a builtin of Loop, never a tool of a Connection (lib/reserved-names.mjs).
  if (typeof fullName !== 'string' || !fullName || isBuiltinToolRef(fullName)) return null;
  const accessObj =
    typeof accessOrProfile === 'string' ? { profile: accessOrProfile, allowedConnections: null } : accessOrProfile;
  const allConns =
    typeof store?.list === 'function'
      ? (await store.list().catch(() => [])).filter((c) => connectionAllowedForAccess(c, accessObj))
      : [];
  if (allConns.length > 0) {
    const safeMap = buildSafeToolMap(allConns, { coexist: coexistIds(accessObj) });
    const hit = safeMap.resolve(fullName);
    if (hit) {
      return { conn: hit.conn, toolName: hit.tool.name, rawFull: hit.rawName, exposedName: hit.exposedName };
    }
  }
  return null;
}

// The full callable names (`<connection>__<tool>`) that a malformed tool id most likely meant: the tool
// without its Connection (`read_wiki_structure`), or with one `_` (or `-`, `.`) instead of `__`
// (`deepwiki_read_wiki_structure`). Capitals and separators do not count. Else the names that share words.
export function toolIdSuggestions(conns, name, max = 5) {
  const wanted = refKey(name);
  if (!wanted) return [];
  const callable = [];
  for (const c of Array.isArray(conns) ? conns : []) {
    for (const t of c?.tools || []) {
      if (!t?.name || !isToolEnabled(c, t.name)) continue;
      callable.push({ full: `${c.id}__${t.name}`, prefixes: [c.id, c.name].map(refKey).filter(Boolean), tool: refKey(t.name), name: t.name });
    }
  }
  const exact = callable
    .filter((row) => row.tool === wanted || row.prefixes.some((prefix) => `${prefix}_${row.tool}` === wanted))
    .map((row) => row.full);
  if (exact.length > 0) return [...new Set(exact)].slice(0, max);
  // Near names share words of the tool name (the Connection's words would match all its tools); a Connection
  // named at the start of the id keeps only its own tools.
  const named = callable.filter((row) => row.prefixes.some((prefix) => wanted.startsWith(`${prefix}_`)));
  const pool = named.length > 0 ? named : callable;
  const prefix = named.length > 0 ? named[0].prefixes.find((p) => wanted.startsWith(`${p}_`)) : '';
  const close = closestNames(pool.map((row) => row.name), prefix ? wanted.slice(prefix.length + 1) : String(name), Math.min(max, 3));
  return [...new Set(close.flatMap((toolName) => pool.filter((row) => row.name === toolName).map((row) => row.full)))].slice(0, max);
}

// A tool id that is not `<connection>__<tool>` is not run on a guess, but the answer names the callable id.
export async function unnamespacedToolMessage(what, store, access, name) {
  const conns = await callerConnections(store, access);
  const suggestions = toolIdSuggestions(conns, name);
  const start = `${what} must be formatted as <connection_id>__<tool_name>.`;
  return suggestions.length > 0 ? `${start} Did you mean ${suggestions.join(' or ')}?` : start;
}
