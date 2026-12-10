// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { findByRef } from '../item-refs.mjs';
import { isReservedNamespace } from '../reserved-names.mjs';
export { isModelActor } from '../context-names.mjs';
import { contextLabel, isAddedByAgent, isNamePending, normalizeAddedBy } from '../context-names.mjs';
import { isAgentsComputer, isRelayConnection, relayAccountName, relayComputerName } from '../loop-connect.mjs';
import { buildPartnerSkillRecord, splitPartnerSkillId } from '../mcp-skills.mjs';
import { isMemoryAccess, memoryIsOff, normalizeMemoryAccess, noteInProfile } from '../memory.mjs';
import { connectionMatchesProfile, itemMatchesProfile } from '../profiles.mjs';
import {
  connectionAllowedByAccessSet,
  connectionAllowedByAccountChoice,
  friendAccountNeedsChoice,
  resolveAccessSetRecord,
  skillAllowedByAccessSet,
  toolAllowedByAccessSet,
} from '../services.mjs';
import { isSharedConnection } from '../shared-connection.mjs';
import { isToolEnabled } from '../store.mjs';
import { normalizeProfile } from './tool-naming.mjs';

// Unified access control & policy overlay layer.
// Legacy `profile` scoping and modern `accessSet`, `accountChoice`, `toolGrants`, and `modules`
// permissions are resolved and evaluated in this single module.

export function resolveAgentModules(agent) {
  const raw = agent?.modules && typeof agent.modules === 'object' ? agent.modules : null;
  return {
    connections: raw?.connections !== false,
    vault: raw?.vault !== false,
    memory: raw?.memory !== false,
    skills: raw?.skills !== false,
  };
}

export function hasExplicitDisabledModule(access) {
  const m = access?.modules;
  if (!m) return false;
  return Object.values(m).some((v) => v === false);
}

export function disabledModuleForType(access, type, table) {
  if (!type || !access?.modules) return null;
  const mod = table[type];
  if (mod && access.modules[mod] === false) return mod;
  return null;
}

export function sanitizeActorLabel(raw) {
  if (typeof raw !== 'string') return null;
  const clean = raw
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/[^A-Za-z0-9 ._:/-]+/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64);
  return clean || null;
}

/** Provenance label for writes: includes optional subagent role label without affecting access or trust. */
export function writerLabel(access) {
  const base = access?.agent?.name || 'Agent';
  const sub = sanitizeActorLabel(access?.roleLabel) || access?.actor || null;
  if (!sub || sub.toLowerCase() === base.toLowerCase()) return base;
  return `${base} (${sub})`.slice(0, 80);
}

// One caller of one workspace: an agent by its id, or a keyless app by its session. Null when a
// request carries neither.
export function callerKey(store, options) {
  const who = options.agent?.id ? `agent:${options.agent.id}` : options.sessionId ? `session:${options.sessionId}` : '';
  const actor = sanitizeActorLabel(options.actor) || '';
  return who ? JSON.stringify([options.workspaceId || '', store?.dir || '', who, actor]) : null;
}

// Project focus orders the owner's already-authorized catalog; it is not a grant.
export function catalogProfile(access) {
  return access?.ownerProjectFocus ? 'all' : access?.profile || 'all';
}

// Works out what the calling agent may see and do. `memberAgent` and `shareProject` come from the Access view
// (lib/access-view.mjs): the Share of a Guest's Agent limits it to the Project of the Share, without manage rights,
// whatever its record says.
export function resolveAccess(settings, options = {}) {
  const agent = options.agent || null;
  const memberAgent = options.memberAgent === true;
  const shareProjectRaw = memberAgent ? normalizeProfile(options.shareProject) : null;
  const shareProject = shareProjectRaw && shareProjectRaw !== 'all' ? shareProjectRaw : null;
  // The member of the Share (lib/shares.mjs): only its Agents may use the credentials that this Guest holds.
  const shareMemberId = memberAgent && typeof options.shareMemberId === 'string' && /^[0-9a-f]{16}$/.test(options.shareMemberId)
    ? options.shareMemberId
    : null;
  const ownerSession = Boolean(
    !memberAgent &&
    options.ownerSession === true,
  );
  const queryProfile = normalizeProfile(options.profile);
  // "all" (General) is never shared. A guest agent without a named profile gets no Memory access,
  // also when it asks for one profile. Its Connections, Skills, and Vault keys stay as granted.
  const guestWithoutProject = memberAgent && (shareProject || normalizeProfile(agent?.profile) || 'all') === 'all';
  let profile;
  if (agent) {
    const own = ownerSession ? 'all' : (shareProject || normalizeProfile(agent.profile) || 'all');
    // An agent limited to one profile cannot widen it; a full-access agent may narrow it.
    profile = own === 'all' ? queryProfile || 'all' : own;
  } else {
    profile = queryProfile || normalizeProfile(settings?.defaultProfile) || 'all';
  }
  const clientInfo = options.clientInfo || null;
  const requestedRole = ownerSession ? '' : (typeof options.role === 'string' ? options.role.trim().toLowerCase().slice(0, 64) : '');
  const ownAccessSet = ownerSession ? null : (agent?.accessSet ? String(agent.accessSet).trim().toLowerCase() : null);
  const effectiveAccessSet =
    ownAccessSet && ownAccessSet !== 'everything'
      ? ownAccessSet
      : (requestedRole || ownAccessSet || null);
  const accessSetRecord = effectiveAccessSet
    ? resolveAccessSetRecord(effectiveAccessSet, settings?.accessSets)
    : null;
  const isReadOnlySet = accessSetRecord?.kind === 'read_only';
  const modules = ownerSession ? resolveAgentModules(null) : resolveAgentModules(agent);
  const notesOnly = !modules.connections && !modules.skills && !modules.vault;
  // A Guest's Agent never manages the Workspace (its Share is a Limit), and nor does a read-only access set or an
  // Agent that gets only the notes.
  const canManage = ownerSession ? true : (memberAgent || isReadOnlySet || notesOnly ? false : (agent ? Boolean(agent.canManage) : true));
  const rawMemoryAccess = agent?.memoryAccess;
  const baseMemoryAccess = ownerSession
    ? 'read_write'
    : (isMemoryAccess(rawMemoryAccess)
      ? normalizeMemoryAccess(rawMemoryAccess)
      : canManage
        ? 'read_write'
        : 'read');
  // A read-only access set reads Memory and never writes it; a guest without a named profile gets none.
  const memoryAccess = guestWithoutProject
    ? 'none'
    : (isReadOnlySet && baseMemoryAccess === 'read_write' ? 'read' : baseMemoryAccess);
  const memoryEnabled = ownerSession ? true : (!memoryIsOff(agent) && modules.memory !== false && memoryAccess !== 'none');
  const allowedConnections =
    !ownerSession && agent && Array.isArray(agent.allowedConnections) ? new Set(agent.allowedConnections) : null;
  const allowedSkills =
    !ownerSession && agent && Array.isArray(agent.allowedSkills) ? new Set(agent.allowedSkills) : null;
  const approvalMode = ownerSession ? null : (agent?.approvalMode || null);
  const accountChoice = !ownerSession && agent?.accountChoice && typeof agent.accountChoice === 'object' && Object.keys(agent.accountChoice).length > 0
    ? agent.accountChoice
    : null;
  const toolMode =
    agent?.toolMode === 'direct' || agent?.toolMode === 'hybrid'
      ? agent.toolMode
      : 'gateway';
  // How Loop shows each Connection to this Agent (lib/mcp/surface-compiler.mjs: mountOf). It never changes Access.
  const mounts = agent?.mounts && typeof agent.mounts === 'object' && !Array.isArray(agent.mounts) ? agent.mounts : null;
  const actor = sanitizeActorLabel(options.actor);
  const profilesList = Array.isArray(options.profiles)
    ? options.profiles
    : Array.isArray(settings?.profiles)
      ? settings.profiles
      : null;
  const profileRecord =
    !memberAgent && profile !== 'all'
      ? (options.profileRecord && normalizeProfile(options.profileRecord.id) === profile
          ? options.profileRecord
          : profilesList?.find((p) => p && normalizeProfile(p.id) === profile) || null)
      : null;
  const sharePreferences = Boolean(!memberAgent && profile !== 'all' && profileRecord?.sharePreferences === true);
  return {
    agent,
    ownerSession,
    profile,
    workspaceId: options.workspaceId || null,
    sharePreferences,
    clientInfo,
    personal: options.personal === true,
    // The workspace of the owner of the computer that runs this hosted Loop (lib/owner-computer.mjs).
    localPrograms: options.personal === true && options.localPrograms === true,
    hostedExecutor: options.hostedExecutor === true,
    memberAgent,
    shareProject,
    shareMemberId,
    canManage,
    memoryAccess,
    memoryEnabled,
    secrets: modules.vault === false ? [] : (agent && Array.isArray(agent.secrets) ? agent.secrets : []),
    allowedConnections,
    allowedSkills,
    accessSetRecord,
    approvalMode,
    accountChoice,
    toolMode,
    modules,
    mounts,
    actor,
  };
}

// Every write over MCP is an agent's, even a keyless local caller that is authorized as the
// owner, so provenance (lib/context-names.mjs) is recorded separately from authorization.
// An agent and an owner session over MCP are models in the loop (`modelInLoop`). An owner session has the rights of
// the owner, but it is a model that reads untrusted text (mail, pages): the checks for a saved key at a new website, a
// private address, a new destination and a local program apply to it as to an agent (lib/connection-admission.mjs).
// A keyless local app keeps the rights of the owner.
export function mcpActor(access) {
  if (access.ownerSession) {
    return { kind: 'owner', viaMcp: true, modelInLoop: true, clientName: access.agent?.name || access.clientInfo?.name || 'Owner session' };
  }
  return access.agent
    ? { kind: 'agent', modelInLoop: true, agent: access.agent, profile: catalogProfile(access), secrets: access.secrets }
    : { kind: 'owner', viaMcp: true, clientName: access.clientInfo?.name || '' };
}


export function isSmsSurface(access) {
  if (!access) return false;
  const caps = access.capabilities;
  if (caps && typeof caps === 'object') {
    if (caps.delegatedApprovals === true || caps.compactInstructions === true) return true;
    if (caps.surface === 'sms' || caps.surface === 'imessage') return true;
  }
  if (access.agent?.kind === 'imessage' || access.agent?.kind === 'sms') return true;
  const name = String(access.clientInfo?.name || '').trim().toLowerCase();
  if (name === 'loop-text' || name === 'pi-loop-text') return true;
  const surface = String(access.clientInfo?.surface || '').trim().toLowerCase();
  return surface === 'sms' || surface === 'imessage';
}

export function connectionAllowedForAccess(conn, access, opts = {}) {
  if (!conn) return false;
  if (access?.modules?.connections === false) return false;
  if (access?.agent?.toolGrants != null && !Object.hasOwn(access.agent.toolGrants, conn.id)) return false;
  if (!connectionMatchesProfile(conn, catalogProfile(access), opts)) return false;
  if (access?.allowedConnections && !access.allowedConnections.has(conn.id)) return false;
  if (access?.accessSetRecord && !connectionAllowedByAccessSet(access.accessSetRecord, conn)) return false;
  if (access?.accountChoice && !connectionAllowedByAccountChoice(access.accountChoice, conn)) return false;
  // A friend's account (Connect Link) needs the owner's selection for this agent. An agent with no account choice
  // at all has none: without this line the check above is skipped for it, and it could use the account.
  if (access?.agent && !access.ownerSession && friendAccountNeedsChoice(conn, access.accountChoice)) return false;
  // What somebody lends to this user is not for the members of a project link: nothing is lent on.
  if (access?.memberAgent && isSharedConnection(conn)) return false;
  if (legacyRowRulesClose(conn, access)) return false;
  return true;
}

/**
 * Old row rules (removed in the revamp) kept a guest or a limited agent to its own rows of an account. Loop no longer
 * reads them, so a connection that still has them is closed (fail closed) to the callers that they could bind: a
 * Guest's agent, a borrower, an agent with a role (access set) and an agent named in the rules. The owner and the
 * owner's other agents keep it. The owner opens it again with `rowRules: null`.
 */
export function legacyRowRulesClose(conn, access) {
  if (conn?.rowRules === undefined || conn?.rowRules === null || access?.ownerSession) return false;
  if (access?.memberAgent || access?.lentTo) return true;
  if (access?.accessSetRecord && access.accessSetRecord.kind !== 'all') return true;
  const ids = conn.rowRules && typeof conn.rowRules === 'object' ? conn.rowRules.ids : null;
  return Boolean(access?.agent?.id && ids && typeof ids === 'object' && Object.hasOwn(ids, `agent:${access.agent.id}`));
}

export function toolVisibleForAccess(conn, tool, access) {
  if (!tool || !isToolEnabled(conn, tool.name)) return false;
  if (access?.agent?.toolGrants != null) {
    const granted = Object.hasOwn(access.agent.toolGrants, conn.id) ? access.agent.toolGrants[conn.id] : null;
    if (!Array.isArray(granted) || !granted.includes(tool.name)) return false;
  }
  if (access?.accessSetRecord) {
    return toolAllowedByAccessSet(access.accessSetRecord, conn.id, tool, conn).allowed;
  }
  return true;
}

export function connectionUnavailableMessage(_conn, _access, connId) {
  return `Connection "${connId}" not found.`;
}

export async function callerConnections(store, access, opts = {}) {
  const list = typeof store?.list === 'function' ? await store.list() : [];
  return (Array.isArray(list) ? list : []).filter((c) => connectionAllowedForAccess(c, access, opts));
}

// The Connection a caller means, by id or by the name its user says, among those this caller may use.
// A reference that reads as Loop's own namespace ("loop", "loop_host") never means a Connection
// (lib/reserved-names.mjs), whatever a Connection saved before that rule is named.
export async function findConnection(store, access, ref, opts = {}) {
  if (isReservedNamespace(ref)) return { item: null, matches: [] };
  return findByRef(await callerConnections(store, access, opts), ref);
}

// The Connections that a search filter means: a part of the id or the name, or the same name with other
// separators ("doop-design" is doop_design).
export function connectionFits(conn, filter) {
  const wanted = filter.toLowerCase();
  return !wanted || conn.id.toLowerCase().includes(wanted) || Boolean(conn.name?.toLowerCase().includes(wanted)) ||
    Boolean(findByRef([conn], filter).item);
}

export function skillAllowedForAccess(skill, access) {
  if (!skill || skill.enabled === false) return false;
  if (access?.modules?.skills === false) return false;
  // Action-only agents (toolGrants) never see or read any Skill (local or partner).
  if (access?.agent?.toolGrants != null) return false;
  if (!itemMatchesProfile(skill, catalogProfile(access))) return false;
  if (access?.allowedSkills && !access.allowedSkills.has(skill.id) &&
      !(skill.bundled && skill.systemId && access.allowedSkills.has(skill.systemId))) return false;
  if (access?.accessSetRecord && !skillAllowedByAccessSet(access.accessSetRecord, skill.id)) return false;
  return true;
}

export function partnerSkillAllowedForAccess(conn, partnerSkill, access) {
  if (!conn || !partnerSkill) return false;
  if (access?.agent?.toolGrants != null) return false;
  if (conn.enabled === false || conn.partnerSkillsEnabled !== true) return false;
  if (!connectionAllowedForAccess(conn, access)) return false;
  return skillAllowedForAccess(partnerSkill, access);
}

export function listAuthorizedPartnerSkills(conns, access) {
  if (access?.agent?.toolGrants != null || !Array.isArray(conns)) return [];
  const out = [];
  for (const conn of conns) {
    if (!conn || conn.enabled === false || conn.partnerSkillsEnabled !== true) continue;
    if (!connectionAllowedForAccess(conn, access)) continue;
    const rawList = Array.isArray(conn.skills) ? conn.skills : [];
    for (const raw of rawList) {
      const rec = buildPartnerSkillRecord(conn, raw);
      if (rec && partnerSkillAllowedForAccess(conn, rec, access)) out.push(rec);
    }
  }
  return out;
}

export function findAuthorizedPartnerSkill(conns, skillId, access) {
  if (access?.agent?.toolGrants != null || !Array.isArray(conns)) return null;
  const split = splitPartnerSkillId(skillId);
  if (!split) return null;
  const conn = conns.find((c) => c && c.id === split.connId);
  if (!conn || conn.enabled === false || conn.partnerSkillsEnabled !== true) return null;
  if (!connectionAllowedForAccess(conn, access)) return null;
  const rawList = Array.isArray(conn.skills) ? conn.skills : [];
  for (const raw of rawList) {
    const rec = buildPartnerSkillRecord(conn, raw);
    if (rec && rec.id === skillId && partnerSkillAllowedForAccess(conn, rec, access)) {
      return { conn, skill: rec };
    }
  }
  return null;
}

/** The agent that a rule for one agent can be about: one of the owner, never a guest or a person who borrows an app. */
export const ruledAgentId = (access) => (access?.agent?.id && !access.ownerSession && !access.memberAgent && !access.lentTo ? access.agent.id : '');

// Shared effective approval overlay applied in both loop__run / direct calls and loop__inspect.
export function applyEffectiveApprovalOverlays(evalRes, { conn, toolKind = 'unmarked', access = null } = {}) {
  if (!evalRes || evalRes.decision === 'deny') {
    return { evalRes, remoteApproval2fa: false };
  }
  let next = evalRes;
  if (access?.approvalMode === 'ask' || access?.approvalMode === 'guard') {
    if (toolKind !== 'read') {
      const wantsGuard = access.approvalMode === 'guard';
      if (wantsGuard && !next.guard) {
        next = {
          decision: 'always_ask',
          guard: true,
          reason: `Agent "${access.agent?.name || 'Agent'}" is on Guard for ${toolKind} tools`,
          source: `agent_approval:${access.approvalMode}`,
        };
      } else if (!wantsGuard && next.decision !== 'always_ask') {
        next = {
          decision: 'always_ask',
          agentAsk: true,
          reason: `Agent "${access.agent?.name || 'Agent'}" asks before ${toolKind} tools`,
          source: `agent_approval:${access.approvalMode}`,
        };
      } else if (!wantsGuard && next.decision === 'always_ask' && !next.guard) {
        next = { ...next, agentAsk: true };
      }
    }
  }
  let remoteApproval2fa = false;
  if (isRelayConnection(conn) && !isAgentsComputer(conn) && conn.remoteAccess === 'ask_approval') {
    remoteApproval2fa = true;
    if (!next.guard) {
      next = {
        decision: 'always_ask',
        reason: `${relayAccountName(conn)} is on ${relayComputerName(conn)}, and Other computers is Ask: the owner approves each call from a different computer.`,
        source: 'remote_access:ask_approval',
      };
    }
  }
  // A connection that an agent added, and that the owner has not approved yet, is not trusted for other agents:
  // each call of another agent asks the owner. The agent that added it keeps using it, and the owner is never asked.
  // A call that asks already (a rule, Guard, remote access) keeps its own reason: approving the app would not end it.
  const pendingGate = namePendingGate(conn, access);
  if (pendingGate && next.decision !== 'always_ask') next = pendingGate;
  return { evalRes: next, remoteApproval2fa };
}

/**
 * The ask for a call to a connection whose name waits for the owner (lib/context-names.mjs: isNamePending), or null.
 * Only an agent other than the one that added it is asked; the owner (an owner session, or the owner's own app
 * with no agent key) never is. Approving the name in Loop ends it for everyone.
 */
export function namePendingGate(conn, access) {
  if (!conn || !isNamePending(conn)) return null;
  if (!access?.agent || access.ownerSession === true) return null;
  if (!access.memberAgent && !access.lentTo && isAddedByAgent(conn.addedBy, access.agent)) return null;
  const adder = normalizeAddedBy(conn.addedBy)?.name || 'An agent';
  const app = contextLabel(conn.name || conn.id) || 'this app';
  return {
    decision: 'always_ask',
    namePending: true,
    reason: `${adder} added ${app} and you have not approved it yet. Approve it in Loop to let all agents use it.`,
    source: `name_pending:${conn.id}`,
  };
}

/**
 * The refusal of a read that cannot wait for the owner (resources/read, prompts/get) on a connection whose name waits
 * for the owner (namePendingGate decides who), or null. It names the app's page in Loop, where the owner approves it;
 * the agent of a Guest gets no link to a page of the owner.
 */
export function namePendingRefusal(conn, access, opName) {
  if (!namePendingGate(conn, access)) return null;
  const adder = normalizeAddedBy(conn.addedBy)?.name || 'An agent';
  const app = contextLabel(conn.name || conn.id) || 'this app';
  const base = `${adder} added ${app}, and the owner has not approved it yet. ${opName} cannot wait for the owner, so it is blocked.`;
  return access.memberAgent
    ? `${base} The owner approves the app in Loop; then try again.`
    : `${base} Give the owner this link to approve the app, then try again: ${buildConnectionUrl(access, conn.id)}`;
}

/**
 * Which Memory notes a caller sees (lib/memory.mjs: noteInProfile). The whole workspace ('all') sees every note. In a
 * profile it sees the notes of that profile, and the global notes when the owner works in it (project focus) or the
 * owner shares global notes with the profile (`sharePreferences`). A Guest's agent never sees global notes.
 * `sharedOnly`: the global notes come only through the switch of the profile, so an old private note
 * (`unshared`, lib/memory.mjs: unsharedFrom) stays out; the owner at work in the profile gets it.
 */
export function memoryView(access, project = null) {
  const profile = project || access.profile || 'all';
  const includeGlobal = !access.memberAgent && !project && (access.ownerProjectFocus === true || access.sharePreferences === true);
  return { profile, includeGlobal, sharedOnly: includeGlobal && access.ownerProjectFocus !== true };
}

export function visibleMemoryRows(rows, view) {
  return (Array.isArray(rows) ? rows : []).filter((m) =>
    noteInProfile(m, view.profile, { includeGlobal: view.includeGlobal, sharedOnly: view.sharedOnly === true }));
}

/**
 * The id under which this caller writes Memory notes and gets the titles of its own notes at startup
 * (lib/memory.mjs: titleAtStartup): the id of its agent, or one fixed id for a local app with no key.
 */
export function memoryWriterId(access) {
  if (access?.agent?.id) return String(access.agent.id);
  return access?.ownerSession === true ? 'owner-session' : '';
}

export function normalizeDashboardBase(dashboardUrl) {
  if (typeof dashboardUrl !== 'string' || !dashboardUrl.trim()) return 'http://127.0.0.1:8799/';
  const trimmed = dashboardUrl.trim();
  return trimmed.endsWith('/') ? trimmed : `${trimmed}/`;
}

// The link to a secure Vault form (lib/vault-intake.mjs). The form id goes after "#": a browser does not
// send that part to a server, so no proxy can stop the link and no server log keeps the id. A front
// proxy of useloop.sh answers every /vault/ path with 404, so the old /vault/intake/<id> link failed
// there. Loop still answers that path (server.mjs), for links that agents gave before.
export function vaultFormUrl(dashboardUrl, formId) {
  return `${normalizeDashboardBase(dashboardUrl)}#vault?capture=${formId}`;
}

export function isLoopbackDashboardUrl(dashboardUrl) {
  if (typeof dashboardUrl !== 'string' || !dashboardUrl.trim()) return true;
  try {
    const { hostname } = new URL(dashboardUrl.trim());
    return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]';
  } catch {
    return false;
  }
}

export function buildApproveUrl(access, approvalId = null) {
  const base = `${normalizeDashboardBase(access?.dashboardUrl)}#approvals`;
  const cleanId = typeof approvalId === 'string' ? approvalId.trim() : '';
  return cleanId ? `${base}?id=${encodeURIComponent(cleanId)}` : base;
}

export function buildConnectionsUrl(access) {
  return `${normalizeDashboardBase(access?.dashboardUrl)}#connections`;
}

// One-click link: the dashboard shows where the sign-in goes, then sends the user there.
export function buildSignInUrl(access, connId) {
  return `${buildConnectionsUrl(access)}?signin=${encodeURIComponent(connId)}`;
}

// Opens the dashboard with this connection expanded.
export function buildConnectionUrl(access, connId) {
  return `${buildConnectionsUrl(access)}?conn=${encodeURIComponent(connId)}`;
}

// Opens the connection in its repair view: a rejected key gets the "Paste a new API key" form at once, and
// a sign-in that cannot start gets "Use an API key instead" and "Remove connection". Only the owner acts there.
export function buildRepairUrl(access, connId) {
  return `${buildConnectionUrl(access, connId)}&repair=1`;
}

// The calling agent, when the owner can act for it on a dashboard page: a signed-in agent of the owner.
// Never a guest's agent (it gets no dashboard links) and never the owner's own chat.
function ownerActsForAgentId(access) {
  const id = access?.agent?.id;
  if (typeof id !== 'string' || !id || access.memberAgent || access.ownerSession) return '';
  return id;
}

// The connection page with a "Turn on and allow <agent>" bar for the calling agent. The bar does nothing
// until the owner clicks it, so the link gives the agent no access by itself.
export function buildConnectionForAgentUrl(access, connId) {
  const agentId = ownerActsForAgentId(access);
  const url = buildConnectionUrl(access, connId);
  return agentId ? `${url}&forAgent=${encodeURIComponent(agentId)}` : url;
}

// The owner's switches for what this agent may change. Only for the owner's own workspace-wide
// agent: a guest, project-bound, or restricted-role agent cannot widen its own grant.
// With `secret` (a Vault key), the page shows that item first with a one-click "Allow" bar. The owner
// still clicks to save: the link only points at the item.
export function agentAccessUrl(access, { secret = '' } = {}) {
  const agent = access?.agent;
  if (!agent?.id || access.memberAgent) return null;
  if ((normalizeProfile(agent.profile) || 'all') !== 'all') return null;
  if (!access.ownerProjectFocus && access.profile && (normalizeProfile(access.profile) || 'all') !== 'all') return null;
  if (access?.accessSetRecord && access.accessSetRecord.kind !== 'all') return null;
  const base = `${normalizeDashboardBase(access.dashboardUrl)}#agents?agent=${encodeURIComponent(agent.id)}&tab=access`;
  const key = typeof secret === 'string' ? secret.trim() : '';
  return key && key.length <= 200 ? `${base}&secret=${encodeURIComponent(key)}` : base;
}

// An agent whose "It can change your Loop" is off may still ask to add something new: the owner gets one
// question. Not a guest, project-bound, or restricted-role agent: it cannot put questions to the owner.
export function canAskToAdd(access) {
  if (access?.accessSetRecord && access.accessSetRecord.kind !== 'all') return false;
  return Boolean(access?.agent && !access.canManage && !access.memberAgent && agentAccessUrl(access));
}

export function allowAgentHint(access) {
  const url = agentAccessUrl(access);
  return url ? ` Give the user this link to allow it, then try again: ${url}` : '';
}

// Saving a credential never lets an agent use it, so the Vault holds more than an agent can list.
export function allowVaultItemHint(access, { secret = '' } = {}) {
  const url = agentAccessUrl(access, { secret });
  return url ? `the user can allow it here: ${url}` : 'the user can allow it in the Vault of Loop.';
}
