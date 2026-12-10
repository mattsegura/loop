// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Scoped child Agent creation and revocation (`loop__save({ type: "agent", action: "save" | "delete" })`).
// Lets an already-authorized agent (such as OpenBot, Claude Code, or Codex) create specialized bots
// or a bot team strictly within its own existing Loop permissions — with zero upstream re-auth.

import { agentTokenVaultKey, generateAgentToken, hashAgentToken, issueAgentToken, tokenHint } from '../agents.mjs';
import { linkRightsFor } from '../agent-handoff.mjs';
import { findByRef } from '../item-refs.mjs';
import { isMemoryAccess, normalizeMemoryAccess } from '../memory.mjs';
import { normalizeProfileTag } from '../profiles.mjs';
import { removeWithUndo } from '../undo.mjs';
import { catalogProfile, skillAllowedForAccess } from './access-control.mjs';
import { textResult } from './tool-naming.mjs';

const MEMORY_RANK = Object.freeze({ none: 0, read: 1, read_write: 2 });
const SECRET_KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const MAX_EPHEMERAL_CHILDREN_PER_PARENT = 20;
const MAX_TTL_MINUTES = 24 * 60;

function cleanList(raw, max = 100) {
  if (!Array.isArray(raw)) return null;
  const seen = new Set();
  const out = [];
  for (const v of raw) {
    const s = String(v ?? '').trim().slice(0, 128);
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= max) break;
  }
  return out;
}

function minMemory(a, b) {
  const ra = MEMORY_RANK[a] ?? MEMORY_RANK.read;
  const rb = MEMORY_RANK[b] ?? MEMORY_RANK.read;
  return ra <= rb ? a : b;
}

function intersectList(parentSet, wantedList) {
  if (!parentSet && !wantedList) return null;
  if (!parentSet) return [...wantedList];
  if (!wantedList) return [...parentSet];
  return wantedList.filter((id) => parentSet.has(id));
}

/**
 * Formats an Agent's saved `instructions` and `pinnedSkills` for `initialize.instructions`.
 */
export async function buildAgentLoadoutInstructions(access, skillStore = null) {
  const agent = access?.agent;
  if (!agent) return '';
  const instructions = typeof agent.instructions === 'string' ? agent.instructions.trim() : '';
  const pinnedIds = access.modules?.skills !== false && Array.isArray(agent.pinnedSkills) ? agent.pinnedSkills : [];
  if (!instructions && pinnedIds.length === 0) return '';
  const lines = [];
  if (instructions) {
    lines.push(`Agent role (${agent.name}): ${instructions.slice(0, 600)}`);
  }
  if (skillStore && pinnedIds.length > 0) {
    const allowedPinned = [];
    for (const sid of pinnedIds.slice(0, 8)) {
      const skill = await skillStore.get?.(sid).catch(() => null);
      if (!skill || !skillAllowedForAccess(skill, access)) continue;
      allowedPinned.push(skill.id);
    }
    if (allowedPinned.length > 0) {
      lines.push(`Pinned skills: ${allowedPinned.join(', ')} (load with loop__inspect({ type: "skill", id })).`);
    }
  }
  return lines.join('\n');
}

export async function createChildAgent(ctx) {
  const {
    store,
    vault,
    access,
    record,
    reach,
    id,
    data,
    rememberToken,
    onAgentsChange,
  } = ctx;

  if (access.memberAgent) return textResult('Guest agents cannot create child agents.', true);
  if (access.agent?.ephemeral) return textResult('Temporary subagents cannot create deeper child agents.', true);
  // An agent that may run only selected actions (toolGrants) cannot give that limit to a child agent: the child
  // would get every tool of those connections.
  if (access.agent?.toolGrants != null) {
    return textResult('An agent that may run only selected actions cannot create child agents.', true);
  }
  if (!access.canManage && !access.ownerSession) {
    return textResult('Only an agent with "It can change your Loop" can make a child agent. Use action "invite" for an owner-approved connect link.', true);
  }
  if (data.canManage === true) {
    return textResult('Child agents created directly always start with canManage: false. Use action "invite" if the new agent needs management rights.', true);
  }

  const allAgents = typeof store?.listAgents === 'function' ? await store.listAgents() : [];
  const now = Date.now();
  const visibleAgents = allAgents.filter((a) => {
    if (!a) return false;
    if (a.ephemeral && a.expiresAt && Date.parse(a.expiresAt) <= now) return false;
    return reach === 'all' || a.id === access.agent?.id || (a.profile && a.profile === reach);
  });
  // Optional clone source (`data.copyFrom`: existing agent ID or name within caller's reach).
  let copied = null;
  if (data.copyFrom !== undefined) {
    const found = findByRef(visibleAgents, String(data.copyFrom), (a) => a.name || a.id);
    if (!found.item) return textResult(`Source agent "${String(data.copyFrom).slice(0, 80)}" not found.`, true);
    copied = found.item;
  }
  const name = String(data.name || id || (copied ? `${copied.name} copy` : '') || '').trim().slice(0, 80);
  if (!name) return textResult('Pass data.name for the new agent.', true);

  // Project: strictly within caller's reach.
  const wantedProject = data.project ?? data.profile ?? copied?.profile;
  const targetProfile = wantedProject !== undefined ? (normalizeProfileTag(wantedProject) || 'all') : reach;
  if (reach !== 'all' && targetProfile !== reach) {
    return textResult(`Cannot create an agent in project "${targetProfile}" from project "${reach}".`, true);
  }

  // Connections: resolve names/IDs within caller's visible scope and strictly intersect with caller's allowedConnections.
  let requestedConns = data.allowedConnections !== undefined
    ? cleanList(data.allowedConnections)
    : (Array.isArray(copied?.allowedConnections) ? [...copied.allowedConnections] : null);
  if (requestedConns && typeof store?.list === 'function') {
    const allConns = await store.list({ clone: false }).catch(() => []);
    const callerAllowed = Array.isArray(access.allowedConnections) ? new Set(access.allowedConnections) : null;
    const visibleConns = callerAllowed ? allConns.filter((c) => callerAllowed.has(c.id)) : allConns;
    const unknownRefs = [];
    requestedConns = requestedConns.map((ref) => {
      const hit = findByRef(visibleConns, ref, (c) => c.name || c.id).item;
      if (hit) return hit.id;
      unknownRefs.push(ref);
      return ref;
    });
    if (unknownRefs.length > 0 && data.allowedConnections !== undefined) {
      return textResult(
        `Unknown or unauthorized connection${unknownRefs.length === 1 ? '' : 's'} in allowedConnections: ${unknownRefs.join(', ')}. Check loop__search({ type: "connections" }) for valid ids.`,
        true,
      );
    }
  }
  const allowedConnections = intersectList(access.allowedConnections || null, requestedConns);

  // Skills & pinned skills: strictly intersect with caller's allowedSkills.
  const requestedSkills = data.allowedSkills !== undefined
    ? cleanList(data.allowedSkills)
    : (Array.isArray(copied?.allowedSkills) ? [...copied.allowedSkills] : null);
  const allowedSkills = intersectList(access.allowedSkills || null, requestedSkills);

  let pinnedSkills = data.pinnedSkills !== undefined
    ? (cleanList(data.pinnedSkills, 32) || [])
    : (Array.isArray(copied?.pinnedSkills) ? [...copied.pinnedSkills] : []);
  if (allowedSkills) {
    const allowSet = new Set(allowedSkills);
    pinnedSkills = pinnedSkills.filter((s) => allowSet.has(s));
  }

  // Vault secrets: child may only receive key names that the parent already holds (or any key if ownerSession/keyless owner).
  const rawSecrets = data.secrets !== undefined
    ? (cleanList(data.secrets, 64) || [])
    : (Array.isArray(copied?.secrets) ? [...copied.secrets] : []);
  const cleanSecrets = rawSecrets.filter((k) => SECRET_KEY_RE.test(k) && !k.startsWith('__'));
  if (access.agent && !access.ownerSession && cleanSecrets.length > 0) {
    const held = new Set(Array.isArray(access.secrets) ? access.secrets : []);
    const missing = cleanSecrets.filter((k) => !held.has(k));
    if (missing.length > 0) {
      return textResult(`Cannot grant Vault keys the calling agent does not hold: ${missing.join(', ')}.`, true);
    }
  }

  // Link rights (approvalMode, accessSet, allowedConnections): reuse Loop's existing attenuation check.
  const linkData = {
    ...(copied?.approvalMode ? { approvalMode: copied.approvalMode } : {}),
    ...(copied?.accessSet ? { accessSet: copied.accessSet } : {}),
    ...data,
    ...(allowedConnections ? { allowedConnections } : {}),
  };
  const linkRights = linkRightsFor(access, linkData);
  if (linkRights.error) return textResult(linkRights.error, true);

  const parentMem = normalizeMemoryAccess(access.memoryAccess || 'read_write');
  const wantedMem = normalizeMemoryAccess(typeof data.memoryAccess === 'string' && isMemoryAccess(data.memoryAccess)
    ? data.memoryAccess
    : (copied?.memoryAccess || 'read_write'));
  const memoryAccess = minMemory(parentMem, wantedMem);
  const inheritMemoryOff = Boolean(
    access.agent?.memoryOff === true
    || (!access.ownerSession && access.memoryEnabled === false)
    || data.memoryOff === true
    || copied?.memoryOff === true,
  );
  // An agent that may not use a Personal credential (lib/credential-modes.mjs) gives that limit to its child agent.
  const noPersonalCredentials = access.agent?.noPersonalCredentials === true
    || data.noPersonalCredentials === true
    || copied?.noPersonalCredentials === true;

  const instructions = typeof data.instructions === 'string'
    ? data.instructions.trim().slice(0, 8000)
    : (typeof copied?.instructions === 'string' ? copied.instructions : '');

  const rawTtl = data.ttlMinutes !== undefined ? Number(data.ttlMinutes) : null;
  const ephemeral = rawTtl !== null && Number.isFinite(rawTtl) && rawTtl > 0;
  const ttlMinutes = ephemeral ? Math.max(1, Math.min(MAX_TTL_MINUTES, Math.floor(rawTtl))) : null;
  const expiresAt = ephemeral ? new Date(Date.now() + ttlMinutes * 60_000).toISOString() : null;

  const parentId = access.agent?.id || null;
  let activeChildren = 0;
  for (const a of allAgents) {
    if (!a?.ephemeral) continue;
    const exp = a.expiresAt ? Date.parse(a.expiresAt) : NaN;
    if (Number.isFinite(exp) && exp <= now) {
      await store.removeAgent(a.id).catch(() => {});
      continue;
    }
    if ((a.parentAgentId || null) === parentId) activeChildren += 1;
  }
  if (ephemeral && activeChildren >= MAX_EPHEMERAL_CHILDREN_PER_PARENT) {
    return textResult(`At most ${MAX_EPHEMERAL_CHILDREN_PER_PARENT} active temporary child agents are allowed per parent. Delete finished ones first.`, true);
  }

  // Strictly inherit parent module limits, accountChoice, mounts, rate limits, and approval rules.
  const parentMods = access.modules || {};
  const wantedMods = data.modules && typeof data.modules === 'object' && !Array.isArray(data.modules)
    ? data.modules
    : (copied?.modules || {});
  const inheritedModules = {};
  let anyModDisabled = false;
  for (const modKey of ['connections', 'vault', 'memory', 'skills']) {
    const enabled = parentMods[modKey] !== false && wantedMods[modKey] !== false;
    if (!enabled) {
      inheritedModules[modKey] = false;
      anyModDisabled = true;
    }
  }
  const parentRate = Number.isInteger(access.agent?.rateLimitPerMin) && access.agent.rateLimitPerMin > 0
    ? access.agent.rateLimitPerMin
    : null;
  const wantedRate = Number.isInteger(Number(data.rateLimitPerMin)) && Number(data.rateLimitPerMin) > 0
    ? Math.floor(Number(data.rateLimitPerMin))
    : (Number.isInteger(copied?.rateLimitPerMin) ? copied.rateLimitPerMin : null);
  const effectiveRate = parentRate && wantedRate ? Math.min(parentRate, wantedRate) : (parentRate ?? wantedRate);

  const toolMode = data.toolMode === 'direct' || data.toolMode === 'hybrid'
    ? data.toolMode
    : (copied?.toolMode || 'gateway');

  const agentFields = {
    name,
    kind: typeof data.kind === 'string' && data.kind.trim() ? data.kind.trim() : (copied?.kind || 'other'),
    profile: targetProfile,
    project: targetProfile !== 'all' ? targetProfile : null,
    toolMode,
    ...(anyModDisabled ? { modules: inheritedModules } : {}),
    canManage: false,
    memoryAccess,
    ...(inheritMemoryOff ? { memoryOff: true } : {}),
    ...(noPersonalCredentials ? { noPersonalCredentials: true } : {}),
    secrets: cleanSecrets,
    allowedConnections,
    allowedSkills,
    ...(pinnedSkills.length ? { pinnedSkills } : {}),
    ...(instructions ? { instructions } : {}),
    ...(linkRights.accessSet ? { accessSet: linkRights.accessSet } : {}),
    ...(linkRights.approvalMode ? { approvalMode: linkRights.approvalMode } : {}),
    ...(access.accountChoice ? { accountChoice: access.accountChoice } : (copied?.accountChoice ? { accountChoice: copied.accountChoice } : {})),
    ...(access.mounts ? { mounts: access.mounts } : (copied?.mounts ? { mounts: copied.mounts } : {})),
    ...(effectiveRate ? { rateLimitPerMin: effectiveRate } : {}),
    ...(Number.isInteger(access.agent?.approvalTtlSeconds) ? { approvalTtlSeconds: access.agent.approvalTtlSeconds } : {}),
    ...(access.agent?.hostApprovalDelegation ? { hostApprovalDelegation: access.agent.hostApprovalDelegation } : {}),
    ...(parentId ? { parentAgentId: parentId } : {}),
    ...(ephemeral ? { ephemeral: true, expiresAt } : {}),
  };

  let created;
  let token;
  if (ephemeral || !vault) {
    token = generateAgentToken();
    const nextHash = hashAgentToken(token);
    created = await store.addAgent({
      ...agentFields,
      tokenHash: nextHash,
      tokenHashes: [nextHash],
      tokenHint: tokenHint(token),
    });
  } else {
    const added = await store.addAgent(agentFields);
    const issued = await issueAgentToken(store, vault, added.id);
    created = issued.agent;
    token = issued.token;
  }

  rememberToken?.(token);
  onAgentsChange?.();
  record?.({ method: 'agent/create', target: `${created.id} (${targetProfile})`, ok: true });

  const origin = String(access.dashboardUrl || '').replace(/\/+$/, '');
  const mcpUrl = origin ? `${origin}/mcp` : 'http://127.0.0.1:8799/mcp';
  return textResult({
    created: true,
    agentId: created.id,
    name: created.name,
    profile: created.profile || 'all',
    ephemeral,
    ...(expiresAt ? { expiresAt, ttlMinutes } : {}),
    canManage: false,
    memoryAccess: created.memoryAccess,
    ...(created.noPersonalCredentials ? { noPersonalCredentials: true } : {}),
    allowedConnections: created.allowedConnections,
    allowedSkills: created.allowedSkills,
    pinnedSkills: created.pinnedSkills || [],
    secrets: created.secrets || [],
    ...(created.instructions ? { instructions: created.instructions } : {}),
    token,
    mcpUrl,
    headers: { Authorization: `Bearer ${token}` },
    note: ephemeral
      ? 'Temporary child agent token (shown once). Revoke early with loop__write({ type: "agent", action: "delete", id: "<agentId>" }).'
      : 'Agent created inside your existing Loop permissions. Connect it to mcpUrl with the Authorization Bearer token — no upstream re-auth needed.',
  });
}

export async function deleteChildAgent(ctx) {
  const { store, vault, access, record, id, data, onAgentsChange, onStopAgents } = ctx;
  const targetId = String(id || data?.agentId || data?.id || '').trim();
  if (!targetId) return textResult('Pass id: "<agentId>" to delete a child agent.', true);
  const target = typeof store?.getAgent === 'function' ? await store.getAgent(targetId).catch(() => null) : null;
  if (!target) return textResult(`Agent "${targetId}" not found.`, true);
  const callerId = access.agent?.id || null;
  const reach = catalogProfile(access);
  const isOwnChild = Boolean(callerId && target.parentAgentId === callerId);
  const isOwnerSessionChild = Boolean((access.ownerSession === true || !access.agent) && (target.parentAgentId || target.ephemeral) && (reach === 'all' || target.profile === reach));
  const isOwnerEphemeral = Boolean(access.canManage && target.ephemeral && (reach === 'all' || target.profile === reach));
  if (!isOwnChild && !isOwnerSessionChild && !isOwnerEphemeral) {
    return textResult('An agent can only delete child agents that it created (or temporary agents in its project when "It can change your Loop" is on for it). Delete other agents on the Agents page of Loop.', true);
  }
  await removeWithUndo(store, 'agent', target.id, () => store.removeAgent(target.id));
  if (vault && typeof vault.delete === 'function') {
    await vault.delete(agentTokenVaultKey(target.id)).catch(() => {});
  }
  onStopAgents?.([target.id]);
  onAgentsChange?.();
  record?.({ method: 'agent/delete', target: target.id, ok: true });
  return textResult({ deleted: true, agentId: target.id, name: target.name });
}
