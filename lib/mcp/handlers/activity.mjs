// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Authoritative activity log access policy, redaction, `loop__search({ type: "activity" })`,
// and `loop__inspect({ type: "call" })`.

import { findByRef } from '../../item-refs.mjs';
import { catalogProfile, connectionAllowedForAccess } from '../access-control.mjs';
import { safeLabel, searchResult, textResult } from '../tool-naming.mjs';

// Protocol/heartbeat methods omitted from default agent activity feeds.
export const QUIET_METHOD_RE = /^(?:initialize|ping|notifications\/|tools\/list|prompts\/|resources\/|skills\/)/;
export const QUIET_TARGETS = new Set([
  'loop__search',
  'loop__inspect',
  'loop__run',
  'loop__resume',
  'loop__write',
  'loop__handoff',
  'loop__save',
]);
// Sensitive methods from other agents are never exposed in cross-agent activity feeds.
export const PRIVATE_AGENT_METHOD_RE = /^(?:secret|vault|auth)\//;

const VALID_OUTCOMES = new Set(['ok', 'error', 'blocked', 'waiting']);
const VALID_FILTERS = new Set(['all', 'agents', 'people', 'vault', 'approvals', 'stopped']);
const DEFAULT_ACTIVITY_LIMIT = 25;
const MAX_ACTIVITY_LIMIT = 100;

export function sanitizeActivityText(text, maxLen = 180) {
  if (typeof text !== 'string' || !text.trim()) return '';
  return safeLabel(text.replace(/loop_[A-Za-z0-9_-]{16,}/g, '••••'), maxLen);
}

/**
 * Computes the caller's authoritative visibility predicate over ActivityLog rows.
 * Enforced in one place across `search status`, `search activity`, and `inspect call`.
 */
export function activityAccessPolicy(access, visibleConnectionIds) {
  const owner = access?.ownerSession === true;
  const agentId = access?.agent?.id || null;
  const manages = Boolean(access && !access.memberAgent && (owner || access.canManage));
  const fullWorkspaceManager = Boolean(
    owner || (
      manages &&
      catalogProfile(access) === 'all' &&
      access.allowedConnections == null &&
      access.agent?.toolGrants == null &&
      (!access.accessSetRecord || access.accessSetRecord.kind === 'all')
    ),
  );
  const logScopeAll = owner || fullWorkspaceManager;
  const canReadEntry = (entry) => {
    if (!entry) return false;
    if (owner) return true;
    if (agentId && (entry.agentId || null) === agentId) return true;
    if (!fullWorkspaceManager) return false;
    if (entry.vaultKey || PRIVATE_AGENT_METHOD_RE.test(entry.method || '')) return false;
    if (entry.connectionId && visibleConnectionIds && !visibleConnectionIds.has(entry.connectionId)) return false;
    return true;
  };
  const canReadError = (entry) => owner || (Boolean(agentId) && (entry?.agentId || null) === agentId);
  return { owner, agentId, manages, fullWorkspaceManager, logScopeAll, canReadEntry, canReadError };
}

export function formatActivityCallRow(entry, { includeAgent = false, includeError = true } = {}) {
  const errorText = includeError && (entry.ok === false || entry.outcome === 'error' || entry.outcome === 'blocked')
    ? sanitizeActivityText(entry.error, 160)
    : '';
  return {
    ...(entry.callId ? { callId: entry.callId } : {}),
    at: entry.at,
    ...(typeof entry.ms === 'number' && Number.isFinite(entry.ms) ? { ms: Math.round(entry.ms) } : {}),
    ...(entry.method ? { method: safeLabel(entry.method, 60) } : {}),
    target: sanitizeActivityText(entry.target || entry.method || '', 140),
    ...(entry.connectionId ? { connectionId: entry.connectionId } : {}),
    ...(entry.tool ? { tool: safeLabel(entry.tool, 100) } : {}),
    ...(entry.toolKind ? { toolKind: entry.toolKind } : {}),
    ...(entry.account ? { account: safeLabel(entry.account, 60) } : {}),
    ...(includeAgent && entry.agentId ? { agentId: entry.agentId } : {}),
    ...(includeAgent && entry.agentName ? { agent: safeLabel(entry.agentName, 60) } : {}),
    ...(entry.actor ? { actor: safeLabel(entry.actor, 60) } : {}),
    outcome: entry.outcome || (entry.ok ? 'ok' : 'error'),
    ok: Boolean(entry.ok),
    ...(errorText ? { error: errorText } : {}),
  };
}

export async function searchActivity({
  access,
  store,
  activity = null,
  query = '',
  connection = '',
  agent = '',
  outcome = '',
  filter = '',
  since = '',
  offset = 0,
  limit = DEFAULT_ACTIVITY_LIMIT,
}) {
  if (!activity || typeof activity.listPage !== 'function') {
    return searchResult({
      type: 'activity',
      total: 0,
      returned: 0,
      entries: [],
      note: 'Activity log is unavailable in this workspace.',
    });
  }

  const cleanOutcome = typeof outcome === 'string' ? outcome.trim().toLowerCase() : '';
  if (cleanOutcome && !VALID_OUTCOMES.has(cleanOutcome)) {
    return textResult('Invalid outcome filter. Use "ok", "error", "blocked", or "waiting".', true);
  }
  const cleanFilter = typeof filter === 'string' ? filter.trim().toLowerCase() : '';
  if (cleanFilter && !VALID_FILTERS.has(cleanFilter)) {
    return textResult('Invalid activity filter. Use "all", "agents", "people", "vault", "approvals", or "stopped".', true);
  }

  const allConns = typeof store?.list === 'function' ? await store.list({ clone: false }).catch(() => []) : [];
  const visibleConns = allConns.filter((conn) => connectionAllowedForAccess(conn, access, { requireEnabled: false }));
  const visibleIds = new Set(visibleConns.map((c) => c.id));
  const policy = activityAccessPolicy(access, visibleIds);

  // Resolve optional connection filter strictly within caller's visible connections.
  let connectionIds = null;
  const connFilter = typeof connection === 'string' ? connection.trim() : '';
  if (connFilter) {
    const hit = findByRef(visibleConns, connFilter, (c) => c.name || c.id);
    if (hit.item) {
      connectionIds = [hit.item.id];
    } else if (Array.isArray(hit.matches) && hit.matches.length > 0) {
      connectionIds = hit.matches.map((c) => c.id);
    } else {
      return searchResult({
        type: 'activity',
        total: 0,
        returned: 0,
        entries: [],
        note: `No accessible connection matches "${safeLabel(connFilter, 60)}".`,
      });
    }
  }

  // Resolve optional agent filter with strict caller scoping.
  let targetAgentId = policy.logScopeAll ? null : policy.agentId;
  const agentFilter = typeof agent === 'string' ? agent.trim() : '';
  if (agentFilter) {
    if (!policy.logScopeAll) {
      const ownName = (access?.agent?.name || '').toLowerCase();
      const lower = agentFilter.toLowerCase();
      if (lower !== 'self' && lower !== (policy.agentId || '').toLowerCase() && (!ownName || lower !== ownName)) {
        return textResult('Only managing agents or the owner can filter activity for another agent.', true);
      }
    } else if (agentFilter.toLowerCase() === 'self') {
      targetAgentId = policy.agentId;
    } else {
      const allAgents = typeof store?.listAgents === 'function' ? await store.listAgents().catch(() => []) : [];
      const hit = findByRef(allAgents, agentFilter, (a) => a.name || a.id);
      if (!hit.item) {
        return searchResult({
          type: 'activity',
          total: 0,
          returned: 0,
          entries: [],
          note: `No agent matches "${safeLabel(agentFilter, 60)}".`,
        });
      }
      targetAgentId = hit.item.id;
    }
  }

  const pageOffset = Number.isInteger(offset) && offset >= 0 ? offset : 0;
  const pageLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, MAX_ACTIVITY_LIMIT) : DEFAULT_ACTIVITY_LIMIT;
  // Fetch enough rows to survive quiet/visibility filtering while keeping reads bounded.
  const fetchLimit = Math.min(500, Math.max((pageOffset + pageLimit) * 3, 120));
  const cleanSince = typeof since === 'string' ? since.trim() : '';
  const page = await activity.listPage({
    agentId: targetAgentId,
    filter: cleanFilter === 'all' ? '' : cleanFilter,
    outcome: cleanOutcome,
    since: cleanSince,
    connectionIds,
    query: typeof query === 'string' ? query.trim() : '',
    limit: fetchLimit,
    offset: 0,
  });

  const keepQuiet = Boolean(cleanFilter && cleanFilter !== 'all');
  const visible = (page?.entries || []).filter((entry) => {
    if (!policy.canReadEntry(entry)) return false;
    if (!keepQuiet && (QUIET_METHOD_RE.test(entry.method || '') || QUIET_TARGETS.has(entry.target))) return false;
    return true;
  });

  const slice = visible.slice(pageOffset, pageOffset + pageLimit);
  const hasMore = visible.length > pageOffset + slice.length || Boolean(page?.hasMore);
  const rows = slice.map((entry) => formatActivityCallRow(entry, { includeAgent: policy.logScopeAll, includeError: policy.canReadError(entry) }));

  return searchResult({
    type: 'activity',
    total: visible.length,
    returned: rows.length,
    ...(hasMore ? { truncated: true, nextOffset: pageOffset + rows.length } : {}),
    ...(page?.nextSince ? { cursor: page.nextSince } : {}),
    entries: rows,
    nextStep: rows.length > 0
      ? `Inspect one call in full with loop__inspect({ type: "call", id: "${rows[0].callId}" })${page?.nextSince ? `, or poll only newer events with since: "${page.nextSince}"` : ''}.`
      : page?.nextSince
        ? `No matching events. Poll for newer events with since: "${page.nextSince}".`
        : 'No matching activity events.',
  });
}

export async function inspectCall({ callId, access, store, activity }) {
  if (!activity || (typeof activity.getByCallId !== 'function' && typeof activity.listPage !== 'function')) {
    return { ok: false, error: 'Activity log is unavailable in this workspace.' };
  }
  const cleanId = String(callId || '').trim();
  const entry = typeof activity.getByCallId === 'function'
    ? await activity.getByCallId(cleanId)
    : (await activity.listPage({ callId: cleanId }))?.entries?.[0] || null;

  if (!entry) {
    return { ok: false, error: `Call "${cleanId}" not found.` };
  }

  const allConns = typeof store?.list === 'function' ? await store.list({ clone: false }).catch(() => []) : [];
  const visibleIds = new Set(
    allConns.filter((conn) => connectionAllowedForAccess(conn, access, { requireEnabled: false })).map((c) => c.id),
  );
  const policy = activityAccessPolicy(access, visibleIds);
  if (!policy.canReadEntry(entry)) {
    // Fail closed without disclosing whether another caller's callId exists.
    return { ok: false, error: `Call "${cleanId}" not found.` };
  }

  const errorText = policy.canReadError(entry) ? sanitizeActivityText(entry.error, 240) : '';
  return {
    ok: true,
    data: {
      callId: entry.callId,
      at: entry.at,
      ...(typeof entry.ms === 'number' && Number.isFinite(entry.ms) ? { ms: Math.round(entry.ms) } : {}),
      ...(entry.method ? { method: safeLabel(entry.method, 80) } : {}),
      target: sanitizeActivityText(entry.target || entry.method || '', 200),
      ...(entry.connectionId ? { connectionId: entry.connectionId } : {}),
      ...(entry.tool ? { tool: safeLabel(entry.tool, 120) } : {}),
      ...(entry.toolKind ? { toolKind: entry.toolKind } : {}),
      ...(entry.account ? { account: safeLabel(entry.account, 80) } : {}),
      ...(entry.agentId ? { agentId: entry.agentId } : {}),
      ...(entry.agentName ? { agentName: safeLabel(entry.agentName, 80) } : {}),
      ...(entry.actor ? { actor: safeLabel(entry.actor, 60) } : {}),
      outcome: entry.outcome || (entry.ok ? 'ok' : 'error'),
      ok: Boolean(entry.ok),
      ...(errorText ? { error: errorText } : {}),
      ...(entry.vaultKey && (policy.owner || (policy.agentId && entry.agentId === policy.agentId)) ? { vaultKey: entry.vaultKey } : {}),
      ...(entry.answeredBy ? { answeredBy: entry.answeredBy } : {}),
      ...(entry.via ? { via: entry.via } : {}),
      ...(entry.facts && typeof entry.facts === 'object' ? { facts: entry.facts } : {}),
      note: 'Arguments and secret values are never stored in the Activity log.',
    },
  };
}
