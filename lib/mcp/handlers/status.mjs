// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// loop__search({ type: "status" }): what waits for the user, and what this agent did. It only reads.
//
// An agent sees its own approvals, key pages, questions, and Connect Links, plus Connections it uses that need a
// sign-in. A full-workspace manager agent (canManage, profile "all", no connection/tool/Access Set restrictions, not a
// guest) also sees the connected agents list and recent call headers for connections it is allowed to access; every
// other agent sees only its own calls and child agents. Non-guest agents also receive ownerPages (exact dashboard
// links for owner-only jobs: Plan, Computers, Approval rules, People, Agents, Activity).
// The answer has no Vault value, no detail of an approval, no error text of another agent's call (an agent reads the
// errors of its own calls, and the owner reads all of them), and no Connect Link itself: the person who has that link
// can sign in with it.

import { dashboardUrl } from '../../dashboard-urls.mjs';
import { formatAppSignInLabel } from '../../app-sign-ins.mjs';
import { isSharedConnection } from '../../shared-connection.mjs';
import {
  buildApproveUrl,
  buildConnectionUrl,
  buildRepairUrl,
  buildSignInUrl,
  catalogProfile,
  connectionAllowedForAccess,
  vaultFormUrl,
} from '../access-control.mjs';
import { canSignInFromLink, canUpdateKeyFromLink, ensureSignInHealth, mayHandOutSignIn, visibleAgentLogin } from '../sign-in.mjs';
import { continuationCallerOf, continuationStoreFor, expireOrphanedContinuations, wireContinuation } from '../continuations.mjs';
import { shownConnections } from '../surface-compiler.mjs';
import { safeLabel, searchResult } from '../tool-naming.mjs';
import {
  QUIET_METHOD_RE,
  QUIET_TARGETS,
  activityAccessPolicy,
  sanitizeActivityText,
} from './activity.mjs';
import { ownerPagesFor } from './owner-pages.mjs';

const WAITING_ROWS = 25;
const CALL_ROWS = 10;

// One source that fails must not hide the others.
async function from(source, fallback) {
  try {
    return (await source()) ?? fallback;
  } catch {
    return fallback;
  }
}

/**
 * `sources` is what the server has beside the store: { approvalQueue, activity, listPlaces, connectLinks, hasPlan }.
 * Each can be null (a local Loop has no paired computers, links or plan).
 */
export async function searchStatus({ access, store, vault = null, pool = null, sources = null, workspaceId = null, query = '', since = '', offset = 0, limit = WAITING_ROWS }) {
  const { approvalQueue = null, activity = null, listPlaces = null, connectLinks = null, hasPlan = null } = sources || {};
  const owner = access?.ownerSession === true;
  const agentId = access?.agent?.id || null;
  const mine = (id) => owner || (id || null) === agentId;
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
  // The agent of a guest gets no link to a page of the owner.
  const page = (url) => (access?.memberAgent ? {} : { url });
  const ownerPages = ownerPagesFor(access);
  const homePage = page(dashboardUrl(access?.dashboardUrl, 'home'));
  const computerPage = (id) => page(dashboardUrl(access?.dashboardUrl, 'computer', id));

  const all = await store.list({ clone: false });
  const seen = all.filter((conn) => connectionAllowedForAccess(conn, access, { requireEnabled: false }));
  const usable = shownConnections(access, all.filter((conn) => connectionAllowedForAccess(conn, access)));
  const byId = new Map(seen.map((conn) => [conn.id, conn]));
  const nameOf = (conn) => safeLabel(conn.name || conn.id, 60);
  const devices = listPlaces && manages ? (await from(listPlaces, null))?.devices || [] : [];
  const deviceById = new Map(devices.map((device) => [String(device.id).toLowerCase(), device]));

  const waiting = [];
  for (const card of await from(() => approvalQueue?.listPending?.(), [])) {
    if (!mine(card.agentId)) continue;
    waiting.push({
      kind: 'approval',
      what: safeLabel(card.title || card.target || 'An approval', 160),
      id: card.id,
      ...(owner && card.agentName ? { agent: safeLabel(card.agentName, 60) } : {}),
      ...page(buildApproveUrl(access, card.id)),
      expiresAt: card.expiresAt,
    });
  }
  for (const form of await from(() => vault?.listCaptureRequests?.(), [])) {
    if (!mine(form.agentId)) continue;
    const formId = form.key ? vault.pendingCaptureForm?.(form.key)?.formId : null;
    waiting.push({
      kind: 'key',
      what: safeLabel(form.label || 'A key', 120),
      // The id of the form is not kept after a restart: Home shows each open form.
      ...(formId ? page(vaultFormUrl(access?.dashboardUrl, formId)) : homePage),
      expiresAt: form.expiresAt,
    });
  }
  // A person with an open Connect Link signs in to this account: it does not wait for the user.
  const links = (manages ? await from(() => connectLinks?.listOpen?.(workspaceId || 'local'), []) : [])
    .filter((link) => mine(link.agentId) || byId.has(link.connectionId));
  const linked = new Set(links.map((link) => link.connectionId));
  // Passive unauthenticated/expired connections are separated from active blockers (`waiting`) so status checks
  // highlight in-flight approvals/captures/hub-sign-ins without spamming links for dormant workspace connections.
  const connectionsNeedingAuth = [];
  // A sign-in link goes out only for a sign-in that can start (lib/mcp/sign-in.mjs: ensureSignInHealth, cached
  // per address): one that never can is a repair for the owner, not a link that fails on click.
  const checked = await Promise.all(usable.map((conn) => (conn.authRequired && !conn.signInBroken
    ? from(() => ensureSignInHealth(conn, { store, pool, access }), conn)
    : conn)));
  for (const conn of checked) {
    if (linked.has(conn.id)) continue;
    if (conn.signInBroken && mayHandOutSignIn(access) && !visibleAgentLogin(conn, access)) {
      connectionsNeedingAuth.push({
        kind: 'repair',
        what: `${nameOf(conn)} cannot sign in automatically: use an API key instead, or remove it`,
        connection: conn.id,
        ...page(buildRepairUrl(access, conn.id)),
      });
      continue;
    }
    if (canSignInFromLink(conn, access)) {
      connectionsNeedingAuth.push({ kind: 'sign_in', what: `Sign in to ${nameOf(conn)}`, connection: conn.id, ...page(buildSignInUrl(access, conn.id)) });
    } else if (canUpdateKeyFromLink(conn, access)) {
      connectionsNeedingAuth.push({ kind: 'key', what: `A new key for ${nameOf(conn)}`, connection: conn.id, ...page(buildConnectionUrl(access, conn.id)) });
    } else if (mayHandOutSignIn(access) && !isSharedConnection(conn)) {
      // An app inside a hub has its own sign-in (Gmail in Composio). Home has the same rule (public/views/home-view.js):
      // the link still works, and the owner did not open it.
      for (const signIn of await from(() => pool?.signIns?.list(conn), [])) {
        if (signIn.state !== 'open' || !signIn.url || signIn.opened) continue;
        waiting.push({
          kind: 'sign_in',
          what: `Sign in to ${safeLabel(formatAppSignInLabel(signIn), 80)} through ${nameOf(conn)}`,
          connection: conn.id,
          ...(owner && signIn.askedBy ? { agent: safeLabel(signIn.askedBy, 60) } : {}),
          ...page(buildConnectionUrl(access, conn.id)),
        });
      }
    }
  }
  for (const row of await from(() => approvalQueue?.needsYou?.list('account_choice'), [])) {
    if (!mine(row.agentId)) continue;
    const accounts = (Array.isArray(row.data?.options) ? row.data.options : []).map((id) => byId.get(String(id))).filter(Boolean);
    if (accounts.length < 2) continue;
    waiting.push({
      kind: 'account',
      what: `Which account of ${safeLabel(row.data?.service || row.subject, 60)}?`,
      accounts: accounts.map((conn) => ({ id: conn.id, label: safeLabel(conn.accountLabel || conn.name || conn.id, 60) })),
      ...homePage,
    });
  }
  const offline = new Set();
  for (const row of await from(() => approvalQueue?.needsYou?.list('computer_offline'), [])) {
    const device = deviceById.get(String(row.subject).toLowerCase());
    if (!mine(row.agentId) || offline.has(row.subject) || device?.online === true) continue;
    offline.add(row.subject);
    waiting.push({
      kind: 'computer',
      what: `${safeLabel(device?.name || row.data?.computer || 'A computer', 60)} was offline for a call`,
      ...computerPage(row.subject),
    });
  }
  for (const link of links) {
    waiting.push({
      kind: 'connect_link',
      ...(link.id ? { id: link.id } : {}),
      what: `${safeLabel(link.accountLabel || 'A person', 60)} has a link to sign in to ${safeLabel(link.serviceName || link.connectionName, 60)}`,
      connection: link.connectionId,
      expiresAt: link.expiresAt,
    });
  }

  const visibleIds = new Set(byId.keys());
  const activityPolicy = activityAccessPolicy(access, visibleIds);
  const logScopeAll = activityPolicy.logScopeAll;
  const cleanSince = typeof since === 'string' ? since.trim() : '';
  const log = agentId || logScopeAll
    ? await from(() => activity?.listPage?.({ agentId: logScopeAll ? null : agentId, since: cleanSince, limit: Math.max(CALL_ROWS * 20, 200) }), null)
    : null;
  // The error text of a call can hold what the call read or sent: only its own agent (and the owner) reads it.
  const errorText = (raw) => {
    const flat = String(raw).replace(/loop_[A-Za-z0-9_-]{16,}/g, '••••').replace(/\s+/g, ' ').trim();
    if (flat.length <= 200) return safeLabel(flat, 200);
    const cut = flat.slice(0, 199);
    const space = cut.lastIndexOf(' ');
    return safeLabel(`${(space > 120 ? cut.slice(0, space) : cut).replace(/[,;:\-–—\s]+$/, '')}…`, 200);
  };
  const qLower = String(query || '').trim().toLowerCase();
  const errorsOnly = qLower === 'errors' || qLower === 'error' || qLower === 'failed' || qLower === 'failures';
  const calls = (log?.entries || [])
    .filter((entry) => {
      if (QUIET_METHOD_RE.test(entry.method || '') || QUIET_TARGETS.has(entry.target) || !activityPolicy.canReadEntry(entry)) return false;
      if (errorsOnly) return entry.ok === false || (entry.outcome && entry.outcome !== 'ok' && entry.outcome !== 'allowed');
      return true;
    })
    .slice(0, CALL_ROWS)
    .map((entry) => {
      const cid = entry.callId || entry.id || '';
      const msVal = typeof entry.ms === 'number' ? entry.ms : entry.durationMs;
      return {
        ...(cid ? { callId: cid } : {}),
        at: entry.at,
        ...(typeof msVal === 'number' && Number.isFinite(msVal) ? { ms: Math.round(msVal) } : {}),
        ...(entry.method && entry.method !== 'tools/call' ? { action: safeLabel(entry.method, 60) } : {}),
        what: safeLabel(entry.target || entry.method, 120),
        ...(logScopeAll && entry.agentName ? { agent: safeLabel(entry.agentName, 60) } : {}),
        ...(entry.account ? { account: safeLabel(entry.account, 60) } : {}),
        result: entry.outcome,
        ...((entry.ok === false || entry.outcome === 'error') && activityPolicy.canReadError(entry) && typeof entry.error === 'string' && entry.error.trim()
          ? { error: errorText(entry.error) }
          : {}),
      };
    });

  const continuationStore = store ? continuationStoreFor(store, sources?.continuations || null) : null;
  // A paused call that waits on a connection that is gone is over: it leaves the list (and expires) here too.
  const activeContinuations = continuationStore
    ? (await from(
        () => expireOrphanedContinuations(continuationStore, store, continuationStore.list(continuationCallerOf(access), { canReadAll: owner })),
        [],
      ))
        .slice(0, 20)
        .map((rec) => ({
          ...wireContinuation(rec),
          resumeHint: `loop__resume({ continuationId: "${rec.id}" })`,
        }))
    : [];
  // A paused call that waits for the user (a sign-in, a key, a form) is active work: it belongs in `waiting`,
  // not only in connectionsNeedingAuth. Otherwise an agent that follows nextStep tells the user nothing waits.
  for (const c of activeContinuations) {
    if (c.status !== 'needs_user' || c.approvalIds?.length) continue;
    if (waiting.some((w) => w.continuationId === c.continuationId)) continue;
    const auth = c.connectionId ? connectionsNeedingAuth.find((row) => row.connection === c.connectionId) : null;
    const url = c.url || auth?.url || null;
    waiting.push({
      kind: auth?.kind || (c.formKey ? 'capture' : 'sign_in'),
      what: c.summary || auth?.what || 'The user finishes a step',
      ...(c.connectionId ? { connection: c.connectionId } : {}),
      ...(url ? { url } : {}),
      continuationId: c.continuationId,
      resumeHint: c.resumeHint,
    });
    if (auth) connectionsNeedingAuth.splice(connectionsNeedingAuth.indexOf(auth), 1);
  }

  const rawAgents = fullWorkspaceManager
    ? await from(() => store.listAgents?.(), [])
    : manages && agentId
      ? (await from(() => store.listAgents?.(), [])).filter((agent) => agent?.parentAgentId === agentId)
      : [];
  const agents = rawAgents.map((agent) => {
    const lastSeenAt = activity?.lastSeen?.get?.(agent.id) || null;
    return {
      id: agent.id,
      name: safeLabel(agent.name || agent.id, 60),
      ...(agent.kind ? { kind: safeLabel(agent.kind, 40) } : {}),
      ...(fullWorkspaceManager ? { profile: agent.profile || 'all' } : {}),
      on: agent.enabled !== false,
      ...(agentId && agent.id === agentId ? { thisAgent: true } : {}),
      ...(agent.parentAgentId ? { parentAgentId: agent.parentAgentId } : {}),
      ...(lastSeenAt ? { lastSeenAt } : {}),
    };
  });
  const plan = manages && workspaceId && typeof hasPlan === 'function' ? await from(() => hasPlan(workspaceId), null) : null;

  const waitingOffset = Number.isInteger(offset) && offset >= 0 ? offset : 0;
  const waitingLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 100) : WAITING_ROWS;
  const waitingPage = waiting.slice(waitingOffset, waitingOffset + waitingLimit);
  const hasMoreWaiting = waiting.length > waitingOffset + waitingPage.length;
  // The totals describe the whole answer: `counts` has one number for each list, `total` adds them up and
  // `returned` counts the rows sent. Only `waiting` pages (truncated, nextOffset).
  const lists = { waiting, connectionsNeedingAuth, continuations: activeContinuations, calls, agents, computers: devices };
  const counts = Object.fromEntries(Object.entries(lists)
    .filter(([name, rows]) => name === 'waiting' || rows.length > 0)
    .map(([name, rows]) => [name, rows.length]));
  const total = Object.values(counts).reduce((sum, n) => sum + n, 0);

  return searchResult({
    type: 'status',
    total,
    returned: total - waiting.length + waitingPage.length,
    counts,
    ...(hasMoreWaiting ? { truncated: true, nextOffset: waitingOffset + waitingPage.length } : {}),
    ...(log?.nextSince ? { cursor: log.nextSince } : {}),
    waiting: waitingPage,
    ...(connectionsNeedingAuth.length > 0 ? { connectionsNeedingAuth } : {}),
    ...(activeContinuations.length > 0 ? { continuations: activeContinuations } : {}),
    ...(calls.length > 0 ? { calls } : {}),
    ...(agents.length > 0 ? { agents } : {}),
    ...(devices.length > 0
      ? {
          computers: devices.map((device) => ({
            id: device.id,
            name: safeLabel(device.name || device.id, 60),
            online: device.online === true,
            ...(device.online !== true && device.lastSeenAt ? { lastSeenAt: device.lastSeenAt } : {}),
            ...computerPage(device.id),
          })),
          computersNote: 'The owner adds the accounts of a computer to Loop on the page of that computer (url).',
        }
      : {}),
    ...(typeof plan === 'boolean' ? { plan: plan ? 'active' : 'none' } : {}),
    ...(ownerPages ? { ownerPages } : {}),
    nextStep: waiting.length === 0 && activeContinuations.length === 0
      ? owner
        ? `Nothing actively waits for the user.${connectionsNeedingAuth.length > 0 ? ' Only mention connectionsNeedingAuth if relevant to the current task or if the user asked about workspace status.' : ''} For owner-only settings (Plan, Computers, Approval rules, People, Activity), give the matching url from ownerPages.`
        : ownerPages
          ? `Nothing from this agent actively waits for the user.${connectionsNeedingAuth.length > 0 ? ' Only mention connectionsNeedingAuth if relevant to the current task or if the user asked about workspace status.' : ''} For owner-only settings (Plan, Computers, Approval rules, People, Activity), give the matching url from ownerPages.`
          : 'Nothing from this agent actively waits for the user.'
      : access?.memberAgent
        ? 'Tell the user what waits. The owner of this Loop does it there.'
        : activeContinuations.length > 0
          ? 'Tell the user what waits in `waiting`, with the url of each row. After the user finishes, call loop__resume({ continuationId }) to resume paused work. For owner-only settings, give the matching url from ownerPages.'
          : 'Tell the user what waits in `waiting`, with the url of each row. After an approval, resume with loop__resume({ continuationId }) or send the same call again. For owner-only settings (Plan, Computers, Approval rules, People, Activity), give the matching url from ownerPages.',
  });
}
