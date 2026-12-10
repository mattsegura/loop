// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { readJsonBody, sendJson } from '../http/transport.mjs';
import { resolveSpecDecisionOption, sanitizeSpecValues } from '../approval-ui.mjs';
import { problemsOfMemory } from '../memory-provider.mjs';
import { DEFAULT_POLICIES, agentToolKey, alwaysAllowActionName, canAlwaysAllow, patchSetsGuard, paymentToolSignal, toolKindOf } from '../policies.mjs';
import { secretKindOf } from '../secret-kinds.mjs';
import { connectionSecretKeys, findSecretRefs } from '../secret-refs.mjs';
import { serviceKeyOf } from '../services.mjs';
import { INTAKE_REF_RE } from '../vault-intake.mjs';
import { DEFAULT_VAULT_LABEL } from '../vault-labels.mjs';

// The words of a Vault form type on the Needs you list.
const KEY_REQUEST_KIND = Object.freeze({ api_key: 'api_key', login: 'login', payment: 'card', note: 'note' });

// "origin:https://api.stripe.com" or "api:api.stripe.com/v1" (lib/sink.mjs) as a host name for the page.
function destinationHost(dest) {
  const raw = String(dest || '').replace(/^(origin|api):/, '');
  if (!raw) return null;
  try {
    return new URL(raw.includes('://') ? raw : `https://${raw}`).host || null;
  } catch {
    return raw.split('/')[0].slice(0, 120) || null;
  }
}

// The other lists of "Needs you" (frame C3): open Vault forms, "Which account?" questions, computers that were
// offline for a call in the last hour, agents that Loop stopped, memory apps that do not answer, and apps that nobody
// lends any more. Owner session only (every /api route needs the owner's sign-in).
async function needsYouLists({ store, vault, memoryStore, approvalQueue, listComputers }) {
  const agentNames = new Map();
  const nameOf = async (id) => {
    if (!id) return null;
    if (!agentNames.has(id)) {
      const agent = typeof store?.getAgent === 'function' ? await store.getAgent(id).catch(() => null) : null;
      agentNames.set(id, agent ? agent.name || id : null);
    }
    return agentNames.get(id);
  };

  const keyRequests = [];
  const forms = typeof vault?.listCaptureRequests === 'function' ? vault.listCaptureRequests() : [];
  const asked = new Set(); // an agent that asks for the same key again is one row: its newest form
  for (const form of forms) {
    const same = form.agentId && !form.setup && form.label !== DEFAULT_VAULT_LABEL ? JSON.stringify([form.agentId, form.label, form.type, form.destination]) : form.ref;
    if (asked.has(same)) continue;
    asked.add(same);
    keyRequests.push({
      id: form.ref,
      agentId: form.agentId,
      agentName: await nameOf(form.agentId),
      key: form.label,
      kind: KEY_REQUEST_KIND[form.type] || 'api_key',
      destination: destinationHost(form.destination),
      purpose: form.purpose || '',
      setup: form.setup,
      createdAt: form.createdAt,
      expiresAt: form.expiresAt,
    });
  }

  const needsYou = approvalQueue?.needsYou || null;
  const accountChoices = [];
  for (const row of needsYou ? needsYou.list('account_choice') : []) {
    const agentName = await nameOf(row.agentId);
    const ids = Array.isArray(row.data?.options) ? row.data.options : [];
    const options = [];
    for (const connId of ids) {
      const conn = typeof store?.get === 'function' ? await store.get(String(connId)).catch(() => null) : null;
      if (conn && serviceKeyOf(conn) === row.subject) {
        options.push({ connId: conn.id, label: conn.accountLabel || conn.name || conn.id });
      }
    }
    // The agent or the accounts are gone: the question has no answer now.
    if (!agentName || options.length < 2) {
      needsYou.remove(row.id);
      continue;
    }
    accountChoices.push({
      id: row.id,
      agentId: row.agentId,
      agentName,
      service: row.data?.service || row.subject,
      serviceKey: row.subject,
      options,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    });
  }

  const offlineComputers = [];
  const offlineRows = needsYou ? needsYou.list('computer_offline') : [];
  if (offlineRows.length > 0) {
    const info = typeof listComputers === 'function' ? await Promise.resolve().then(() => listComputers()).catch(() => null) : null;
    const devices = new Map((Array.isArray(info?.devices) ? info.devices : []).map((d) => [String(d.id).toLowerCase(), d]));
    const byDevice = new Map();
    for (const row of offlineRows) {
      const device = devices.get(row.subject) || null;
      // The computer is back: Loop can reach it, so nothing waits for the owner.
      if (device?.online === true) {
        needsYou.remove(row.id);
        continue;
      }
      const agentName = await nameOf(row.agentId);
      const entry = byDevice.get(row.subject) || {
        deviceId: row.subject,
        name: device?.name || row.data?.computer || 'A computer',
        lastSeenAt: device?.lastSeenAt || null,
        agents: [],
        lastRefusedAt: row.updatedAt,
      };
      if (agentName && !entry.agents.includes(agentName)) entry.agents.push(agentName);
      if (row.updatedAt > entry.lastRefusedAt) entry.lastRefusedAt = row.updatedAt;
      byDevice.set(row.subject, entry);
    }
    offlineComputers.push(...byDevice.values());
  }

  const stoppedAgents = [];
  for (const row of needsYou ? needsYou.list('agent_stuck') : []) {
    const agent = await store.getAgent(row.agentId).catch(() => null);
    if (agent && agent.enabled !== false) stoppedAgents.push({ id: row.id, agentId: agent.id, agentName: agent.name || agent.id, stoppedAt: row.createdAt });
    else needsYou.remove(row.id); // it is off, or gone: there is nothing to answer
  }
  const lentEnded = (needsYou ? needsYou.list('lent_ended') : []).filter(({ data }) => data.agents?.length).map(({ id, data }) => ({ id, app: data.app, by: data.by, agents: data.agents }));
  const memoryProblems = (await problemsOfMemory(memoryStore)).map(({ connectionId, scopes }) => ({ connectionId, scopes }));

  return { keyRequests, accountChoices, offlineComputers, stoppedAgents, lentEnded, memoryProblems };
}

// A Guard yes with no Vault PIN yet: the approval page lets the owner make one there and approve at once.
// The yes still needs that password, typed on the Loop page.
// The "always allow" that a decision asks for, as the page sends it.
function wantedAlways(body) {
  return typeof body?.alwaysAllow === 'string' ? body.alwaysAllow : null;
}

// Why the rule of an "always" was not saved, when the one yes still stands. The codes are stable: the page and the
// agents read them (`alwaysReason` in the answer of /approve and /decide).
export const ALWAYS_NOT_SAVED = Object.freeze({
  notOffered: 'not_offered', // this question has no such rule: Guard, another kind of rule, or a scope that Loop does not know
  agentGone: 'agent_gone', // the agent is not in Loop any more
  ruleRefused: 'rule_refused', // the rule would take something off Guard: only the owner does that, in Settings
  secretNotEligible: 'secret_not_eligible', // the key is gone, or it is the sign-in of an app
  secretLimit: 'secret_limit', // the key has too many places already
  saveFailed: 'save_failed', // the Vault could not write the places: nothing of the rule was saved
  accountUnavailable: 'account_unavailable', // Loop could not set "Other computers" of the account
});

const ALWAYS_SCOPES = new Set(['tool', 'connection', 'action', 'agent', 'secret', 'other_computers']);

// The rule that a yes asks for in plain words ("tool", "agent", ...), or null when it asks for none. `option` is
// the answer of a form (uiSpec) that the owner picked: it can carry a rule, too.
export function requestedAlways(body, option = null) {
  const wanted = option?.alwaysAllow || body?.alwaysAllow;
  if (wanted === true) return 'tool';
  if (typeof wanted !== 'string' || !wanted.trim()) return null;
  return ALWAYS_SCOPES.has(wanted.trim()) ? wanted.trim() : 'unknown';
}

// The answer of a yes. With a rule: as before. A rule that the owner asked for and that Loop did not save: the yes
// stands (one time), `alwaysAllowed` is false, and `alwaysReason` says why. The page must not send the yes again.
function approvalAnswer({ approval, alwaysAllowed, scope, action, alsoApproved, alsoApprovedIds, requested, notSaved }) {
  if (alwaysAllowed) {
    return {
      approval,
      alwaysAllowed: true,
      scope,
      ...(action ? { action } : {}),
      ...(scope === 'connection' || scope === 'action' ? { alsoApproved, alsoApprovedIds } : {}),
    };
  }
  if (!requested || approval?.status !== 'approved') return { approval };
  return { approval, alwaysAllowed: false, alwaysRequested: requested, alwaysReason: notSaved || ALWAYS_NOT_SAVED.notOffered };
}

// The places of the secrets that this call puts into a tool argument, when that is why Loop asks (the gateway
// keeps them with the question).
function secretPlacesOf(approval) {
  const detail = approval?.kind === 'run' && !approval.guard && approval.detail && typeof approval.detail === 'object' ? approval.detail : {};
  return String(detail.rule || '').startsWith('unbound_secret:') && Array.isArray(detail.secretPlaces) ? detail.secretPlaces : [];
}

// Did the owner say yes (an approval that is denied never widens a rule)?
function resolvedDecisionIsApprove(outcome) {
  return outcome?.ok === true && outcome.approval?.status === 'approved';
}

export function guardApprovalRefusalBody(body) {
  if (body?.code !== 'guard_no_password') return body;
  return {
    ...body,
    error: 'Guard needs a Vault PIN. Create one on this approval, then approve with it.',
    setUpHere: true,
  };
}

export async function handleApprovalsAndPoliciesRoute(req, res, ctx) {
  const {
    pathname,
    method,
    store,
    policyStore,
    vault,
    memoryStore,
    approvalQueue,
    activity,
    guardSetupRefusal,
    guardPasswordRefusal,
    vaultGuardRefusal,
    alwaysAllowRule,
    allowOtherComputers = null,
    listComputers = null,
    broadcastSse,
  } = ctx;

  // Why this request did not save the rule of its "always" (ALWAYS_NOT_SAVED); null while nothing refused it.
  let notSaved = null;
  const saveRule = async (patch) => {
    if (await alwaysAllowRule(patch)) return true;
    notSaved = ALWAYS_NOT_SAVED.ruleRefused;
    return false;
  };

  // Approvals API
  if (pathname === '/api/approvals' && method === 'GET') {
    // `otherComputersAllow`: this Loop can set "Other computers" of a computer account to Allow from a card.
    sendJson(res, 200, {
      pending: approvalQueue.listPending(),
      otherComputersAllow: typeof allowOtherComputers === 'function',
      ...(await needsYouLists({ store, vault, memoryStore, approvalQueue, listComputers })),
    });
    return true;
  }

  // "Which account?": the owner picks the account; it becomes the choice of that agent for the service (the same
  // field as the agent page). No call waits for this: the next call of the agent uses the account.
  const accountChoiceMatch = pathname.match(/^\/api\/approvals\/account-choices\/([^/]+)$/);
  if (accountChoiceMatch && (method === 'POST' || method === 'DELETE')) {
    const needsYou = approvalQueue.needsYou;
    const row = needsYou ? needsYou.get(accountChoiceMatch[1]) : null;
    if (!row || row.kind !== 'account_choice') {
      sendJson(res, 404, { error: 'This question is closed.' });
      return true;
    }
    if (method === 'DELETE') {
      needsYou.remove(row.id);
      sendJson(res, 200, { ok: true });
      return true;
    }
    const body = await readJsonBody(req);
    const connId = typeof body?.connId === 'string' ? body.connId.trim() : '';
    const agent = row.agentId && typeof store.getAgent === 'function' ? await store.getAgent(row.agentId) : null;
    if (!agent) {
      needsYou.remove(row.id);
      sendJson(res, 404, { error: 'The agent is not in Loop any more.' });
      return true;
    }
    const conn = connId ? await store.get(connId) : null;
    if (!conn || serviceKeyOf(conn) !== row.subject) {
      sendJson(res, 400, { error: 'Pick one of the accounts of this service.' });
      return true;
    }
    await store.updateAgent(agent.id, { accountChoice: { ...(agent.accountChoice || {}), [row.subject]: conn.id } });
    needsYou.remove(row.id);
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'agent/account-choice',
      target: `${agent.id} ${row.subject} ${conn.id}`,
      ok: true,
    });
    broadcastSse('agents', { at: Date.now() });
    const label = conn.accountLabel || conn.name || conn.id;
    sendJson(res, 200, {
      ok: true,
      agentId: agent.id,
      serviceKey: row.subject,
      connId: conn.id,
      message: `${agent.name || 'The agent'} uses ${label} now. It can try again.`,
    });
    return true;
  }

  // A key request (an open Vault form). "open" gives the owner a new id of the same form; the agent's link keeps
  // working. DELETE says no: the form closes and its link stops working.
  const keyRequestMatch = pathname.match(/^\/api\/approvals\/key-requests\/([0-9a-f]{64})(\/open)?$/);
  if (keyRequestMatch && ((method === 'POST' && keyRequestMatch[2]) || (method === 'DELETE' && !keyRequestMatch[2]))) {
    const ref = keyRequestMatch[1];
    if (!INTAKE_REF_RE.test(ref) || typeof vault?.reopenCaptureRequest !== 'function') {
      sendJson(res, 404, { error: 'This request is closed.' });
      return true;
    }
    if (method === 'POST') {
      const formId = vault.reopenCaptureRequest(ref);
      if (!formId) {
        sendJson(res, 410, { error: 'This request is closed.' });
        return true;
      }
      sendJson(res, 200, { captureHash: `#vault?capture=${formId}` });
      return true;
    }
    const removed = vault.dismissCaptureRequest(ref);
    if (removed) {
      activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'vault/request-dismiss', target: ref.slice(0, 12), ok: true });
    }
    sendJson(res, removed ? 200 : 404, removed ? { ok: true } : { error: 'This request is closed.' });
    return true;
  }

  // The owner closes the "could not reach" row of a computer.
  const offlineMatch = pathname.match(/^\/api\/approvals\/offline-computers\/(dev_[a-f0-9]{16})$/);
  if (offlineMatch && method === 'DELETE') {
    const needsYou = approvalQueue.needsYou;
    let removed = 0;
    for (const row of needsYou ? needsYou.list('computer_offline') : []) {
      if (row.subject === offlineMatch[1] && needsYou.remove(row.id)) removed += 1;
    }
    sendJson(res, 200, { ok: true, removed });
    return true;
  }

  // The owner closes a line: an agent that Loop stopped goes on (it made one call over and over), or the owner read
  // that nobody lends an app any more.
  const needMatch = pathname.match(/^\/api\/approvals\/needs\/([^/]+)$/);
  if (needMatch && method === 'DELETE') {
    const row = approvalQueue.needsYou?.get(needMatch[1]);
    if (row?.kind !== 'agent_stuck' && row?.kind !== 'lent_ended') {
      sendJson(res, 404, { error: 'This is closed already.' });
      return true;
    }
    approvalQueue.needsYou.remove(row.id);
    if (row.kind === 'agent_stuck') activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'agent/go-on', target: row.agentId, ok: true });
    sendJson(res, 200, { ok: true });
    return true;
  }

  // "Always allow" on a call that waits because "Other computers" of the account is Ask: the owner sets that
  // account to Allow. It is not a policy rule (canAlwaysAllow stays false for it): only this explicit choice of
  // the owner on the Loop page changes the level, and never for a Guard call.
  async function allowFromOtherComputers(approval, wanted) {
    if (wanted !== 'other_computers' || typeof allowOtherComputers !== 'function') return false;
    const detail = approval?.detail && typeof approval.detail === 'object' ? approval.detail : {};
    if (approval?.kind !== 'run' || approval.guard || detail.rule !== 'remote_access:ask_approval') return false;
    const connId = typeof detail.connectionId === 'string' ? detail.connectionId : '';
    if (!connId || !(await allowOtherComputers(connId).catch(() => false))) {
      if (connId) notSaved = ALWAYS_NOT_SAVED.accountUnavailable;
      return false;
    }
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'approval/always-allow',
      target: `${connId} other computers (${approval.id})`,
      ok: true,
    });
    return true;
  }

  // "Always let Codex send an email": a rule for that agent and that tool. Only an agent of the owner gets one.
  async function allowForAgent(approval, wanted) {
    if (wanted !== 'agent' || !canAlwaysAllow(approval) || !approval.target.includes('__')) return false;
    const agent = approval.agentId ? await store.getAgent(approval.agentId) : null;
    if (!agent) {
      notSaved = ALWAYS_NOT_SAVED.agentGone;
      return false;
    }
    if (!(await saveRule({ agentTools: { [agentToolKey(agent.id, approval.target)]: 'auto' } }))) return false;
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'approval/always-allow',
      target: `${approval.target} (${approval.id})`,
      ok: true,
    });
    broadcastSse('policies', { target: approval.target, at: Date.now() });
    return true;
  }

  // "Always let agents put the Stripe key there": the PIN comes before such a yes, as for each place of a secret.
  async function alwaysRefusal(approval, body) {
    if (wantedAlways(body) !== 'secret' || approval?.status !== 'pending') return null;
    for (const key of new Set(secretPlacesOf(approval).map((place) => place.key))) {
      const refusal = await vaultGuardRefusal(key, { argBindings: true, password: body.password });
      if (refusal) return refusal;
    }
    return null;
  }
  // One yes can put several Vault items into one call. Their new places are one change: the Vault checks every
  // item against what it holds now, under one lock, and writes one time. When one item cannot take its place (it
  // has the most places already, it is gone, an app signs in with it), no item gets one, so "one time" is true.
  async function allowSecretPlaces(approval, wanted) {
    const places = wanted === 'secret' ? secretPlacesOf(approval) : [];
    const keys = [...new Set(places.map((place) => place?.key))];
    if (!keys.length) return false;
    if (keys.some((key) => typeof key !== 'string' || !key)) {
      notSaved = ALWAYS_NOT_SAVED.secretNotEligible;
      return false;
    }
    let saved;
    try {
      const used = new Set((await store.list()).flatMap((conn) => [...connectionSecretKeys(conn)]));
      saved = await vault.addArgBindings(
        keys.map((key) => ({ key, bindings: places.filter((place) => place.key === key) })),
        { eligible: (meta) => secretKindOf(meta, used.has(meta.key)) !== 'connection_auth' },
      );
    } catch {
      notSaved = ALWAYS_NOT_SAVED.saveFailed; // the write did not go through: the Vault keeps what it had
      return false;
    }
    if (!saved?.ok) {
      notSaved = saved?.reason === 'limit' ? ALWAYS_NOT_SAVED.secretLimit // it has too many places already
        : saved?.reason === 'invalid' ? ALWAYS_NOT_SAVED.saveFailed // a place that the Vault cannot keep
          : ALWAYS_NOT_SAVED.secretNotEligible;
      return false;
    }
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'approval/always-allow',
      target: `${keys.join(', ')} → ${approval.target} (${approval.id})`,
      ok: true,
    });
    return true;
  }

  // Bulk approve or deny for pending non-Guard approvals (Guard always requires per-item password confirmation).
  if (pathname === '/api/approvals/decide-all' && method === 'POST') {
    const body = await readJsonBody(req);
    const decision = body?.decision === 'approve' || body?.decision === 'deny' ? body.decision : null;
    if (!decision) {
      sendJson(res, 400, { error: 'decision must be "approve" or "deny".' });
      return true;
    }
    // `ids` is the whole scope of the answer: only those questions, and none for an empty list (the page sends
    // the questions that it shows). Without `ids`, the answer is for every question that waits. An `ids` that is
    // there and is no list (`null` too) is an error: it never reads as "no `ids`", which is every question.
    if (body && typeof body === 'object' && Object.hasOwn(body, 'ids') && !Array.isArray(body.ids)) {
      sendJson(res, 400, { error: 'ids must be a list of approval ids.' });
      return true;
    }
    const idFilter = Array.isArray(body?.ids)
      ? new Set(body.ids.map((x) => (typeof x === 'string' ? x.trim() : '')).filter(Boolean))
      : null;
    const pending = idFilter && idFilter.size === 0 ? [] : approvalQueue.listPending();
    const decidedIds = [];
    let skippedGuard = 0;
    for (const item of pending) {
      if (idFilter && !idFilter.has(item.id)) continue;
      if (decision === 'approve' && item.guard) {
        skippedGuard += 1;
        continue;
      }
      const outcome = decision === 'approve' ? approvalQueue.approve(item.id) : approvalQueue.deny(item.id);
      if (!outcome.ok) continue;
      decidedIds.push(item.id);
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: decision === 'approve' ? 'approval/approve' : 'approval/deny',
        target: `${outcome.approval.target} (${item.id})`,
        ok: true,
      });
    }
    // `notDecidedIds`: the ids of the request that got no answer here (somebody answered first, the question ended,
    // or it is on Guard). The page says how many answers Loop took, not how many it sent.
    const notDecidedIds = idFilter ? [...idFilter].filter((id) => !decidedIds.includes(id)) : [];
    sendJson(res, 200, { ok: true, decision, count: decidedIds.length, decidedIds, skippedGuard, ...(idFilter ? { requested: idFilter.size, notDecidedIds } : {}) });
    return true;
  }

  const singleApprovalMatch = pathname.match(/^\/api\/approvals\/([^/]+)$/);
  if (singleApprovalMatch && method === 'GET') {
    let id;
    try {
      id = decodeURIComponent(singleApprovalMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid approval id.' });
      return true;
    }
    const approval = approvalQueue.get(id);
    if (!approval) {
      sendJson(res, 404, { error: 'Approval request not found.' });
      return true;
    }
    sendJson(res, 200, { approval });
    return true;
  }

  // After a no, or no answer in time: the owner lets exactly that call through after all, one time.
  const letMatch = pathname.match(/^\/api\/approvals\/(apr_[0-9a-f]+)\/let$/);
  if (letMatch && method === 'POST') {
    const [, id] = letMatch;
    const body = await readJsonBody(req);
    const over = approvalQueue.get(id);
    const guarded = Boolean(over && (over.guard || approvalQueue.findActive(over)?.guard));
    const refusal = guarded ? await guardPasswordRefusal(body, `${over.target} (${id})`) : null;
    if (refusal) {
      sendJson(res, refusal.status, guardApprovalRefusalBody(refusal.body));
      return true;
    }
    const outcome = approvalQueue.letOnce(id, { ownerConfirmed: guarded });
    if (!outcome.ok) {
      sendJson(res, outcome.status, { error: outcome.error });
      return true;
    }
    activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'approval/approve', target: `${over.target} (${outcome.approval.id})`, ok: true });
    sendJson(res, 200, { approval: outcome.approval });
    return true;
  }

  const decideApprovalMatch = pathname.match(/^\/api\/approvals\/([^/]+)\/decide$/);
  if (decideApprovalMatch && method === 'POST') {
    let id;
    try {
      id = decodeURIComponent(decideApprovalMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid approval id.' });
      return true;
    }
    const body = await readJsonBody(req);
    const existing = approvalQueue.get(id);
    if (!existing) {
      sendJson(res, 404, { error: 'Approval request not found.' });
      return true;
    }
    const opt = existing.uiSpec
      ? resolveSpecDecisionOption(existing.uiSpec, {
          optionId: body?.optionId || '',
          decision: body?.decision || '',
          alwaysAllow: body?.alwaysAllow ?? null,
        })
      : null;
    const resolvedDecision = opt?.decision || (body?.decision === 'approve' || body?.decision === 'deny' ? body.decision : null);
    if (!resolvedDecision) {
      sendJson(res, 400, { error: 'Invalid approval decision.' });
      return true;
    }
    const values = existing.uiSpec ? sanitizeSpecValues(existing.uiSpec, body?.values) : {};
    const resolution = {
      ...(opt?.optionId || body?.optionId ? { optionId: opt?.optionId || String(body.optionId) } : {}),
      ...(Object.keys(values).length > 0 ? { values } : {}),
    };
    const guarded = resolvedDecision === 'approve' && existing.guard && existing.status === 'pending';
    const refusal = guarded ? await guardPasswordRefusal(body, `${existing.target} (${id})`)
      : resolvedDecision === 'approve' ? await alwaysRefusal(existing, body) : null;
    if (refusal) {
      sendJson(res, refusal.status, guardApprovalRefusalBody(refusal.body));
      return true;
    }
    const outcome = resolvedDecision === 'approve'
      ? approvalQueue.approve(id, resolution, { ownerConfirmed: guarded })
      : approvalQueue.deny(id, resolution);
    if (!outcome.ok) {
      sendJson(res, outcome.status, {
        error: outcome.error,
        ...(outcome.approval ? { approval: outcome.approval } : {}),
      });
      return true;
    }
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: resolvedDecision === 'approve' ? 'approval/approve' : 'approval/deny',
      target: `${outcome.approval.target} (${id})`,
      ok: true,
    });
    let alwaysAllowed = false;
    let alwaysScope = null;
    let alwaysAction = null;
    let alsoApproved = 0;
    const alsoApprovedIds = [];
    const allowAction = alwaysAllowActionName(outcome.approval);
    const effectiveAlways = resolvedDecision === 'approve'
      ? (canAlwaysAllow(outcome.approval)
          ? (opt?.alwaysAllow || (body?.alwaysAllow === 'connection' ? 'connection' : body?.alwaysAllow === true || body?.alwaysAllow === 'tool' ? 'tool' : null))
          : (allowAction && (opt?.alwaysAllow === 'action' || body?.alwaysAllow === 'action') ? 'action' : null))
      : null;
    const approvalDetail =
      outcome.approval.detail && typeof outcome.approval.detail === 'object' ? outcome.approval.detail : {};
    const approvalConnId = typeof approvalDetail.connectionId === 'string' ? approvalDetail.connectionId : '';
    if (
      effectiveAlways === 'action' &&
      allowAction &&
      await saveRule({ actions: { [allowAction]: 'auto' } })
    ) {
      alwaysAllowed = true;
      alwaysScope = 'action';
      alwaysAction = allowAction;
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: 'approval/always-allow',
        target: `action:${allowAction} (${id})`,
        ok: true,
      });
      for (const other of approvalQueue.listPending()) {
        if (alwaysAllowActionName(other) !== allowAction) continue;
        if (!approvalQueue.approve(other.id).ok) continue;
        alsoApproved += 1;
        alsoApprovedIds.push(other.id);
        activity.record({
          agentId: null,
          agentName: 'Owner (dashboard)',
          method: 'approval/approve',
          target: `${other.target} (${other.id})`,
          ok: true,
        });
      }
      broadcastSse('policies', { target: `action:${allowAction}`, at: Date.now() });
    } else if (
      effectiveAlways === 'connection' &&
      outcome.approval.kind === 'run' &&
      approvalConnId &&
      String(approvalDetail.rule || '').startsWith('toolKind:') &&
      await saveRule({ connections: { [approvalConnId]: 'auto' } })
    ) {
      alwaysAllowed = true;
      alwaysScope = 'connection';
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: 'approval/always-allow',
        target: `${approvalConnId}__* (${id})`,
        ok: true,
      });
      for (const other of approvalQueue.listPending()) {
        const detail = other.detail && typeof other.detail === 'object' ? other.detail : {};
        if (other.kind !== 'run' || detail.connectionId !== approvalConnId) continue;
        if (!String(detail.rule || '').startsWith('toolKind:')) continue;
        if (!approvalQueue.approve(other.id).ok) continue;
        alsoApproved += 1;
        alsoApprovedIds.push(other.id);
        activity.record({
          agentId: null,
          agentName: 'Owner (dashboard)',
          method: 'approval/approve',
          target: `${other.target} (${other.id})`,
          ok: true,
        });
      }
      broadcastSse('policies', { target: approvalConnId, at: Date.now() });
    } else if (
      effectiveAlways === 'tool' &&
      outcome.approval.kind === 'run' &&
      typeof outcome.approval.target === 'string' &&
      outcome.approval.target.includes('__') &&
      await saveRule({ tools: { [outcome.approval.target]: 'auto' } })
    ) {
      alwaysAllowed = true;
      alwaysScope = 'tool';
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: 'approval/always-allow',
        target: `${outcome.approval.target} (${id})`,
        ok: true,
      });
      broadcastSse('policies', { target: outcome.approval.target, at: Date.now() });
    } else if (resolvedDecisionIsApprove(outcome) && await allowForAgent(outcome.approval, wantedAlways(body))) {
      alwaysAllowed = true;
      alwaysScope = 'agent';
    } else if (resolvedDecisionIsApprove(outcome) && await allowSecretPlaces(outcome.approval, wantedAlways(body))) {
      alwaysAllowed = true;
      alwaysScope = 'secret';
    } else if (resolvedDecisionIsApprove(outcome) && await allowFromOtherComputers(outcome.approval, wantedAlways(body))) {
      alwaysAllowed = true;
      alwaysScope = 'other_computers';
    }
    sendJson(res, 200, approvalAnswer({
      approval: outcome.approval,
      alwaysAllowed,
      scope: alwaysScope,
      action: alwaysAction,
      alsoApproved,
      alsoApprovedIds,
      requested: resolvedDecision === 'approve' ? requestedAlways(body, opt) : null,
      notSaved,
    }));
    return true;
  }

  const approveMatch = pathname.match(/^\/api\/approvals\/([^/]+)\/approve$/);
  if (approveMatch && method === 'POST') {
    let id;
    try {
      id = decodeURIComponent(approveMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid approval id.' });
      return true;
    }
    const body = await readJsonBody(req);
    const existing = approvalQueue.get(id);
    const guarded = existing?.guard === true && existing.status === 'pending';
    const refusal = guarded ? await guardPasswordRefusal(body, `${existing.target} (${id})`) : await alwaysRefusal(existing, body);
    if (refusal) {
      sendJson(res, refusal.status, guardApprovalRefusalBody(refusal.body));
      return true;
    }
    const outcome = approvalQueue.approve(id, null, { ownerConfirmed: guarded });
    if (!outcome.ok) {
      sendJson(res, outcome.status, {
        error: outcome.error,
        ...(outcome.approval ? { approval: outcome.approval } : {}),
      });
      return true;
    }
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'approval/approve',
      target: `${outcome.approval.target} (${id})`,
      ok: true,
    });
    let alwaysAllowed = false;
    let alwaysScope = null;
    let alwaysAction = null;
    let alsoApproved = 0;
    const alsoApprovedIds = [];
    const allowAction = alwaysAllowActionName(outcome.approval);
    const approvalDetail =
      outcome.approval.detail && typeof outcome.approval.detail === 'object' ? outcome.approval.detail : {};
    const approvalConnId = typeof approvalDetail.connectionId === 'string' ? approvalDetail.connectionId : '';
    if (
      body?.alwaysAllow === 'action' &&
      allowAction &&
      await saveRule({ actions: { [allowAction]: 'auto' } })
    ) {
      alwaysAllowed = true;
      alwaysScope = 'action';
      alwaysAction = allowAction;
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: 'approval/always-allow',
        target: `action:${allowAction} (${id})`,
        ok: true,
      });
      for (const other of approvalQueue.listPending()) {
        if (alwaysAllowActionName(other) !== allowAction) continue;
        if (!approvalQueue.approve(other.id).ok) continue;
        alsoApproved += 1;
        alsoApprovedIds.push(other.id);
        activity.record({
          agentId: null,
          agentName: 'Owner (dashboard)',
          method: 'approval/approve',
          target: `${other.target} (${other.id})`,
          ok: true,
        });
      }
      broadcastSse('policies', { target: `action:${allowAction}`, at: Date.now() });
    } else if (
      body?.alwaysAllow === 'connection' &&
      canAlwaysAllow(outcome.approval) &&
      approvalConnId &&
      String(approvalDetail.rule || '').startsWith('toolKind:') &&
      await saveRule({ connections: { [approvalConnId]: 'auto' } })
    ) {
      alwaysAllowed = true;
      alwaysScope = 'connection';
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: 'approval/always-allow',
        target: `${approvalConnId}__* (${id})`,
        ok: true,
      });
      for (const other of approvalQueue.listPending()) {
        const detail = other.detail && typeof other.detail === 'object' ? other.detail : {};
        if (other.kind !== 'run' || detail.connectionId !== approvalConnId) continue;
        if (!String(detail.rule || '').startsWith('toolKind:')) continue;
        if (!approvalQueue.approve(other.id).ok) continue;
        alsoApproved += 1;
        alsoApprovedIds.push(other.id);
        activity.record({
          agentId: null,
          agentName: 'Owner (dashboard)',
          method: 'approval/approve',
          target: `${other.target} (${other.id})`,
          ok: true,
        });
      }
      broadcastSse('policies', { target: approvalConnId, at: Date.now() });
    } else if (
      body?.alwaysAllow === true &&
      canAlwaysAllow(outcome.approval) &&
      typeof outcome.approval.target === 'string' &&
      outcome.approval.target.includes('__') &&
      await saveRule({ tools: { [outcome.approval.target]: 'auto' } })
    ) {
      alwaysAllowed = true;
      alwaysScope = 'tool';
      activity.record({
        agentId: null,
        agentName: 'Owner (dashboard)',
        method: 'approval/always-allow',
        target: `${outcome.approval.target} (${id})`,
        ok: true,
      });
      broadcastSse('policies', { target: outcome.approval.target, at: Date.now() });
    } else if (resolvedDecisionIsApprove(outcome) && await allowForAgent(outcome.approval, wantedAlways(body))) {
      alwaysAllowed = true;
      alwaysScope = 'agent';
    } else if (resolvedDecisionIsApprove(outcome) && await allowSecretPlaces(outcome.approval, wantedAlways(body))) {
      alwaysAllowed = true;
      alwaysScope = 'secret';
    } else if (resolvedDecisionIsApprove(outcome) && await allowFromOtherComputers(outcome.approval, wantedAlways(body))) {
      alwaysAllowed = true;
      alwaysScope = 'other_computers';
    }
    sendJson(res, 200, approvalAnswer({
      approval: outcome.approval,
      alwaysAllowed,
      scope: alwaysScope,
      action: alwaysAction,
      alsoApproved,
      alsoApprovedIds,
      requested: requestedAlways(body),
      notSaved,
    }));
    return true;
  }

  const denyMatch = pathname.match(/^\/api\/approvals\/([^/]+)\/deny$/);
  if (denyMatch && method === 'POST') {
    let id;
    try {
      id = decodeURIComponent(denyMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid approval id.' });
      return true;
    }
    const outcome = approvalQueue.deny(id);
    if (!outcome.ok) {
      sendJson(res, outcome.status, {
        error: outcome.error,
        ...(outcome.approval ? { approval: outcome.approval } : {}),
      });
      return true;
    }
    activity.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'approval/deny',
      target: `${outcome.approval.target} (${id})`,
      ok: true,
    });
    sendJson(res, 200, { approval: outcome.approval });
    return true;
  }

  // Policies API
  if (pathname === '/api/policies' && method === 'GET') {
    sendJson(res, 200, { policies: await policyStore.get(), defaults: DEFAULT_POLICIES });
    return true;
  }

  if (pathname === '/api/policies' && method === 'PATCH') {
    const { password, ...patch } = await readJsonBody(req);
    if (patchSetsGuard(patch)) {
      const refusal = await guardSetupRefusal();
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return true;
      }
    }
    // An argument rule that does not agree with its own examples: 400, with the rule and the example.
    const refuseRule = (err) => {
      if (err?.status !== 400) return false;
      sendJson(res, 400, {
        error: err.message,
        code: err.code || 'ARG_RULE_INVALID',
        ...(err.rule ? { rule: err.rule } : {}),
        ...(err.example ? { example: err.example } : {}),
      });
      return true;
    };
    let policies;
    try {
      policies = await policyStore.update(patch, { clearRecovery: true });
    } catch (err) {
      if (refuseRule(err)) return true;
      if (err?.code !== 'guard_password') throw err;
      const refusal = await guardPasswordRefusal({ password }, 'policies');
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return true;
      }
      try {
        policies = await policyStore.update(patch, { ownerConfirmed: true, clearRecovery: true });
      } catch (confirmedErr) {
        if (refuseRule(confirmedErr)) return true;
        throw confirmedErr;
      }
    }
    sendJson(res, 200, { policies });
    return true;
  }

  // What the policy rules decide for one call, and every rule that took part (the owner only). It changes
  // nothing, asks nobody and runs no tool. It reads no secret value: only the name, the type and the approval
  // mode of each Vault item that the call uses. The arguments do not come back in the answer.
  if (pathname === '/api/policies/check') {
    if (method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
      return true;
    }
    const body = await readJsonBody(req);
    const connectionId = String(body?.connectionId ?? body?.connection ?? '').trim();
    const toolName = String(body?.tool ?? body?.toolName ?? '').trim();
    const args = body?.args ?? body?.arguments ?? {};
    if (!connectionId || !toolName) {
      sendJson(res, 400, { error: 'connectionId and tool are necessary.' });
      return true;
    }
    if (args === null || typeof args !== 'object' || Array.isArray(args)) {
      sendJson(res, 400, { error: 'args must be a JSON object.' });
      return true;
    }
    const conn = await store.get(connectionId);
    if (!conn) {
      sendJson(res, 404, { error: `Connection "${connectionId}" not found.` });
      return true;
    }
    const tool = (Array.isArray(conn.tools) ? conn.tools : []).find((t) => t && t.name === toolName) || null;
    const secrets = [];
    const missingSecrets = [];
    for (const key of new Set([...connectionSecretKeys(conn), ...findSecretRefs(args)])) {
      const meta = vault ? await vault.getMeta(key).catch(() => null) : null;
      if (meta) secrets.push({ key: meta.key || key, type: meta.type || 'api_key', approval: meta.approval || 'inherit' });
      else missingSecrets.push(key);
    }
    const result = await policyStore.evaluateRun({ conn, toolName, referencedSecrets: secrets, args });
    sendJson(res, 200, {
      ok: true,
      connectionId: conn.id,
      connectionName: conn.name || conn.id,
      tool: toolName,
      toolKey: `${conn.id}__${toolName}`,
      toolKnown: Boolean(tool),
      toolKind: toolKindOf(tool?.annotations),
      payment: paymentToolSignal({ toolName, tool, conn }) || null,
      decision: result.decision,
      ...(result.guard ? { guard: true } : {}),
      reason: result.reason,
      source: result.source,
      matched: result.matched,
      secrets,
      ...(missingSecrets.length ? { missingSecrets } : {}),
      note: 'Policy rules only. A call by an agent can also stop for the approval settings of that agent, a Step-up credential, a secret that is not bound to the argument, or a row rule.',
    });
    return true;
  }

  return false;
}
