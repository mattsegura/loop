// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// GET/PATCH /api/onboarding: where the owner is in the first-run setup (Onboarding v3), and the
// "For you" list on Home after it. The state is kept for each workspace in onboarding.json, so a
// second browser or device resumes at the same step, and a Stripe return lands on the right step.
//
// A workspace that was in use before this file existed (it has an agent or a connection) is marked
// done on its first read. It never sees the setup or a For you list that it did not ask for.

import { createHash } from 'node:crypto';
import path from 'node:path';
import { atomicWriteFile, createWriteQueue, readJsonWithBackup } from '../json-file-store.mjs';
import { readJsonBody, sendJson } from '../http/transport.mjs';

export const ONBOARDING_VERSION = 3;
// The order of the steps. plan and trial are only for a hosted Loop with billing; trial only after a
// paid checkout. done is the end: the setup does not show again.
export const ONBOARDING_STEPS = Object.freeze(['holds', 'look', 'plan', 'trial', 'agent', 'ready', 'done']);
export const ONBOARDING_LOOKS = Object.freeze(['midnight', 'ivory', 'paper', 'night', 'moss', 'tide', 'graphite']);
export const ONBOARDING_PLANS = Object.freeze(['free', 'pro', 'team']);
const OPTIONAL_STEPS = new Set(['plan', 'trial']);
const PAID_PLANS = new Set(['pro', 'team']);
const AGENT_ID_RE = /^[a-z0-9_]{1,80}$/;
const FILE = 'onboarding.json';
const SAVE_TOOL_RE = /(?:^|__)save(?:$|[_./])/i;

export class OnboardingError extends Error {
  constructor(message, status = 400, code = 'ONBOARDING_INVALID') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const queues = new Map();
function queueFor(file) {
  let q = queues.get(file);
  if (!q) {
    q = createWriteQueue();
    queues.set(file, q);
  }
  return q;
}

const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const indexOf = (step) => ONBOARDING_STEPS.indexOf(step);

export function freshOnboarding(now = new Date().toISOString()) {
  return {
    version: ONBOARDING_VERSION,
    step: 'holds',
    look: null,
    autoNight: null,
    planChoice: null,
    agentId: null,
    agentName: null,
    agentConnectedAt: null,
    legacy: false,
    startedAt: now,
    completedAt: null,
    dismissedAt: null,
    forYou: { hiddenAt: null, addedAt: null },
    updatedAt: now,
  };
}

// The state as read from disk, with every field in place and nothing unknown.
export function normalizeOnboarding(raw) {
  const base = freshOnboarding(isObj(raw) && typeof raw.startedAt === 'string' ? raw.startedAt : undefined);
  if (!isObj(raw)) return base;
  const str = (v) => (typeof v === 'string' && v ? v.slice(0, 80) : null);
  const rawStep = raw.step === 'welcome' ? 'holds' : raw.step;
  return {
    ...base,
    step: ONBOARDING_STEPS.includes(rawStep) ? rawStep : base.step,
    look: ONBOARDING_LOOKS.includes(raw.look) ? raw.look : null,
    autoNight: typeof raw.autoNight === 'boolean' ? raw.autoNight : null,
    planChoice: ONBOARDING_PLANS.includes(raw.planChoice) ? raw.planChoice : null,
    agentId: typeof raw.agentId === 'string' && AGENT_ID_RE.test(raw.agentId) ? raw.agentId : null,
    agentName: str(raw.agentName),
    agentConnectedAt: str(raw.agentConnectedAt),
    legacy: raw.legacy === true,
    completedAt: str(raw.completedAt),
    dismissedAt: str(raw.dismissedAt),
    forYou: {
      hiddenAt: str(raw.forYou?.hiddenAt),
      addedAt: str(raw.forYou?.addedAt),
    },
    updatedAt: str(raw.updatedAt) || base.updatedAt,
  };
}

// Can the setup move from one step to another? Back is always allowed. Forward goes one step at a
// time, and may jump over the optional steps (plan and trial). trial needs a paid plan choice.
// done is reached only from ready (or with dismiss, which is a separate field).
export function canMoveStep(from, to, { planChoice = null } = {}) {
  const a = indexOf(from);
  const b = indexOf(to);
  if (a < 0 || b < 0) return false;
  if (to === 'trial' && !PAID_PLANS.has(planChoice)) return false;
  if (to === 'done') return from === 'ready' || from === 'done';
  if (b <= a) return true;
  for (let i = a + 1; i < b; i += 1) {
    if (!OPTIONAL_STEPS.has(ONBOARDING_STEPS[i])) return false;
  }
  return true;
}

// What the workspace has now: its agents (with when each was last seen), its own connections (not
// the built-in ones) and the first tool call an agent made. Same counts as GET /api/setup/status.
export async function onboardingSnapshot({ store, activity }) {
  const [agents, connections, recent] = await Promise.all([
    store?.listAgents ? store.listAgents() : [],
    store?.list ? store.list({ clone: false }) : [],
    activity?.list ? activity.list({ limit: 100 }) : [],
  ]);
  const lastSeen = typeof activity?.lastSeenMap === 'function' ? activity.lastSeenMap() : activity?.lastSeen;
  const rows = (Array.isArray(agents) ? agents : []).map((a) => ({
    id: a.id,
    name: a.name,
    kind: a.kind || 'other',
    lastSeenAt: lastSeen?.get?.(a.id) || null,
  }));
  const own = (Array.isArray(connections) ? connections : []).filter(Boolean);
  const calls = (Array.isArray(recent) ? recent : []).filter((e) => e && (e.method === 'tools/call' || e.method === 'run'));
  // "Have your agent add something": a save (loop__save, or a save tool of a connection) that worked.
  const added = calls.some((e) => e.ok !== false && SAVE_TOOL_RE.test(String(e.target || e.tool || '')));
  return { agents: rows, connections: own.length, firstCall: calls.length > 0, added };
}

// The four steps of For you on Home. Each one ticks from real data.
export function forYouOf(state, snapshot) {
  const seen = (snapshot?.agents || []).filter((a) => a.lastSeenAt);
  const steps = [
    { id: 'agent', done: seen.length > 0 },
    { id: 'app', done: Number(snapshot?.connections) > 0 },
    { id: 'add', done: Boolean(snapshot?.added || state?.forYou?.addedAt) },
    { id: 'second', done: seen.length > 1 },
  ];
  const done = steps.filter((s) => s.done).length;
  const finished = Boolean(state?.completedAt || state?.dismissedAt);
  return {
    // Old workspaces never get it. A new one gets it after the setup, until it is hidden or all done.
    show: finished && !state?.legacy && !state?.forYou?.hiddenAt && done < steps.length,
    steps,
    done,
    total: steps.length,
    firstAgent: seen[0] ? { id: seen[0].id, name: seen[0].name, kind: seen[0].kind } : null,
  };
}

// A short id for the account, so the browser can keep a copy for each account (not one per browser).
export function accountKeyOf(workspaceId) {
  return createHash('sha256').update(`loop-onboarding:${workspaceId || 'local'}`).digest('hex').slice(0, 16);
}

async function readState(file) {
  const read = await readJsonWithBackup(file, { validate: isObj });
  return read.missing ? null : normalizeOnboarding(read.data);
}

async function writeState(file, state) {
  await atomicWriteFile(file, JSON.stringify(state, null, 2) + '\n', { mode: 0o600, backup: true });
}

// An unlinked imessage placeholder created during /api/invites/claim does not make a new workspace "legacy".
function hasEstablishedAgent(snapshot) {
  return (snapshot?.agents || []).some((a) => a.kind !== 'imessage' || Boolean(a.lastSeenAt));
}

// The first read for a workspace: an old one (with real agents or connections) is done, a new one starts.
export async function loadOnboarding({ dataDir, snapshot }) {
  const file = path.join(dataDir, FILE);
  return queueFor(file)(async () => {
    const have = await readState(file);
    const established = hasEstablishedAgent(snapshot) || Number(snapshot?.connections) > 0;
    const hasUnlinkedSms = (snapshot?.agents || []).some((a) => a.kind === 'imessage' && !a.lastSeenAt);
    if (have) {
      // Repair newly invited workspaces that were wrongly marked legacy by an unlinked imessage agent.
      if (have.legacy === true && !have.dismissedAt && !established && hasUnlinkedSms) {
        const repaired = freshOnboarding(new Date().toISOString());
        await writeState(file, repaired);
        return repaired;
      }
      return have;
    }
    const now = new Date().toISOString();
    const state = freshOnboarding(now);
    if (established) {
      Object.assign(state, { step: 'done', legacy: true, completedAt: now });
    }
    await writeState(file, state);
    return state;
  });
}

// Applies one PATCH body to the state. Throws OnboardingError for a value that is not allowed.
export function applyOnboardingPatch(prev, body, now = new Date().toISOString()) {
  if (!isObj(body)) throw new OnboardingError('Send a JSON object.');
  const next = normalizeOnboarding(prev);
  const finished = Boolean(next.completedAt || next.dismissedAt);

  if (body.replay === true) {
    Object.assign(next, { step: 'holds', completedAt: null, dismissedAt: null, legacy: false, startedAt: now });
  }
  if (body.look !== undefined) {
    if (!ONBOARDING_LOOKS.includes(body.look)) throw new OnboardingError('look must be midnight, ivory, paper, night, moss, tide or graphite.', 400, 'INVALID_LOOK');
    next.look = body.look;
  }
  if (body.autoNight !== undefined) {
    if (typeof body.autoNight !== 'boolean') throw new OnboardingError('autoNight must be true or false.', 400, 'INVALID_AUTO_NIGHT');
    next.autoNight = body.autoNight;
  }
  if (body.planChoice !== undefined) {
    if (body.planChoice !== null && !ONBOARDING_PLANS.includes(body.planChoice)) {
      throw new OnboardingError('planChoice must be free, pro or team.', 400, 'INVALID_PLAN');
    }
    next.planChoice = body.planChoice;
  }
  if (body.agentId !== undefined) {
    if (body.agentId !== null && (typeof body.agentId !== 'string' || !AGENT_ID_RE.test(body.agentId))) {
      throw new OnboardingError('agentId is not valid.', 400, 'INVALID_AGENT');
    }
    next.agentId = body.agentId;
  }
  if (body.agentName !== undefined) {
    next.agentName = typeof body.agentName === 'string' && body.agentName.trim() ? body.agentName.trim().slice(0, 80) : null;
  }
  if (body.agentConnected === true && !next.agentConnectedAt) next.agentConnectedAt = now;
  if (isObj(body.forYou)) {
    if (body.forYou.hidden !== undefined) next.forYou.hiddenAt = body.forYou.hidden === true ? now : null;
    if (body.forYou.added === true && !next.forYou.addedAt) next.forYou.addedAt = now;
  }
  if (body.step !== undefined) {
    if (!ONBOARDING_STEPS.includes(body.step)) throw new OnboardingError('Unknown step.', 400, 'INVALID_STEP');
    if (finished && body.replay !== true && body.step !== next.step) {
      throw new OnboardingError('Setup is finished. Send replay: true to start it again.', 409, 'ONBOARDING_DONE');
    }
    if (!canMoveStep(next.step, body.step, { planChoice: next.planChoice })) {
      throw new OnboardingError(`Cannot go from ${next.step} to ${body.step}.`, 409, 'INVALID_TRANSITION');
    }
    next.step = body.step;
    if (body.step === 'done' && !next.completedAt) next.completedAt = now;
  }
  if (body.complete === true) {
    if (!finished && next.step !== 'ready' && next.step !== 'done') {
      throw new OnboardingError('Finish the steps first, or send dismiss: true to skip them.', 409, 'INVALID_TRANSITION');
    }
    next.step = 'done';
    next.completedAt ||= now;
  }
  if (body.dismiss === true && !finished) {
    next.step = 'done';
    next.dismissedAt = now;
  }
  next.updatedAt = now;
  return next;
}

export function onboardingPayload(state, snapshot, { workspaceId, mcpUrl, hosted }) {
  return {
    onboarding: state,
    needsOnboarding: !state.completedAt && !state.dismissedAt,
    account: accountKeyOf(workspaceId),
    hosted: Boolean(hosted),
    mcpUrl: mcpUrl || null,
    setup: snapshot,
    forYou: forYouOf(state, snapshot),
  };
}

export async function handleOnboardingRoute(req, res, { pathname, method, dataDir, workspaceId, mcpUrl, hosted = false, store, activity, onOwnerNameChange = null, posthog = null }) {
  if (pathname !== '/api/onboarding') return false;
  if (method !== 'GET' && method !== 'PATCH') {
    sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, PATCH' });
    return true;
  }
  const file = path.join(dataDir, FILE);
  const snapshot = await onboardingSnapshot({ store, activity });
  const meta = { workspaceId, mcpUrl, hosted };
  if (method === 'GET') {
    const state = await loadOnboarding({ dataDir, snapshot });
    sendJson(res, 200, onboardingPayload(state, snapshot, meta));
    return true;
  }
  const body = await readJsonBody(req);
  await loadOnboarding({ dataDir, snapshot });
  try {
    let beforeState = null;
    const state = await queueFor(file)(async () => {
      beforeState = await readState(file);
      const next = applyOnboardingPatch(beforeState, body);
      await writeState(file, next);
      return next;
    });
    if (posthog?.enabled) {
      const wsKey = workspaceId || 'local';
      if (!beforeState?.completedAt && state?.completedAt) {
        posthog.capture('onboarding_completed', {
          workspaceId: wsKey,
          props: {
            step: String(state.step || 'done'),
            ...(state.planChoice ? { plan_choice: String(state.planChoice) } : {}),
            ...(state.look ? { look: String(state.look) } : {}),
            hosted: Boolean(hosted),
          },
        });
      } else if (!beforeState?.dismissedAt && state?.dismissedAt) {
        posthog.capture('onboarding_dismissed', {
          workspaceId: wsKey,
          props: {
            step: String(beforeState?.step || state.step || ''),
            hosted: Boolean(hosted),
          },
        });
      } else if (body?.step && body.step !== beforeState?.step) {
        posthog.capture('onboarding_step_updated', {
          workspaceId: wsKey,
          props: {
            step: String(state.step || ''),
            ...(state.planChoice ? { plan_choice: String(state.planChoice) } : {}),
            ...(state.look ? { look: String(state.look) } : {}),
            hosted: Boolean(hosted),
          },
        });
      }
    }
    if (typeof body?.ownerName === 'string') {
      const cleanOwnerName = body.ownerName
        .replace(/[\u0000-\u001f\u007f<>]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 80);
      if (cleanOwnerName) {
        if (typeof store?.updateSettings === 'function') {
          await store.updateSettings({ ownerName: cleanOwnerName });
        }
        if (typeof onOwnerNameChange === 'function') {
          await Promise.resolve(onOwnerNameChange(cleanOwnerName)).catch(() => {});
        }
      }
    }
    sendJson(res, 200, onboardingPayload(state, snapshot, meta));
  } catch (err) {
    if (!(err instanceof OnboardingError)) throw err;
    sendJson(res, err.status, { error: err.message, code: err.code });
  }
  return true;
}
