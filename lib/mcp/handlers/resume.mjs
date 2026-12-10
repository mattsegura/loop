// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop__resume`: universal resumption, status inspection, and cancellation for paused Continuations
// (`cont_...`) across approvals, connection OAuth/API key recovery, hub app sign-ins, `$from` batches,
// and Vault capture forms.

import { APPROVAL_DENIED_NEXT_STEP, CONTINUATION_RUNNING, CONTINUATION_WAIT, RUN_CONTINUATION, expireOrphanedContinuations, isContinuationId, continuationCallerOf, continuationStoreFor, wireContinuation } from '../continuations.mjs';
import { MAX_WAIT_S } from '../tool-schemas.mjs';
import { detectBatchPause, textResult } from '../tool-naming.mjs';

const POLL_MS = 500;
const HUB_SYNC_INTERVAL_MS = 3_500;

function sleep(ms, signal) {
  if (signal?.aborted || ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    let timer = null;
    const done = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      signal?.removeEventListener?.('abort', done);
      resolve();
    };
    timer = setTimeout(done, ms);
    signal?.addEventListener?.('abort', done, { once: true });
  });
}

function clampWaitMs(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(Math.floor(n * 1000), MAX_WAIT_S * 1000);
}

async function checkApprovalReadiness(approvalQueue, approvalIds, { agentId = null, waitMs = 0, signal = null } = {}) {
  if (!approvalIds?.length || !approvalQueue) return { state: 'expired' };
  const deadline = Date.now() + waitMs;
  while (true) {
    let anyPending = false;
    let firstPending = null;
    for (const aid of approvalIds) {
      const rec = typeof approvalQueue.get === 'function' ? approvalQueue.get(aid) : null;
      if (!rec) return { state: 'expired', approvalId: aid };
      if (rec.status === 'denied') return { state: 'denied', approvalId: aid, reason: rec.decisionReason || 'Denied by owner.' };
      if (rec.status === 'expired') return { state: 'expired', approvalId: aid };
      if (rec.status === 'pending') {
        anyPending = true;
        if (!firstPending) firstPending = rec;
      }
    }
    if (!anyPending) return { state: 'ready' };
    const left = deadline - Date.now();
    if (left <= 0 || signal?.aborted) {
      return { state: 'pending', approval: firstPending };
    }
    if (typeof approvalQueue.waitForDecision === 'function' && firstPending?.id) {
      const waitRes = await approvalQueue
        .waitForDecision(firstPending.id, {
          agentId,
          timeoutMs: Math.min(left, 5_000),
          signal,
        })
        .catch(() => null);
      if (!waitRes || waitRes.status === 'not_found' || waitRes.closed || (waitRes.status === 'pending' && !waitRes.timedOut && !waitRes.aborted)) {
        const after = typeof approvalQueue.get === 'function' ? approvalQueue.get(firstPending.id) : null;
        if (!after || after.status !== 'pending') continue;
        const remaining = deadline - Date.now();
        if (remaining <= 0 || signal?.aborted) {
          return { state: 'pending', approval: after };
        }
        await sleep(Math.min(remaining, POLL_MS), signal);
      }
    } else {
      await sleep(Math.min(left, POLL_MS), signal);
    }
  }
}

async function checkSignInReadiness(store, pool, connId, { waitMs = 0, signal = null } = {}) {
  if (!connId || !store) return { state: 'ready' };
  const deadline = Date.now() + waitMs;
  let lastSyncAttempt = 0;
  while (true) {
    let conn = await store.get(connId).catch(() => null);
    if (!conn) return { state: 'expired', reason: `Connection "${connId}" no longer exists.` };
    if (!conn.authRequired) return { state: 'ready', conn };
    // A mark with no evidence behind it is checked without credentials, at most once in a few minutes
    // (lib/mcp-client.mjs: recheckSignIn).
    if (pool && typeof pool.recheckSignIn === 'function') {
      conn = (await pool.recheckSignIn(conn)) || conn;
      if (!conn.authRequired) return { state: 'ready', conn };
    }
    // Hub connections (e.g. Composio extracted apps) and in-place Vault key rotations do not always hit
    // Loop's /oauth/callback; re-sync periodically while waiting so waitSeconds finishes promptly.
    const needsActiveSync = conn.transport === 'hub' || conn.transport === 'rest' || conn.transport === 'openapi' || conn.transport === 'graphql';
    if (needsActiveSync && pool && typeof pool.sync === 'function' && Date.now() - lastSyncAttempt >= HUB_SYNC_INTERVAL_MS) {
      lastSyncAttempt = Date.now();
      try {
        await pool.sync(connId);
        conn = await store.get(connId).catch(() => conn);
        if (conn && !conn.authRequired) return { state: 'ready', conn };
      } catch {
        // Keep waiting until deadline.
      }
    }
    const left = deadline - Date.now();
    if (left <= 0 || signal?.aborted) return { state: 'pending', conn };
    await sleep(Math.min(left, POLL_MS), signal);
  }
}

async function checkAppSignInReadiness(store, pool, connId, signInIds, { waitMs = 0, signal = null } = {}) {
  if (!connId || !store) return { state: 'ready' };
  const ids = Array.isArray(signInIds) ? signInIds.filter((x) => typeof x === 'string' && x.trim()) : [];
  const deadline = Date.now() + waitMs;
  while (true) {
    const conn = await store.get(connId).catch(() => null);
    if (!conn) return { state: 'expired', reason: `Connection "${connId}" no longer exists.` };
    let stillPending = Boolean(conn.authRequired);
    if (!stillPending && pool?.signIns && typeof pool.signIns.list === 'function') {
      const listed = pool.signIns.list(conn);
      const tracked = ids.length > 0
        ? listed.filter((entry) => ids.includes(entry.id))
        : listed.filter((entry) => entry.state === 'open');
      // Wait while the owner has neither opened the link nor completed sign-in.
      stillPending = tracked.some((entry) => entry.state === 'open' && !entry.opened);
    }
    if (!stillPending) return { state: 'ready', conn };
    const left = deadline - Date.now();
    if (left <= 0 || signal?.aborted) return { state: 'pending', conn };
    await sleep(Math.min(left, POLL_MS), signal);
  }
}

async function checkVaultFormReadiness(vault, formKeys, { waitMs = 0, signal = null } = {}) {
  const keys = Array.isArray(formKeys)
    ? formKeys.filter((k) => typeof k === 'string' && k.trim())
    : (typeof formKeys === 'string' && formKeys.trim() ? [formKeys.trim()] : []);
  if (keys.length === 0 || !vault) return { state: 'ready' };
  const deadline = Date.now() + waitMs;
  while (true) {
    let allPresent = true;
    for (const key of keys) {
      const meta = typeof vault.getMeta === 'function' ? await vault.getMeta(key).catch(() => null) : null;
      if (!meta) {
        allPresent = false;
        break;
      }
    }
    if (allPresent) return { state: 'ready' };
    const left = deadline - Date.now();
    if (left <= 0 || signal?.aborted) return { state: 'pending' };
    await sleep(Math.min(left, POLL_MS), signal);
  }
}

/**
 * Executes `loop__resume`.
 * `dispatch` is provided by `jsonrpc.mjs` and re-runs the frozen `loop__run` / `loop__write` / `loop__handoff` / `loop__save`
 * payload once readiness conditions are met.
 */
export async function handleResume({
  args = {},
  store,
  vault,
  pool,
  approvalQueue,
  access,
  signal = null,
  continuations = null,
  dispatch = null,
}) {
  const cStore = continuationStoreFor(store, continuations);
  const caller = continuationCallerOf(access);
  const canReadAll = access?.ownerSession === true;
  const action = typeof args?.action === 'string' && args.action.trim() ? args.action.trim().toLowerCase() : 'resume';
  const rawId = typeof args?.continuationId === 'string' ? args.continuationId.trim() : '';

  if (!['resume', 'status', 'cancel'].includes(action)) {
    return textResult('action must be "resume", "status", or "cancel".', true);
  }

  // List all active continuations when no continuationId is provided (or action is "status" without id).
  if (!rawId) {
    if (action === 'cancel') {
      return textResult('continuationId is required for action "cancel".', true);
    }
    // A paused call for a connection that was deleted is over: expire it instead of listing it.
    const pending = (await expireOrphanedContinuations(cStore, store, cStore.list(caller, { canReadAll }))).map(wireContinuation);
    return textResult({
      total: pending.length,
      continuations: pending,
      nextStep: pending.length
        ? 'Share each pending url with the user if not shown yet, then call loop__resume({ continuationId }) once the user finishes.'
        : 'No paused continuations are waiting.',
    });
  }

  if (!isContinuationId(rawId)) {
    return textResult(`Invalid continuationId "${rawId}". Pass the cont_... handle returned by Loop.`, true);
  }

  const found = cStore.latest(rawId, caller, { canReadAll });
  const rec = found && (await expireOrphanedContinuations(cStore, store, [found])).length === 0
    ? { ...found, status: 'expired' }
    : found;
  if (!rec) {
    return textResult(
      {
        status: 'not_found',
        continuationId: rawId,
        error: 'Continuation not found or expired. Re-run the original request if still needed.',
      },
      true,
    );
  }

  const currentStatus = () => {
    const current = cStore.get(rec.id, caller, { canReadAll });
    if (!current) return textResult({ continuationId: rec.id, status: 'expired' }, true);
    const steps = ['running', 'uncertain'].includes(current.status) ? cStore.steps(rec.id) : [];
    const stepCount = current.payload.stepCount ?? current.payload.remainingCalls?.length ?? current.payload.remainingItems?.length ?? 1;
    // Recover a lost final acknowledgement from the per-step receipts, without re-dispatching.
    if (current.status === 'running' && steps.length === stepCount && steps.every((step) => step.status === 'returned')
        && cStore.setStatus(rec.id, 'completed', 'running')) {
      current.status = 'completed';
    }
    const uncertain = ['running', 'uncertain'].includes(current.status);
    const result = textResult({
      ...wireContinuation(current),
      ...(uncertain ? {
        steps,
        message: 'Execution started. Check the recorded steps and upstream outcome before issuing another write.',
      } : {}),
    }, ['uncertain', 'denied', 'cancelled', 'expired'].includes(current.status));
    if (current.status === 'running') Object.defineProperty(result, CONTINUATION_RUNNING, { value: true });
    return result;
  };
  if (action === 'status') return currentStatus();

  if (action === 'cancel') {
    if (!cStore.setStatus(rec.id, 'cancelled')) return currentStatus();
    return textResult({ continuationId: rec.id, status: 'cancelled', message: 'The remaining operation was cancelled.' });
  }

  // Terminal states
  if (rec.status === 'completed') {
    return textResult({
      continuationId: rec.id,
      status: 'completed',
      alreadyCompleted: true,
      message: 'This continuation already completed. No duplicate call was sent.',
    });
  }
  if (rec.status === 'denied' || rec.status === 'expired' || rec.status === 'cancelled') {
    return textResult(
      {
        continuationId: rec.id,
        status: rec.status,
        error: `Continuation is ${rec.status} and cannot be resumed.`,
        ...(rec.status === 'denied' ? { nextStep: APPROVAL_DENIED_NEXT_STEP } : {}),
      },
      true,
    );
  }

  if (rec.status !== 'pending') return currentStatus();

  function waiting(details) {
    const result = textResult(details);
    Object.defineProperty(result, CONTINUATION_WAIT, { value: {
      kind: rec.kind, continuationId: rec.id, url: rec.url, title: rec.summary,
      approvalId: rec.approvalIds[0], connectionId: rec.connectionId,
    } });
    return result;
  }

  const waitMs = clampWaitMs(args?.waitSeconds ?? args?.waitForApprovalSeconds);

  // Check readiness for the continuation kind before re-dispatching.
  if (rec.kind === 'approval' && rec.approvalIds?.length > 0) {
    const approvalAgentId = rec.payload?.authority?.agentId ?? access?.agent?.id ?? null;
    const check = await checkApprovalReadiness(approvalQueue, rec.approvalIds, { agentId: approvalAgentId, waitMs, signal });
    if (check.state === 'denied') {
      if (!cStore.setStatus(rec.id, 'denied')) return currentStatus();
      return textResult(
        {
          continuationId: rec.id,
          status: 'denied',
          approvalId: check.approvalId,
          error: check.reason || 'The owner denied the request.',
          nextStep: APPROVAL_DENIED_NEXT_STEP,
        },
        true,
      );
    }
    if (check.state === 'expired') {
      if (!cStore.setStatus(rec.id, 'expired')) return currentStatus();
      return textResult(
        {
          continuationId: rec.id,
          status: 'expired',
          approvalId: check.approvalId,
          error: 'The approval expired. Re-run the original call if the action is still needed.',
        },
        true,
      );
    }
    if (check.state === 'pending') {
      return waiting(
        {
          ...wireContinuation(rec),
          status: 'needs_user',
          stillPending: true,
          nextStep: 'The owner has not approved this yet. Share url once and call loop__resume({ continuationId }) after they confirm.',
        },
      );
    }
  } else if (rec.kind === 'sign_in' && rec.connectionId) {
    const check = await checkSignInReadiness(store, caller === rec.caller ? pool : null, rec.connectionId, { waitMs, signal });
    if (check.state === 'expired') {
      if (!cStore.setStatus(rec.id, 'expired')) return currentStatus();
      return textResult({ continuationId: rec.id, status: 'expired', error: check.reason }, true);
    }
    if (check.state === 'pending') {
      return waiting(
        {
          ...wireContinuation(rec),
          status: 'needs_user',
          stillPending: true,
          nextStep: 'Sign-in is not finished yet. Share url with the user and call loop__resume({ continuationId }) once they finish.',
        },
      );
    }
  } else if (rec.kind === 'app_sign_in' && rec.connectionId) {
    const check = await checkAppSignInReadiness(store, pool, rec.connectionId, rec.signInIds, { waitMs, signal });
    if (check.state === 'expired') {
      if (!cStore.setStatus(rec.id, 'expired')) return currentStatus();
      return textResult({ continuationId: rec.id, status: 'expired', error: check.reason }, true);
    }
    if (check.state === 'pending') {
      return waiting(
        {
          ...wireContinuation(rec),
          status: 'needs_user',
          stillPending: true,
          nextStep: 'App sign-in is not finished yet. Share url with the user and call loop__resume({ continuationId }) once they complete sign-in.',
        },
      );
    }
  } else if (rec.kind === 'key_capture' && (rec.formKeys?.length > 0 || rec.formKey)) {
    const keysToCheck = rec.formKeys?.length > 0 ? rec.formKeys : [rec.formKey];
    const check = await checkVaultFormReadiness(vault, keysToCheck, { waitMs, signal });
    if (check.state === 'pending') {
      return waiting(
        {
          ...wireContinuation(rec),
          status: 'needs_user',
          stillPending: true,
          nextStep: 'The user has not submitted the Vault form yet. Share url and call loop__resume({ continuationId }) once they save the secret.',
        },
      );
    }
  }

  if (typeof dispatch !== 'function') {
    return textResult({ continuationId: rec.id, status: 'ready', message: 'Ready to run.' });
  }

  let openedPayload = rec.payload;
  if (rec.payload?.sealed) {
    if (typeof vault?.openContinuation !== 'function') {
      return textResult(
        {
          continuationId: rec.id,
          status: 'needs_user',
          retryable: true,
          error: 'Loop Vault is currently unavailable to unlock this continuation. Retry loop__resume once Vault is available.',
        },
        true,
      );
    }
    try {
      const { authority, sealed } = rec.payload;
      const scope = JSON.stringify([rec.caller, authority.fingerprint]);
      openedPayload = { ...(await vault.openContinuation(sealed, scope)), authority };
    } catch {
      return textResult(
        {
          continuationId: rec.id,
          status: 'needs_user',
          retryable: true,
          error: 'Loop Vault could not unlock this continuation right now (Vault may be locked or unavailable). Retry loop__resume once Vault is unlocked.',
        },
        true,
      );
    }
  }

  if (!cStore.setStatus(rec.id, 'running')) return currentStatus();
  rec.payload = openedPayload;
  try {
    const runStep = (slot, run) => cStore.runStep(rec.id, slot, run);
    const resumed = await dispatch(rec, runStep);
    const pause = detectBatchPause(resumed, Boolean(resumed?.isError));
    const uncertain = (!pause && resumed?.isError) || cStore.steps(rec.id).some((step) => step.status === 'uncertain');
    const status = pause?.status === 'approval_denied' ? 'denied' : uncertain ? 'uncertain' : 'completed';
    cStore.setStatus(rec.id, status, 'running', resumed?.[RUN_CONTINUATION] || null);
    return resumed;
  } catch {
    cStore.setStatus(rec.id, 'uncertain', 'running');
    return currentStatus();
  }
}
