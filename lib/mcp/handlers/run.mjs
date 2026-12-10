// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop MCP run tool handlers (`loop__run`: `handleRun`, `handleBatchRun`, `handleSingleRun`).

import { approvalShareStep, approvalsNeedQueueLink } from '../../error-codes.mjs';
import { OPERATION_ID_PATTERN } from '../../upstream-operations.mjs';
import { builtinToolRefResult, structuredErrorResult } from '../../mcp-errors.mjs';
import { ANY_ACCOUNT, accountChoiceRefusal, findAccountByRef, pickServiceAccount, serviceKeyOf } from '../../services.mjs';
import { connectionPlaceLabel } from '../capability-digest.mjs';
import { sanitizeToolName } from '../../posthog.mjs';
import { toolKindOf } from '../../policies.mjs';
import { rowsJson } from '../../search-rows.mjs';
import { isToolEnabled } from '../../store.mjs';
import { notFoundMessage, refKey } from '../../item-refs.mjs';
import { pluralize } from '../../markdown.mjs';
import { validateToolArgs } from '../../tool-validation.mjs';
import {
  APPROVAL_STATE,
  LOOP_PAUSE_STATE,
  applyPickToToolResult,
  detectBatchPause,
  fromRefIndexes,
  hasFromRef,
  isBuiltinToolRef,
  isPlainObject,
  readBatchPath,
  resolveBatchFromRefs,
  safeLabel,
  splitNamespaced,
  summarizeBatchItem,
  tagLoopPause,
  textResult,
} from '../tool-naming.mjs';
import { buildApproveUrl, callerConnections, connectionAllowedForAccess, findConnection } from '../access-control.mjs';
import {
  RUN_CONTINUATION,
  createRunContinuation,
  withResumeHint,
  approvalDeadlineMs,
  continuationCallerOf,
  continuationStoreFor,
} from '../continuations.mjs';
import { buildRetryContract, withSyncedPausePayload } from '../pause-envelope.mjs';
import { MAX_RUN_CALLS, MAX_WAIT_S } from '../tool-schemas.mjs';
import { reportAppSignIn } from '../sign-in.mjs';
import {
  APPROVAL_PROBE,
  DEFERRED_SPILL,
  DRY_RUN_VERDICT,
  approvalCheckedAnswer,
  previewRunAsks,
  resolveApprovalWaitMs,
  runUpstreamWithPolicy,
  spillToolResult,
} from '../execution-gateway.mjs';
import { SPILL_META } from '../result-spill.mjs';
import { handleHostTool } from '../host-tools.mjs';
import {
  isCompletedToolSuccess,
  offMessage,
  otherAccountMessage,
  resolveToolTarget,
  unnamespacedToolMessage,
} from './shared.mjs';

// The tool of one call of a batch, found without a message for the caller: { conn, toolName } or null.
async function quietRunTarget(store, access, fullName) {
  if (isBuiltinToolRef(fullName)) return null;
  const parsed = splitNamespaced(fullName);
  if (parsed) {
    const conn = await store.get(parsed.connId);
    if (
      conn?.enabled &&
      connectionAllowedForAccess(conn, access) &&
      Array.isArray(conn.tools) &&
      conn.tools.some((t) => t?.name === parsed.itemName) &&
      isToolEnabled(conn, parsed.itemName)
    ) {
      return { conn, toolName: parsed.itemName };
    }
  }
  const hit = await resolveToolTarget(store, access, fullName).catch(() => null);
  return hit?.conn ? { conn: hit.conn, toolName: hit.toolName } : null;
}

// A parallel batch runs in parallel only when no call can ask the owner (previewRunAsks). Else the calls run one at a
// time: a call that waits for the owner stops the calls after it, and the owner gets one dialog, not one for each
// call. Gives null, or the reason to run the calls in order.
async function parallelBlocker(ctx, normalizedCalls) {
  for (let i = 0; i < normalizedCalls.length; i += 1) {
    const { item, toolName } = normalizedCalls[i];
    const target = await quietRunTarget(ctx.store, ctx.access, toolName).catch(() => null);
    const preview = target
      ? await previewRunAsks({
          policyStore: ctx.policyStore,
          conn: target.conn,
          toolName: target.toolName,
          args: isPlainObject(item.arguments) ? item.arguments : {},
          vault: ctx.vault,
          access: ctx.access,
        }).catch(() => ({ ask: true, why: 'could need the owner\'s approval' }))
      : { ask: true, why: 'could not be checked before it ran' };
    if (preview.ask) return `Loop ran these calls one at a time, not in parallel, because call ${i} ${preview.why}.`;
  }
  return null;
}

// Why the calls after a paused call did not run.
function batchStopReason(status) {
  if (status === 'approval_required') return 'Skipped because an earlier call requires owner approval.';
  if (status === 'approval_denied') return 'Skipped because the owner denied an earlier call.';
  if (typeof status === 'string' && status.startsWith('approval_')) return 'Skipped because the approval of an earlier call cannot be used.';
  return 'Skipped because an earlier call requires sign-in or connection setup.';
}

// What the agent does after a batch that stopped: the paused calls, then only the calls that did not run.
function batchNextStep({ status, pausedIndexes, skippedIndexes }) {
  const at = pausedIndexes.length === 1
    ? `call ${pausedIndexes[0]} (see results[${pausedIndexes[0]}].output.nextStep)`
    : `calls ${pausedIndexes.join(', ')} (see the nextStep of each in results)`;
  const rest = skippedIndexes.length > 0
    ? ` Then run only the calls that did not run (skippedIndexes: ${skippedIndexes.join(', ')}) in a new loop__run. Do not repeat the calls that ran.`
    : ' Do not repeat the calls that ran.';
  if (status === 'approval_denied') {
    const which = pausedIndexes.length === 1 ? `call ${pausedIndexes[0]}` : `calls ${pausedIndexes.join(', ')}`;
    return `The owner denied ${which}. Do not retry it. Tell the user.${skippedIndexes.length > 0 ? ` Run the calls that did not run (skippedIndexes: ${skippedIndexes.join(', ')}) only if they still make sense without it. Do not repeat the calls that ran.` : ''}`;
  }
  if (status === 'approval_required') {
    return pausedIndexes.length === 1
      ? `Complete the paused call at index ${pausedIndexes[0]} (see results[${pausedIndexes[0]}].output.nextStep).${rest}`
      : `The owner must approve ${at}: follow that nextStep.${rest}`;
  }
  if (typeof status === 'string' && status.startsWith('approval_')) return `The approval of ${at} cannot be used: follow that nextStep.${rest}`;
  return `Finish ${at}: follow that nextStep.${rest}`;
}

// The fields of a JSON text result, or null.
function firstJson(res) {
  const text = Array.isArray(res?.content) ? res.content.find((b) => b?.type === 'text' && typeof b.text === 'string')?.text : '';
  if (!text) return null;
  try {
    const parsed = JSON.parse(text);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function firstText(res) {
  const block = Array.isArray(res?.content) ? res.content.find((b) => b?.type === 'text' && typeof b.text === 'string') : null;
  return block ? block.text : '';
}

// An open approval of a batch call: { index, id, guard }, or null.
function pendingApprovalOf(index, res) {
  const state = res?.[APPROVAL_STATE];
  if (!state?.id || state.status !== 'pending') return null;
  return { index, id: state.id, guard: firstJson(res)?.guard === true };
}

// Spill an oversized batch item output AFTER `$from` extraction and `pick` projection.
// `rawRes` is already secret-redacted by callUpstreamTool and tagged with DEFERRED_SPILL.
async function spillBatchEntryIfLarge(entry, rawRes, { pool, access }) {
  const spillTarget = rawRes?.[DEFERRED_SPILL];
  if (!spillTarget) return entry;
  const content = [];
  if (entry.output !== undefined) {
    content.push({
      type: 'text',
      text: typeof entry.output === 'string' ? entry.output : JSON.stringify(entry.output, null, 2),
    });
  } else if (Array.isArray(entry.outputs)) {
    for (const part of entry.outputs) {
      content.push({
        type: 'text',
        text: typeof part === 'string' ? part : JSON.stringify(part, null, 2),
      });
    }
  }
  if (content.length === 0 && entry.structuredContent === undefined) return entry;
  const candidate = {
    content,
    ...(entry.structuredContent !== undefined ? { structuredContent: entry.structuredContent } : {}),
  };
  const spilled = await spillToolResult(candidate, {
    pool,
    access,
    connectionId: spillTarget.connectionId,
    toolName: spillTarget.toolName,
  });
  const spillInfo = spilled?._meta?.[SPILL_META];
  if (!spillInfo || spillInfo.skipped) return entry;
  const previewText = spilled.content?.find((b) => b?.type === 'text' && typeof b.text === 'string')?.text || '';
  const { outputs: _outputs, structuredContent: _structured, ...restEntry } = entry;
  return {
    ...restEntry,
    output: previewText,
    resultSpill: spillInfo,
  };
}

// Keep exactly the paths needed by the suffix, including dependencies of a later pause.
function frozenRefSlots(calls, slots, stop) {
  const prior = [];
  function visit(value) {
    if (!value || typeof value !== 'object') return;
    if (Object.keys(value).length === 1 && typeof value.$from === 'string') {
      const [index] = fromRefIndexes(value);
      if (index < stop) {
        prior[index] ??= { ok: true, paths: Object.create(null) };
        prior[index].paths[value.$from] = readBatchPath(slots, value.$from);
      }
      return;
    }
    Object.values(value).forEach(visit);
  }
  for (const call of calls) visit(call.arguments);
  return prior;
}

async function attachSingleRunContinuation(res, { store, vault, continuations, approvalQueue = null, access, conn, toolName, args, rawArgs, replacing }) {
  if (!res || !Array.isArray(res.content) || !res.content[0]?.text) return res;
  let parsed = null;
  try { parsed = JSON.parse(res.content[0].text); } catch { return res; }
  if (!parsed || typeof parsed !== 'object') return res;

  const pause = detectBatchPause(res, Boolean(res.isError));
  if (!pause || parsed.mayHaveWritten === true) return res;
  let kind = null;
  let url = '';
  let approvalIds = [];
  let connectionId = conn?.id || parsed.connectionId || null;
  let signInIds = [];
  let formKey = null;
  let formKeys = [];

  const extractedFormKeys = Array.isArray(parsed.details?.keys)
    ? parsed.details.keys.filter((k) => typeof k === 'string' && k.trim()).map((k) => k.trim())
    : (typeof parsed.details?.key === 'string' && parsed.details.key.trim() ? [parsed.details.key.trim()] : []);

  if (pause.approval && pause.pending && pause.approvalId) {
    kind = 'approval';
    url = parsed.confirmUrl || parsed.approveUrl || '';
    approvalIds = [pause.approvalId];
  } else if (parsed.status === 'app_sign_in_required') {
    kind = 'app_sign_in';
    url = parsed.signInUrl || '';
    if (typeof parsed.signInId === 'string' && parsed.signInId) signInIds = [parsed.signInId];
  } else if ((parsed.code === 'VAULT_FORM_WAITING' || pause.status === 'key_capture_required') && extractedFormKeys.length > 0) {
    kind = 'key_capture';
    url = parsed.details?.formUrl || (Array.isArray(parsed.details?.formUrls) ? parsed.details.formUrls[0] : '') || '';
    formKeys = extractedFormKeys;
    formKey = formKeys[0];
  } else if (parsed.signInUrl || parsed.updateKeyUrl || (pause.status === 'auth_required' && connectionId)) {
    kind = 'sign_in';
    url = parsed.signInUrl || parsed.updateKeyUrl || '';
  } else {
    return res;
  }

  const cStore = continuationStoreFor(store, continuations);
  const caller = continuationCallerOf(access);
  const frozenArgs = {
    tool: conn?.id ? `${conn.id}__${toolName}` : toolName,
    arguments: rawArgs,
    ...(args?.pick ? { pick: args.pick } : {}),
    ...(args?.account ? { account: args.account } : {}),
    ...(args?.operationId !== undefined ? { operationId: args.operationId } : {}),
    ...(args?.verifyOnly ? { verifyOnly: true } : {}),
  };
  let rec;
  try {
    rec = await createRunContinuation(cStore, vault, {
      caller, access, replacing,
      kind,
      tool: 'loop__run',
      url,
      summary: `Resume ${toolName}`,
      profile: access?.profile || 'all',
      operationId: args?.operationId || null,
      approvalIds,
      connectionId,
      signInIds,
      formKey,
      formKeys,
      notAfterMs: kind === 'approval' ? approvalDeadlineMs(approvalQueue, approvalIds, parsed.expiresAt) : null,
      payload: { batch: false, args: frozenArgs },
    });
  } catch (err) {
    if (/operation identity conflicts/i.test(String(err?.message || ''))) {
      return structuredErrorResult({
        code: 'INVALID_INPUT',
        status: 409,
        phase: 'validate',
        mayHaveWritten: false,
        message: 'operationId conflicts with an existing frozen continuation. Use a new operationId for different arguments, or resume/cancel the existing continuation.',
      });
    }
    throw err;
  }
  // No continuation (credential-like input and no Vault to seal it): the agent sends the call again itself. An
  // approval keeps its link and its approvalId, so the owner's yes is not lost.
  const noContinuationStep = kind === 'approval'
    ? `Briefly tell the owner what needs approval and share ${parsed.confirmUrl ? 'confirmUrl' : 'approveUrl'} once. After they approve, call loop__run again with the same arguments, approvalId: "${approvalIds[0]}" and waitForApproval: true.`
    : 'After setup, resubmit the call with fresh input.';
  const retryContract = rec
    ? buildRetryContract({
        continuationId: rec.id,
        approvalId: approvalIds[0] || null,
        retryable: true,
      })
    : parsed.retry || null;
  const next = {
    ...parsed,
    // With a stored continuation the pause keeps its own guidance plus the loop__resume hint. Without one (credential-like
    // input and no Vault to seal it) it keeps its own retry guidance (the same call plus approvalId, or the sign-in).
    ...(rec ? { continuationId: rec.id, nextStep: withResumeHint(parsed.nextStep, rec.id) } : { nextStep: parsed.nextStep || noContinuationStep }),
    ...(retryContract ? { retry: retryContract } : {}),
    ...(url && !parsed.url ? { url } : {}),
  };
  const out = withSyncedPausePayload(res, next);
  if (rec) Object.defineProperty(out, RUN_CONTINUATION, { value: rec.id });
  return out;
}

export async function handleBatchRun(ctx) {
  const { args, signal = null, resumeBatch = null } = ctx;
  if (typeof args?.tool === 'string' && args.tool.trim()) {
    return textResult('Pass either tool or calls, not both.', true);
  }
  const typo = isPlainObject(args) ? runKeyTypo(args) : null;
  if (typo) return runKeyTypoResult(typo);
  if (
    args?.arguments !== undefined ||
    args?.pick !== undefined ||
    args?.operationId !== undefined ||
    args?.approvalId !== undefined ||
    args?.verifyOnly !== undefined ||
    args?.signIn !== undefined
  ) {
    return textResult('Put arguments, pick, operationId, approvalId, signIn, and verifyOnly inside each item of calls.', true);
  }
  if (args?.stopOnError !== undefined && typeof args.stopOnError !== 'boolean') {
    return textResult('stopOnError must be a boolean.', true);
  }
  if (!Array.isArray(args?.calls) || args.calls.length === 0 || args.calls.length > MAX_RUN_CALLS) {
    return textResult(`calls must be a list of 1 to ${MAX_RUN_CALLS} tool calls.`, true);
  }

  const topAccount = typeof args?.account === 'string' && args.account.trim() ? args.account.trim() : undefined;
  const topWaitMode = args?.waitMode === 'async' ? 'async' : args?.waitMode === 'sync' ? 'sync' : undefined;
  const seenOpIds = new Set();
  const normalizedCalls = [];
  for (let i = 0; i < args.calls.length; i += 1) {
    const item = args.calls[i];
    if (!isPlainObject(item)) {
      return textResult(`calls[${i}] must be a JSON object with a tool field.`, true);
    }
    const itemTypo = runKeyTypo(item);
    if (itemTypo) return runKeyTypoResult(itemTypo);
    const toolName = typeof item.tool === 'string' ? item.tool.trim() : '';
    if (!toolName) {
      return textResult(`calls[${i}].tool is required.`, true);
    }
    if (toolName.startsWith('loop_host__')) {
      return textResult(
        `Host tool "${toolName}" cannot run inside calls; call loop__run with tool directly.`,
        true,
      );
    }
    if (item.calls !== undefined) {
      return textResult(`calls[${i}] cannot contain nested calls.`, true);
    }
    if (item.pick !== undefined && !Array.isArray(item.pick)) {
      return textResult(`calls[${i}].pick must be a list of field paths.`, true);
    }
    if (item.verifyOnly !== undefined && typeof item.verifyOnly !== 'boolean') {
      return textResult(`calls[${i}].verifyOnly must be a boolean.`, true);
    }
    if (item.operationId !== undefined) {
      if (typeof item.operationId !== 'string' || !new RegExp(OPERATION_ID_PATTERN).test(item.operationId)) {
        return textResult(
          `calls[${i}].operationId is invalid. Use 1 to 128 ASCII letters, digits, or . _ : - (start with a letter, digit, _ or -).`,
          true,
        );
      }
      if (seenOpIds.has(item.operationId)) {
        return textResult(
          `Duplicate operationId "${item.operationId}" in calls. Use a unique operationId for each upstream write.`,
          true,
        );
      }
      seenOpIds.add(item.operationId);
    }
    const mergedItem = {
      ...item,
      ...(item.account === undefined && topAccount !== undefined ? { account: topAccount } : {}),
      ...(item.waitMode === undefined && topWaitMode !== undefined ? { waitMode: topWaitMode } : {}),
    };
    normalizedCalls.push({ item: mergedItem, toolName });
  }

  const stopOnError = args.stopOnError === true;
  const wantsParallel = args.parallel === true;
  const anyFromRef = normalizedCalls.some(({ item }) => hasFromRef(item.arguments));
  const batchStarted = Date.now();
  const maxBatchWaitMs = MAX_WAIT_S * 1000;
  const results = [];
  // Full (un-picked) outputs by original call index, for $from references (including resumed batches!).
  const startIndexOffset = Number.isInteger(resumeBatch?.startIndex) && resumeBatch.startIndex > 0 ? resumeBatch.startIndex : 0;
  const refSlots = Array.isArray(resumeBatch?.priorRefSlots) ? [...resumeBatch.priorRefSlots] : [];
  const attachments = [];
  let nextContentIdx = 1;
  let okCount = 0;
  let failedCount = 0;
  let pausedCount = 0;
  let skippedCount = 0;
  let pausedStatus = null;
  let pausedPending = false;
  let stoppedAt = null;
  let stopReason = null;
  const pausedIndexes = [];
  // The open approvals of this batch, so that the owner can answer all of them in one trip.
  const batchApprovals = [];

  let runParallel = wantsParallel && !anyFromRef && !stopOnError;
  let inOrderNote = null;
  if (wantsParallel) {
    if (anyFromRef && stopOnError) {
      inOrderNote = 'Loop ran these calls one at a time, not in parallel, because calls use $from references and stopOnError is true.';
    } else if (anyFromRef) {
      inOrderNote = 'Loop ran these calls one at a time, not in parallel, because calls use $from references to earlier calls.';
    } else if (stopOnError) {
      inOrderNote = 'Loop ran these calls one at a time, not in parallel, because stopOnError is true.';
    } else {
      inOrderNote = await parallelBlocker(ctx, normalizedCalls);
      if (inOrderNote) runParallel = false;
    }
  }

  const runItem = (slot, itemArgs) => {
    const record = ctx.replacing ? (entry) => ctx.record({ ...entry, callId: `${ctx.replacing}:${slot}` }) : ctx.record;
    const run = () => handleSingleRun({ ...ctx, record, args: itemArgs, deferSpill: true });
    return ctx.runStep ? ctx.runStep(slot, run) : run();
  };
  if (runParallel) {
    const rawRuns = await Promise.all(
      normalizedCalls.map(async ({ item, toolName }, i) => {
        const idx = startIndexOffset + i;
        if (signal?.aborted) {
          return { idx, toolName, aborted: true };
        }
        const { pick: _pick, ...restItem } = item;
        const itemArgs = {
          ...restItem,
          tool: toolName,
          waitForApproval: false,
        };
        const res = await runItem(idx, itemArgs);
        return { idx, toolName, item, res };
      }),
    );
    for (const run of rawRuns) {
      if (run.aborted) {
        results.push({ index: run.idx, tool: run.toolName, ok: false, skipped: true, reason: 'Aborted.' });
        skippedCount += 1;
        continue;
      }
      const summaryItem = summarizeBatchItem(run.idx, run.toolName, run.res, attachments, () => nextContentIdx++, run.item?.pick);
      results.push(await spillBatchEntryIfLarge(summaryItem.entry, run.res, ctx));
      const parallelApproval = pendingApprovalOf(run.idx, run.res);
      if (parallelApproval) batchApprovals.push(parallelApproval);
      if (summaryItem.ok) okCount += 1;
      else if (summaryItem.pause) {
        pausedIndexes.push(run.idx);
        if (!pausedStatus) {
          pausedStatus = summaryItem.pause.status;
          pausedPending = summaryItem.pause.pending;
          stoppedAt = run.idx;
        }
        if (summaryItem.pause.pending) pausedCount += 1;
        else failedCount += 1;
      } else {
        failedCount += 1;
      }
    }
  } else {
    for (let i = 0; i < normalizedCalls.length; i += 1) {
      const origIdx = startIndexOffset + i;
      const { item, toolName } = normalizedCalls[i];
      if (signal?.aborted) {
        stopReason = 'Aborted.';
        stoppedAt = origIdx;
        for (let j = i; j < normalizedCalls.length; j += 1) {
          results.push({ index: startIndexOffset + j, tool: normalizedCalls[j].toolName, ok: false, skipped: true, reason: stopReason });
          skippedCount += 1;
        }
        break;
      }

      const resolvedArgsRes = item.arguments !== undefined ? resolveBatchFromRefs(item.arguments, refSlots) : { ok: true, value: undefined };
      if (!resolvedArgsRes.ok) {
        results.push({ index: origIdx, tool: toolName, ok: false, isError: true, output: { error: resolvedArgsRes.error } });
        refSlots[origIdx] = { ok: false };
        failedCount += 1;
        if (stopOnError && i + 1 < normalizedCalls.length) {
          stoppedAt = origIdx;
          stopReason = resolvedArgsRes.error;
          for (let j = i + 1; j < normalizedCalls.length; j += 1) {
            results.push({ index: startIndexOffset + j, tool: normalizedCalls[j].toolName, ok: false, skipped: true, reason: stopReason });
            skippedCount += 1;
          }
          break;
        }
        continue;
      }

      const itemWaitForApproval = item.waitForApproval ?? args.waitForApproval ?? false;
      let effectiveItemWait = itemWaitForApproval;
      let effectiveWaitSeconds = item.waitForApprovalSeconds ?? args.waitForApprovalSeconds;
      if (effectiveItemWait) {
        const remainingMs = maxBatchWaitMs - (Date.now() - batchStarted);
        if (remainingMs <= 0) {
          effectiveItemWait = false;
          effectiveWaitSeconds = undefined;
        } else {
          const remainingSeconds = Math.max(1, Math.ceil(remainingMs / 1000));
          effectiveWaitSeconds =
            typeof effectiveWaitSeconds === 'number' && Number.isFinite(effectiveWaitSeconds) && effectiveWaitSeconds > 0
              ? Math.min(effectiveWaitSeconds, remainingSeconds)
              : Math.min(45, remainingSeconds);
        }
      }

      const { pick, ...restItem } = item;
      const itemArgs = {
        ...restItem,
        ...(resolvedArgsRes.value !== undefined ? { arguments: resolvedArgsRes.value } : {}),
        tool: toolName,
        ...(effectiveItemWait ? { waitForApproval: true, waitForApprovalSeconds: effectiveWaitSeconds } : { waitForApproval: false }),
      };

      const res = await runItem(origIdx, itemArgs);
      const summaryItem = summarizeBatchItem(origIdx, toolName, res, attachments, () => nextContentIdx++, pick);
      refSlots[origIdx] = summaryItem.ref;
      results.push(await spillBatchEntryIfLarge(summaryItem.entry, res, ctx));

      if (summaryItem.ok) {
        okCount += 1;
        continue;
      }

      if (summaryItem.pause) {
        pausedStatus = summaryItem.pause.status;
        pausedPending = summaryItem.pause.pending;
        pausedIndexes.push(origIdx);
        if (summaryItem.pause.pending) pausedCount += 1;
        else failedCount += 1;
        stoppedAt = origIdx;
        stopReason = batchStopReason(pausedStatus);
        const firstApproval = pendingApprovalOf(origIdx, res);
        if (firstApproval) batchApprovals.push(firstApproval);
        // An open approval: the later calls that do not need its output only ask the owner now, so that one
        // trip to Loop answers the whole batch. None of them runs here; each runs, in order, on the retry.
        const collect = pausedStatus === 'approval_required' && pausedPending;
        for (let j = i + 1; j < normalizedCalls.length; j += 1) {
          const origJ = startIndexOffset + j;
          const later = normalizedCalls[j];
          const skip = (reason) => {
            results.push({ index: origJ, tool: later.toolName, ok: false, skipped: true, reason });
            skippedCount += 1;
          };
          if (!collect || signal?.aborted || later.item.signIn !== undefined) {
            skip(stopReason);
            continue;
          }
          let probeArgs = later.item.arguments;
          if (hasFromRef(later.item.arguments)) {
            const refIndexes = fromRefIndexes(later.item.arguments);
            const allResolved = refIndexes.length > 0 && refIndexes.every((idx) => Number.isInteger(idx) && idx >= 0 && idx < origIdx && refSlots[idx]?.ok);
            if (!allResolved) {
              skip('Skipped because it uses the output of an earlier call that has not run yet.');
              continue;
            }
            const resolvedLater = resolveBatchFromRefs(later.item.arguments, refSlots);
            if (!resolvedLater.ok) {
              skip(resolvedLater.error);
              continue;
            }
            probeArgs = resolvedLater.value;
          }
          const { pick: _laterPick, ...laterItem } = later.item;
          const checked = await handleSingleRun({
            ...ctx,
            args: {
              ...laterItem,
              ...(probeArgs !== undefined ? { arguments: probeArgs } : {}),
              tool: later.toolName,
              waitForApproval: false,
            },
            approvalProbe: true,
          });
          const asked = pendingApprovalOf(origJ, checked);
          const known = checked?.[APPROVAL_PROBE];
          if (asked) {
            batchApprovals.push(asked);
            pausedIndexes.push(origJ);
            results.push({
              index: origJ,
              tool: later.toolName,
              ok: false,
              paused: true,
              status: 'approval_required',
              approvalId: asked.id,
              ...(asked.guard ? { guard: true } : {}),
              reason: 'Owner approval requested now, with the rest of this batch. Nothing ran; it runs when you resume the batch.',
            });
            pausedCount += 1;
            continue;
          }
          if (known?.status === 'approved') {
            results.push({
              index: origJ,
              tool: later.toolName,
              ok: false,
              skipped: true,
              approvalId: known.id,
              approvalStatus: 'approved',
              reason: 'Already approved. Nothing ran; it runs when you resume the batch.',
            });
            skippedCount += 1;
            continue;
          }
          if (checked?.isError && !known) {
            results.push({
              index: origJ,
              tool: later.toolName,
              ok: false,
              skipped: true,
              reason: stopReason,
              precheck: safeLabel(firstText(checked), 300),
            });
            skippedCount += 1;
            continue;
          }
          skip(stopReason);
        }
        break;
      }

      failedCount += 1;
      if (stopOnError && i + 1 < normalizedCalls.length) {
        stoppedAt = origIdx;
        stopReason = 'Skipped because an earlier call failed and stopOnError is true.';
        for (let j = i + 1; j < normalizedCalls.length; j += 1) {
          results.push({ index: startIndexOffset + j, tool: normalizedCalls[j].toolName, ok: false, skipped: true, reason: stopReason });
          skippedCount += 1;
        }
        break;
      }
    }
  }

  const toolNamesList = normalizedCalls.map((c) => safeLabel(c.toolName, 60)).join(', ');
  const failedToolsList = results.filter((r) => !r.ok && !r.skipped).map((r) => safeLabel(r.tool, 60));
  const counts = [];
  if (okCount > 0 || (failedCount === 0 && pausedCount === 0 && skippedCount === 0)) counts.push(`${okCount} ok`);
  if (pausedCount > 0) counts.push(`${pausedCount} paused`);
  if (failedCount > 0) counts.push(`${failedCount} failed`);
  if (skippedCount > 0) counts.push(`${skippedCount} skipped`);

  const totalCalls = startIndexOffset + normalizedCalls.length;
  const summary = pausedStatus
    ? `Stopped at call ${stoppedAt + 1} of ${totalCalls} (${pausedStatus}): ${counts.join(', ')}`
    : signal?.aborted && stoppedAt !== null
      ? `Stopped at call ${stoppedAt + 1} of ${totalCalls} (aborted): ${counts.join(', ')}`
      : failedToolsList.length > 0
        ? `Ran ${pluralize(normalizedCalls.length, 'call')}: ${counts.join(', ')} (failed: ${failedToolsList.join(', ')})`
        : `Ran ${pluralize(normalizedCalls.length, 'call')}: ${counts.join(', ')} (${toolNamesList})`;

  const skippedIndexes = results.filter((r) => r.skipped).map((r) => r.index).sort((a, b) => a - b);
  const openApprovals = batchApprovals.length;
  const queueLink = approvalsNeedQueueLink(openApprovals, { batch: true });
  const guardApprovals = batchApprovals.filter((a) => a.guard).length;
  const fromIndex = stoppedAt ?? 0;

  // Create a durable Continuation when a batch pauses so `$from` references (including unpicked outputs
  // from earlier completed calls) and probed approvals resume cleanly via `loop__resume({ continuationId })`.
  let batchContinuation = null;
  let needsFreshInput = false;
  if (pausedStatus && pausedPending && stoppedAt !== null) {
    const relStop = Math.max(0, stoppedAt - startIndexOffset);
    const remainingCalls = wantsParallel && !anyFromRef && !stopOnError && !inOrderNote
      ? pausedIndexes.map((idx) => normalizedCalls[idx - startIndexOffset]?.item).filter(Boolean)
      : normalizedCalls.slice(relStop).map((c) => c.item);
    const batchKind = pausedStatus === 'approval_required'
      ? 'approval'
      : pausedStatus === 'app_sign_in_required'
        ? 'app_sign_in'
        : pausedStatus === 'key_capture_required'
          ? 'key_capture'
          : 'sign_in';
    const firstPausedEntry = results.find((r) => r.index === stoppedAt);
    const pausedData = (firstPausedEntry?.output && typeof firstPausedEntry.output === 'object')
      ? firstPausedEntry.output
      : (firstPausedEntry?.result && typeof firstPausedEntry.result === 'object' ? firstPausedEntry.result : {});
    const pausedApprovalIds = [
      ...new Set([
        ...batchApprovals.map((a) => a.id),
        ...(typeof firstPausedEntry?.approvalId === 'string' && firstPausedEntry.approvalId ? [firstPausedEntry.approvalId] : []),
        ...(typeof pausedData.approvalId === 'string' && pausedData.approvalId ? [pausedData.approvalId] : []),
      ]),
    ];
    const pausedSignInIds = typeof pausedData.signInId === 'string' && pausedData.signInId ? [pausedData.signInId] : [];
    const pausedFormKeys = Array.isArray(pausedData.details?.keys)
      ? pausedData.details.keys.filter((k) => typeof k === 'string' && k.trim()).map((k) => k.trim())
      : (typeof pausedData.details?.key === 'string' && pausedData.details.key.trim() ? [pausedData.details.key.trim()] : []);
    const batchUrl = queueLink
      ? buildApproveUrl(ctx.access)
      : pausedData.confirmUrl ||
        pausedData.approveUrl ||
        pausedData.signInUrl ||
        pausedData.updateKeyUrl ||
        pausedData.details?.formUrl ||
        (Array.isArray(pausedData.details?.formUrls) ? pausedData.details.formUrls[0] : '') ||
        '';
    const cStore = continuationStoreFor(ctx.store, ctx.continuations);
    batchContinuation = await createRunContinuation(cStore, ctx.vault, {
      caller: continuationCallerOf(ctx.access),
      access: ctx.access, replacing: ctx.replacing,
      kind: batchKind,
      tool: 'loop__run',
      url: batchUrl,
      summary,
      profile: ctx.access?.profile || 'all',
      approvalIds: pausedApprovalIds,
      connectionId: pausedData.connectionId || null,
      signInIds: pausedSignInIds,
      formKey: pausedFormKeys[0] || null,
      formKeys: pausedFormKeys,
      notAfterMs: pausedApprovalIds.length ? approvalDeadlineMs(ctx.approvalQueue, pausedApprovalIds, pausedData.expiresAt) : null,
      payload: {
        batch: true,
        startIndex: wantsParallel && !anyFromRef && !stopOnError && !inOrderNote ? 0 : stoppedAt,
        priorRefSlots: frozenRefSlots(remainingCalls, refSlots, stoppedAt),
        remainingCalls,
        stopOnError,
        parallel: wantsParallel && !anyFromRef && !stopOnError && !inOrderNote,
      },
    });
    // Input that Loop must not keep (a credential, and no Vault to seal it): no continuation, the agent sends it again.
    needsFreshInput = !batchContinuation;
  }

  const resumeNote = batchContinuation
    ? `${batchContinuation.url ? 'Share the link with the user. After they finish, call' : 'After the owner finishes setup, call'} loop__resume({ continuationId: "${batchContinuation.id}" }) to continue from the paused call with its earlier outputs.`
    : '';
  if (batchContinuation) {
    for (const entry of results) {
      if (!pausedIndexes.includes(entry.index) || !isPlainObject(entry.output)) continue;
      // A paused single call describes its own retry. Only the batch continuation owns these slots.
      delete entry.output.checkReady;
      delete entry.output.operationNote;
      entry.output.nextStep = resumeNote;
    }
  }
  // Without a stored continuation the paused calls keep their own retry guidance. When Loop refused to keep the input,
  // the agent sends the calls from the paused one again (with the approvalId of each paused call), never earlier ones.
  const approval = pausedStatus === 'approval_required';
  const resendStep = needsFreshInput
    ? `resubmit the calls starting at index ${stoppedAt} with fresh input${approval ? ' and the approvalId of each paused call' : ''}. Earlier completed calls should not be repeated.`
    : '';
  const ownRetry = resendStep
    ? (approval ? `Share results[${stoppedAt}].output.approveUrl with the owner. After they approve, ${resendStep}` : `After setup, ${resendStep}`)
    : pausedStatus
      ? batchNextStep({ status: pausedStatus, pausedIndexes: [...pausedIndexes].sort((a, b) => a - b), skippedIndexes })
      : undefined;
  const nextStep = approval && queueLink
    ? `${approvalShareStep({ open: openApprovals, guarded: guardApprovals, batch: true })} ${batchContinuation
        ? `After they answer, call loop__resume({ continuationId: "${batchContinuation.id}" }) to continue from the paused call with its earlier outputs.`
        : resendStep ? `After they answer, ${resendStep}` : ownRetry}`
    : batchContinuation
      ? (pausedIndexes.length === 1 ? `Complete the paused call at index ${pausedIndexes[0]}. ${resumeNote}` : resumeNote)
      : ownRetry;

  const payload = {
    total: normalizedCalls.length,
    ok: okCount,
    failed: failedCount,
    ...(okCount > 0 && failedCount > 0 ? { partialFailure: true } : {}),
    ...(pausedCount > 0 ? { paused: pausedCount } : {}),
    ...(skippedCount > 0 ? { skipped: skippedCount, skippedIndexes } : {}),
    ...(pausedStatus ? { status: pausedStatus, stoppedAt } : {}),
    ...(pausedIndexes.length > 1 ? { pausedIndexes: [...pausedIndexes].sort((a, b) => a - b) } : {}),
    ...(stoppedAt !== null && !pausedStatus ? { stoppedAt } : {}),
    ...(inOrderNote ? { ranInOrder: true, note: inOrderNote } : {}),
    ...(batchContinuation
      ? {
          continuationId: batchContinuation.id,
          ...(batchContinuation.url ? { url: batchContinuation.url } : {}),
          ...(!queueLink && batchContinuation.approvalIds?.length === 1 ? { approvalId: batchContinuation.approvalIds[0] } : {}),
        }
      : {}),
    ...(queueLink
      ? {
          approveUrl: buildApproveUrl(ctx.access),
          pendingApprovals: openApprovals,
          approvalIds: batchApprovals.map((a) => a.id),
        }
      : {}),
    results,
    ...(nextStep ? { nextStep } : {}),
    summary,
  };

  const batchIsError = okCount === 0 && !pausedPending && (failedCount > 0 || Boolean(signal?.aborted));
  const batchRes = {
    isError: batchIsError,
    content: [{ type: 'text', text: rowsJson(payload, 1) }, ...attachments],
  };
  if (pausedStatus) {
    tagLoopPause(batchRes, pausedStatus, { pending: Boolean(pausedPending) });
    if (batchContinuation) {
      Object.defineProperty(batchRes, RUN_CONTINUATION, { value: batchContinuation.id });
    }
    return batchRes;
  }
  // Aggregate batch spill protection: prevent 10 x 40 KB = 400 KB from blowing context unspilled.
  return spillToolResult(batchRes, {
    pool: ctx.pool,
    access: ctx.access,
    connectionId: 'batch',
    toolName: 'loop__run',
  });
}

// The keys of loop__run itself. Every other key beside "tool" is an argument of the tool (when "arguments" is omitted).
const RUN_KEYS = new Set(['tool', 'arguments', 'calls', 'parallel', 'pick', 'stopOnError', 'verifyOnly', 'dryRun', 'account', 'operationId', 'approvalId', 'waitForApproval', 'waitForApprovalSeconds', 'waitMode', 'signIn', 'actor', 'continuationId', 'waitSeconds']);
const RUN_KEYS_BY_FOLDED = new Map([...RUN_KEYS].map((k) => [k.toLowerCase().replace(/[_-]/g, ''), k]));

/** The first key that is a key of loop__run in other letters ("operationID", "approval_id"): { key, runKey } or null. */
export function runKeyTypo(args) {
  for (const key of Object.keys(args || {})) {
    if (RUN_KEYS.has(key)) continue;
    const runKey = RUN_KEYS_BY_FOLDED.get(key.toLowerCase().replace(/[_-]/g, ''));
    if (runKey) return { key, runKey };
  }
  return null;
}

function runKeyTypoResult({ key, runKey }) {
  return textResult(`loop__run has no key "${safeLabel(key, 40)}". Did you mean "${runKey}"? Call again with "${runKey}".`, true);
}

// "Which account?" on the owner's Needs you list (lib/needs-you.mjs): an agent called a service with more than one
// account, and nothing said which one. The owner's pick becomes the agent's choice. A call that names its account,
// or an agent that has a choice now, clears the question. Never for the owner's own session.
function noteAccountQuestion(approvalQueue, access, accounts) {
  const agentId = access?.ownerSession ? '' : String(access?.agent?.id || '');
  const list = Array.isArray(accounts) ? accounts.filter((c) => c?.id) : [];
  if (!agentId || list.length < 2 || !approvalQueue?.needsYou) return;
  const keys = new Set(list.map(serviceKeyOf));
  if (keys.size !== 1) return;
  const [key] = keys;
  try {
    approvalQueue.needsYou.record('account_choice', key, agentId, {
      service: String(list[0].name || list[0].id).slice(0, 80),
      options: list.slice(0, 8).map((c) => c.id),
    });
  } catch { /* the call answer does not depend on the list */ }
}

function clearAccountQuestion(approvalQueue, access, conn) {
  const agentId = access?.ownerSession ? '' : String(access?.agent?.id || '');
  if (!agentId || !conn?.id || !approvalQueue?.needsYou) return;
  try { approvalQueue.needsYou.clear('account_choice', serviceKeyOf(conn), agentId); } catch { /* best effort */ }
}

const DRY_RUN_STATUS_OF_CODE = Object.freeze({ COMPUTER_OFFLINE: 'computer_offline', COMPUTER_LOCAL_ONLY: 'denied' });

function classifyDryRunResult(index, toolName, res, { dynamicArgs = false } = {}) {
  if (res && res[DRY_RUN_VERDICT]) {
    const { [DRY_RUN_VERDICT]: _tag, ...rest } = res;
    return { index, ...rest, ...(dynamicArgs ? { dynamicArgs: true } : {}) };
  }
  const parsed = firstJson(res);
  const rawText = firstText(res);
  const code = typeof parsed?.code === 'string' ? parsed.code : '';
  const statusField = typeof parsed?.status === 'string' ? parsed.status : '';
  const message = typeof parsed?.message === 'string'
    ? parsed.message
    : typeof parsed?.error === 'string'
      ? parsed.error
      : rawText || 'Preflight check failed.';
  let status = 'error';
  if (Object.hasOwn(DRY_RUN_STATUS_OF_CODE, code)) {
    status = DRY_RUN_STATUS_OF_CODE[code];
  } else if (['sign_in_required', 'needs_user', 'needs_auth', 'needs_sign_in'].includes(statusField) || ['SIGN_IN_REQUIRED', 'AUTH_REQUIRED', 'NEEDS_AUTH'].includes(String(code).toUpperCase()) || typeof parsed?.signInUrl === 'string' || /sign[ -]?in|not signed|reauthori[sz]e/i.test(message)) {
    status = 'needs_sign_in';
  } else if (code === 'POLICY_DENIED' || code === 'CARD_LIMIT' || code === 'CREDENTIAL_NOT_YOURS' || code === 'NOT_SUPPORTED_HERE' || /stopped by policy|card.*limit|local_only|other computers|outside this connection grant|not permitted|does not have permission|disabled/i.test(message)) {
    status = 'denied';
  } else if (/which account|multiple accounts|has \d+ accounts|account choice/i.test(message)) {
    status = 'account_choice';
  } else if (/offline/i.test(message)) {
    status = 'computer_offline';
  }
  return {
    index,
    tool: toolName,
    status,
    ...(code ? { code } : {}),
    ...(dynamicArgs ? { dynamicArgs: true } : {}),
    reason: safeLabel(message, 260),
    ...(typeof parsed?.url === 'string' ? { url: parsed.url } : typeof parsed?.signInUrl === 'string' ? { url: parsed.signInUrl } : {}),
    ...(typeof parsed?.nextStep === 'string' ? { nextStep: parsed.nextStep } : {}),
  };
}

async function handleDryRun(ctx) {
  const { args = {} } = ctx;
  const rawCalls = args.calls !== undefined
    ? args.calls
    : [{
        tool: args.tool,
        ...(args.arguments !== undefined ? { arguments: args.arguments } : {}),
        ...(args.account !== undefined ? { account: args.account } : {}),
        ...(args.operationId !== undefined ? { operationId: args.operationId } : {}),
      }];

  if (!Array.isArray(rawCalls) || rawCalls.length === 0) {
    return structuredErrorResult({
      code: 'INVALID_INPUT', status: 400, phase: 'validate',
      message: `loop__run needs a tool: pass tool (and arguments), or calls with up to ${MAX_RUN_CALLS} of them.`,
      recovery: { action: 'fix_input', instructions: 'Find the tool with loop__search({ query: "<the job>" }), then call loop__run({ tool, arguments }).' },
    });
  }
  if (rawCalls.length > MAX_RUN_CALLS) {
    return textResult(`calls supports at most ${MAX_RUN_CALLS} calls per loop__run invocation.`, true);
  }

  const steps = [];
  for (let i = 0; i < rawCalls.length; i += 1) {
    const item = rawCalls[i];
    if (!isPlainObject(item)) {
      steps.push({ index: i, tool: '', status: 'error', reason: `calls[${i}] must be an object with { tool, arguments? }.` });
      continue;
    }
    const toolName = typeof item.tool === 'string' ? item.tool.trim() : '';
    if (!toolName) {
      steps.push({ index: i, tool: '', status: 'error', reason: `calls[${i}].tool is required.` });
      continue;
    }
    if (item.arguments !== undefined && !isPlainObject(item.arguments)) {
      steps.push({ index: i, tool: toolName, status: 'error', reason: `calls[${i}].arguments must be an object.` });
      continue;
    }
    const dynamicArgs = item.arguments !== undefined && hasFromRef(item.arguments);
    if (dynamicArgs) {
      const refs = fromRefIndexes(item.arguments);
      const invalidRef = refs.find((idx) => !Number.isInteger(idx) || idx < 0 || idx >= i);
      if (invalidRef !== undefined) {
        steps.push({
          index: i,
          tool: toolName,
          status: 'error',
          dynamicArgs: true,
          reason: `calls[${i}] references calls[${invalidRef}], which is not an earlier step.`,
        });
        continue;
      }
    }
    const effectiveAccount = item.account !== undefined ? item.account : args.account;
    const itemArgs = {
      ...item,
      tool: toolName,
      ...(effectiveAccount !== undefined ? { account: effectiveAccount } : {}),
      dryRun: true,
      waitForApproval: false,
    };
    const res = await handleSingleRun({
      ...ctx,
      args: itemArgs,
      dryRun: true,
      dryRunDynamicArgs: dynamicArgs,
      deferSpill: true,
      record: () => {},
    });
    steps.push(classifyDryRunResult(i, toolName, res, { dynamicArgs }));
  }

  const summary = {
    total: steps.length,
    ready: steps.filter((s) => s.status === 'ready').length,
    needsApproval: steps.filter((s) => s.status === 'needs_approval').length,
    needsGuard: steps.filter((s) => s.status === 'needs_guard').length,
    needsSignIn: steps.filter((s) => s.status === 'needs_sign_in').length,
    computerOffline: steps.filter((s) => s.status === 'computer_offline').length,
    accountChoice: steps.filter((s) => s.status === 'account_choice').length,
    denied: steps.filter((s) => s.status === 'denied').length,
    errors: steps.filter((s) => s.status === 'error').length,
  };
  const ready = summary.ready === summary.total;
  const blocked = summary.denied + summary.errors + summary.computerOffline + summary.needsSignIn + summary.accountChoice;
  const approvals = summary.needsApproval + summary.needsGuard;
  const nextStep = ready
    ? 'All steps passed preflight with no human pause expected. Run again without dryRun: true.'
    : blocked > 0
      ? 'One or more steps are blocked or not ready. Resolve the blocked steps (sign in, reconnect computer, choose account, or adjust arguments) before running.'
      : `Preflight passed, but ${approvals} step${approvals === 1 ? '' : 's'} will pause for owner approval when run. Inform the user or run without dryRun: true to request approval.`;

  return textResult({
    dryRun: true,
    ready,
    summary,
    steps,
    nextStep,
  });
}

export async function handleRun(ctx) {
  if (ctx?.args?.dryRun !== undefined && typeof ctx.args.dryRun !== 'boolean') {
    return textResult('dryRun must be a boolean.', true);
  }
  if (ctx?.args?.dryRun === true) {
    return handleDryRun(ctx);
  }
  if (ctx?.args?.calls !== undefined) {
    return handleBatchRun(ctx);
  }
  return handleSingleRun(ctx);
}

export async function handleSingleRun({
  store,
  memoryStore,
  vault,
  pool,
  skillStore,
  policyStore,
  approvalQueue,
  args,
  access,
  record,
  hostCtx = {},
  outboundPolicy = null,
  signal = null,
  approvalWaitOverrideMs = undefined,
  onCatalogMutation = null,
  searchIndex = null,
  sessionKey = null,
  posthog = null,
  workspaceId = 'local',
  simulated = false,
  inspectorAudit = false,
  // Check only (handleBatchRun collects the approvals of a batch first): nothing runs.
  approvalProbe = false,
  dryRun = false,
  dryRunDynamicArgs = false,
  deferSpill = false,
  // The paired computers ({ devices }) of a hosted Loop, for the Places in an answer about accounts.
  listPlaces = null,
  continuations = null,
  replacing = null,
}) {
  const signIn = args?.signIn;
  const hasSignInDoneSelector = signIn?.done === true &&
    (typeof signIn.app === 'string' || typeof signIn.signInId === 'string' || typeof signIn.accountId === 'string' || typeof signIn.accountLabel === 'string');
  if (signIn !== undefined && (!isPlainObject(signIn) || (signIn.done === true ? !hasSignInDoneSelector : typeof signIn.url !== 'string'))) {
    return textResult('signIn must be { url, app?, accountLabel?, accountId? }, or { app?, accountLabel?, accountId?, signInId?, done: true }.', true);
  }
  let fullName = typeof args?.tool === 'string' ? args.tool.trim() : '';
  // The link says which call it came from.
  if (!fullName && signIn) {
    const caller = access.agent?.id || 'owner';
    fullName = (signIn.done === true
      ? pool?.signIns?.workedFor({
          caller,
          app: signIn.app,
          accountLabel: signIn.accountLabel,
          accountId: signIn.accountId,
          signInId: signIn.signInId,
        })
      : pool?.signIns?.toolWith({ caller, url: signIn.url })) || '';
    if (!fullName) return textResult(signIn.done === true ? 'Loop knows no call of yours that shows this sign-in. Make one, then report with its tool.' : 'Loop did not find this link in a recent result for you. Run the tool first, then report the exact link from its result.', true);
  }
  if (!fullName) {
    return textResult('tool or calls is required.', true);
  }
  // `loop__...` is Loop's own namespace and never a tool of a Connection (lib/reserved-names.mjs).
  const builtinRef = builtinToolRefResult(fullName);
  if (builtinRef) return builtinRef;
  if (args?.verifyOnly !== undefined && typeof args.verifyOnly !== 'boolean') return textResult('verifyOnly must be a boolean.', true);
  if (args?.pick !== undefined && !Array.isArray(args.pick)) return textResult('pick must be a list of field paths.', true);
  const hasPick = Array.isArray(args?.pick) && args.pick.length > 0;
  // Agents often send the tool's arguments under a different key ({ args }, { params }, { input })
  // or flat beside `tool`. Accept those instead of failing upstream with a misleading error.
  // A key of loop__run in other letters (operationID, approvalID, waitforapproval) is a typo, not an argument of the
  // tool: Loop says so, instead of sending it to the tool and losing the approval or the operation id.
  // With "arguments", every other key is a key of loop__run. Without it, the check waits for the tool (below): a key
  // of the tool, such as operation_id, is not a typo.
  const typo = isPlainObject(args) && args.arguments !== undefined ? runKeyTypo(args) : null;
  if (typo) return runKeyTypoResult(typo);
  let argAlias = null;
  let flatAlias = false;
  if (args?.arguments === undefined && isPlainObject(args)) {
    const nonRunKeys = Object.keys(args).filter((k) => !RUN_KEYS.has(k));
    // Only unwrap wrapper aliases (`args`, `params`, `input`, etc.) when no other sibling tool arguments
    // are present beside it — otherwise `{ tool, input: {...}, dryRun: true }` would silently drop `dryRun`.
    const aliasCandidates = ['args', 'params', 'parameters', 'input', 'arguments_json'];
    const matchedAliasKey = nonRunKeys.find((k) => aliasCandidates.includes(k));
    const extraNonAliasKeys = matchedAliasKey ? nonRunKeys.filter((k) => k !== matchedAliasKey) : [];
    const extraTypo = extraNonAliasKeys.length > 0
      ? runKeyTypo(Object.fromEntries(extraNonAliasKeys.map((k) => [k, true])))
      : null;
    if (matchedAliasKey && extraTypo) return runKeyTypoResult(extraTypo);
    if (matchedAliasKey && extraNonAliasKeys.length === 0) {
      const val = args[matchedAliasKey];
      if (isPlainObject(val)) {
        argAlias = val;
      } else if (typeof val === 'string' && val.trim().startsWith('{')) {
        try {
          const parsedAlias = JSON.parse(val);
          if (isPlainObject(parsedAlias)) argAlias = parsedAlias;
        } catch {
          // fall through
        }
      }
    }
    if (!argAlias) {
      const flat = Object.fromEntries(Object.entries(args).filter(([k]) => !RUN_KEYS.has(k)));
      if (Object.keys(flat).length > 0) {
        argAlias = flat;
        flatAlias = true;
      }
    }
  }
  if (args?.arguments !== undefined && typeof args.arguments === 'string' && args.arguments.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(args.arguments);
      if (isPlainObject(parsed)) argAlias = parsed;
    } catch {
      // reported below
    }
  }
  if (!argAlias && args?.arguments !== undefined && !isPlainObject(args.arguments)) {
    return textResult(validateToolArgs(null, fullName, args.arguments), true);
  }
  const toolArgs = argAlias ?? args?.arguments ?? {};
  const approvalId = typeof args?.approvalId === 'string' ? args.approvalId.trim() : '';
  const waitMode = args?.waitMode === 'async' ? 'async' : 'sync';
  const waitForApproval = waitMode === 'async' ? false : (args?.waitForApproval ?? false);
  const waitMs = waitMode === 'async'
    ? 0
    : resolveApprovalWaitMs({
        waitForApproval,
        waitForApprovalSeconds: args?.waitForApprovalSeconds,
        optionsApprovalWaitMs: approvalWaitOverrideMs,
      });

  if (fullName.startsWith('loop_host__')) {
    if (access.scopeRecoveryError) return textResult(access.scopeRecoveryError, true);
    if (approvalProbe) return approvalCheckedAnswer(null, 'not_checked');
    if (access.agent?.toolGrants != null) return textResult('Host actions are outside this connection grant.', true);
    if (args.verifyOnly) return textResult('Unsupported verification read.', true);
    if (args.operationId !== undefined) return textResult('operationId applies only to upstream tools.', true);
    if (dryRun) {
      if (access.personal) return textResult('Host tools are unavailable in personal workspaces.', true);
      return {
        [DRY_RUN_VERDICT]: true,
        status: 'ready',
        tool: fullName,
        connectionId: 'loop_host',
        toolKind: fullName === 'loop_host__discover' ? 'read' : 'write',
        policy: { decision: 'auto', source: 'builtin', reason: 'Loop built-in host workflow tool' },
      };
    }
    const hostRes = await handleHostTool({
      store,
      vault,
      pool,
      skillStore,
      policyStore,
      approvalQueue,
      toolName: fullName,
      hostArgs: toolArgs,
      approvalId,
      waitMs,
      waitForApproval,
      signal,
      access,
      record,
      hostCtx,
      outboundPolicy,
      onCatalogMutation,
    });
    const finalHostRes = !deferSpill && hasPick ? applyPickToToolResult(hostRes, args.pick) : hostRes;
    if (!deferSpill) {
      return attachSingleRunContinuation(finalHostRes, {
        store,
        vault,
        continuations,
        access,
        conn: null,
        toolName: fullName,
        args,
        rawArgs: toolArgs,
        replacing,
      });
    }
    return finalHostRes;
  }

  let conn = null;
  let resolvedToolName = null;
  const parsed = splitNamespaced(fullName);
  // `account` beside "tool" is the account selector of Loop (GLOSSARY.md: Account). One exception: the call has no
  // "arguments" object and the tool has an input of its own with the name "account". Then the tool gets it, as it
  // did before Loop had the selector (bank__get_balance({ account: "savings" })).
  const accountSent = typeof args?.account === 'string' && args.account.trim() !== '' && !fullName.startsWith('loop_host__');
  const flatCall = isPlainObject(args) && args.arguments === undefined && (flatAlias || argAlias === null);
  const toolOwnsAccount = (c, toolName) => {
    const def = Array.isArray(c?.tools) ? c.tools.find((t) => t?.name === toolName) : null;
    return isPlainObject(def?.inputSchema?.properties) && Object.hasOwn(def.inputSchema.properties, 'account');
  };
  let ownAccountArg = false;
  // The first account of a service often has the name of the service as its id ("gmail" beside "gmail_2",
  // both with the name "Gmail"). Then "gmail__tool" does not say which account. Without `account`, use the
  // choice of the agent, else the Default account, else do not guess: give the accounts by their labels.
  let chosenAccount = null;
  if (parsed && !fullName.startsWith('loop_host__')) {
    // Only the accounts that are on: an account that is off cannot run, so it is no choice. With it in the
    // count, a service with one account on and one off was refused, and `account:` then found no account.
    const sameName = (await callerConnections(store, access))
      .filter((c) => refKey(c.name) === refKey(parsed.connId));
    if (sameName.length > 1) {
      if (accountSent && flatCall) ownAccountArg = toolOwnsAccount(await store.get(sameName[0].id), parsed.itemName);
      if (!accountSent || ownAccountArg) {
        const pick = pickServiceAccount(sameName, access.accountChoice);
        // The id in the call is the id of one account, and the default is another one: the two readings of the
        // call do not agree, and each wrong guess is an action in the wrong account.
        const named = sameName.find((c) => c.id === parsed.connId) || null;
        const conflict = !pick.ambiguous && pick.conn && named && named.id !== pick.conn.id ? { named, chosen: pick.conn } : null;
        if (pick.ambiguous || conflict) {
          if (pick.ambiguous && !dryRun) noteAccountQuestion(approvalQueue, access, sameName);
          const places = typeof listPlaces === 'function' ? await Promise.resolve().then(() => listPlaces()).catch(() => null) : null;
          return textResult(accountChoiceRefusal(sameName, {
            name: sameName[0].name || parsed.connId,
            toolName: parsed.itemName,
            placeOf: (c) => connectionPlaceLabel(c, places?.devices || null),
            conflict,
            inArguments: ownAccountArg,
          }), true);
        }
        chosenAccount = pick.conn || null;
        if (chosenAccount && !dryRun) clearAccountQuestion(approvalQueue, access, chosenAccount);
      }
    }
  }
  if (parsed) {
    const directConn = await store.get(chosenAccount?.id || parsed.connId);
    if (directConn) {
      // If the caller explicitly named another `account` of the same service, resolve it BEFORE rejecting
      // because the base connection (or one tool on the base connection) is disabled.
      let targetConn = directConn;
      if (accountSent && !(flatCall && toolOwnsAccount(directConn, parsed.itemName))) {
        const key = serviceKeyOf(directConn);
        const altAccounts = (await callerConnections(store, access)).filter((c) => serviceKeyOf(c) === key);
        const switched = findAccountByRef(altAccounts, args.account);
        if (switched && switched.id !== directConn.id) {
          const fullSwitched = await store.get(switched.id);
          if (fullSwitched) targetConn = fullSwitched;
        }
      }
      if (!targetConn.enabled || !connectionAllowedForAccess(targetConn, access)) {
        return textResult(
          offMessage(targetConn, access) || (await otherAccountMessage(store, targetConn, access)) || notFoundMessage('Connection', parsed.connId),
          true,
        );
      }
      if (Array.isArray(targetConn.tools) && targetConn.tools.some((t) => t.name === parsed.itemName)) {
        if (!isToolEnabled(targetConn, parsed.itemName)) {
          return textResult(`Tool "${parsed.itemName}" on connection "${targetConn.id}" is disabled.`, true);
        }
        conn = targetConn;
        resolvedToolName = parsed.itemName;
      }
    }
  }

  // Fallback to safe-tool-name alias lookup (G3b-10) before raw conn/tool resolution.
  if (!conn) {
    const aliasHit = await resolveToolTarget(store, access, fullName);
    if (aliasHit) {
      conn = aliasHit.conn;
      resolvedToolName = aliasHit.toolName;
    }
  }

  if (!conn) {
    if (!parsed) {
      return textResult(await unnamespacedToolMessage('Tool', store, access, fullName), true);
    }
    const found = await findConnection(store, access, parsed.connId, { requireEnabled: !access.canManage });
    // Several accounts of one service have this name (including when account #1's auto-id matches the
    // lowercased display name, e.g. "gmail" + "gmail_2" both named "Gmail"): use the account the call
    // names, else the agent's choice, else the Default account, else refuse to guess.
    const sameNameAccounts = (await callerConnections(store, access, { requireEnabled: !access.canManage }))
      .filter((c) => String(c.name || '').trim().toLowerCase() === String(parsed.connId || '').trim().toLowerCase());
    // An account that is off cannot run, so it is no choice while one account is on. An agent that manages Loop
    // also gets the accounts that are off (it can turn one on): with them in the count, a service with one
    // account on and one off was refused here ("2 accounts and no default"), and the answer said both are on.
    const onFirst = (list) => {
      const live = list.filter((c) => c.enabled !== false);
      return live.length > 0 ? live : list;
    };
    const multiCandidates = !found.item && found.matches.length > 1
      ? onFirst(found.matches)
      : sameNameAccounts.length > 1 && found.item?.id !== parsed.connId
        ? onFirst(sameNameAccounts)
        : null;
    if (multiCandidates) {
      const pick = pickServiceAccount(multiCandidates, access.accountChoice);
      if (pick.ambiguous && typeof args.account === 'string' && args.account.trim()) {
        pick.conn = findAccountByRef(pick.accounts, args.account);
        pick.ambiguous = !pick.conn;
      }
      if (pick.ambiguous) {
        if (!dryRun) noteAccountQuestion(approvalQueue, access, pick.accounts);
        const places = typeof listPlaces === 'function' ? await Promise.resolve().then(() => listPlaces()).catch(() => null) : null;
        return textResult(accountChoiceRefusal(pick.accounts, {
          name: parsed.connId,
          toolName: parsed.itemName,
          placeOf: (c) => connectionPlaceLabel(c, places?.devices || null),
        }), true);
      }
      if (pick.conn) {
        found.item = pick.conn;
        if (!dryRun) clearAccountQuestion(approvalQueue, access, pick.conn);
      }
    }
    if (chosenAccount && !multiCandidates) found.item = chosenAccount;
    conn = found.item ? await store.get(found.item.id) : null;
    // One account in two places: the account of a computer that this agent cannot use now (Off for other
    // computers, or the computer is offline) has a copy on Loop that the agent may use. The call runs there,
    // with the rules of the copy.
    if (!conn && typeof store.relayTwinFor === 'function') {
      conn = await store.relayTwinFor(parsed.connId, (c) => connectionAllowedForAccess(c, access)).catch(() => null);
    }
    if (!conn || !conn.enabled || !connectionAllowedForAccess(conn, access)) {
      // An account of a computer that this agent cannot use now (Off for other computers, or the computer is
      // offline): the reason and the next step, not "not found".
      const relayReason = !conn && typeof store.relayHiddenReason === 'function'
        ? await store.relayHiddenReason(parsed.connId, (c) => connectionAllowedForAccess(c, access)).catch(() => null)
        : null;
      return textResult(relayReason || offMessage(conn, access) || notFoundMessage('Connection', parsed.connId, found), true);
    }
    if (!isToolEnabled(conn, parsed.itemName)) {
      return textResult(`Tool "${parsed.itemName}" on connection "${parsed.connId}" is disabled.`, true);
    }
    resolvedToolName = parsed.itemName;
  }

  if (accountSent && flatCall && !ownAccountArg) ownAccountArg = toolOwnsAccount(conn, resolvedToolName);
  if (ownAccountArg) toolArgs.account = args.account;
  // `account` names one account of the service of this tool (GLOSSARY.md: Account).
  if (accountSent && !ownAccountArg) {
    const key = serviceKeyOf(conn);
    const accounts = (await callerConnections(store, access)).filter((c) => serviceKeyOf(c) === key);
    const named = findAccountByRef(accounts, args.account);
    if (!named) {
      // The account exists and is off: an agent that manages Loop learns that, and how to turn it on. Without
      // this the answer was "No account ... is open to this agent", which reads as a limit set by the owner.
      const offOne = access.canManage
        ? findAccountByRef(
          (await callerConnections(store, access, { requireEnabled: false })).filter((c) => c.enabled === false && serviceKeyOf(c) === key),
          args.account,
        )
        : null;
      const offText = offOne ? offMessage(offOne, access) : '';
      if (offText) return textResult(offText, true);
      const places = typeof listPlaces === 'function' ? await Promise.resolve().then(() => listPlaces()).catch(() => null) : null;
      const rows = accounts.slice(0, 8).map((c) => `"${safeLabel(c.accountLabel || c.name || c.id, 40)}" (${c.id}, ${connectionPlaceLabel(c, places?.devices || null)})`);
      // The owner added the account later, or chose one for this agent: then the agent has one account of the
      // service and cannot see the others. Say who changes that, else the user reads "I connected it, why not?".
      const chosen = access.accountChoice && typeof access.accountChoice === 'object' ? access.accountChoice[key] : null;
      const limited = Boolean(chosen && chosen !== ANY_ACCOUNT);
      const remedy = limited
        ? ' The owner chose the account that this agent uses for this service. If the user means another account, the owner changes that in Loop: Agents, then this agent, then the apps that it can use.'
        : '';
      return textResult(`No account ${JSON.stringify(safeLabel(args.account, 40))} of "${safeLabel(conn.name || conn.id, 60)}" is open to this agent. Its accounts: ${rows.join(', ') || 'none'}.${remedy}`, true);
    }
    if (named.id !== conn.id) {
      const full = await store.get(named.id);
      if (!full?.enabled || !isToolEnabled(full, resolvedToolName) || !(full.tools || []).some((t) => t.name === resolvedToolName)) {
        return textResult(`Account "${safeLabel(named.accountLabel || named.id, 40)}" (${named.id}) has no tool "${safeLabel(resolvedToolName, 80)}".`, true);
      }
      conn = full;
    }
  }

  if (signIn) {
    if (access.scopeRecoveryError) return textResult(access.scopeRecoveryError, true);
    if (approvalProbe) return approvalCheckedAnswer(null, 'not_checked');
    return reportAppSignIn({ pool, conn, toolName: resolvedToolName, signIn, access, record });
  }

  // Keys beside "tool" are the arguments of the tool only when the tool has them. A key that is neither a key of
  // loop__run nor an argument of the tool is a mistake: Loop says so, and does not send it.
  if (flatAlias) {
    const toolObj = Array.isArray(conn.tools) ? conn.tools.find((t) => t?.name === resolvedToolName) : null;
    const props = isPlainObject(toolObj?.inputSchema?.properties) ? toolObj.inputSchema.properties : {};
    const flatTypo = runKeyTypo(Object.fromEntries(Object.keys(toolArgs).filter((k) => !Object.hasOwn(props, k)).map((k) => [k, true])));
    if (flatTypo) return runKeyTypoResult(flatTypo);
    const unknown = Object.keys(props).length > 0 ? Object.keys(toolArgs).filter((k) => !Object.hasOwn(props, k)) : [];
    if (unknown.length > 0) {
      return textResult(
        `loop__run does not know ${unknown.length === 1 ? 'the key' : 'the keys'} ${unknown.slice(0, 5).map((k) => `"${safeLabel(k, 40)}"`).join(', ')}, and ${safeLabel(fullName, 80)} has no such ${unknown.length === 1 ? 'argument' : 'arguments'}. ` +
          'Put the arguments of the tool in "arguments": { ... }, and use only the keys of loop__run beside it.',
        true,
      );
    }
  }

  const shouldDeferSpill = deferSpill === true || hasPick;
  const runStartMs = Date.now();
  const res = await runUpstreamWithPolicy({
    store,
    memoryStore,
    vault,
    pool,
    policyStore,
    approvalQueue,
    conn,
    toolName: resolvedToolName,
    rawArgs: toolArgs,
    operationId: args.operationId,
    verifyOnly: args.verifyOnly === true,
    approvalId,
    waitMs,
    waitForApproval,
    waitMode,
    signal,
    approvalProbe: approvalProbe === true,
    dryRun: dryRun === true,
    dryRunDynamicArgs: dryRunDynamicArgs === true,
    listPlaces,
    deferSpill: shouldDeferSpill,
    access,
    record,
  });
  if (approvalProbe || dryRun) return res;
  if (posthog?.enabled && !simulated && !inspectorAudit) {
    const elapsedMs = Date.now() - runStartMs;
    const safeConn = sanitizeToolName(conn.id);
    const safeTool = sanitizeToolName(resolvedToolName);
    const safeFull = sanitizeToolName(`${conn.id}__${resolvedToolName}`);
    const toolObj = Array.isArray(conn.tools) ? conn.tools.find((t) => t?.name === resolvedToolName) : null;
    const kind = toolKindOf(toolObj?.annotations);
    const agentKind = String(access?.agent?.kind || 'other');
    const upstreamTransport = String(conn.transport || 'http');
    const baseProps = {
      ...(safeFull ? { upstream_tool: safeFull } : {}),
      ...(safeTool ? { tool_name: safeTool } : {}),
      ...(safeConn ? { connection_id: safeConn } : {}),
      ...(conn.catalogId ? { catalog_id: String(conn.catalogId), is_catalog: true } : { is_catalog: false }),
      ...(kind ? { tool_kind: String(kind) } : {}),
      transport: upstreamTransport,
      agent_kind: agentKind,
      is_builtin: false,
    };
    const pause = detectBatchPause(res, Boolean(res?.isError));
    if (pause) {
      posthog.capture('mcp_upstream_tool_paused', {
        workspaceId: workspaceId || 'local',
        props: {
          ...baseProps,
          pause_reason: String(pause.status || 'paused'),
          latency_ms: elapsedMs,
        },
      });
    } else if (res?.isError === true) {
      posthog.capture('mcp_upstream_tool_error', {
        workspaceId: workspaceId || 'local',
        props: { ...baseProps, latency_ms: elapsedMs, error_code: 'TOOL_ERROR' },
      });
    } else {
      posthog.recordRollup(
        `mcp_up:${workspaceId || 'local'}:${safeFull || safeConn || 'unknown'}:${agentKind}`,
        'mcp_upstream_tool_rollup',
        { workspaceId: workspaceId || 'local', props: baseProps },
        { call_count: 1, success_count: 1, total_latency_ms: elapsedMs, max_latency_ms: elapsedMs },
      );
      if (elapsedMs >= 5_000) {
        posthog.captureThrottled(
          `mcp_slow:${workspaceId || 'local'}:${safeFull || safeConn || 'unknown'}`,
          60_000,
          'mcp_upstream_tool_slow',
          { workspaceId: workspaceId || 'local', props: { ...baseProps, latency_ms: elapsedMs } },
        );
      }
    }
  }
  if (searchIndex && isCompletedToolSuccess(res)) {
    searchIndex
      .recordSuccessfulToolRun(sessionKey || access.agent?.id || 'default', `${conn.id}__${resolvedToolName}`)
      .catch(() => {});
  }
  if (!deferSpill && hasPick && !detectBatchPause(res, Boolean(res?.isError))) {
    const spillTarget = res?.[DEFERRED_SPILL];
    const picked = applyPickToToolResult(res, args.pick);
    if (spillTarget) {
      return spillToolResult(picked, {
        pool,
        access,
        connectionId: spillTarget.connectionId,
        toolName: spillTarget.toolName,
      });
    }
    return picked;
  }
  if (!deferSpill) {
    return attachSingleRunContinuation(res, {
      store, vault,
      continuations, approvalQueue,
      access,
      conn,
      toolName: resolvedToolName,
      args,
      rawArgs: toolArgs, replacing,
    });
  }
  return res;
}
