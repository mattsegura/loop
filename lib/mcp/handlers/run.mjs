// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop MCP run tool handlers (`loop__run`: `handleRun`, `handleBatchRun`, `handleSingleRun`).

import { OPERATION_ID_PATTERN } from '../../upstream-operations.mjs';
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
  applyPickToToolResult,
  detectBatchPause,
  fromRefIndexes,
  hasFromRef,
  isPlainObject,
  resolveBatchFromRefs,
  safeLabel,
  splitNamespaced,
  summarizeBatchItem,
  textResult,
} from '../tool-naming.mjs';
import { buildApproveUrl, callerConnections, connectionAllowedForAccess, findConnection } from '../access-control.mjs';
import { MAX_RUN_CALLS, MAX_WAIT_S } from '../tool-schemas.mjs';
import { reportAppSignIn } from '../sign-in.mjs';
import {
  APPROVAL_PROBE,
  DEFERRED_SPILL,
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

export async function handleBatchRun(ctx) {
  const { args, signal = null } = ctx;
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
    return textResult('Put arguments, pick, operationId, approvalId, and verifyOnly inside each item of calls.', true);
  }
  if (args?.stopOnError !== undefined && typeof args.stopOnError !== 'boolean') {
    return textResult('stopOnError must be a boolean.', true);
  }
  if (!Array.isArray(args?.calls) || args.calls.length === 0 || args.calls.length > MAX_RUN_CALLS) {
    return textResult(`calls must be a list of 1 to ${MAX_RUN_CALLS} tool calls.`, true);
  }

  const seenOpIds = new Set();
  const normalizedCalls = [];
  for (let i = 0; i < args.calls.length; i += 1) {
    const item = args.calls[i];
    if (!isPlainObject(item)) {
      return textResult(`calls[${i}] must be a JSON object with a tool field.`, true);
    }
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
    normalizedCalls.push({ item, toolName });
  }

  const stopOnError = args.stopOnError === true;
  const wantsParallel = args.parallel === true;
  const anyFromRef = normalizedCalls.some(({ item }) => hasFromRef(item.arguments));
  const batchStarted = Date.now();
  const maxBatchWaitMs = MAX_WAIT_S * 1000;
  const results = [];
  // Full (un-picked) outputs by call index, for $from references.
  const refSlots = [];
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

  if (runParallel) {
    const rawRuns = await Promise.all(
      normalizedCalls.map(async ({ item, toolName }, idx) => {
        if (signal?.aborted) {
          return { idx, toolName, aborted: true };
        }
        const { pick: _pick, ...restItem } = item;
        const itemArgs = {
          ...restItem,
          tool: toolName,
          waitForApproval: false,
        };
        const res = await handleSingleRun({ ...ctx, args: itemArgs, deferSpill: true });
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
      const { item, toolName } = normalizedCalls[i];
      if (signal?.aborted) {
        stopReason = 'Aborted.';
        stoppedAt = i;
        for (let j = i; j < normalizedCalls.length; j += 1) {
          results.push({ index: j, tool: normalizedCalls[j].toolName, ok: false, skipped: true, reason: stopReason });
          skippedCount += 1;
        }
        break;
      }

      const resolvedArgsRes = item.arguments !== undefined ? resolveBatchFromRefs(item.arguments, refSlots) : { ok: true, value: undefined };
      if (!resolvedArgsRes.ok) {
        results.push({ index: i, tool: toolName, ok: false, isError: true, output: { error: resolvedArgsRes.error } });
        refSlots[i] = { ok: false };
        failedCount += 1;
        if (stopOnError && i + 1 < normalizedCalls.length) {
          stoppedAt = i;
          stopReason = resolvedArgsRes.error;
          for (let j = i + 1; j < normalizedCalls.length; j += 1) {
            results.push({ index: j, tool: normalizedCalls[j].toolName, ok: false, skipped: true, reason: stopReason });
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

      const res = await handleSingleRun({ ...ctx, args: itemArgs, deferSpill: true });
      const summaryItem = summarizeBatchItem(i, toolName, res, attachments, () => nextContentIdx++, pick);
      refSlots[i] = summaryItem.ref;
      results.push(await spillBatchEntryIfLarge(summaryItem.entry, res, ctx));

      if (summaryItem.ok) {
        okCount += 1;
        continue;
      }

      if (summaryItem.pause) {
        pausedStatus = summaryItem.pause.status;
        pausedPending = summaryItem.pause.pending;
        pausedIndexes.push(i);
        if (summaryItem.pause.pending) pausedCount += 1;
        else failedCount += 1;
        stoppedAt = i;
        stopReason = batchStopReason(pausedStatus);
        const firstApproval = pendingApprovalOf(i, res);
        if (firstApproval) batchApprovals.push(firstApproval);
        // An open approval: the later calls that do not need its output only ask the owner now, so that one
        // trip to Loop answers the whole batch. None of them runs here; each runs, in order, on the retry.
        const collect = pausedStatus === 'approval_required' && pausedPending;
        for (let j = i + 1; j < normalizedCalls.length; j += 1) {
          const later = normalizedCalls[j];
          const skip = (reason) => {
            results.push({ index: j, tool: later.toolName, ok: false, skipped: true, reason });
            skippedCount += 1;
          };
          if (!collect || signal?.aborted || later.item.signIn !== undefined) {
            skip(stopReason);
            continue;
          }
          let probeArgs = later.item.arguments;
          if (hasFromRef(later.item.arguments)) {
            const refIndexes = fromRefIndexes(later.item.arguments);
            const allResolved = refIndexes.length > 0 && refIndexes.every((idx) => Number.isInteger(idx) && idx >= 0 && idx < i && refSlots[idx]?.ok);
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
          const asked = pendingApprovalOf(j, checked);
          const known = checked?.[APPROVAL_PROBE];
          if (asked) {
            batchApprovals.push(asked);
            results.push({
              index: j,
              tool: later.toolName,
              ok: false,
              paused: true,
              status: 'approval_required',
              approvalId: asked.id,
              ...(asked.guard ? { guard: true } : {}),
              reason: 'Owner approval requested now, with the rest of this batch. Nothing ran; it runs when you repeat the batch.',
            });
            pausedCount += 1;
            continue;
          }
          if (known?.status === 'approved') {
            results.push({
              index: j,
              tool: later.toolName,
              ok: false,
              skipped: true,
              approvalId: known.id,
              approvalStatus: 'approved',
              reason: 'Already approved. Nothing ran; it runs when you repeat the batch.',
            });
            skippedCount += 1;
            continue;
          }
          if (checked?.isError && !known) {
            results.push({
              index: j,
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
        stoppedAt = i;
        stopReason = 'Skipped because an earlier call failed and stopOnError is true.';
        for (let j = i + 1; j < normalizedCalls.length; j += 1) {
          results.push({ index: j, tool: normalizedCalls[j].toolName, ok: false, skipped: true, reason: stopReason });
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

  const summary = pausedStatus
    ? `Stopped at call ${stoppedAt + 1} of ${normalizedCalls.length} (${pausedStatus}): ${counts.join(', ')}`
    : signal?.aborted && stoppedAt !== null
      ? `Stopped at call ${stoppedAt + 1} of ${normalizedCalls.length} (aborted): ${counts.join(', ')}`
      : failedToolsList.length > 0
        ? `Ran ${pluralize(normalizedCalls.length, 'call')}: ${counts.join(', ')} (failed: ${failedToolsList.join(', ')})`
        : `Ran ${pluralize(normalizedCalls.length, 'call')}: ${counts.join(', ')} (${toolNamesList})`;

  const skippedIndexes = results.filter((r) => r.skipped).map((r) => r.index).sort((a, b) => a - b);
  const openApprovals = batchApprovals.length;
  const guardApprovals = batchApprovals.filter((a) => a.guard).length;
  const fromIndex = stoppedAt ?? 0;
  const nextStep = pausedStatus === 'approval_required' && openApprovals >= 2
    ? `${openApprovals} approvals for this batch wait in Loop. Share approveUrl once so the owner can answer all of them on one page` +
      (guardApprovals ? ` (${guardApprovals === 1 ? 'the Guard item needs' : `the ${guardApprovals} Guard items each need`} their Vault PIN)` : '') +
      '; do not send separate links. ' +
      (wantsParallel && stoppedAt !== null && !anyFromRef && !stopOnError && !inOrderNote
        ? 'Then call loop__run once more with only the paused calls (the exact same tool and arguments for each) and waitForApproval: true. '
        : `Then call loop__run once more with the calls from index ${fromIndex} to the end (the exact same tool and arguments for each) and waitForApproval: true. `) +
      'Loop finds the approval of each call by itself, so no approvalId is needed. Do not repeat earlier completed calls.'
    : pausedStatus
      ? batchNextStep({ status: pausedStatus, pausedIndexes: [...pausedIndexes].sort((a, b) => a - b), skippedIndexes })
    : undefined;

  const payload = {
    total: normalizedCalls.length,
    ok: okCount,
    failed: failedCount,
    ...(pausedCount > 0 ? { paused: pausedCount } : {}),
    ...(skippedCount > 0 ? { skipped: skippedCount, skippedIndexes } : {}),
    ...(pausedStatus ? { status: pausedStatus, stoppedAt } : {}),
    ...(pausedIndexes.length > 1 ? { pausedIndexes: [...pausedIndexes].sort((a, b) => a - b) } : {}),
    ...(stoppedAt !== null && !pausedStatus ? { stoppedAt } : {}),
    ...(inOrderNote ? { ranInOrder: true, note: inOrderNote } : {}),
    ...(openApprovals >= 2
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
  return {
    isError: batchIsError,
    content: [{ type: 'text', text: rowsJson(payload, 1) }, ...attachments],
  };
}

// The keys of loop__run itself. Every other key beside "tool" is an argument of the tool (when "arguments" is omitted).
const RUN_KEYS = new Set(['tool', 'arguments', 'calls', 'parallel', 'pick', 'stopOnError', 'verifyOnly', 'account', 'operationId', 'approvalId', 'waitForApproval', 'waitForApprovalSeconds', 'waitMode', 'signIn', 'actor']);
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

export async function handleRun(ctx) {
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
  deferSpill = false,
  // The paired computers ({ devices }) of a hosted Loop, for the Places in an answer about accounts.
  listPlaces = null,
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
    for (const k of ['args', 'params', 'parameters', 'input', 'arguments_json']) {
      if (isPlainObject(args[k])) {
        argAlias = args[k];
        break;
      }
      if (typeof args[k] === 'string' && args[k].trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(args[k]);
          if (isPlainObject(parsed)) argAlias = parsed;
        } catch {
          // fall through
        }
        if (argAlias) break;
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
    if (approvalProbe) return approvalCheckedAnswer(null, 'not_checked');
    if (access.agent?.toolGrants != null) return textResult('Host actions are outside this connection grant.', true);
    if (args.verifyOnly) return textResult('Unsupported verification read.', true);
    if (args.operationId !== undefined) return textResult('operationId applies only to upstream tools.', true);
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
    return !deferSpill && hasPick ? applyPickToToolResult(hostRes, args.pick) : hostRes;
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
          if (pick.ambiguous) noteAccountQuestion(approvalQueue, access, sameName);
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
        if (chosenAccount) clearAccountQuestion(approvalQueue, access, chosenAccount);
      }
    }
  }
  if (parsed) {
    const directConn = await store.get(chosenAccount?.id || parsed.connId);
    if (directConn) {
      if (!directConn.enabled || !connectionAllowedForAccess(directConn, access)) {
        return textResult(
          offMessage(directConn, access) || (await otherAccountMessage(store, directConn, access)) || notFoundMessage('Connection', parsed.connId),
          true,
        );
      }
      if (Array.isArray(directConn.tools) && directConn.tools.some((t) => t.name === parsed.itemName)) {
        if (!isToolEnabled(directConn, parsed.itemName)) {
          return textResult(`Tool "${parsed.itemName}" on connection "${parsed.connId}" is disabled.`, true);
        }
        conn = directConn;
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
        noteAccountQuestion(approvalQueue, access, pick.accounts);
        const places = typeof listPlaces === 'function' ? await Promise.resolve().then(() => listPlaces()).catch(() => null) : null;
        return textResult(accountChoiceRefusal(pick.accounts, {
          name: parsed.connId,
          toolName: parsed.itemName,
          placeOf: (c) => connectionPlaceLabel(c, places?.devices || null),
        }), true);
      }
      if (pick.conn) {
        found.item = pick.conn;
        clearAccountQuestion(approvalQueue, access, pick.conn);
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
        ? ' The owner chose the account that this agent uses for this service. If the user means another account, the owner changes that in Loop: Settings, then Agents, then this agent, then Accounts.'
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
    deferSpill: shouldDeferSpill,
    access,
    record,
  });
  if (approvalProbe) return res;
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
  if (!deferSpill && hasPick) {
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
  return res;
}
