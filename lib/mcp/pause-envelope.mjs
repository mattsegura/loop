// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 3 — Safety Board (Unified Human-in-the-Loop Pause Envelope):
// One canonical pause/retry contract shared across `loop__run`, `loop__write`, `loop__handoff`,
// and direct upstream tool calls.
//
// Invariants:
// - `retry` gives machine-readable `{ tool, argPath, ... }` so agents never have to parse prose
//   to learn whether to call `loop__resume` or re-call with `approvalId` / `_approvalId`.
// - `applyPauseUpdate` writes the exact same payload object into BOTH `content[0].text` and
//   `structuredContent` (eliminating stale `structuredContent` drift) while preserving every
//   non-enumerable internal Symbol (`APPROVAL_STATE`, `LOOP_PAUSE_STATE`, `RUN_CONTINUATION`,
//   `DEFERRED_SPILL`).

function preserveOwnSymbols(source, target) {
  if (!source || typeof source !== 'object' || !target || typeof target !== 'object' || source === target) {
    return target;
  }
  for (const sym of Object.getOwnPropertySymbols(source)) {
    if (Object.getOwnPropertyDescriptor(target, sym)) continue;
    const desc = Object.getOwnPropertyDescriptor(source, sym);
    if (desc) {
      try {
        Object.defineProperty(target, sym, desc);
      } catch {
        // Ignore frozen/non-configurable targets.
      }
    }
  }
  return target;
}

/**
 * Builds the machine-readable retry descriptor for a paused MCP call.
 * When `continuationId` is present, `loop__resume` is always the primary retry path.
 */
export function buildRetryContract({
  continuationId = null,
  approvalId = null,
  callToolName = '',
  idKey = 'approvalId',
  waitKey = 'waitForApproval',
  isAsyncWait = false,
  retryable = true,
} = {}) {
  if (!retryable) return null;
  if (typeof continuationId === 'string' && continuationId) {
    return {
      tool: 'loop__resume',
      argPath: 'arguments.continuationId',
      continuationId,
      ...(typeof approvalId === 'string' && approvalId ? { approvalId } : {}),
    };
  }
  if (typeof approvalId === 'string' && approvalId && callToolName) {
    return {
      tool: callToolName,
      argPath: `arguments.${idKey}`,
      approvalId,
      ...(!isAsyncWait && waitKey ? { waitField: waitKey } : {}),
    };
  }
  return null;
}

/**
 * Synchronously updates a tool result's JSON text AND `structuredContent` from one merged object,
 * preserving all internal non-enumerable Symbol markers on the result.
 */
export function applyPauseUpdate(res, parsed, fields = {}) {
  if (!res || typeof res !== 'object' || !parsed || typeof parsed !== 'object') return res;
  const merged = { ...parsed, ...fields };
  const text = JSON.stringify(merged, null, 2);
  if (Array.isArray(res.content) && res.content[0]) {
    res.content[0].text = text;
  }
  if (res.structuredContent && typeof res.structuredContent === 'object') {
    res.structuredContent = merged;
  }
  return res;
}

/**
 * Immutable variant of `applyPauseUpdate` that returns a shallow-cloned result object
 * with synchronized `content[0].text`, `structuredContent`, and all own Symbol properties.
 */
export function withSyncedPausePayload(res, merged) {
  if (!res || typeof res !== 'object') return res;
  const content = Array.isArray(res.content)
    ? [{ type: 'text', text: JSON.stringify(merged, null, 2) }, ...res.content.slice(1)]
    : [{ type: 'text', text: JSON.stringify(merged, null, 2) }];
  const out = {
    ...res,
    content,
    ...(res.structuredContent && typeof res.structuredContent === 'object' ? { structuredContent: merged } : {}),
  };
  return preserveOwnSymbols(res, out);
}
