// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Unified structured error envelope for Loop MCP tool calls.
// Every error carries a consistent shape: code, status, message, retryable, mayHaveWritten,
// phase, recovery { action, instructions }, and a call reference ID that matches ActivityLog.

import { isLoopErrorCode, inputError, loopError } from './error-codes.mjs';
import { LOOP_TOOL_LIST_NOTE, isBuiltinToolRef, safeLabel, tagLoopPause } from './mcp/tool-naming.mjs';

export { inputError, loopError };

export function buildStructuredError({
  code = 'TOOL_ERROR',
  status = 500,
  message = 'Tool execution failed.',
  retryable = false,
  mayHaveWritten = false,
  phase = 'execute',
  recovery = null,
  reference = null,
  details = null,
} = {}) {
  const cleanMessage = String(message || 'Tool execution failed.').slice(0, 1000);
  const resolvedRecovery = recovery || (
    mayHaveWritten
      ? {
          action: 'inspect_upstream',
          instructions: 'Do not repeat this write automatically. Check the upstream service first to see whether the action already succeeded.',
        }
      : retryable
        ? {
            action: 'retry',
            instructions: 'This failure looks transient and the tool is marked read-only (per the upstream server). You may retry after a brief pause.',
          }
        : {
            action: 'fix_input_or_ask_user',
            instructions: 'Do not repeat the same call unchanged. Check the error message and adjust arguments or ask the user.',
          }
  );
  return {
    error: cleanMessage,
    code: String(code || 'TOOL_ERROR'),
    status: Number.isInteger(status) ? status : 500,
    message: cleanMessage,
    retryable: Boolean(retryable),
    mayHaveWritten: Boolean(mayHaveWritten),
    phase: String(phase || 'execute'),
    recovery: resolvedRecovery,
    ...(reference ? { reference: String(reference) } : {}),
    ...(details && typeof details === 'object' ? { details } : {}),
  };
}

const NETWORK_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'ETIMEDOUT', 'EAI_AGAIN', 'EPIPE', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT']);

/**
 * Says what kind of failure a thrown error is. `network` is true when the caller already knows that
 * the server could not be reached.
 *
 * An error that carries no status and shows no sign of a network fault is NOT "the service is down".
 * It is most often an input that the tool refused or a rule of Loop. It gets the status 500 and the
 * code UPSTREAM_ERROR, and it is not retryable: only a timeout, a rate limit or a server that did not
 * answer is transient. An explicit 4xx status (not 408 or 429) is stronger than any word in the message.
 */
export function classifyUpstreamError(err, { isReadOnly = false, reference = null, network = false, signalAborted = false } = {}) {
  const msg = String(err?.message || 'Upstream tool call failed.');
  const hasStatus = Number.isInteger(err?.status);
  const clientFault = hasStatus && err.status >= 400 && err.status < 500 && err.status !== 408 && err.status !== 429;
  const netCode = [err?.code, err?.cause?.code].some((c) => typeof c === 'string' && NETWORK_CODES.has(c));
  const timedOut =
    !clientFault &&
    (err?.name === 'TimeoutError' ||
      err?.code === 'ETIMEDOUT' ||
      err?.cause?.code === 'ETIMEDOUT' ||
      /timed?\s*out|ETIMEDOUT|timeout/i.test(msg) ||
      err?.status === 504 ||
      err?.status === 408);
  const aborted =
    !timedOut &&
    (Boolean(signalAborted) || err?.name === 'AbortError' || err?.code === 'ABORT_ERR');
  const rateLimited = err?.status === 429 || (!clientFault && /rate limit|too many requests/i.test(msg));
  const retryAfterMs = Number(err?.retryAfterMs);
  const retryAfterSeconds = Number.isFinite(retryAfterMs) && retryAfterMs > 0
    ? Math.max(1, Math.ceil(retryAfterMs / 1000))
    : null;
  const unreachable = !clientFault && (Boolean(network) || netCode || /ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|socket hang up|fetch failed/i.test(msg));
  const status = hasStatus ? err.status : timedOut ? 504 : unreachable ? 502 : 500;
  const unavailable = !clientFault && (status === 503 || status === 502 || unreachable || /\bunavailable\b/i.test(msg));
  const transient = timedOut || rateLimited || unavailable;
  const loopCode = isLoopErrorCode(err?.code) ? err.code : null;
  const invalidInput = !transient && !aborted && (status === 400 || status === 422 || loopCode === 'INVALID_INPUT');
  const mayHaveWritten =
    !isReadOnly &&
    !invalidInput &&
    !loopCode &&
    !rateLimited &&
    (timedOut || aborted || status >= 500 || /socket hang up|ECONNRESET/i.test(msg));
  const code = loopCode && !aborted
    ? loopCode
    : timedOut
      ? 'UPSTREAM_TIMEOUT'
      : aborted
        ? 'CALL_CANCELLED'
        : rateLimited
          ? 'UPSTREAM_RATE_LIMITED'
          : unavailable
            ? 'UPSTREAM_UNAVAILABLE'
            : invalidInput
              ? 'INVALID_INPUT'
              : 'UPSTREAM_ERROR';
  const ownRecovery = loopCode && err?.recovery && typeof err.recovery === 'object' ? err.recovery : null;
  const rateLimitRecovery = rateLimited && !ownRecovery
    ? {
        action: 'retry',
        instructions: retryAfterSeconds
          ? `Rate limited by the upstream service. Wait ${retryAfterSeconds} second${retryAfterSeconds === 1 ? '' : 's'} and retry.`
          : 'Rate limited by the upstream service. Wait briefly and retry.',
        ...(retryAfterSeconds ? { retryAfterSeconds } : {}),
      }
    : null;
  const retryable = loopCode
    ? Boolean(err?.retryable)
    : rateLimited
      ? !mayHaveWritten
      : Boolean(isReadOnly && transient && !aborted);
  return buildStructuredError({
    code,
    status,
    message: msg,
    // A Loop error says by itself if a later call can work (retryable: true on the error).
    retryable,
    mayHaveWritten,
    phase: 'upstream',
    reference,
    ...(ownRecovery || rateLimitRecovery ? { recovery: ownRecovery || rateLimitRecovery } : {}),
  });
}

export function structuredErrorResult(opts) {
  const payload = buildStructuredError(opts);
  const res = {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    isError: true,
  };
  if (payload.code === 'VAULT_FORM_WAITING') {
    tagLoopPause(res, 'key_capture_required', { pending: true });
  }
  return res;
}

/**
 * The answer when a call through loop__run (or a lookup of a tool) names a builtin of Loop: `loop__...` is never a
 * tool of a Connection (lib/reserved-names.mjs). Null for any other name.
 */
export function builtinToolRefResult(fullName) {
  if (!isBuiltinToolRef(fullName)) return null;
  const name = safeLabel(String(fullName).trim(), 60);
  const known = LOOP_TOOL_LIST_NOTE.includes(`${name},`) || LOOP_TOOL_LIST_NOTE.includes(`${name}.`);
  return structuredErrorResult({
    code: 'BUILTIN_TOOL',
    status: 400,
    message: known
      ? `"${name}" is one of Loop's own tools, not a tool of a connection, so loop__run does not run it.`
      : `"${name}" is not a tool: names that start with "loop__" belong to Loop itself, never to a connection.`,
    retryable: false,
    mayHaveWritten: false,
    phase: 'preflight',
    recovery: {
      action: 'use_other_tool',
      instructions: known
        ? `Call ${name} directly (it is in your tools list) with its own arguments.`
        : `${LOOP_TOOL_LIST_NOTE} To run a tool of a connection, find it with loop__search and pass "<connection_id>__<tool_name>" to loop__run.`,
    },
  });
}
