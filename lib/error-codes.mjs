// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one list of Loop's own error codes, the typed errors that carry them, and what Loop tells an agent about an
// approval. Pure: no state, no input or output, no import of another Loop module.

// Codes that only Loop's own code sets on an error. An error with one of these keeps its code and its own recovery
// text. Loop never passes on a code or a recovery text of an outside server. `status` is the HTTP status that the
// code stands for when the error names none.
export const LOOP_ERRORS = Object.freeze({
  INVALID_INPUT: 400, // the caller must change the input
  SEARCH_BLOCKED: 409,
  UNSUPPORTED_CONTENT: 409,
  NOT_SUPPORTED_HERE: 409,
  UPSTREAM_BUSY: 503, // lib/upstream-gate.mjs did not send the call
  UPSTREAM_PAUSED: 429,
  VAULT_SECRET_MISSING: 409, // a connection names a saved key that the Vault does not have; nothing went out
  VAULT_SEALED: 503, // the Vault cannot open its saved values now; nothing went out
  COMPUTER_OFFLINE: 503, // the paired computer of the account is offline; nothing went out
  COMPUTER_LOCAL_ONLY: 403, // the account is only for agents on its own computer; nothing went out
  FORBIDDEN: 403, // the thing exists, and this agent may not use it
});

export function isLoopErrorCode(code) {
  return typeof code === 'string' && Object.hasOwn(LOOP_ERRORS, code);
}

/**
 * An error for input that the caller must change before it calls again. Loop reports it as
 * INVALID_INPUT and never as a fault of the service, so an agent does not send the same call again.
 */
export function inputError(message, extra = {}) {
  return Object.assign(new Error(String(message || 'Invalid input.')), { status: 400, code: 'INVALID_INPUT', ...extra });
}

/**
 * An error of Loop itself with one of Loop's codes (see LOOP_ERRORS), a status, and an optional
 * recovery { action, instructions } that the agent reads.
 */
export function loopError(message, { code, status, recovery = null, ...extra } = {}) {
  if (!isLoopErrorCode(code)) throw new Error(`Unknown Loop error code "${code}".`);
  return Object.assign(new Error(String(message || 'Loop could not do this.')), {
    status: status ?? LOOP_ERRORS[code],
    code,
    ...(recovery ? { recovery } : {}),
    ...extra,
  });
}

/** The fields of an answer that says "this exists, and you may not use it", with the owner's page that opens it up. */
export function forbiddenFields(message, { ownerUrl = null, nextStep = '', ...extra } = {}) {
  return {
    error: message,
    code: 'FORBIDDEN',
    status: LOOP_ERRORS.FORBIDDEN,
    retryable: false,
    ...extra,
    ...(ownerUrl ? { ownerUrl } : {}),
    nextStep: nextStep || `Do not try again. Tell the user that this agent may not use it${ownerUrl ? ' and share ownerUrl, where the owner can allow it' : ''}.`,
  };
}

// One typed state for each answer about an approval (lib/mcp/execution-gateway.mjs: enforceApproval). `status` stays
// "approval_required" while the owner can still decide (the documented contract); each answer after that has its own
// status. `retryable`: the same call with the same approvalId can still work.
const APPROVAL_STATES = Object.freeze({
  pending: Object.freeze({ status: 'approval_required', state: 'approval_pending', retryable: true }),
  denied: Object.freeze({ status: 'approval_denied', state: 'approval_denied', retryable: false }),
  expired: Object.freeze({ status: 'approval_expired', state: 'approval_expired', retryable: false }),
  not_found: Object.freeze({ status: 'approval_expired', state: 'approval_expired', retryable: false }),
  consumed: Object.freeze({ status: 'approval_used', state: 'approval_used', retryable: false }),
  mismatch: Object.freeze({ status: 'approval_mismatch', state: 'approval_mismatch', retryable: false }),
  // The approval belongs to another agent, or the rule became Guard after the yes: it does not fit this call.
  forbidden: Object.freeze({ status: 'approval_mismatch', state: 'approval_mismatch', retryable: false }),
  guard: Object.freeze({ status: 'approval_mismatch', state: 'approval_mismatch', retryable: false }),
  // Loop could not record the use (or stopped while it waited): the approval still stands.
  unavailable: Object.freeze({ status: 'approval_retry', state: 'approval_retry', retryable: true }),
  closed: Object.freeze({ status: 'approval_retry', state: 'approval_retry', retryable: true }),
});

/** The typed state of an approval code of the queue (pending, denied, expired, consumed, mismatch, ...). */
export function approvalStateOf(code) {
  return Object.hasOwn(APPROVAL_STATES, String(code)) ? APPROVAL_STATES[code] : APPROVAL_STATES.expired;
}

// From this many open questions of one agent, one link to the page with all of them replaces the link to one
// question. The questions of one batch belong together, so a batch gives that link from its second question.
export const APPROVAL_QUEUE_LINK_MIN = 3;
const BATCH_QUEUE_LINK_MIN = 2;

/** True when the agent must share the link to all its questions, and not the link to one question. */
export function approvalsNeedQueueLink(open, { batch = false } = {}) {
  return Number(open) >= (batch ? BATCH_QUEUE_LINK_MIN : APPROVAL_QUEUE_LINK_MIN);
}

/**
 * What the agent tells the owner about the open questions.
 *   open     how many questions are open; `guarded`: how many of them are on Guard.
 *   guard    the one question (with no queue link) is on Guard.
 *   batch    the questions come from one batch.
 */
export function approvalShareStep({ open = 1, guard = false, guarded = 0, batch = false } = {}) {
  if (approvalsNeedQueueLink(open, { batch })) {
    const pin = guarded < 1
      ? ''
      : guarded === 1
        ? ' (the Guard item needs their Vault PIN)'
        : ` (the ${guarded} Guard items each need their Vault PIN)`;
    return `${open} approvals ${batch ? 'for this batch ' : ''}wait in Loop. Share approveUrl once so the owner can answer all of them on one page${pin}; do not send separate links.`;
  }
  return guard
    ? 'This is on Guard. Briefly tell the owner what needs approval and share confirmUrl once. They must open it and confirm with their Vault PIN; a yes in the chat or by text does nothing.'
    : 'Briefly tell the owner what needs approval and share approveUrl once.';
}

/**
 * What an agent does next about an approval: the only place with these words.
 *   code       a code of the queue (see approvalStateOf).
 *   open, guard, guarded   see approvalShareStep.
 *   tool       the tool to call again; `idKey` and `waitKey` are the names of its approval arguments.
 *   async      the agent does not wait in the call: it ends its turn.
 *   appPending another agent added the app, and the owner did not approve it yet: that approval ends these questions.
 *   sms        the owner reads the answer as a text.
 *   oneDelete  a delete of one item: more than one delete can share one question.
 */
export function approvalGuidance({
  code = 'pending',
  id = '',
  open = 1,
  guard = false,
  guarded = guard ? 1 : 0,
  tool = 'loop__run',
  idKey = 'approvalId',
  waitKey = 'waitForApproval',
  async: isAsync = false,
  appPending = false,
  sms = false,
  oneDelete = false,
} = {}) {
  const { state } = approvalStateOf(code);
  const exactRetry = `${tool} again with the exact same arguments plus ${idKey}: "${id}" and ${waitKey}: true.`;
  const askAgain = `If the action is still needed, call ${tool} again without ${idKey} to ask the owner again.`;

  if (state === 'approval_denied') return 'Tell the user the owner denied the request. Stop; do not retry.';
  if (state === 'approval_retry') return `Loop could not finish this step, and the approval still stands. Call ${exactRetry}`;
  if (code === 'mismatch') {
    return `This approval is for other arguments. Call ${tool} with the exact approved arguments and ${idKey}, or omit ${idKey} to request approval for different arguments.`;
  }
  if (code === 'forbidden') return `This approval belongs to another agent. Do not reuse its ID. ${askAgain}`;
  if (code === 'guard') {
    return `This is on Guard now, so the earlier yes does not count. Do not reuse its ID. ${askAgain} The owner confirms it on the Loop page with their Vault PIN.`;
  }
  if (state === 'approval_used') return `This approval was already used for one call. Do not reuse its ID. ${askAgain}`;
  if (state !== 'approval_pending') {
    return `This approval is over (${code === 'not_found' ? 'Loop has no record of it' : 'it expired'}). Do not reuse its ID. ${askAgain}`;
  }

  const tip = oneDelete && Number(open) >= 2
    ? ` Next time, pass ids: [...] in one ${tool} call so multiple deletes need only one approval.`
    : '';
  const ask = `${approvalShareStep({ open, guard, guarded })}${tip}`;
  if (sms && guard) {
    return `${ask} If the note says Loop Text is already watching this approval, do not re-call. Otherwise: call ${exactRetry}`;
  }
  const app = appPending
    ? ' To stop these asks for every agent, the owner can approve this app in Loop (Connections, or the "Added by your agents" list on Home).'
    : '';
  // Only the layer that stores a continuation names loop__resume (lib/mcp/continuations.mjs: withResumeHint).
  const retry = isAsync
    ? `${ask}${app} End your turn. Once they confirm, call ${tool} again with the same arguments plus ${idKey}: "${id}".`
    : `${ask}${app} Once they confirm, call ${tool} again with the same arguments plus ${idKey}: "${id}" and ${waitKey}: true.`;
  return sms
    ? `If the note says Loop Text is already watching this approval, send one short line explaining what needs approval with approveUrl on its own line so they can tap Yes or No, and do not re-call. Never ask them to reply YES. Otherwise: ${retry}`
    : retry;
}
