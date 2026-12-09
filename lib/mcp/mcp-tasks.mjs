// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// MCP Tasks for the waits of `loop__run` (extension `io.modelcontextprotocol/tasks`, SEP-2663, and the task
// methods of MCP 2025-11-25). An MCP task is a handle that a client polls. It is not a Loop Task (lib/tasks.mjs),
// which is a handoff between agents.
//
// When `loop__run` stops at an approval or a sign-in, the dispatcher (lib/mcp/handlers/jsonrpc.mjs) makes a task
// here and answers with its handle. A runner in this process then waits in place of the agent: it does what the
// answer of `loop__run` told the agent to do (wait, then make the same call again), and keeps the final answer.
//
// What a task holds:
// - Its owner: the Agent of the call (or the session of a caller without a key). Only the owner reads, updates,
//   lists or cancels it. To another caller the task does not exist.
// - The final CallToolResult, which the owner already may see. Nothing else of the call: no arguments.
// The tasks are in the memory of this process. After a restart, `tasks/get` says that the task is unknown, and the
// agent makes the call again (the approval itself is kept by the approval queue).

import { randomUUID } from 'node:crypto';
import { APPROVAL_STATE, LOOP_PAUSE_STATE } from './tool-naming.mjs';
import { META_RELATED_TASK } from './protocol.mjs';

export const TASK_POLL_INTERVAL_MS = 2_000;
export const TASK_DEFAULT_TTL_MS = 30 * 60_000;
export const TASK_MAX_TTL_MS = 24 * 60 * 60_000;
// How long a finished task stays readable when its TTL is already over.
const TERMINAL_GRACE_MS = 5 * 60_000;
const MAX_TASKS = 1_000;
const MAX_TASKS_PER_OWNER = 100;
const LIST_PAGE_SIZE = 50;
const SIGN_IN_POLL_MS = 3_000;

const TERMINAL = new Set(['completed', 'failed', 'cancelled']);

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function firstJsonOf(result) {
  const text = result?.content?.[0]?.text;
  if (typeof text !== 'string') return null;
  try {
    const parsed = JSON.parse(text);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * The wait that an answer of `loop__run` stands for, or null. Only the marks that Loop itself puts on its own
 * answers count (lib/mcp/tool-naming.mjs): the text of an upstream tool can never start a task.
 */
export function pauseOfResult(result) {
  if (!result || typeof result !== 'object') return null;
  const approval = result[APPROVAL_STATE];
  if (approval && approval.status === 'pending' && typeof approval.id === 'string' && approval.id) {
    const body = firstJsonOf(result) || {};
    return {
      kind: 'approval',
      approvalId: approval.id,
      url: typeof body.approveUrl === 'string' ? body.approveUrl : '',
      title: typeof body.title === 'string' ? body.title : '',
      guard: body.guard === true,
      expiresAt: typeof body.expiresAt === 'string' ? body.expiresAt : '',
    };
  }
  const pause = result[LOOP_PAUSE_STATE];
  if (pause && pause.status === 'auth_required') {
    const body = firstJsonOf(result) || {};
    if (typeof body.connectionId !== 'string' || !body.connectionId) return null;
    // A sign-in to an app behind a connection is confirmed by the agent itself (`signIn: { done }`), so Loop
    // cannot see its end. Only the sign-in of the connection is a wait that Loop can watch.
    if (body.status === 'app_sign_in_required') return null;
    return {
      kind: 'sign_in',
      connectionId: body.connectionId,
      url: typeof body.signInUrl === 'string' ? body.signInUrl : typeof body.connectionUrl === 'string' ? body.connectionUrl : '',
      title: typeof body.error === 'string' ? body.error : '',
    };
  }
  return null;
}

function statusMessageOf(pause) {
  if (pause.kind === 'approval') {
    const what = pause.title ? `"${pause.title}"` : 'this call';
    return pause.guard
      ? `Waiting for the owner to confirm ${what} in Loop with their Vault PIN.${pause.url ? ` ${pause.url}` : ''}`
      : `Waiting for the owner to approve ${what} in Loop.${pause.url ? ` ${pause.url}` : ''}`;
  }
  return `${pause.title || 'The connection needs sign-in.'}${pause.url ? ` ${pause.url}` : ''}`;
}

// A URL-mode elicitation: the decision is made on the Loop page, never in the answer of the client.
function inputRequestsOf(pause) {
  if (!pause.url) return null;
  const key = pause.kind === 'approval' ? `approval:${pause.approvalId}` : `sign_in:${pause.connectionId}`;
  return {
    [key]: {
      method: 'elicitation/create',
      params: {
        mode: 'url',
        url: pause.url,
        message: pause.kind === 'approval'
          ? (pause.guard ? 'Open Loop and confirm this request with your Vault PIN.' : 'Open Loop to approve or deny this request.')
          : 'Open Loop to sign in to this connection.',
      },
    },
  };
}

export class McpTaskRegistry {
  constructor({ now = () => Date.now(), pollIntervalMs = TASK_POLL_INTERVAL_MS, defaultTtlMs = TASK_DEFAULT_TTL_MS, signInPollMs = SIGN_IN_POLL_MS, workspaceId = null } = {}) {
    this._now = now;
    this.pollIntervalMs = pollIntervalMs;
    // How often the runner of a sign-in task reads the connection.
    this.signInPollMs = signInPollMs;
    this.defaultTtlMs = defaultTtlMs;
    this.workspaceId = workspaceId ? String(workspaceId) : null;
    this._tasks = new Map();
    this._listeners = new Set();
    this._closed = false;
  }

  get size() {
    return this._tasks.size;
  }

  /** `fn(owner, wireTask)` on each change of state. Returns the function that stops it. */
  onChange(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  _emit(record) {
    const wire = this.wire(record);
    for (const fn of [...this._listeners]) {
      try { fn(record.owner, wire); } catch { /* a listener must not break a task */ }
    }
  }

  _deleteTaskRecord(record) {
    if (record) this._tasks.delete(record.taskId);
  }

  _sweep() {
    const now = this._now();
    for (const [, record] of [...this._tasks]) {
      const end = record.createdAtMs + record.ttlMs;
      if (TERMINAL.has(record.status)) {
        if (now > Math.max(end, record.updatedAtMs + TERMINAL_GRACE_MS)) this._deleteTaskRecord(record);
      } else if (now > end + TERMINAL_GRACE_MS) {
        // The runner did not end it (it ends at the TTL itself): stop it and let the next poll see the failure.
        record.abort.abort();
        this._settle(record, 'failed', { error: { code: -32603, message: 'Task expired before it finished.' } });
      }
    }
    while (this._tasks.size > MAX_TASKS) {
      const oldest = [...this._tasks.values()].find((r) => TERMINAL.has(r.status)) || this._tasks.values().next().value;
      oldest.abort.abort();
      this._deleteTaskRecord(oldest);
    }
  }

  countFor(owner) {
    let n = 0;
    for (const record of this._tasks.values()) if (record.owner === owner && !TERMINAL.has(record.status)) n += 1;
    return n;
  }

  /**
   * Makes a task for a wait. Returns the record, or null when the registry is closed or the owner already has too
   * many open tasks (the caller then gets the ordinary answer).
   */
  create({ owner, pause, toolName = '', ttlMs = null }) {
    if (this._closed || !owner || !pause) return null;
    this._sweep();
    if (this.countFor(owner) >= MAX_TASKS_PER_OWNER) return null;
    const now = this._now();
    const untilExpiry = pause.expiresAt ? Date.parse(pause.expiresAt) - now : NaN;
    const wanted = Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : Number.isFinite(untilExpiry) && untilExpiry > 0 ? untilExpiry + 60_000 : this.defaultTtlMs;
    const inputRequests = inputRequestsOf(pause);
    const record = {
      taskId: randomUUID(),
      owner,
      kind: pause.kind,
      toolName: String(toolName || '').slice(0, 200),
      status: inputRequests ? 'input_required' : 'working',
      statusMessage: statusMessageOf(pause),
      createdAtMs: now,
      updatedAtMs: now,
      ttlMs: Math.min(Math.max(1_000, Math.round(wanted)), TASK_MAX_TTL_MS),
      inputRequests,
      answered: new Set(),
      result: null,
      error: null,
      abort: new AbortController(),
      waiters: new Set(),
    };
    this._tasks.set(record.taskId, record);
    return record;
  }

  /** The record of a task of this owner, or null. Another owner's task is the same as no task. */
  get(taskId, owner) {
    if (typeof taskId !== 'string' || !taskId) return null;
    this._sweep();
    const record = this._tasks.get(taskId);
    return record && record.owner === owner ? record : null;
  }

  owns(taskId, owner) {
    return Boolean(this.get(taskId, owner));
  }

  list(owner, cursor = 0) {
    this._sweep();
    const mine = [...this._tasks.values()].filter((r) => r.owner === owner).sort((a, b) => b.createdAtMs - a.createdAtMs || (a.taskId < b.taskId ? -1 : 1));
    const offset = Number.isInteger(cursor) && cursor > 0 ? cursor : 0;
    const page = mine.slice(offset, offset + LIST_PAGE_SIZE);
    return { tasks: page.map((r) => this.wire(r, { detail: false })), next: offset + page.length < mine.length ? offset + page.length : null };
  }

  /**
   * `tasks/update`: the client answers input requests. The request of Loop is a link, so the answer says only that
   * the user saw it; the decision comes from the Loop page. An answered key is not asked again, and an unknown key
   * is ignored, as the extension says.
   */
  update(record, inputResponses) {
    if (!record || TERMINAL.has(record.status) || !isPlainObject(inputResponses) || !record.inputRequests) return;
    let changed = false;
    for (const key of Object.keys(inputResponses)) {
      if (Object.hasOwn(record.inputRequests, key) && !record.answered.has(key)) {
        record.answered.add(key);
        changed = true;
      }
    }
    if (changed && Object.keys(record.inputRequests).every((key) => record.answered.has(key))) {
      record.status = 'working';
      record.updatedAtMs = this._now();
      this._emit(record);
    }
  }

  _settle(record, status, { result = null, error = null, statusMessage = null } = {}) {
    if (TERMINAL.has(record.status)) return false;
    record.status = status;
    record.result = result;
    record.error = error;
    record.inputRequests = null;
    if (statusMessage !== null) record.statusMessage = statusMessage;
    record.updatedAtMs = this._now();
    for (const wake of [...record.waiters]) wake();
    record.waiters.clear();
    this._emit(record);
    return true;
  }

  complete(record, result) {
    const failed = result?.isError === true;
    return this._settle(record, 'completed', { result, statusMessage: failed ? 'The call finished with an error result.' : 'The call finished.' });
  }

  fail(record, error) {
    const clean = isPlainObject(error) && Number.isInteger(error.code)
      ? { code: error.code, message: String(error.message || 'Task failed.').slice(0, 500), ...(error.data !== undefined ? { data: error.data } : {}) }
      : { code: -32603, message: 'Task failed.' };
    return this._settle(record, 'failed', { error: clean, statusMessage: clean.message });
  }

  /** `tasks/cancel`: stops the runner. A task that already ended keeps its state. */
  cancel(record) {
    if (!record || TERMINAL.has(record.status)) return false;
    record.abort.abort();
    return this._settle(record, 'cancelled', { statusMessage: 'Cancelled by the client.' });
  }

  /** The owner lost its access (its agent was turned off or removed): its open tasks stop and fail. */
  endFor(owner, message = 'The agent of this task no longer has access to Loop.') {
    let ended = 0;
    for (const record of [...this._tasks.values()]) {
      if (record.owner !== owner || TERMINAL.has(record.status)) continue;
      record.abort.abort();
      if (this._settle(record, 'failed', { error: { code: -32003, message }, statusMessage: message })) ended += 1;
    }
    return ended;
  }

  /** For the blocking `tasks/result` of 2025-11-25: resolves when the task ends, the signal fires or the time is over. */
  waitTerminal(record, { signal = null, timeoutMs = 600_000 } = {}) {
    if (TERMINAL.has(record.status) || signal?.aborted) return Promise.resolve(TERMINAL.has(record.status));
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        record.waiters.delete(done);
        signal?.removeEventListener('abort', done);
        resolve(TERMINAL.has(record.status));
      };
      const timer = setTimeout(done, Math.max(1, timeoutMs));
      timer.unref?.();
      record.waiters.add(done);
      signal?.addEventListener('abort', done, { once: true });
    });
  }

  /**
   * The task as a client reads it. One shape serves both task designs: `ttlMs` / `pollIntervalMs` are the names of
   * the extension, `ttl` / `pollInterval` the names of 2025-11-25. `detail` adds what `tasks/get` and
   * `notifications/tasks` carry for the state: the input requests, the result or the error.
   */
  wire(record, { detail = true } = {}) {
    const out = {
      taskId: record.taskId,
      status: record.status,
      ...(record.statusMessage ? { statusMessage: record.statusMessage } : {}),
      createdAt: new Date(record.createdAtMs).toISOString(),
      lastUpdatedAt: new Date(record.updatedAtMs).toISOString(),
      ttlMs: record.ttlMs,
      pollIntervalMs: this.pollIntervalMs,
      ttl: record.ttlMs,
      pollInterval: this.pollIntervalMs,
    };
    if (!detail) return out;
    if (record.status === 'input_required') {
      const open = Object.fromEntries(Object.entries(record.inputRequests || {}).filter(([key]) => !record.answered.has(key)));
      out.inputRequests = open;
    } else if (record.status === 'completed') {
      out.result = record.result;
    } else if (record.status === 'failed') {
      out.error = record.error;
    }
    return out;
  }

  close() {
    this._closed = true;
    for (const record of this._tasks.values()) {
      if (!TERMINAL.has(record.status)) {
        record.abort.abort();
        for (const wake of [...record.waiters]) wake();
      }
    }
    this._tasks.clear();
    this._listeners.clear();
  }
}

/** The result of a call that the client must take as the answer of a task: it names the task. */
export function withRelatedTask(result, taskId) {
  if (!isPlainObject(result)) return result;
  return { ...result, _meta: { ...(isPlainObject(result._meta) ? result._meta : {}), [META_RELATED_TASK]: { taskId } } };
}

function sleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    timer.unref?.();
    signal?.addEventListener('abort', done, { once: true });
  });
}

/**
 * Waits in place of the agent, then makes the call again and keeps its answer as the result of the task.
 * - `rerun(extraArguments, signal)` makes the same `loop__run` call again and resolves to its JSON-RPC response.
 * - Approval: waits for the decision in the approval queue, then makes the call with `approvalId` (the queue lets
 *   one approval run one call, so the call cannot run twice).
 * - Sign-in: reads the connection until it no longer needs sign-in, then makes the call.
 * A second wait in the answer (for example an approval after a sign-in) keeps the same task waiting.
 * Never rejects: each failure ends the task.
 */
export async function runPauseTask({ registry, record, pause, approvalQueue = null, agentId = null, store = null, rerun, signInPollMs = registry.signInPollMs || SIGN_IN_POLL_MS }) {
  const signal = record.abort.signal;
  const deadline = record.createdAtMs + record.ttlMs;
  const left = () => deadline - registry._now();
  let current = pause;
  try {
    for (let round = 0; round < 6; round += 1) {
      let extra = {};
      if (current.kind === 'approval') {
        if (typeof approvalQueue?.waitForDecision === 'function') {
          await approvalQueue.waitForDecision(current.approvalId, { agentId, timeoutMs: Math.max(1, left()), signal, unref: true });
        }
        extra = { approvalId: current.approvalId };
      } else {
        while (!signal.aborted && left() > 0) {
          const conn = typeof store?.get === 'function' ? await store.get(current.connectionId).catch(() => null) : null;
          if (!conn || conn.enabled === false || !conn.authRequired) break;
          await sleep(Math.min(signInPollMs, Math.max(1, left())), signal);
        }
      }
      if (signal.aborted) return;
      const reply = await rerun(extra, signal);
      if (signal.aborted) return;
      if (!reply || reply.error) {
        registry.fail(record, reply?.error || { code: -32603, message: 'The call gave no answer.' });
        return;
      }
      const next = left() > 0 ? pauseOfResult(reply.result) : null;
      // The same approval is still open only when the time of the task is over: the answer says so.
      if (!next || (next.kind === 'approval' && current.kind === 'approval' && next.approvalId === current.approvalId)) {
        registry.complete(record, reply.result);
        return;
      }
      current = next;
      record.kind = next.kind;
      record.inputRequests = inputRequestsOf(next);
      record.answered = new Set();
      record.status = record.inputRequests ? 'input_required' : 'working';
      record.statusMessage = statusMessageOf(next);
      record.updatedAtMs = registry._now();
      registry._emit(record);
    }
    registry.fail(record, { code: -32603, message: 'The call kept waiting for input.' });
  } catch (err) {
    if (!signal.aborted) registry.fail(record, { code: -32603, message: 'Internal error.' });
    void err;
  }
}
