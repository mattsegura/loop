// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Calls from Loop to one upstream service: a limit on calls at the same time, a short queue for the
// other calls, and a pause after the service answers HTTP 429 ("too many requests").
//
// Many agents can use one Connection at the same time (a harness with 100 agents, for example).
// Without a limit, all of their calls reach the service together, the service answers 429, and a
// resend at once only gets another 429. One gate serves all workspaces of this process:
// - Calls with the same limit key share one limit. The key is the URL with its credentials (one
//   account at the service). A service without credentials gets one limit for each workspace, so one
//   tenant cannot fill the queue of another. Each local program has its own limit.
// - Calls with the same pause key stop together after a 429. The key is the URL with its
//   credentials: a service counts the requests of one account, or of one address when there are no
//   credentials.
// An MCP session is never shared between workspaces, because a session can hold state of its own.
// Only the limit and the pause are shared. The gate keeps nothing on disk.
// A call that the gate refuses never left Loop, so a later resend is always safe.
import { createHash } from 'node:crypto';
import { limitOf } from './limits.mjs';
import { loopError } from './mcp-errors.mjs';

// An API transport gives its HTTP status and Retry-After on the result with these keys. They are
// symbols, so they never go into the JSON that an agent gets.
export const UPSTREAM_HTTP_STATUS = Symbol.for('loop.upstream.httpStatus');
export const UPSTREAM_RETRY_AFTER = Symbol.for('loop.upstream.retryAfter');

const MAX_PAUSE_MS = 15 * 60_000;
const FIRST_PAUSE_MS = 2_000;
const MAX_BACKOFF_MS = 60_000;
const QUEUE_WAIT_MS = 30_000;
const PAUSE_WAIT_MS = 10_000;
const MAX_PAUSE_ENTRIES = 10_000;
const SLOW_DOWN = 'asked Loop to slow down';

/** Milliseconds from a Retry-After value (seconds or an HTTP date), or null. At most 15 minutes. */
export function retryAfterMs(value, now = Date.now()) {
  if (value === null || value === undefined) return null;
  const text = String(value).trim();
  if (!text) return null;
  let ms;
  if (/^\d+(\.\d+)?$/.test(text)) {
    ms = Number(text) * 1000;
  } else {
    const at = Date.parse(text);
    if (!Number.isFinite(at)) return null;
    ms = at - now;
  }
  return Math.min(MAX_PAUSE_MS, Math.max(0, Math.round(ms)));
}

/** A short hash of the parts. Secrets in the parts never leave this function. */
export function upstreamKey(...parts) {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(String(part ?? '')).update('\0');
  return hash.digest('hex').slice(0, 40);
}

/** The HTTP status of a failed call, from the shapes that the MCP SDK and fetch give, or 0. */
export function httpStatusOf(err) {
  if (!err || typeof err !== 'object') return 0;
  for (const value of [err.status, err.statusCode, err.code, err.event?.code]) {
    if (Number.isInteger(value) && value >= 400 && value < 600) return value;
  }
  const posted = /\(HTTP (\d{3})\)/.exec(String(err.message || ''));
  return posted ? Number(posted[1]) : 0;
}

/** True for a call that the gate refused. Such a call never left Loop. */
export function isGateError(err) {
  return err?.code === 'UPSTREAM_BUSY' || err?.code === 'UPSTREAM_PAUSED';
}

const secondsOf = (ms) => Math.max(1, Math.ceil(ms / 1000));

function busyError(reason) {
  return loopError(
    reason === 'full'
      ? 'Too many calls to this service already wait in Loop. Loop did not send this call. Try again in a few seconds.'
      : 'Loop already sends many calls to this service, and this call waited too long for its turn. Loop did not send it. Try again in a few seconds.',
    {
      code: 'UPSTREAM_BUSY',
      status: 503,
      retryable: true,
      recovery: { action: 'retry', instructions: 'Loop did not send this call. Send it again after a short wait.' },
    },
  );
}

function pausedError(leftMs) {
  const seconds = secondsOf(leftMs);
  return loopError(`This service ${SLOW_DOWN}. Loop did not send this call. Try again in ${seconds} seconds.`, {
    code: 'UPSTREAM_PAUSED',
    status: 429,
    retryable: true,
    retryAfterMs: leftMs,
    recovery: {
      action: 'retry',
      instructions: `Loop did not send this call. Send it again in ${seconds} seconds.`,
      retryAfterSeconds: seconds,
    },
  });
}

function abortError(signal) {
  if (signal?.reason instanceof Error) return signal.reason;
  const err = new Error('The call was cancelled.');
  err.name = 'AbortError';
  return err;
}

function wait(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export class UpstreamGate {
  constructor({
    maxActive = null,
    maxQueued = null,
    queueWaitMs = QUEUE_WAIT_MS,
    pauseWaitMs = PAUSE_WAIT_MS,
    now = null,
    env = process.env,
  } = {}) {
    this._maxActive = maxActive;
    this._maxQueued = maxQueued;
    this.queueWaitMs = queueWaitMs;
    this.pauseWaitMs = pauseWaitMs;
    this.now = typeof now === 'function' ? now : () => Date.now();
    this._env = env;
    this._lanes = new Map(); // limit key -> { active, queue: [waiter] }
    this._pauses = new Map(); // pause key -> { until, strikes, notedAt }
  }

  maxActive() {
    return this._maxActive ?? limitOf('upstreamCallsPerTarget', this._env);
  }

  maxQueued() {
    return this._maxQueued ?? limitOf('upstreamQueuePerTarget', this._env);
  }

  /** The calls that run now and the calls that wait, for one limit key. */
  load(limitKey) {
    const lane = this._lanes.get(limitKey);
    return { active: lane?.active || 0, queued: lane?.queue.length || 0 };
  }

  /** The time left in the pause of one pause key, in milliseconds (0: no pause). */
  pausedForMs(pauseKey) {
    const pause = pauseKey ? this._pauses.get(pauseKey) : null;
    return pause ? Math.max(0, pause.until - this.now()) : 0;
  }

  /**
   * The service answered 429: no new call goes to it until the pause ends. Without a Retry-After
   * (`ms` null), the pause starts at 2 s and doubles with each 429 in a row, up to 60 s.
   * `sentAt`: when the refused call was sent. A call sent before the last 429 was noted belongs to the
   * same burst (it was on its way when the pause began): its 429 does not count as one more in a row,
   * so N calls refused together pause as long as one. Returns the time left in the pause.
   */
  notePause(pauseKey, ms = null, { sentAt = null } = {}) {
    if (!pauseKey) return 0;
    const now = this.now();
    const prev = this._pauses.get(pauseKey);
    const sameBurst = Boolean(prev) && Number.isFinite(sentAt) && sentAt <= prev.notedAt;
    if (sameBurst && !Number.isFinite(ms)) return Math.max(0, prev.until - now);
    const strikes = sameBurst ? prev.strikes : (prev?.strikes || 0) + 1;
    const length = Number.isFinite(ms)
      ? Math.min(MAX_PAUSE_MS, Math.max(0, ms))
      : Math.min(MAX_BACKOFF_MS, FIRST_PAUSE_MS * 2 ** (strikes - 1));
    const until = Math.max(prev?.until || 0, now + length);
    this._pauses.set(pauseKey, { until, strikes, notedAt: now });
    if (this._pauses.size > MAX_PAUSE_ENTRIES) {
      for (const [key, pause] of this._pauses) if (pause.until <= now) this._pauses.delete(key);
    }
    return until - now;
  }

  /** A call worked. After its pause ended, the next 429 starts again with the first pause. */
  noteSuccess(pauseKey) {
    const pause = pauseKey ? this._pauses.get(pauseKey) : null;
    if (pause && pause.until <= this.now()) this._pauses.delete(pauseKey);
  }

  /**
   * Runs `fn` when the limit and the pause let it. `keys`: { limitKey, pauseKey }; with neither,
   * `fn` runs at once. A short pause makes the call wait; a long one refuses it (UPSTREAM_PAUSED).
   * A full queue, or a wait in the queue that is too long, refuses it (UPSTREAM_BUSY).
   */
  async run(keys, fn, { signal = null } = {}) {
    const limitKey = keys?.limitKey || null;
    const pauseKey = keys?.pauseKey || null;
    if (!limitKey && !pauseKey) return fn();
    await this._waitOutPause(pauseKey, signal);
    if (limitKey) await this._enter(limitKey, signal);
    try {
      // A pause can start while this call waits in the queue.
      await this._waitOutPause(pauseKey, signal);
      const sentAt = this.now();
      try {
        const result = await fn();
        if (result?.[UPSTREAM_HTTP_STATUS] === 429) {
          this.notePause(pauseKey, retryAfterMs(result[UPSTREAM_RETRY_AFTER], this.now()), { sentAt });
        } else {
          this.noteSuccess(pauseKey);
        }
        return result;
      } catch (err) {
        if (httpStatusOf(err) === 429) throw this._rateLimited(err, pauseKey, sentAt);
        throw err;
      }
    } finally {
      if (limitKey) this._leave(limitKey);
    }
  }

  /**
   * A fetch for one upstream session: a 429 answer starts the pause at once, with the Retry-After of
   * the service, before the error reaches the caller.
   */
  pauseOn429(baseFetch, pauseKey) {
    if (!pauseKey || typeof baseFetch !== 'function') return baseFetch;
    return async (input, init) => {
      const sentAt = this.now();
      const res = await baseFetch(input, init);
      if (res?.status === 429) this.notePause(pauseKey, retryAfterMs(res.headers?.get?.('retry-after'), this.now()), { sentAt });
      return res;
    };
  }

  // The service refused the call with a 429. The fetch of the session started the pause already if
  // it saw the answer; if not, the pause starts here. The error says when to try again.
  _rateLimited(err, pauseKey, sentAt = null) {
    const left = this.pausedForMs(pauseKey) || this.notePause(pauseKey, null, { sentAt });
    const note = left > 0
      ? `The service ${SLOW_DOWN}. Try again in ${secondsOf(left)} seconds.`
      : `The service ${SLOW_DOWN}. Try again in a few seconds.`;
    const target = err && typeof err === 'object' ? err : new Error(String(err || 'Too many requests (HTTP 429).'));
    const message = String(target.message || 'Too many requests (HTTP 429).');
    if (!message.includes(SLOW_DOWN)) target.message = `${message.replace(/[.\s]+$/, '')}. ${note}`;
    target.status = 429;
    if (left > 0) target.retryAfterMs = left;
    return target;
  }

  async _waitOutPause(pauseKey, signal) {
    if (!pauseKey) return;
    const deadline = this.now() + this.pauseWaitMs;
    for (;;) {
      const left = this.pausedForMs(pauseKey);
      if (left <= 0) return;
      if (this.now() + left > deadline) throw pausedError(left);
      await wait(left, signal);
    }
  }

  _enter(limitKey, signal) {
    let lane = this._lanes.get(limitKey);
    if (!lane) {
      lane = { active: 0, queue: [] };
      this._lanes.set(limitKey, lane);
    }
    if (lane.active < this.maxActive() && lane.queue.length === 0) {
      lane.active += 1;
      return Promise.resolve();
    }
    if (lane.queue.length >= this.maxQueued()) return Promise.reject(busyError('full'));
    if (signal?.aborted) return Promise.reject(abortError(signal));
    return new Promise((resolve, reject) => {
      const waiter = {};
      const stopWaiting = () => {
        clearTimeout(waiter.timer);
        signal?.removeEventListener('abort', waiter.onAbort);
      };
      const leaveQueue = () => {
        stopWaiting();
        const at = lane.queue.indexOf(waiter);
        if (at >= 0) lane.queue.splice(at, 1);
      };
      // _leave gives the slot of a finished call to the first waiter: `active` does not change.
      waiter.start = () => {
        stopWaiting();
        resolve();
      };
      waiter.onAbort = () => {
        leaveQueue();
        reject(abortError(signal));
      };
      waiter.timer = setTimeout(() => {
        leaveQueue();
        reject(busyError('slow'));
      }, this.queueWaitMs);
      signal?.addEventListener('abort', waiter.onAbort, { once: true });
      lane.queue.push(waiter);
    });
  }

  _leave(limitKey) {
    const lane = this._lanes.get(limitKey);
    if (!lane) return;
    const next = lane.queue.shift();
    if (next) {
      next.start();
      return;
    }
    lane.active = Math.max(0, lane.active - 1);
    if (lane.active === 0) this._lanes.delete(limitKey);
  }
}

// One gate for each process: all workspaces share the limits and the pauses.
export const upstreamGate = new UpstreamGate();
