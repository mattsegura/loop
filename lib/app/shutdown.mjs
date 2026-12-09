// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Ordered, error-isolated graceful shutdown coordinator for Loop Gateway.
// Inspired by Outline's ShutdownHelper and Caddy's staged teardown:
// handlers run sequentially in deterministic registration order across stages
// (first -> normal -> last), with idempotent execution and optional timeouts.

export const ShutdownOrder = Object.freeze({
  first: 0,
  normal: 1,
  last: 2,
});

const VALID_ORDERS = new Set(Object.values(ShutdownOrder));
const STAGE_SEQUENCE = Object.freeze([
  ShutdownOrder.first,
  ShutdownOrder.normal,
  ShutdownOrder.last,
]);

function normalizeTimeoutMs(value) {
  if (value === undefined || value === null || value === '') return 0;
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : 0;
}

function toError(raw) {
  if (raw instanceof Error) return raw;
  return new Error(String(raw ?? 'Unknown shutdown error'));
}

function safeLog(logger, level, event, fields) {
  const fn = logger?.[level];
  if (typeof fn !== 'function') return;
  try {
    fn.call(logger, event, fields);
  } catch {
    // Logging must never interrupt shutdown.
  }
}

function safeNotifyError(onError, err, meta) {
  if (typeof onError !== 'function') return;
  try {
    onError(err, meta);
  } catch {
    // Caller error hooks must never interrupt shutdown.
  }
}

function runHandlerWithTimeout(key, callback, timeoutMs) {
  let rawPromise;
  try {
    rawPromise = Promise.resolve(callback());
  } catch (err) {
    return Promise.reject(err);
  }
  if (!timeoutMs || timeoutMs <= 0) {
    return rawPromise;
  }
  // Suppress late unhandled rejections if the handler settles after timing out.
  rawPromise.catch(() => {});
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      const err = new Error(`Shutdown handler "${key}" timed out after ${timeoutMs}ms`);
      err.code = 'ESHUTDOWN_HANDLER_TIMEOUT';
      err.timedOut = true;
      reject(err);
    }, timeoutMs);
    timer.unref?.();

    rawPromise.then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export class ShutdownCoordinator {
  #logger;
  #stageTimeoutMs;
  #handlerTimeoutMs;
  #hardTimeoutMs;
  #handlers = new Map();
  #shuttingDown = false;
  #executionPromise = null;

  constructor(options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.#logger = opts.logger && typeof opts.logger === 'object' ? opts.logger : null;
    this.#stageTimeoutMs = normalizeTimeoutMs(opts.stageTimeoutMs);
    this.#handlerTimeoutMs = normalizeTimeoutMs(opts.handlerTimeoutMs);
    this.#hardTimeoutMs = normalizeTimeoutMs(opts.hardTimeoutMs);
  }

  get isShuttingDown() {
    return this.#shuttingDown;
  }

  /**
   * Registers a named async (or sync) cleanup handler for a shutdown stage.
   * Re-registering an existing key replaces the previous handler cleanly in place
   * without duplicating execution.
   */
  add(key, callback, order = ShutdownOrder.normal, options = null) {
    if (typeof key !== 'string' || key.trim().length === 0) {
      throw new TypeError('Shutdown handler key must be a non-empty string');
    }
    if (typeof callback !== 'function') {
      throw new TypeError(`Shutdown handler "${key}" callback must be a function`);
    }
    if (!VALID_ORDERS.has(order)) {
      throw new TypeError(`Invalid shutdown order for "${key}": ${String(order)}`);
    }
    const timeoutMs = options && typeof options === 'object'
      ? normalizeTimeoutMs(options.timeoutMs)
      : 0;
    const entry = {
      key,
      callback,
      order,
      timeoutMs,
    };
    this.#handlers.set(key, entry);
    return this;
  }

  /**
   * Unregisters a cleanup handler by key. Returns true if a handler was removed.
   */
  remove(key) {
    if (typeof key !== 'string') return false;
    return this.#handlers.delete(key);
  }

  /**
   * Returns a snapshot of registered { key, order } pairs sorted by stage order
   * (first -> normal -> last), preserving registration order within each stage.
   */
  list() {
    const entries = [];
    for (const stage of STAGE_SEQUENCE) {
      for (const entry of this.#handlers.values()) {
        if (entry.order === stage) {
          entries.push({ key: entry.key, order: entry.order });
        }
      }
    }
    return entries;
  }

  /**
   * Runs all registered shutdown handlers once (idempotent promise reuse).
   * Stages run sequentially: first -> normal -> last. Within each stage,
   * handlers run sequentially in registration order with full error isolation.
   */
  execute(options = {}) {
    if (this.#executionPromise) {
      return this.#executionPromise;
    }
    this.#shuttingDown = true;

    const opts = options && typeof options === 'object' ? options : {};
    const effectiveHandlerTimeoutMs =
      normalizeTimeoutMs(opts.handlerTimeoutMs) ||
      normalizeTimeoutMs(opts.stageTimeoutMs) ||
      this.#handlerTimeoutMs ||
      this.#stageTimeoutMs;
    const effectiveHardTimeoutMs =
      normalizeTimeoutMs(opts.hardTimeoutMs) ||
      this.#hardTimeoutMs;

    this.#executionPromise = this.#run({
      onError: opts.onError,
      defaultHandlerTimeoutMs: effectiveHandlerTimeoutMs,
      hardTimeoutMs: effectiveHardTimeoutMs,
      signal: typeof opts.signal === 'string' ? opts.signal : '',
      reason: typeof opts.reason === 'string' ? opts.reason : '',
    });
    return this.#executionPromise;
  }

  #run({ onError, defaultHandlerTimeoutMs, hardTimeoutMs, signal = '', reason = '' }) {
    const completed = [];
    const errors = [];
    const state = {
      hardTimedOut: false,
      activeKey: null,
      activeOrder: null,
    };

    safeLog(this.#logger, 'info', 'shutdown_start', {
      handlerCount: this.#handlers.size,
      ...(signal ? { signal } : {}),
      ...(reason ? { reason } : {}),
      pid: process.pid,
    });

    const runStages = async () => {
      for (const stage of STAGE_SEQUENCE) {
        if (state.hardTimedOut) break;
        const stageEntries = [];
        for (const entry of this.#handlers.values()) {
          if (entry.order === stage) stageEntries.push(entry);
        }

        for (const entry of stageEntries) {
          if (state.hardTimedOut) break;
          // Respect removal or replacement performed by an earlier handler.
          if (this.#handlers.get(entry.key) !== entry) continue;

          state.activeKey = entry.key;
          state.activeOrder = entry.order;
          const timeoutMs = entry.timeoutMs || defaultHandlerTimeoutMs;

          try {
            await runHandlerWithTimeout(entry.key, entry.callback, timeoutMs);
            if (state.hardTimedOut) break;
            completed.push(entry.key);
          } catch (rawErr) {
            if (state.hardTimedOut) break;
            const err = toError(rawErr);
            const timedOut = Boolean(err.timedOut);
            errors.push({
              key: entry.key,
              order: entry.order,
              error: err,
              message: err.message,
              timedOut,
            });
            safeLog(this.#logger, 'error', 'shutdown_handler_error', {
              key: entry.key,
              order: entry.order,
              timedOut,
              message: err.message,
            });
            safeNotifyError(onError, err, {
              key: entry.key,
              order: entry.order,
              timedOut,
            });
          } finally {
            if (state.activeKey === entry.key) {
              state.activeKey = null;
              state.activeOrder = null;
            }
          }
        }
      }

      if (state.hardTimedOut) {
        return {
          ok: false,
          errors: [...errors],
          completed: [...completed],
        };
      }

      const result = {
        ok: errors.length === 0,
        errors: [...errors],
        completed: [...completed],
      };
      safeLog(this.#logger, 'info', 'shutdown_complete', {
        ok: result.ok,
        completedCount: result.completed.length,
        errorCount: result.errors.length,
      });
      return result;
    };

    if (!hardTimeoutMs) {
      return runStages();
    }

    return new Promise((resolve) => {
      let settled = false;
      const stagesPromise = runStages();
      stagesPromise.catch(() => {});

      const hardTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        state.hardTimedOut = true;
        const activeKey = state.activeKey;
        const activeOrder = state.activeOrder;
        const err = new Error(`Shutdown exceeded hard timeout of ${hardTimeoutMs}ms`);
        err.code = 'ESHUTDOWN_HARD_TIMEOUT';
        err.timedOut = true;
        err.hardTimeout = true;
        errors.push({
          key: activeKey ?? 'shutdown',
          order: activeOrder,
          error: err,
          message: err.message,
          timedOut: true,
        });
        safeLog(this.#logger, 'error', 'shutdown_hard_timeout', {
          timeoutMs: hardTimeoutMs,
          activeKey,
        });
        safeNotifyError(onError, err, {
          key: activeKey ?? 'shutdown',
          order: activeOrder,
          timedOut: true,
          hardTimeout: true,
        });
        resolve({
          ok: false,
          errors: [...errors],
          completed: [...completed],
        });
      }, hardTimeoutMs);
      hardTimer.unref?.();

      stagesPromise.then((result) => {
        if (settled) return;
        settled = true;
        clearTimeout(hardTimer);
        resolve(result);
      });
    });
  }
}

export function createShutdownCoordinator(options = {}) {
  return new ShutdownCoordinator(options);
}
