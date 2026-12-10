// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `subscriptions/listen` of MCP 2026-07-28 (basic/patterns/subscriptions): one long-lived response stream of a POST,
// on which the client gets only the notification types that it asked for.
//
// The rules that this file keeps:
// - The first message with the subscription id is `notifications/subscriptions/acknowledged`, with the part of the
//   filter that Loop agreed to honor.
// - Each notification carries `_meta["io.modelcontextprotocol/subscriptionId"]`: the JSON-RPC id of the request
//   that opened the stream.
// - When Loop ends the stream itself (shutdown), it first answers the request with an empty result.
// - A stream needs no session: the caller, its filter and its stream are all that Loop keeps, and only in this
//   process, only while the stream is open. A client that loses the stream sends `subscriptions/listen` again.
//
// The same stream form carries the push delivery of the Events extension (`events/stream`, lib/mcp/mcp-events.mjs).

import { META_SUBSCRIPTION_ID } from './protocol.mjs';

const HEARTBEAT_MS = 25_000;
const MAX_TASK_IDS = 100;
const MAX_STREAMS_PER_VIEWER = 32;

const LIST_CHANGED = Object.freeze({
  'notifications/tools/list_changed': 'toolsListChanged',
  'notifications/prompts/list_changed': 'promptsListChanged',
  'notifications/resources/list_changed': 'resourcesListChanged',
});

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Checks the `notifications` filter of a `subscriptions/listen` request.
 * Returns { ok: true, requested } or { ok: false, message }.
 */
export function parseSubscriptionFilter(params) {
  const raw = params?.notifications;
  if (!isPlainObject(raw)) return { ok: false, message: 'Invalid params: notifications must be an object.' };
  const requested = {};
  for (const key of ['toolsListChanged', 'promptsListChanged', 'resourcesListChanged', 'eventsListChanged']) {
    if (raw[key] === undefined) continue;
    if (typeof raw[key] !== 'boolean') return { ok: false, message: `Invalid params: notifications.${key} must be a boolean.` };
    if (raw[key]) requested[key] = true;
  }
  for (const key of ['resourceSubscriptions', 'taskIds']) {
    if (raw[key] === undefined) continue;
    if (!Array.isArray(raw[key]) || raw[key].some((v) => typeof v !== 'string' || !v || v.length > 512)) {
      return { ok: false, message: `Invalid params: notifications.${key} must be an array of strings.` };
    }
    if (raw[key].length > MAX_TASK_IDS) return { ok: false, message: `Invalid params: notifications.${key} has more than ${MAX_TASK_IDS} entries.` };
    if (raw[key].length) requested[key] = [...new Set(raw[key])];
  }
  return { ok: true, requested };
}

/**
 * The part of a requested filter that Loop honors for this caller.
 * - `listChanges`: the list-change types that the caller may hear (an Agent with selected actions hears only tools).
 * - `ownsTask(taskId)`: only the tasks of the caller itself.
 * Loop sends no `notifications/resources/updated` and its event types are fixed, so `resourceSubscriptions` and
 * `eventsListChanged` are never in the answer.
 */
export function honoredSubscriptionFilter(requested, { listChanges = ['toolsListChanged', 'promptsListChanged', 'resourcesListChanged'], ownsTask = () => false } = {}) {
  const honored = {};
  for (const key of listChanges) {
    if (requested?.[key] === true) honored[key] = true;
  }
  const taskIds = Array.isArray(requested?.taskIds) ? requested.taskIds.filter((taskId) => ownsTask(taskId)) : [];
  if (taskIds.length) honored.taskIds = taskIds;
  return honored;
}

function sseFrame(payload) {
  return `event: message\ndata: ${JSON.stringify(payload)}\n\n`;
}

/**
 * One response stream bound to the id of the request that opened it.
 * `notify` adds the subscription id; `finish` sends the closing result and ends the response.
 */
export function openSubscriptionStream(res, { subscriptionId, heartbeatMs = HEARTBEAT_MS, heartbeat = null, extraHeaders = {}, onClose = null, revalidate = null, onRevoked = null } = {}) {
  let closed = false;
  let timer = null;
  const stream = {
    subscriptionId,
    get closed() {
      return closed || res.writableEnded || res.destroyed;
    },
    write(payload) {
      if (stream.closed) return false;
      try {
        res.write(sseFrame(payload));
        return true;
      } catch {
        stream.destroy();
        return false;
      }
    },
    notify(method, params = {}) {
      const { _meta, ...rest } = isPlainObject(params) ? params : {};
      return stream.write({
        jsonrpc: '2.0',
        method,
        params: { ...rest, _meta: { ...(isPlainObject(_meta) ? _meta : {}), [META_SUBSCRIPTION_ID]: subscriptionId } },
      });
    },
    // The server ends the subscription: the JSON-RPC response of the long-lived request, then the end of the stream.
    finish() {
      if (stream.closed) return;
      stream.write({ jsonrpc: '2.0', id: subscriptionId, result: { resultType: 'complete', _meta: { [META_SUBSCRIPTION_ID]: subscriptionId } } });
      stream.destroy();
    },
    destroy() {
      if (closed) return;
      closed = true;
      clearInterval(timer);
      try { res.end(); } catch { /* ignore */ }
      try { onClose?.(); } catch { /* a listener must not break the transport */ }
    },
  };
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-store',
    'X-Accel-Buffering': 'no',
    ...extraHeaders,
  });
  res.write(': connected\n\n');
  timer = setInterval(() => {
    if (stream.closed) {
      stream.destroy();
      return;
    }
    try {
      if (typeof heartbeat === 'function') heartbeat(stream);
      else res.write(': ping\n\n');
    } catch {
      stream.destroy();
      return;
    }
    // The caller can lose its access while the stream is open (its key is turned off): check at each beat.
    if (typeof revalidate === 'function') {
      Promise.resolve().then(revalidate).then((ok) => {
        if (ok || stream.closed) return;
        try { onRevoked?.(stream); } catch { /* ignore */ }
        stream.destroy();
      }, () => {});
    }
  }, Math.max(1_000, heartbeatMs));
  timer.unref?.();
  res.on('close', () => stream.destroy());
  return stream;
}

/** The open `subscriptions/listen` streams of one workspace. */
export class McpSubscriptionHub {
  constructor({ heartbeatMs = HEARTBEAT_MS, maxPerViewer = MAX_STREAMS_PER_VIEWER, minEventHeartbeatMs = 5_000 } = {}) {
    this.heartbeatMs = heartbeatMs;
    this.maxPerViewer = maxPerViewer;
    // The shortest heartbeat that a client can ask for on an `events/stream` (each beat checks its access again).
    this.minEventHeartbeatMs = Math.max(1_000, minEventHeartbeatMs);
    this._entries = new Set();
    this._closed = false;
  }

  get size() {
    return this._entries.size;
  }

  countFor(viewerKey) {
    let n = 0;
    for (const entry of this._entries) if (entry.viewerKey === viewerKey) n += 1;
    return n;
  }

  hasRoomFor(viewerKey) {
    return !this._closed && this.countFor(viewerKey) < this.maxPerViewer;
  }

  /**
   * Opens a stream that this hub ends at shutdown. `viewerKey` names the caller (for the cap and for `closeFor`).
   * `filter` says which notifications of the hub the stream gets; an `events/stream` has an empty filter and gets
   * only what its own code sends.
   */
  open(res, { subscriptionId, filter = {}, viewerKey = 'anon', extraHeaders = {}, heartbeatMs = this.heartbeatMs, heartbeat = null, revalidate = null, onRevoked = null, onClose = null }) {
    const entry = { viewerKey, filter, stream: null };
    entry.stream = openSubscriptionStream(res, {
      subscriptionId,
      heartbeatMs,
      heartbeat,
      extraHeaders,
      revalidate,
      onRevoked,
      onClose: () => {
        this._entries.delete(entry);
        try { onClose?.(); } catch { /* ignore */ }
      },
    });
    if (!entry.stream.closed) this._entries.add(entry);
    return entry.stream;
  }

  /**
   * Opens the stream of one `subscriptions/listen` request and sends the acknowledgement first.
   * `filter` is what `honoredSubscriptionFilter` gave.
   */
  listen(res, options) {
    const stream = this.open(res, options);
    // MUST be the first message that carries the subscription id.
    stream.notify('notifications/subscriptions/acknowledged', { notifications: options.filter });
    return stream;
  }

  /** A list-change notification: only to the streams that opted in to its type. Returns how many got it. */
  publishListChanged(method, { viewerKey = null } = {}) {
    const key = LIST_CHANGED[method];
    if (!key) return 0;
    let sent = 0;
    for (const entry of [...this._entries]) {
      if (viewerKey && entry.viewerKey !== viewerKey) continue;
      if (entry.filter[key] === true && entry.stream.notify(method)) sent += 1;
    }
    return sent;
  }

  /** `notifications/tasks`: the full task state, only to the streams that asked for this task id. */
  publishTask(task) {
    if (!task?.taskId) return 0;
    let sent = 0;
    for (const entry of [...this._entries]) {
      if (Array.isArray(entry.filter.taskIds) && entry.filter.taskIds.includes(task.taskId) && entry.stream.notify('notifications/tasks', task)) sent += 1;
    }
    return sent;
  }

  /** The caller lost its access (its key was turned off): end its streams without a result. */
  closeFor(viewerKey) {
    for (const entry of [...this._entries]) if (entry.viewerKey === viewerKey) entry.stream.destroy();
  }

  /** Shutdown: answer each long-lived request, then end the stream. */
  closeAll() {
    this._closed = true;
    for (const entry of [...this._entries]) entry.stream.finish();
    this._entries.clear();
  }
}
