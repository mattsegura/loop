// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The MCP methods that are about the protocol itself and not about a Loop tool:
// `subscriptions/listen` (MCP 2026-07-28), `tasks/*` (extension io.modelcontextprotocol/tasks and MCP 2025-11-25),
// `events/*` (extension io.modelcontextprotocol/events), and the step that turns a waiting `loop__run` into an MCP
// task. The dispatcher (jsonrpc.mjs) calls these after it knows who calls (`access`). docs/mcp-protocol.md.

import { continuationCallerOf, continuationStoreFor } from '../continuations.mjs';
import { rpcError, rpcResult } from '../tool-naming.mjs';
import {
  EVENTS_EXTENSION,
  NOT_FOUND,
  TASKS_EXTENSION,
  UNSUPPORTED,
  clientDeclaresExtension,
  isModernProtocol,
  missingClientCapabilityError,
  requestProtocolVersion,
} from '../protocol.mjs';
import { honoredSubscriptionFilter, parseSubscriptionFilter } from '../subscriptions.mjs';
import { pauseOfResult, runPauseTask, withRelatedTask } from '../mcp-tasks.mjs';
import { EVENTS_HEARTBEAT_MS, eventViewerOf, isEventName } from '../mcp-events.mjs';

// The HTTP transport sees this mark on the answer of a request that opened a long-lived stream
// (`subscriptions/listen`, `events/stream`): the stream is the answer, so the transport must send nothing more.
export const MCP_STREAM_OPENED = Symbol('mcp stream opened');

export const TASK_METHODS = new Set(['tasks/get', 'tasks/update', 'tasks/cancel', 'tasks/result', 'tasks/list']);
export const EVENT_METHODS = new Set(['events/list', 'events/poll', 'events/stream', 'events/subscribe', 'events/unsubscribe']);
// What an Agent with selected actions may call beside its tools: the waits of its own calls.
export const SELECTED_ACTION_PROTOCOL_METHODS = Object.freeze(['subscriptions/listen', ...TASK_METHODS, ...EVENT_METHODS]);

const RESOURCE_EXHAUSTED = -32025;
const TASK_RESULT_WAIT_MS = 10 * 60_000;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function errorWithData(id, code, message, data) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message, data } };
}

export function isProtocolMethod(method) {
  return method === 'subscriptions/listen' || TASK_METHODS.has(method) || EVENT_METHODS.has(method);
}

/**
 * The owner of a task or a stream: the Agent of the key of the call. A caller without a key (a local workspace that
 * asks for none) is known by its session only.
 */
export function mcpOwnerKey(access, options) {
  if (access?.agent?.id) return `agent:${access.agent.id}`;
  return `session:${options?.sessionId || 'local'}`;
}

/** The extensions that Loop offers in `server/discover` / `initialize`, from what this transport can serve. */
export function protocolExtensions(options) {
  return {
    ...(options?.mcpTasks ? { [TASKS_EXTENSION]: {} } : {}),
    // The event types of Loop are fixed, so there is no `listChanged`.
    ...(options?.mcpEvents ? { [EVENTS_EXTENSION]: {} } : {}),
  };
}

/** The `tasks` capability in the words of MCP 2025-11-25, for a client that negotiated that version. */
export function legacyTasksCapability(options, protocolVersion) {
  if (!options?.mcpTasks || protocolVersion !== '2025-11-25') return {};
  return { tasks: { list: {}, cancel: {}, requests: { tools: { call: {} } } } };
}

/* ---------------- tasks/* ---------------- */

function handleTaskMethod({ id, method, params, msg, options, owner, signal }) {
  const registry = options.mcpTasks;
  if (!registry) return rpcError(id, -32601, `Method not found: ${method}`);
  // The stateless form names its capabilities on each request. A client of an older version said them once.
  // The version of the request is the one of its body, or of its MCP-Protocol-Version header.
  if (isModernProtocol(requestProtocolVersion(msg, options.mcpRequest)) && !clientDeclaresExtension(msg, TASKS_EXTENSION)) {
    return missingClientCapabilityError(id, TASKS_EXTENSION);
  }
  if (method === 'tasks/list') {
    const cursor = params?.cursor === undefined || params?.cursor === null || params?.cursor === '' ? 0 : Number(params.cursor);
    if (!Number.isInteger(cursor) || cursor < 0) return rpcError(id, -32602, 'Invalid pagination cursor.');
    const page = registry.list(owner, cursor);
    return rpcResult(id, { resultType: 'complete', tasks: page.tasks, ...(page.next !== null ? { nextCursor: String(page.next) } : {}) });
  }
  if (typeof params?.taskId !== 'string' || !params.taskId) return rpcError(id, -32602, 'Invalid params: taskId must be a string.');
  // A task of another caller is the same as no task: the answer must not say that it exists.
  const record = registry.get(params.taskId, owner);
  if (!record) return rpcError(id, -32602, 'Invalid params: unknown task.');
  if (method === 'tasks/get') return rpcResult(id, { resultType: 'complete', ...registry.wire(record) });
  if (method === 'tasks/update') {
    if (!isPlainObject(params.inputResponses)) return rpcError(id, -32602, 'Invalid params: inputResponses must be an object.');
    registry.update(record, params.inputResponses);
    return rpcResult(id, { resultType: 'complete' });
  }
  if (method === 'tasks/cancel') {
    registry.cancel(record);
    return rpcResult(id, { resultType: 'complete', ...registry.wire(record, { detail: false }) });
  }
  // tasks/result (MCP 2025-11-25): waits for the end of the task and gives what the call itself would give.
  return registry.waitTerminal(record, { signal, timeoutMs: TASK_RESULT_WAIT_MS }).then(() => {
    if (record.status === 'completed') return rpcResult(id, withRelatedTask(record.result, record.taskId));
    if (record.status === 'failed') return { jsonrpc: '2.0', id, error: record.error };
    if (record.status === 'cancelled') return rpcError(id, -32603, 'The task was cancelled.');
    return rpcError(id, -32603, 'The task has not finished. Poll tasks/get.');
  });
}

/* ---------------- events/* ---------------- */

function checkEventSubscription(id, params) {
  if (typeof params?.name !== 'string' || !params.name) return rpcError(id, -32602, 'Invalid params: name must be a string.');
  if (!isEventName(params.name)) return errorWithData(id, NOT_FOUND, 'NotFound', { kind: 'event' });
  // No event type of Loop takes arguments (its inputSchema allows none).
  if (params.arguments !== undefined && params.arguments !== null && (!isPlainObject(params.arguments) || Object.keys(params.arguments).length > 0)) {
    return rpcError(id, -32602, 'Invalid params: this event takes no arguments.');
  }
  if (params.cursor !== undefined && params.cursor !== null && typeof params.cursor !== 'string') {
    return rpcError(id, -32602, 'Invalid params: cursor must be a string or null.');
  }
  for (const key of ['maxAgeMs', 'maxEvents', 'heartbeatMs']) {
    if (params[key] !== undefined && (!Number.isInteger(params[key]) || params[key] < 0)) {
      return rpcError(id, -32602, `Invalid params: ${key} must be a non-negative integer.`);
    }
  }
  return null;
}

// An agent without the Library, or with selected actions, has no inbox: Loop does not offer it the inbox events.
function eventOfferedTo(viewer, name) {
  if (!viewer) return false;
  return (viewer.tasks && !viewer.selectedActions) || !name.startsWith('inbox.');
}

function handleEventMethod({ id, method, params, options, access, owner, refreshAccess = null }) {
  const log = options.mcpEvents;
  if (!log) return rpcError(id, -32601, `Method not found: ${method}`);
  // Who reads. For one answer this is the access of the request. For a stream it changes with time (see below).
  let viewer = eventViewerOf(access);
  const offered = (name) => eventOfferedTo(viewer, name);
  if (method === 'events/list') {
    return rpcResult(id, { resultType: 'complete', events: log.listTypes().filter((type) => offered(type.name)) });
  }
  if (method === 'events/subscribe' || method === 'events/unsubscribe') {
    return errorWithData(id, UNSUPPORTED, 'Unsupported', { feature: 'deliveryMode', value: 'webhook' });
  }
  const bad = checkEventSubscription(id, params);
  if (bad) return bad;
  if (!offered(params.name)) return errorWithData(id, -32024, 'Forbidden', { reason: 'This agent has no inbox.' });
  if (method === 'events/poll') {
    const polled = log.poll({ name: params.name, cursor: params.cursor ?? null, maxEvents: params.maxEvents, maxAgeMs: params.maxAgeMs }, viewer);
    if (polled.invalid) return rpcError(id, -32602, 'Invalid params: cursor is not a cursor of this server.');
    return rpcResult(id, { resultType: 'complete', ...polled });
  }
  // events/stream: push delivery on the response stream of this request.
  const transport = options.streamTransport;
  const hub = options.mcpSubscriptions;
  if (!transport || !hub) return errorWithData(id, UNSUPPORTED, 'Unsupported', { feature: 'deliveryMode', value: 'push' });
  if (!hub.hasRoomFor(owner)) return errorWithData(id, RESOURCE_EXHAUSTED, 'ResourceExhausted', { limit: 'subscriptions', max: hub.maxPerViewer });
  const heartbeatMs = Math.min(60_000, Math.max(hub.minEventHeartbeatMs || 5_000, params.heartbeatMs || EVENTS_HEARTBEAT_MS));
  let stream = null;
  const terminated = (s) => s.notify('notifications/events/terminated', { error: { code: -32024, message: 'Forbidden', data: { reason: 'Access revoked' } } });
  // The stream stays open, and the owner can change the agent in that time (its role, its project, its trust, its
  // Library access, its selected actions). So `viewer` is not the access of the request: Loop reads the access
  // again before each delivery and at each heartbeat. The answer says if Loop still offers this event type to the
  // caller. An access that Loop cannot read counts as no access.
  const refreshViewer = typeof refreshAccess === 'function'
    ? async () => {
        let current = null;
        try { current = await refreshAccess(); } catch { current = null; }
        viewer = current ? eventViewerOf(current) : null;
        return eventOfferedTo(viewer, params.name);
      }
    : null;
  const checkStillAllowed = typeof transport.revalidate === 'function' || refreshViewer
    ? async () => {
        if (typeof transport.revalidate === 'function') {
          let ok = false;
          try { ok = Boolean(await transport.revalidate()); } catch { ok = false; }
          if (!ok) {
            viewer = null;
            return false;
          }
        }
        return refreshViewer ? refreshViewer() : true;
      }
    : null;
  const following = log.follow({ name: params.name, cursor: params.cursor ?? null, maxAgeMs: params.maxAgeMs }, () => viewer, (occurrence) => {
    stream?.notify('notifications/events/event', occurrence);
  }, {
    refresh: checkStillAllowed
      ? async () => {
          // The caller lost access or this event type: tell the client, then end the stream. Nothing more is delivered.
          if (!(await checkStillAllowed()) && stream && !stream.closed) {
            terminated(stream);
            stream.destroy();
          }
        }
      : null,
  });
  if (following.invalid) return rpcError(id, -32602, 'Invalid params: cursor is not a cursor of this server.');
  stream = hub.open(transport.res, {
    subscriptionId: id,
    viewerKey: owner,
    extraHeaders: transport.headers || {},
    heartbeatMs,
    heartbeat: (s) => s.notify('notifications/events/heartbeat', { cursor: following.head() }),
    revalidate: checkStillAllowed,
    onRevoked: terminated,
    onClose: () => following.stop(),
  });
  // The confirmation comes first, then what the cursor missed, then the new events.
  stream.notify('notifications/events/active', { cursor: following.cursor, truncated: following.truncated, heartbeatMs });
  following.replay();
  return { [MCP_STREAM_OPENED]: true };
}

/* ---------------- subscriptions/listen ---------------- */

function handleListen({ id, params, msg, options, owner, toolGrants }) {
  const hub = options.mcpSubscriptions;
  if (!hub) return rpcError(id, -32601, 'Method not found: subscriptions/listen');
  const parsed = parseSubscriptionFilter(params);
  if (!parsed.ok) return rpcError(id, -32602, parsed.message);
  const tasksDeclared = clientDeclaresExtension(msg, TASKS_EXTENSION) || !isModernProtocol(requestProtocolVersion(msg, options.mcpRequest));
  if (parsed.requested.taskIds && !tasksDeclared) return missingClientCapabilityError(id, TASKS_EXTENSION);
  const transport = options.streamTransport;
  if (!transport) {
    return rpcError(id, -32600, 'subscriptions/listen needs a response stream: send it alone in a POST with Accept: text/event-stream.');
  }
  if (!hub.hasRoomFor(owner)) return errorWithData(id, RESOURCE_EXHAUSTED, 'ResourceExhausted', { limit: 'subscriptions', max: hub.maxPerViewer });
  const filter = honoredSubscriptionFilter(parsed.requested, {
    // An Agent with selected actions has tools only: no resources and no prompts.
    listChanges: toolGrants !== null ? ['toolsListChanged'] : ['toolsListChanged', 'promptsListChanged', 'resourcesListChanged'],
    ownsTask: (taskId) => Boolean(options.mcpTasks?.owns(taskId, owner)),
  });
  const stream = hub.listen(transport.res, {
    subscriptionId: id,
    filter,
    viewerKey: owner,
    extraHeaders: transport.headers || {},
    revalidate: transport.revalidate || null,
  });
  // A task can have changed between the answer that named it and this request: give its state now.
  for (const taskId of filter.taskIds || []) {
    const record = options.mcpTasks.get(taskId, owner);
    if (record) stream.notify('notifications/tasks', options.mcpTasks.wire(record));
  }
  return { [MCP_STREAM_OPENED]: true };
}

/**
 * Serves one protocol method. `access` is the access of the caller, `toolGrants` the selected actions of its Agent
 * (or null). Returns the JSON-RPC response (or a promise of it).
 */
export function handleProtocolMethod(ctx) {
  const owner = mcpOwnerKey(ctx.access, ctx.options);
  if (ctx.method === 'subscriptions/listen') return handleListen({ ...ctx, owner });
  if (TASK_METHODS.has(ctx.method)) return handleTaskMethod({ ...ctx, owner });
  return handleEventMethod({ ...ctx, owner });
}

/* ---------------- loop__run -> MCP task ---------------- */

/**
 * Says if this `tools/call` may be answered with a task handle, and with which shape.
 * - "extension": the request declares io.modelcontextprotocol/tasks in its `_meta` capabilities (2026-07-28).
 * - "legacy": the request is task-augmented (`params.task`, MCP 2025-11-25).
 * Only a single `loop__run` call: a batch (`calls`) gives its own summary of what waits.
 * A client that did not ask gets no task: the specification forbids it, and such a client could not read the result.
 *
 * For such a client the call must not wait in the request (for a decision of the owner, or for an elicitation):
 * the task waits in its place. So the call runs in the async wait mode of `loop__run`, which answers at once.
 */
export function planRunTask({ msg, params, options, runtime }) {
  if (!options.mcpTasks || options.mcpTaskRun === true || typeof runtime?.redispatch !== 'function') return null;
  if (params?.name !== 'loop__run' || !isPlainObject(params.arguments)) return null;
  const args = params.arguments;
  if (Array.isArray(args.calls) || args.signIn !== undefined) return null;
  const mode = clientDeclaresExtension(msg, TASKS_EXTENSION) ? 'extension' : isPlainObject(params.task) ? 'legacy' : null;
  if (!mode) return null;
  return { mode, params: args.waitMode === 'async' ? params : { ...params, arguments: { ...args, waitMode: 'async' } } };
}

/**
 * After the call: when its answer is a wait that Loop itself made (an approval or a sign-in), make the task, start
 * its runner and answer with the handle. Any other answer goes back as it is.
 */
export function startRunTask({ plan, reply, id, params, options, access, approvalQueue, store, runtime }) {
  if (!plan || !reply || reply.error || !reply.result) return reply;
  const pause = pauseOfResult(reply.result);
  if (!pause?.continuationId) return reply;
  const registry = options.mcpTasks;
  const legacyTtl = plan.mode === 'legacy' && Number.isFinite(params.task?.ttl) && params.task.ttl > 0 ? params.task.ttl : null;
  const record = registry.create({ owner: mcpOwnerKey(access, options), pause, toolName: params.name, ttlMs: legacyTtl });
  if (!record) return reply;
  const claims = continuationStoreFor(store, options.continuations);
  const caller = continuationCallerOf(access);
  record.cancelClaim = () => {
    const claim = claims.latest(pause.continuationId, caller);
    if (!claim) return true;
    return claim.status === 'cancelled' || claim.status === 'expired' || claims.setStatus(claim.id, 'cancelled');
  };
  const rerun = async (extra, signal) => {
    // The wait can last hours. The call runs with the access that the agent has now, not the access that it had
    // when it asked: the transport reads the agent again (`mcpTaskAccess`), and null means that the access is gone.
    const settingsNow = typeof store?.getSettings === 'function' ? await store.getSettings().catch(() => null) : null;
    if (settingsNow?.paused) {
      return rpcError(`task:${record.taskId}`, -32003, 'Loop is paused. Turn it back on from the Loop dashboard (Settings).');
    }
    let fresh = {};
    if (typeof options.mcpTaskAccess === 'function') {
      fresh = await options.mcpTaskAccess();
    } else if (access?.agent?.id && typeof store?.getAgent === 'function') {
      const current = await store.getAgent(access.agent.id).catch(() => null);
      const expired = Boolean(current?.ephemeral && current.expiresAt && Number.isFinite(Date.parse(current.expiresAt)) && Date.parse(current.expiresAt) <= Date.now());
      const rotated = Boolean(access.agent.tokenHash && current?.tokenHash !== access.agent.tokenHash);
      if (!current || current.enabled === false || expired || rotated) fresh = null;
      else fresh = { agent: current };
    }
    if (!fresh) return rpcError(`task:${record.taskId}`, -32003, 'The agent of this task no longer has access to Loop.');
    return redispatchTaskCall(extra, signal, fresh);
  };
  const redispatchTaskCall = (extra, signal, fresh) => runtime.redispatch(
    { jsonrpc: '2.0', id: `task:${record.taskId}`, method: 'tools/call', params: { name: 'loop__run', _meta: params._meta, arguments: extra } },
    {
      ...options,
      ...fresh,
      signal,
      mcpTaskRun: true,
      // The task is the wait: no second prompt in the app of the agent, no second alert, no second span.
      elicitApproval: null,
      streamTransport: null,
      tracer: null,
    },
  );
  void runPauseTask({ registry, record, pause, approvalQueue, agentId: access.agent?.id || null, rerun,
    claimStatus: () => claims.latest(pause.continuationId, caller)?.status });
  const task = registry.wire(record, { detail: false });
  return rpcResult(id, plan.mode === 'legacy' ? { task } : { resultType: 'task', ...task });
}
