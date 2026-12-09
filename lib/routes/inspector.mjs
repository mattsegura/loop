// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { randomBytes } from 'node:crypto';
import { publicAgent } from '../agents.mjs';
import { isPlainObject, readJsonBody, sendJson } from '../http/transport.mjs';
import {
  buildApprovalUiSpec,
  parseMcpElicitationAnswer,
  specToMcpElicitation,
} from '../approval-ui.mjs';
import { runInspectorAudit } from '../mcp-inspector.mjs';
import { findWorkspaceProjects, handleMcpRequest, resolveAccess } from '../mcp-server.mjs';

export async function handleInspectorRoute(req, res, ctx) {
  const {
    pathname,
    url,
    method,
    id,
    opts,
    origin,
    endpoint,
    activePort,
    stdioPath,
    // The true path of Loop's own program. In a hosted workspace `stdioPath` is only a name.
    selfStdioPath = null,
    personal,
    sharedSearch,
    isClosed,
    store,
    vault,
    pool,
    clients,
    activity,
    skillStore,
    memoryStore,
    policyStore,
    approvalQueue,
    searchIndex,
    mcpOAuth,
    inspectorTrace,
    pendingInspectorElicitations,
    projectGone,
    getOutboundPolicy,
    notifyCatalogChange,
    scheduleSearchReindex,
    scheduleConnectionsBroadcast,
    sanitizeMcp,
    broadcastSse,
    accessView = null,
  } = ctx;

  if (!pathname.startsWith('/api/inspector/')) return false;

  // `accessOptions`: from the Access view (lib/access-view.mjs), so that the inspector sees what a Guest's Agent sees.
  const buildInspectorMcpOpts = ({
    agent = null,
    accessOptions = null,
    profile = 'all',
    sessionId: inspSessionId = null,
    session = null,
    elicit = false,
    signal = null,
  } = {}) => {
    const inspectorElicitApproval = elicit
      ? async ({ approval, approveUrl, timeoutMs = 50_000, signal: elicitSignal = null }) => {
          if (isClosed() || signal?.aborted || elicitSignal?.aborted) return { outcome: 'fallback' };
          const elicitId = `iel_${randomBytes(8).toString('hex')}`;
          const useForm = !approval?.guard;
          const spec = approval?.uiSpec || buildApprovalUiSpec({
            kind: approval?.kind,
            target: approval?.target,
            title: approval?.title,
            reason: approval?.reason,
            detail: approval?.detail,
            agentName: approval?.agentName,
          });
          const params = specToMcpElicitation(spec, {
            approveUrl,
            protocolVersion: '2025-11-25',
            useForm,
            elicitationId: approval?.id || '',
          });
          const rpcPayload = {
            jsonrpc: '2.0',
            id: elicitId,
            method: 'elicitation/create',
            params,
          };
          const responsePromise = new Promise((resolve) => {
            const finish = (val) => {
              const existing = pendingInspectorElicitations.get(elicitId);
              if (!existing) return;
              pendingInspectorElicitations.delete(elicitId);
              clearTimeout(existing.timer);
              if (elicitSignal) elicitSignal.removeEventListener('abort', onAbort);
              if (signal) signal.removeEventListener('abort', onAbort);
              resolve(val);
            };
            const onAbort = () => finish(null);
            const timer = setTimeout(() => finish(null), Math.max(1000, Math.min(50_000, timeoutMs)));
            timer.unref?.();
            pendingInspectorElicitations.set(elicitId, { resolve: finish, timer });
            if (elicitSignal?.aborted || signal?.aborted) {
              finish(null);
              return;
            }
            elicitSignal?.addEventListener('abort', onAbort, { once: true });
            signal?.addEventListener('abort', onAbort, { once: true });
          });
          broadcastSse('inspector_elicit', {
            elicitId,
            approvalId: approval?.id || '',
            guard: Boolean(approval?.guard),
            mode: useForm ? 'form' : 'url',
            title: approval?.title || 'Approval required',
            target: approval?.target || '',
            params,
            rpc: rpcPayload,
          });
          const clientReply = await responsePromise;
          return parseMcpElicitationAnswer(spec, clientReply, { useForm });
        }
      : null;

    return {
      hostedExecutor: sharedSearch?.hosted === true,
      ...(accessOptions || {}),
      accessView,
      profile: profile || 'all',
      ...(session?.baseProfile && inspSessionId
        ? {
            projectSession: {
              read: () => clients.getSession(inspSessionId),
              set: (project) => clients.setSessionProject(inspSessionId, agent?.id ?? null, project),
            },
          }
        : {}),
      onProjectDeleted: (project) => projectGone(project),
      agent,
      clientInfo: { name: 'loop-inspector', version: '2.0.0' },
      clientCapabilities: {
        elicitation: elicit ? { form: true, url: true } : { form: false, url: false },
      },
      sessionId: inspSessionId,
      elicitApproval: inspectorElicitApproval,
      // The owner answers these dialogs on the Loop page, signed in: the answer is the owner's.
      elicitAnswerTrusted: Boolean(inspectorElicitApproval),
      onPolicyChange: (target) => broadcastSse('policies', { target, at: Date.now() }),
      activity,
      skillStore,
      memoryStore,
      broadcast: (type, data = {}) => {
        if (!isClosed()) broadcastSse(type, { at: Date.now(), ...data });
      },
      policyStore,
      approvalQueue,
      searchIndex,
      hasPlan: sharedSearch?.hasPlan || null,
      agentHandoffs: sharedSearch?.agentHandoffs || null,
      workspaceId: id || null,
      clipboardWriter: opts.clipboardWriter || null,
      onNeedSearchIndex: scheduleSearchReindex,
      personal,
      loopPort: activePort,
      loopStdioPath: selfStdioPath || stdioPath,
      outboundPolicy: getOutboundPolicy(activePort),
      dashboardUrl: `${origin}/`,
      signal,
      onCatalogMutation: (ev) => {
        notifyCatalogChange(ev);
        scheduleSearchReindex();
        scheduleConnectionsBroadcast();
      },
    };
  };

  if (pathname === '/api/inspector/context' && method === 'GET') {
    const [settings, mcps, agents, projects] = await Promise.all([
      store.getSettings(),
      store.list({ clone: false }),
      store.listAgents(),
      findWorkspaceProjects({ store, pool, skillStore, access: resolveAccess(await store.getSettings(), {}) }).catch(() => []),
    ]);
    await inspectorTrace.flush();
    sendJson(res, 200, {
      endpoint,
      origin,
      personal,
      hosted: sharedSearch?.hosted === true,
      defaultProfile: settings?.defaultProfile || 'all',
      profiles: [{ id: 'all', name: 'All' }, ...projects.map((p) => ({ id: p.id, name: p.name || p.id }))],
      agents: agents.map((a) => publicAgent(a)),
      connections: mcps.map((c) => sanitizeMcp(c)),
      traceCount: inspectorTrace.list({ limit: 150 }).length,
    });
    return true;
  }

  if (pathname === '/api/inspector/trace' && method === 'GET') {
    await inspectorTrace.flush();
    const limit = Number.parseInt(url.searchParams.get('limit') || '80', 10);
    const agentId = url.searchParams.get('agent') || null;
    const outcome = url.searchParams.get('outcome') || '';
    const callId = url.searchParams.get('callId') || url.searchParams.get('ref') || '';
    sendJson(res, 200, {
      entries: inspectorTrace.list({
        limit: Number.isFinite(limit) ? limit : 80,
        agentId,
        outcome,
        callId,
      }),
    });
    return true;
  }

  if (pathname === '/api/inspector/trace' && method === 'DELETE') {
    await inspectorTrace.flush();
    inspectorTrace.clear();
    sendJson(res, 200, { ok: true });
    return true;
  }

  if (pathname === '/api/inspector/audit' && method === 'GET') {
    const report = await runInspectorAudit({
      store,
      vault,
      pool,
      handleMcpRequest,
      mcpOpts: buildInspectorMcpOpts({ profile: 'all', agent: null, mcpApps: true }),
      mcpOAuth,
      origin,
    });
    sendJson(res, 200, report);
    return true;
  }

  const inspElicitMatch = pathname.match(/^\/api\/inspector\/elicit\/(iel_[a-f0-9]{16})$/);
  if (inspElicitMatch && method === 'POST') {
    const elicitId = inspElicitMatch[1];
    const pending = pendingInspectorElicitations.get(elicitId);
    if (!pending) {
      sendJson(res, 404, { error: 'Elicitation request expired or not found.' });
      return true;
    }
    const body = await readJsonBody(req);
    const action = typeof body?.action === 'string' ? body.action.trim().toLowerCase() : '';
    if (!['accept', 'decline', 'cancel'].includes(action)) {
      sendJson(res, 400, { error: 'action must be "accept", "decline", or "cancel".' });
      return true;
    }
    const content = isPlainObject(body?.content) ? body.content : undefined;
    pending.resolve({
      jsonrpc: '2.0',
      id: elicitId,
      result: {
        action,
        ...(content ? { content } : {}),
      },
    });
    sendJson(res, 200, { ok: true, elicitId, action });
    return true;
  }

  if (pathname === '/api/inspector/rpc' && method === 'POST') {
    const body = await readJsonBody(req);
    const rpc = body?.rpc;
    if (!isPlainObject(rpc) || typeof rpc.method !== 'string' || !rpc.method.trim()) {
      sendJson(res, 400, { error: 'rpc object with a valid method string is required.' });
      return true;
    }
    const normalizedRpc = {
      jsonrpc: '2.0',
      id: rpc.id !== undefined ? rpc.id : `insp_${randomBytes(4).toString('hex')}`,
      method: rpc.method.trim(),
      ...(rpc.params !== undefined ? { params: rpc.params } : {}),
    };
    let simAgent = null;
    if (typeof body.agentId === 'string' && body.agentId.trim()) {
      simAgent = await store.getAgent(body.agentId.trim());
      if (!simAgent) {
        sendJson(res, 404, { error: 'Agent not found.' });
        return true;
      }
    }
    const reqProfile = typeof body.profile === 'string' && body.profile.trim() ? body.profile.trim() : 'all';
    const elicit = body.elicit === true;
    let inspSessionId = typeof body.sessionId === 'string' && body.sessionId.trim()
      ? body.sessionId.trim().slice(0, 64)
      : null;
    let inspSession = inspSessionId ? await clients.getSession(inspSessionId) : null;
    if (inspSessionId && (!inspSession || inspSession.closedAt || inspSession.agentId !== (simAgent?.id ?? null))) {
      inspSessionId = null;
      inspSession = null;
    }
    const inspAc = new AbortController();
    const onInspClose = () => {
      if (!res.writableEnded) inspAc.abort();
    };
    res.on('close', onInspClose);
    const simAccessOptions = accessView ? (await accessView.callerOf(simAgent)).accessOptions : null;
    const inspOpts = buildInspectorMcpOpts({
      agent: simAgent,
      accessOptions: simAccessOptions,
      profile: reqProfile,
      sessionId: inspSessionId,
      session: inspSession,
      elicit,
      signal: inspAc.signal,
    });
    const started = Date.now();
    let reply;
    try {
      reply = await handleMcpRequest(store, vault, pool, normalizedRpc, inspOpts);
    } finally {
      res.off('close', onInspClose);
    }
    if (res.writableEnded || res.destroyed) return true;
    const durationMs = Date.now() - started;

    let nextSessionId = inspSessionId;
    if (normalizedRpc.method === 'initialize' && reply && !reply.error) {
      const baseGrant = resolveAccess(await store.getSettings(), { agent: simAgent, profile: reqProfile, ...(simAccessOptions || {}) });
      nextSessionId = await clients.startSession({
        clientInfo: normalizedRpc.params?.clientInfo || { name: 'loop-inspector', version: '2.0.0' },
        clientCapabilities: normalizedRpc.params?.capabilities || {},
        protocolVersion: reply.result?.protocolVersion || '2025-11-25',
        agent: simAgent,
        baseProfile: baseGrant.profile,
        project: null,
        transport: 'http',
        simulated: true,
      });
    } else if (nextSessionId) {
      await clients.touchSession(nextSessionId, { used: normalizedRpc.method === 'tools/call' });
    }

    const traceEntry = await inspectorTrace.record({
      source: 'inspector',
      agentId: simAgent?.id || null,
      agentName: simAgent?.name || 'Owner (Inspector)',
      profile: reqProfile || 'all',
      sessionId: nextSessionId,
      durationMs,
      request: normalizedRpc,
      response: reply,
      vault,
    });
    if (!isClosed() && traceEntry) broadcastSse('inspector_trace', traceEntry);

    sendJson(res, 200, {
      request: normalizedRpc,
      response: reply,
      durationMs,
      sessionId: nextSessionId,
      traceId: traceEntry.id,
    });
    return true;
  }

  return false;
}
