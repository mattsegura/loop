// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Streamable HTTP (/mcp GET/POST/DELETE, /mcp/whoami) and Legacy MCP 2024-11-05
// HTTP+SSE (/sse + /messages) transport handlers for Loop workspaces.
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateCallId } from '../activity.mjs';
import { extractBearerToken, findAgentByToken } from '../agents.mjs';
import { summarizeClientCapabilities } from '../clients.mjs';
import {
  MAX_JSON_BODY_BYTES,
  extractRawTopLevelIdToken,
  isPlainObject,
  keepSlowCallAlive,
  mcpUnauthorizedMessage,
  readJsonBody,
  readRawBody,
  resolveLoopPublicOrigin,
  sendJson,
  sendRpcJson,
} from '../http/transport.mjs';
import {
  buildApprovalUiSpec,
  parseMcpElicitationAnswer,
  specToMcpElicitation,
} from '../approval-ui.mjs';
import { connectionAllowedForAccess } from '../mcp/access-control.mjs';
import { MCP_STREAM_OPENED } from '../mcp/handlers/protocol-methods.mjs';
import { UNSUPPORTED_PROTOCOL_VERSION, readMcpRequestContext, validateMcpRequestHeaders } from '../mcp/protocol.mjs';
import { isRemovedLoopTool } from '../mcp/tool-naming.mjs';
import {
  findWorkspaceProjects,
  handleMcpRequest,
  resolveAccess,
  rpcError,
} from '../mcp-server.mjs';
import { cloud } from '../cloud.mjs';
import { normalizeProfileTag } from '../profiles.mjs';
import { currentLoopVersion } from '../release.mjs';
import { resolveAccessSetRecord } from '../services.mjs';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const MAX_FAST_ELICIT_SESSIONS = 2048;
// The answer (HTTP 404) to a session that the client closed, or that is not of this agent. The MCP rule for a
// client is the last sentence; the first words stay as they were, for clients that look for them.
const STALE_SESSION_MESSAGE = 'Unknown agent session. Start a new session: send "initialize" without the Mcp-Session-Id header.';
// A session whose client answered a prompt too fast skips MCP prompts for this long, then asks again.
export const FAST_ELICIT_TTL_MS = 10 * 60 * 1000;
const fastElicitByRegistry = new WeakMap();
const cancelEntriesByRegistry = new WeakMap();

function getCancelEntriesMap(registry) {
  if (!registry || typeof registry !== 'object') return null;
  let map = cancelEntriesByRegistry.get(registry);
  if (!map) {
    map = new Map();
    cancelEntriesByRegistry.set(registry, map);
  }
  return map;
}

function getFastElicitSessions(registry) {
  if (!registry || typeof registry !== 'object') return null;
  let map = fastElicitByRegistry.get(registry);
  if (!map) {
    map = new Map();
    fastElicitByRegistry.set(registry, map);
  }
  return map;
}

export function markFastElicitSession(registry, sessionId, now = Date.now()) {
  if (!sessionId) return;
  const map = getFastElicitSessions(registry);
  if (!map) return;
  // A new mark goes to the end of the order, so the oldest mark is the first to go.
  map.delete(sessionId);
  if (map.size >= MAX_FAST_ELICIT_SESSIONS) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(sessionId, now);
}

/** True while a session's mark is younger than FAST_ELICIT_TTL_MS. An expired mark is deleted when read. */
export function isFastElicitSession(registry, sessionId, now = Date.now()) {
  if (!sessionId) return false;
  const map = fastElicitByRegistry.get(registry);
  if (!map || !map.has(sessionId)) return false;
  const markedAt = map.get(sessionId);
  if (typeof markedAt !== 'number' || !Number.isFinite(markedAt) || now - markedAt >= FAST_ELICIT_TTL_MS || now < markedAt) {
    map.delete(sessionId);
    return false;
  }
  return true;
}

// Agent self-inspection endpoint: returns caller identity and scope without any secret values.
export async function handleWorkspaceMcpWhoami(req, res, {
  url,
  legacy,
  personal,
  store,
  accessView,
  resolveMcpAgent,
}) {
  const token = extractBearerToken(req);
  const caller = await resolveMcpAgent(token);
  if (!caller) {
    const settings = await store.getSettings();
    if (!legacy || settings.requireAgentToken) {
      return sendJson(res, 401, { error: 'Valid Loop agent token required.' });
    }
  }
  if (caller && !caller.enabled) {
    return sendJson(res, 403, { error: `Agent "${caller.name}" is turned off in Loop.` });
  }
  const [settings, conns] = await Promise.all([store.getSettings(), store.list({ clone: false })]);
  const who = await accessView.callerOf(caller);
  const effAccess = resolveAccess(settings, {
    agent: caller,
    profile: url.searchParams.get('profile') || null,
    personal,
    ...who.accessOptions,
  });
  // The connections that this caller can reach by MCP: its Project, its lists, and nothing lent to a Guest.
  const reachable = conns.filter((c) => c.enabled !== false && connectionAllowedForAccess(c, effAccess));
  return sendJson(res, 200, {
    authenticated: Boolean(caller),
    workspace: personal ? 'personal' : 'local',
    // Who calls: the Owner, an Agent of the Owner, or an Agent of a Guest, which works in the Project of its Share.
    caller: who.kind,
    ...(who.share ? { share: { project: who.share.project } } : {}),
    agent: caller
      ? {
          id: caller.id,
          name: caller.name,
          kind: caller.kind,
          profile: effAccess.profile,
          accessSet: caller.accessSet || null,
          approvalMode: caller.approvalMode || null,
          accountChoice: caller.accountChoice || {},
          canManage: effAccess.canManage,
          memoryAccess: effAccess.memoryAccess,
          ownerSession: Boolean(effAccess.ownerSession),
          rateLimitPerMin: caller.rateLimitPerMin || null,
          secretCount: Array.isArray(caller.secrets) ? caller.secrets.length : 0,
        }
      : null,
    connections: reachable.map((c) => ({
      id: c.id,
      name: c.name,
      ...(c.accountLabel ? { accountLabel: c.accountLabel } : {}),
      transport: c.transport,
      toolCount: Array.isArray(c.tools) ? c.tools.length : 0,
    })),
  });
}

// Single Loop MCP Gateway endpoint (Streamable HTTP: GET SSE, POST JSON-RPC, DELETE session).
export async function handleWorkspaceMcpHttp(req, res, ctx) {
  const {
    url,
    method,
    activePort,
    origin,
    id,
    dataDir,
    opts,
    legacy,
    personal,
    paired,
    endpoint,
    stdioPath,
    // The true path of Loop's own program. In a hosted workspace `stdioPath` is only a name.
    selfStdioPath = null,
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
    inspectorTrace,
    mcpOAuth,
    sharedSearch,
    accessView,
    peopleContext,
    activeMcpRequests,
    mcpSseClients,
    mcpSubscriptions = null,
    mcpTasks = null,
    mcpEvents = null,
    ws = null,
    pendingElicitations,
    resolveMcpAgent,
    sweepIfDue,
    trackAgentCall,
    stopAgents = null,
    replyOfStoppedCall,
    closeMcpSseSession,
    removeMcpSseEntry,
    sendSessionMcpSseEvent,
    broadcastSse,
    projectGone,
    scheduleSearchReindex,
    scheduleConnectionsBroadcast,
    notifyCatalogChange,
    getOutboundPolicy,
  } = ctx;

  if (paired) {
    return sendRpcJson(
      res,
      409,
      rpcError(null, -32001, 'Reconnect this agent through Add Agent. This computer uses ' + endpoint),
    );
  }

  try {
    const wwwAuthFor = (hasRejectedBearer = false) => (mcpOAuth
      ? {
          'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(
            origin,
            url.pathname,
            hasRejectedBearer
              ? { error: 'invalid_token', errorDescription: 'The access token is invalid or expired.' }
              : {},
          ),
        }
      : {});
    const wwwAuth = wwwAuthFor(false);
    let sessionId = String(req.headers['mcp-session-id'] || '').slice(0, 64) || null;
    // The id that the request gave, when Loop already continued that session in another one (`sessionId`).
    let aliasedFrom = null;
    // A client that does not read the new `Mcp-Session-Id` of an answer keeps the old id. It then stays in
    // the one session that continues it (lib/clients.mjs: recoveredSessionFor), not a new one for each request.
    const followRecoveredSession = async (agentId) => {
      if (!sessionId || aliasedFrom) return;
      const known = await clients.getSession(sessionId);
      if (known && !known.closedAt) return;
      const continued = await clients.recoveredSessionFor(sessionId, agentId ?? null);
      if (!continued) return;
      aliasedFrom = sessionId;
      sessionId = continued;
    };
    let verifiedAgent = null;
    if (!legacy) {
      const suppliedBearer = extractBearerToken(req);
      verifiedAgent = await resolveMcpAgent(suppliedBearer);
      if (!verifiedAgent) return sendRpcJson(res, 401, rpcError(null, -32001, mcpUnauthorizedMessage(origin)), wwwAuthFor(Boolean(suppliedBearer)));
      const boundComputer = verifiedAgent.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1];
      if (boundComputer && !(await sharedSearch.loopConnectServer.listDevices(dataDir)).some((d) => d.id === boundComputer)) {
        return sendRpcJson(res, 403, rpcError(null, -32001, 'This computer has been disconnected.'));
      }
      if (!verifiedAgent.enabled) return sendRpcJson(res, 403, rpcError(null, -32001, 'Agent is disabled.'));
      if (sessionId) {
        await followRecoveredSession(verifiedAgent.id);
        const existingSess = await clients.getSession(sessionId);
        // A POST is judged when its body is known (below): `initialize` starts a new session whatever the
        // header says, and another request on a session that Loop no longer knows continues in a new one.
        if (method !== 'POST' && (!existingSess || existingSess.closedAt || existingSess.agentId !== verifiedAgent.id)) {
          return sendRpcJson(res, 404, rpcError(null, -32001, STALE_SESSION_MESSAGE));
        }
      }
    }
    // An agent is using the workspace.
    sweepIfDue();
    if (method === 'DELETE') {
      if (legacy) {
        const token = extractBearerToken(req);
        const caller = await resolveMcpAgent(token);
        if (token ? !caller?.enabled : (await store.getSettings()).requireAgentToken) {
          return sendRpcJson(res, 401, rpcError(null, -32001, 'Authentication required.'));
        }
        await followRecoveredSession(caller?.id ?? null);
        if (!(await clients.ownsSession(sessionId, caller?.id ?? null))) {
          return sendRpcJson(res, 404, rpcError(null, -32001, STALE_SESSION_MESSAGE));
        }
      }
      // Streamable HTTP clients close their session this way.
      if (sessionId) {
        getFastElicitSessions(pendingElicitations)?.delete(sessionId);
      }
      closeMcpSseSession(sessionId);
      await clients.endSession(sessionId);
      res.writeHead(204);
      return res.end();
    }
    if (method === 'GET') {
      const sseToken = extractBearerToken(req);
      let sseAgent = verifiedAgent;
      if (legacy) {
        const token = sseToken;
        if (token) {
          sseAgent = await resolveMcpAgent(token);
          if (!sseAgent) {
            return sendRpcJson(
              res,
              401,
              rpcError(null, -32001, 'Unknown Loop agent token. Connect this agent again: open Agents in Loop.'),
              wwwAuthFor(true),
            );
          }
          if (!sseAgent.enabled) {
            return sendRpcJson(
              res,
              403,
              rpcError(null, -32001, `Agent "${sseAgent.name}" is turned off in Loop.`),
            );
          }
          activity.touch(sseAgent.id);
        } else {
          const settings = await store.getSettings();
          if (settings.requireAgentToken) {
            return sendRpcJson(
              res,
              401,
              rpcError(
                null,
                -32001,
                `Loop needs an agent token. Open ${origin}/#agents, add this agent, and connect with its token.`,
              ),
              wwwAuth,
            );
          }
        }
      }
      const accept = String(req.headers.accept || '').toLowerCase();
      if (!accept.includes('text/event-stream')) {
        return sendJson(res, 406, { error: 'Accept header must include text/event-stream.' });
      }
      if (!sessionId) {
        return sendRpcJson(res, 400, rpcError(null, -32600, 'Missing Mcp-Session-Id header.'));
      }
      if (legacy) {
        await followRecoveredSession(sseAgent?.id || null);
        const sess = await clients.getSession(sessionId);
        if (!sess || sess.closedAt || sess.agentId !== (sseAgent?.id || null)) {
          return sendRpcJson(res, 404, rpcError(null, -32001, STALE_SESSION_MESSAGE));
        }
      }
      if (isClosed()) {
        return sendJson(res, 503, { error: 'Server is shutting down.' });
      }
      await clients.touchSession(sessionId);
      if (isClosed() || res.writableEnded || res.destroyed) return;
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-store',
        Connection: 'keep-alive',
        'Mcp-Session-Id': sessionId,
      });
      res.write(': connected\n\n');
      const entry = {
        res,
        agentId: sseAgent?.id || null,
        heartbeat: null,
      };
      entry.heartbeat = setInterval(async () => {
        if (isClosed() || res.writableEnded || res.destroyed) {
          removeMcpSseEntry(sessionId, entry);
          return;
        }
        // Revalidate token/agent/session on SSE heartbeats so revoked, disabled, or expired tokens
        // cannot hold an open event stream indefinitely.
        try {
          if (sseToken) {
            const current = await resolveMcpAgent(sseToken).catch(() => null);
            const expired = Boolean(current?.ephemeral && current.expiresAt && Number.isFinite(Date.parse(current.expiresAt)) && Date.parse(current.expiresAt) <= Date.now());
            if (!current || current.enabled === false || expired || (sseAgent && current.id !== sseAgent.id)) {
              removeMcpSseEntry(sessionId, entry);
              try { res.end(); } catch { /* ignore */ }
              return;
            }
          }
          const sessNow = await clients.getSession(sessionId).catch(() => null);
          if (!sessNow || sessNow.closedAt) {
            removeMcpSseEntry(sessionId, entry);
            try { res.end(); } catch { /* ignore */ }
            return;
          }
        } catch {
          removeMcpSseEntry(sessionId, entry);
          try { res.end(); } catch { /* ignore */ }
          return;
        }
        if (isClosed() || res.writableEnded || res.destroyed) {
          removeMcpSseEntry(sessionId, entry);
          return;
        }
        try {
          res.write(': ping\n\n');
        } catch {
          removeMcpSseEntry(sessionId, entry);
          try { res.end(); } catch { /* ignore */ }
        }
      }, 25_000);
      entry.heartbeat.unref?.();
      let set = mcpSseClients.get(sessionId);
      if (!set) {
        set = new Set();
        mcpSseClients.set(sessionId, set);
      }
      set.add(entry);
      let sseCleaned = false;
      const cleanup = () => {
        if (sseCleaned) return;
        sseCleaned = true;
        removeMcpSseEntry(sessionId, entry);
      };
      req.on('close', cleanup);
      res.on('close', cleanup);
      return;
    }
    if (method !== 'POST') {
      res.setHeader('Allow', 'GET, POST, DELETE');
      return sendRpcJson(res, 405, rpcError(null, -32600, 'Use GET, POST, or DELETE for MCP Streamable HTTP.'));
    }
    let rawText;
    try {
      rawText = await readRawBody(req, { maxBytes: MAX_JSON_BODY_BYTES });
    } catch (bodyErr) {
      if (bodyErr?.code === 'BODY_TOO_LARGE') {
        return sendRpcJson(res, 413, rpcError(null, -32600, bodyErr.publicMessage), { Connection: 'close' });
      }
      return sendRpcJson(res, 400, rpcError(null, -32700, 'Invalid JSON.'));
    }
    let msg;
    let rawUnsafeId = null;
    const trimmedBody = rawText.trim();
    if (!trimmedBody) {
      msg = {};
    } else {
      try {
        msg = JSON.parse(trimmedBody);
      } catch {
        return sendRpcJson(res, 400, rpcError(null, -32700, 'Invalid JSON.'));
      }
      if (isPlainObject(msg)) {
        rawUnsafeId = extractRawTopLevelIdToken(trimmedBody);
      }
    }
    const isSingleObject = isPlainObject(msg);
    const singleMsgId = isSingleObject ? (msg.id ?? null) : null;

    const token = extractBearerToken(req);
    let agent = null;
    if (token) {
      agent = verifiedAgent || await resolveMcpAgent(token);
      if (!agent) {
        return sendRpcJson(
          res,
          401,
          rpcError(singleMsgId, -32001, 'Unknown Loop agent token. Connect this agent again: open Agents in Loop.'),
          wwwAuthFor(true),
          rawUnsafeId,
        );
      }
      if (!agent.enabled) {
        return sendRpcJson(
          res,
          403,
          rpcError(singleMsgId, -32001, `Agent "${agent.name}" is turned off in Loop.`),
          {},
          rawUnsafeId,
        );
      }
      activity.touch(agent.id);
      if (isSingleObject && msg.method === 'tools/call') activity.noteToolCall?.(agent, msg.params?.name);
    } else {
      const settings = await store.getSettings();
      if (settings.requireAgentToken) {
        return sendRpcJson(
          res,
          401,
          rpcError(
            singleMsgId,
            -32001,
            `Loop needs an agent token. Open ${origin}/#agents, add this agent, and connect with its token.`,
          ),
          wwwAuth,
          rawUnsafeId,
        );
      }
    }

    // The standard headers of MCP 2026-07-28 (Mcp-Method, Mcp-Name, MCP-Protocol-Version) must agree with the body
    // when they are there; after the key check, so that a caller without a key learns nothing from the answer.
    if (isSingleObject) {
      const headerProblem = validateMcpRequestHeaders(req.headers, msg);
      if (headerProblem) return sendRpcJson(res, headerProblem.status, headerProblem.body, {}, rawUnsafeId);
    }
    // What Loop passes on from the headers: the method, the name, and the W3C trace context of the caller.
    const mcpRequest = readMcpRequestContext(req.headers, isSingleObject ? msg : null);

    // Who calls, once for this request: a Guest's Agent works in the Project of its Share.
    const who = await accessView.callerOf(agent);
    const reqMeta = isSingleObject && isPlainObject(msg.params?._meta) ? msg.params._meta : null;
    const metaClientInfo = isPlainObject(reqMeta?.['io.modelcontextprotocol/clientInfo'])
      ? reqMeta['io.modelcontextprotocol/clientInfo']
      : null;
    const metaClientCaps = isPlainObject(reqMeta?.['io.modelcontextprotocol/clientCapabilities'])
      ? reqMeta['io.modelcontextprotocol/clientCapabilities']
      : null;
    const metaProtocolVersion =
      typeof reqMeta?.['io.modelcontextprotocol/protocolVersion'] === 'string'
        ? reqMeta['io.modelcontextprotocol/protocolVersion'].trim()
        : null;

    let mcpClientInfo = null;
    const queryProfile = url.searchParams.get('profile') || null;
    const queryRoleRaw = url.searchParams.get('role');
    const queryRole = typeof queryRoleRaw === 'string' && queryRoleRaw.trim()
      ? queryRoleRaw.trim().toLowerCase().slice(0, 64)
      : null;
    const rawActor =
      (typeof req.headers['x-loop-actor'] === 'string' && req.headers['x-loop-actor'].trim())
        ? req.headers['x-loop-actor'].trim()
        : (typeof reqMeta?.actor === 'string' && reqMeta.actor.trim() ? reqMeta.actor.trim() : null);
    if (queryRole) {
      const agentSet = agent?.accessSet ? String(agent.accessSet).toLowerCase() : null;
      if (agentSet && agentSet !== 'everything' && agentSet !== queryRole) {
        return sendRpcJson(res, 403, rpcError(singleMsgId, -32003, 'Role cannot widen an agent access set.'));
      }
      const curSettings = await store.getSettings();
      const roleRecord = resolveAccessSetRecord(queryRole, curSettings?.accessSets);
      if (!roleRecord || roleRecord.kind === 'missing') {
        return sendRpcJson(res, 400, rpcError(singleMsgId, -32602, `Unknown role "${queryRole}".`));
      }
    }
    let initialProject = null;
    let baseGrant = null;
    if (isSingleObject && (msg.method === 'initialize' || msg.method === 'server/discover')) {
      baseGrant = resolveAccess(await store.getSettings(), { agent, profile: queryProfile, role: queryRole, actor: rawActor, ...who.accessOptions });
      const requested = url.searchParams.get('project');
      if (requested) {
        const target = normalizeProfileTag(requested);
        const wellFormed = Boolean(target) && target === requested && target !== 'all';
        const bound = baseGrant.profile !== 'all';
        const maySelectProject = !bound &&
          (baseGrant.canManage || (!baseGrant.memberAgent && (!baseGrant.accessSetRecord || baseGrant.accessSetRecord.kind === 'all') && baseGrant.agent?.toolGrants == null));
        // The address in the app names another Profile than the one that this agent has now: the owner
        // moved the agent in the dashboard after the app got its address. The Profile of the agent decides,
        // so the session starts there and nothing gets wider. A refusal here would stop the agent at each
        // start, with no sign in the dashboard. The agent of a guest keeps the refusal.
        const staleAddress = wellFormed && bound && baseGrant.profile !== target && !baseGrant.memberAgent;
        if (!staleAddress) {
          const exists = wellFormed &&
            (await findWorkspaceProjects({ store, pool, skillStore, access: baseGrant })).some((p) => p.id === target);
          if (!wellFormed || (bound ? baseGrant.profile !== target || !exists : !maySelectProject)) {
            return sendRpcJson(res, 400, rpcError(singleMsgId, -32602, 'Project is unavailable for this session.'));
          }
          // An agent that can select a Profile itself, and the Profile of its address is gone: no start
          // Profile, not an error.
          if (!bound && exists) initialProject = target;
        }
      }
    }
    if (legacy) await followRecoveredSession(agent?.id ?? null);
    let activeSessionId = sessionId;
    // The session that this answer names in `Mcp-Session-Id`, when it is not the one that the request named.
    let recoveredSessionId = aliasedFrom ? sessionId : null;
    let recoveredProfileReset = null;
    let session = sessionId ? await clients.getSession(sessionId) : null;
    if (isSingleObject && msg.method === 'initialize') {
      // `initialize` starts a new session. An id in its header is from an earlier session of this client, kept
      // across a restart of Loop or of the client: it is not an error, and it selects nothing.
      activeSessionId = null;
      recoveredSessionId = null;
      session = null;
    } else if (sessionId) {
      const mine = Boolean(session && !session.closedAt && session.agentId === (agent?.id ?? null));
      // The Profile that `initialize` gives this agent now, as it gave the one of the session. After the owner
      // moved the agent to another Profile they differ: the old session cannot go on in its old scope, so Loop
      // ends it and continues in a new one. Without this, each later call failed until the client started again.
      const liveGrant = mine && agent && session.baseProfile
        ? resolveAccess(await store.getSettings(), { agent, profile: queryProfile, role: queryRole, actor: rawActor, ...who.accessOptions })
        : null;
      const scopeMoved = Boolean(liveGrant && liveGrant.profile !== session.baseProfile);
      if (!mine || scopeMoved) {
        // A session that the client closed, or one of another agent, stays refused.
        // Local keyless sessions (!agent && !personal) and Profile-URL sessions (?project=<id>) recover cleanly too.
        const requestedProject = url.searchParams.get('project');
        const requestedTag = requestedProject ? normalizeProfileTag(requestedProject) : '';
        const projectValid = !requestedProject || (Boolean(requestedTag) && requestedTag === requestedProject && requestedTag !== 'all');
        const canRecover =
          (!session || scopeMoved) &&
          projectValid &&
          (agent ? agent.enabled !== false : !personal);
        if (!canRecover) {
          return sendRpcJson(res, 404, rpcError(singleMsgId, -32001, STALE_SESSION_MESSAGE));
        }
        if (scopeMoved) {
          getFastElicitSessions(pendingElicitations)?.delete(sessionId);
          closeMcpSseSession(sessionId);
          await clients.endSession(sessionId);
        }
        const recGrant = liveGrant || resolveAccess(await store.getSettings(), {
          agent,
          profile: queryProfile,
          role: queryRole,
          actor: rawActor,
          ...who.accessOptions,
        });
        let recoveredProject = null;
        if (requestedTag && recGrant.profile === 'all') {
          const exists = (await findWorkspaceProjects({ store, pool, skillStore, access: recGrant })).some((p) => p.id === requestedTag);
          if (exists) recoveredProject = requestedTag;
        }
        const prevProfile = session?.project || (session?.baseProfile && session.baseProfile !== 'all' ? session.baseProfile : null);
        const nextProfile = recoveredProject || recGrant.profile || 'all';
        const normalizedQueryProfile = queryProfile ? normalizeProfileTag(queryProfile) : '';
        const confirmedTarget = requestedTag ? requestedTag === nextProfile : normalizedQueryProfile === nextProfile;
        const recOwnerWorkspaceAgent = Boolean(
          !recGrant.memberAgent
          && (!recGrant.accessSetRecord || recGrant.accessSetRecord.kind === 'all')
          && (!recGrant.agent || (normalizeProfileTag(recGrant.agent.profile) === 'all' && recGrant.agent.toolGrants == null))
          && (!normalizedQueryProfile || normalizedQueryProfile === 'all'),
        );
        const recCanSwitch = Boolean(
          recGrant.profile === 'all'
          && !recGrant.memberAgent
          && recGrant.toolMode !== 'direct'
          && (recGrant.canManage || recOwnerWorkspaceAgent)
          && (!recGrant.agent || (normalizeProfileTag(recGrant.agent.profile) === 'all' && recGrant.agent.toolGrants == null))
          && (!normalizedQueryProfile || normalizedQueryProfile === 'all'),
        );
        const lostFocus = !session || session.requiresProfileSelection || (session.project || session.baseProfile) !== nextProfile;
        if (lostFocus && !confirmedTarget && (recCanSwitch || scopeMoved)) {
          recoveredProfileReset = { from: prevProfile || 'unknown', to: nextProfile };
        }
        recoveredSessionId = await clients.startSession({
          clientInfo: metaClientInfo || (session?.clientName ? { name: session.clientName, version: session.clientVersion || undefined } : { name: agent?.name || 'Recovered client' }),
          clientCapabilities: metaClientCaps || null,
          // The same client goes on: it keeps what it said at `initialize` (approval forms, for example).
          inheritedCapabilities: scopeMoved ? session.capabilities : null,
          protocolVersion: metaProtocolVersion || session?.protocolVersion || req.headers['mcp-protocol-version'] || '2025-03-26',
          agent,
          baseProfile: recGrant.profile,
          project: recoveredProject,
          transport: req.headers['x-loop-bridge'] === 'stdio' ? 'stdio' : 'http',
          recoveredFrom: sessionId,
          requiresProfileSelection: Boolean(recoveredProfileReset && recCanSwitch),
        });
        activeSessionId = recoveredSessionId;
        session = await clients.getSession(recoveredSessionId);
      }
    }
    if (isSingleObject && msg.method === 'initialize') {
      mcpClientInfo = msg.params?.clientInfo || metaClientInfo || null;
    } else if (metaClientInfo) {
      mcpClientInfo = metaClientInfo;
    } else if (activeSessionId) {
      mcpClientInfo = session?.clientName ? { name: session.clientName } : null;
    }

    const ac = new AbortController();
    const onResClose = () => {
      if (!res.writableEnded) ac.abort();
    };
    res.on('close', onResClose);
    const cancelScope = activeSessionId || `__stateless:${agent?.id ?? 'anon'}`;
    const reqCancelKey = isSingleObject && singleMsgId !== null && Object.hasOwn(msg, 'method')
      ? `${cancelScope}::${typeof singleMsgId}:${String(singleMsgId)}`
      : null;
    const reqCancelEntry = reqCancelKey
      ? { ac, agentId: agent?.id ?? null, cancelledByClient: false }
      : null;
    const cancelMap = reqCancelKey ? getCancelEntriesMap(activeMcpRequests) : null;
    if (reqCancelKey && reqCancelEntry && cancelMap) {
      let set = cancelMap.get(reqCancelKey);
      if (!set) {
        set = new Set();
        cancelMap.set(reqCancelKey, set);
      }
      set.add(reqCancelEntry);
    }
    // Always register every active agent call with trackAgentCall so stopAgentsNow/endAgentsNow
    // cannot be evaded by colliding JSON-RPC request IDs.
    const releaseTrackedCall = trackAgentCall(ac, agent?.id ?? null);

    // An answer on a session that is not the one that the request named says so, so that the client moves to it.
    const recoveredHeaders = () => (recoveredSessionId
      ? {
          'Mcp-Session-Id': recoveredSessionId,
          'X-Loop-Session-Recovered': '1',
          ...(recoveredProfileReset ? { 'X-Loop-Profile-Reset': '1' } : {}),
        }
      : {});
    const slowCall = keepSlowCallAlive(req, res, msg, {
      ...(opts.slowCall || {}),
      extraHeaders: recoveredHeaders(),
    });

    const elicitCaps = session?.capabilities?.elicitation || null;
    const canElicitForm = Boolean(elicitCaps?.form);
    const canElicitUrl = Boolean(elicitCaps?.url);
    const hasElicitTransport = Boolean(
      activeSessionId &&
      (slowCall.canStream || (mcpSseClients.get(activeSessionId)?.size || 0) > 0),
    );
    const skipFastElicit = isFastElicitSession(pendingElicitations, activeSessionId);
    const elicitApproval = (canElicitForm || canElicitUrl) && hasElicitTransport && !skipFastElicit
      ? async ({ approval, approveUrl, allowForm = false, onForm = null, timeoutMs = 50_000, signal: elicitSignal = null }) => {
          if (isClosed() || ac.signal.aborted || elicitSignal?.aborted) {
            return { outcome: 'fallback' };
          }
          const rpcId = `elicit_${randomBytes(8).toString('hex')}`;
          // The Loop page first (URL mode): there the owner decides. A form is answered inside the agent's own
          // app, so Loop sends one only when that app's answer counts as the owner's (allowForm), and never for
          // Guard, which takes its yes only on the Loop page.
          const useForm = !canElicitUrl && canElicitForm && allowForm === true && !approval?.guard;
          if (!useForm && !canElicitUrl) return { outcome: 'fallback' };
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
            protocolVersion: session?.protocolVersion || '2025-11-25',
            useForm,
            elicitationId: approval?.id || '',
          });

          const rpcPayload = {
            jsonrpc: '2.0',
            id: rpcId,
            method: 'elicitation/create',
            params,
          };

          const responsePromise = new Promise((resolve) => {
            // `ended`: Loop stops the wait itself (the owner decided on the Loop page, the time is over, or the call
            // ended). The app still shows the dialog, so Loop tells it that the request is cancelled.
            const finish = (value, ended = '') => {
              const existing = pendingElicitations.get(rpcId);
              if (!existing) return;
              pendingElicitations.delete(rpcId);
              clearTimeout(existing.timer);
              if (elicitSignal) elicitSignal.removeEventListener('abort', onAbort);
              ac.signal.removeEventListener('abort', onAbort);
              if (ended) {
                const cancel = {
                  jsonrpc: '2.0',
                  method: 'notifications/cancelled',
                  params: { requestId: rpcId, reason: ended },
                };
                try {
                  if (slowCall.canStream) slowCall.sendEvent(cancel);
                  else sendSessionMcpSseEvent(activeSessionId, cancel);
                } catch {
                  // The app may be gone already.
                }
              }
              resolve(value);
            };
            const onAbort = () => finish(null, 'Loop no longer needs this answer.');
            const timer = setTimeout(() => finish(null, 'The time for this answer is over. The request stays open in Loop.'), Math.max(1000, timeoutMs));
            timer.unref?.();
            pendingElicitations.set(rpcId, {
              sessionId: activeSessionId,
              agentId: agent?.id ?? null,
              resolve: finish,
              timer,
            });
            if (elicitSignal) {
              if (elicitSignal.aborted) { finish(null); return; }
              elicitSignal.addEventListener('abort', onAbort, { once: true });
            }
            if (ac.signal.aborted) { finish(null); return; }
            ac.signal.addEventListener('abort', onAbort, { once: true });
          });

          const sent = slowCall.canStream
            ? slowCall.sendEvent(rpcPayload)
            : sendSessionMcpSseEvent(activeSessionId, rpcPayload);
          if (!sent) {
            const existing = pendingElicitations.get(rpcId);
            if (existing) existing.resolve(null);
            return { outcome: 'fallback' };
          }
          if (useForm) onForm?.();

          const clientReply = await responsePromise;
          return parseMcpElicitationAnswer(spec, clientReply, { useForm });
        }
      : null;

    const effectiveClientCaps = isSingleObject && msg.method === 'initialize'
      ? summarizeClientCapabilities(msg.params?.capabilities || metaClientCaps || null, mcpClientInfo)
      : metaClientCaps
        ? summarizeClientCapabilities(metaClientCaps, mcpClientInfo)
        : (session?.capabilities || null);

    const revalidateMcpCaller = async () => {
      if (isClosed()) return null;
      const settingsNow = await store.getSettings().catch(() => null);
      if (!settingsNow || settingsNow.paused) return null;
      if (!token) {
        if (!legacy || settingsNow.requireAgentToken || agent) return null;
        return {};
      }
      const current = await resolveMcpAgent(token).catch(() => null);
      if (!current || current.enabled === false || current.id !== agent?.id) return null;
      if (current.ephemeral && current.expiresAt) {
        const exp = Date.parse(current.expiresAt);
        if (Number.isFinite(exp) && exp <= Date.now()) return null;
      }
      const boundComputer = current.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1];
      if (boundComputer && sharedSearch?.loopConnectServer && dataDir) {
        const devices = await sharedSearch.loopConnectServer.listDevices(dataDir).catch(() => []);
        if (!Array.isArray(devices) || !devices.some((d) => d.id === boundComputer)) return null;
      }
      return { agent: current, ...(await accessView.callerOf(current)).accessOptions };
    };

    // `subscriptions/listen` and `events/stream` answer with a stream: this response, for a single request whose
    // client takes an event stream. The stream needs no session. At each heartbeat and event Loop checks the key again.
    const wantsStream = isSingleObject && (msg.method === 'subscriptions/listen' || msg.method === 'events/stream') &&
      msg.id !== undefined && msg.id !== null &&
      String(req.headers.accept || '').toLowerCase().includes('text/event-stream');
    const streamTransport = wantsStream
      ? {
          res,
          headers: recoveredHeaders(),
          revalidate: async () => Boolean(await revalidateMcpCaller()),
        }
      : null;

    const mcpOpts = {
      serverVersion: sharedSearch?.serverVersion || currentLoopVersion(ROOT_DIR),
      serverBuildInfo: sharedSearch?.serverBuildInfo || null,
      hostedExecutor: sharedSearch?.hosted === true,
      mcpRequest,
      mcpTransport: req.headers['x-loop-bridge'] === 'stdio' ? 'stdio' : 'http',
      tracer: sharedSearch?.tracer || null,
      posthog: sharedSearch?.posthog || null,
      metrics: sharedSearch?.metrics || null,
      mcpSubscriptions,
      mcpTasks,
      mcpEvents,
      clients,
      loopConnectServer: sharedSearch?.loopConnectServer || null,
      dataDir,
      ws,
      streamTransport,
      // An MCP task runs its call after a wait: with the agent as it is then, or not at all.
      mcpTaskAccess: revalidateMcpCaller,
      ...who.accessOptions,
      accessView,
      profile: queryProfile,
      initialProject,
      recoveryTarget: normalizeProfileTag(queryProfile) || null,
      projectSession: session?.baseProfile ? {
        read: () => clients.getSession(activeSessionId),
        set: async (project) => {
          const prev = (await clients.getSession(activeSessionId))?.project ?? null;
          await clients.setSessionProject(activeSessionId, agent?.id ?? null, project);
          if ((project ?? null) !== prev) {
            sendSessionMcpSseEvent(activeSessionId, { jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
            mcpSubscriptions?.publishListChanged('notifications/tools/list_changed', {
              viewerKey: agent?.id ? `agent:${agent.id}` : `session:${activeSessionId}`,
            });
          }
        },
      } : null,
      onProjectDeleted: (project) => projectGone(project),
      agent,
      role: queryRole,
      actor: rawActor,
      executionDevice: agent?.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1] || url.searchParams.get('device') || null,
      clientInfo: mcpClientInfo,
      clientCapabilities: effectiveClientCaps,
      sessionId: activeSessionId,
      elicitApproval,
      onElicitTooFast: activeSessionId ? () => markFastElicitSession(pendingElicitations, activeSessionId) : null,
      onPolicyChange: (target) => broadcastSse('policies', { target, at: Date.now() }),
      onClientResponse: (rpcMsg) => {
        if (!activeSessionId || rpcMsg?.id === undefined || rpcMsg?.id === null) return;
        const entry = pendingElicitations.get(String(rpcMsg.id));
        if (!entry) return;
        if (entry.sessionId !== activeSessionId || entry.agentId !== (agent?.id ?? null)) return;
        entry.resolve(rpcMsg);
      },
      onCancelRequest: ({ requestId, reason }) => {
        if (requestId === undefined || requestId === null) return;
        const targetKey = `${cancelScope}::${typeof requestId}:${String(requestId)}`;
        const set = getCancelEntriesMap(activeMcpRequests)?.get(targetKey);
        if (!set || set.size === 0) return;
        for (const entry of set) {
          if (entry.agentId !== (agent?.id ?? null)) continue;
          entry.cancelledByClient = true;
          entry.ac.abort(new Error(reason || 'Request cancelled by client.'));
        }
      },
      activity,
      skillStore,
      memoryStore,
      broadcast: (type, data = {}) => { if (!isClosed()) broadcastSse(type, { at: Date.now(), ...data }); },
      rememberToken: (tok) => { if (id) sharedSearch?.tokenRouter?.remember?.(tok, id); },
      onAgentsChange: () => { if (!isClosed()) broadcastSse('agents', { at: Date.now() }); },
      onStopAgents: typeof stopAgents === 'function' ? stopAgents : null,
      policyStore,
      approvalQueue,
      searchIndex,
      inviteStore: sharedSearch?.inviteStore || null,
      hasPlan: sharedSearch?.hasPlan || null,
      agentHandoffs: sharedSearch?.agentHandoffs || null,
      connectLinks: sharedSearch?.connectLinks || null,
      workspaceId: id || null,
      clipboardWriter: opts.clipboardWriter || null,
      onNeedSearchIndex: scheduleSearchReindex,
      personal,
      loopPort: activePort,
      loopStdioPath: selfStdioPath || stdioPath,
      outboundPolicy: getOutboundPolicy(activePort),
      dashboardUrl: `${origin}/`,
      signInsLeft: id && sharedSearch?.hosted && sharedSearch.people && cloud?.people?.signInsLeft
        ? () => cloud.people.signInsLeft(sharedSearch.people, { id, peopleContext })
        : null,
      // The paired computers of a hosted Loop, for the Places of the Capability Map (lib/mcp/capability-digest.mjs).
      listPlaces: sharedSearch?.hosted && sharedSearch?.loopConnectServer && dataDir
        ? () => sharedSearch.loopConnectServer.getDevicesInfo(dataDir)
        : null,
      signal: ac.signal,
      onCatalogMutation: (ev) => {
        notifyCatalogChange(ev);
        scheduleSearchReindex();
        scheduleConnectionsBroadcast();
      },
    };

    let reply;
    try {
      // Master switch: while Loop is paused, agents see no tools and every call is refused.
      if (isSingleObject && (msg.method === 'tools/list' || msg.method === 'tools/call')) {
        const { paused } = await store.getSettings();
        if (paused) {
          if (activeSessionId) await clients.touchSession(activeSessionId).catch(() => {});
          if (msg.id === undefined) {
            return sendRpcJson(res, 202, null, recoveredHeaders());
          }
          const result = msg.method === 'tools/list'
            ? { tools: [] }
            : { content: [{ type: 'text', text: 'Loop is paused. Turn it back on from the Loop dashboard (Settings).' }], isError: true };
          return sendRpcJson(res, 200, { jsonrpc: '2.0', id: msg.id, result }, recoveredHeaders(), rawUnsafeId);
        }
      } else if (
        Array.isArray(msg) &&
        msg.some((m) => isPlainObject(m) && (m.method === 'tools/list' || m.method === 'tools/call'))
      ) {
        const { paused } = await store.getSettings();
        if (paused) {
          const replies = [];
          for (const item of msg) {
            if (isPlainObject(item) && (item.method === 'tools/list' || item.method === 'tools/call')) {
              if (item.id !== undefined) {
                const result = item.method === 'tools/list'
                  ? { tools: [] }
                  : { content: [{ type: 'text', text: 'Loop is paused. Turn it back on from the Loop dashboard (Settings).' }], isError: true };
                replies.push({ jsonrpc: '2.0', id: item.id, result });
              }
            } else {
              const sub = await handleMcpRequest(store, vault, pool, item, mcpOpts);
              if (sub !== null) replies.push(sub);
            }
          }
          if (res.writableEnded || res.destroyed) return;
          if (activeSessionId) await clients.touchSession(activeSessionId);
          return sendRpcJson(res, replies.length === 0 ? 202 : 200, replies.length === 0 ? null : replies, recoveredHeaders());
        }
      }

      const requestCallId = generateCallId();
      const recordedCallIds = [];
      const mcpCallStart = Date.now();
      reply = await handleMcpRequest(store, vault, pool, msg, {
        ...mcpOpts,
        callId: requestCallId,
        onCallId: (cid) => {
          if (cid && !recordedCallIds.includes(cid)) recordedCallIds.push(cid);
        },
      });
      inspectorTrace.record({
        source: 'mcp',
        callId: recordedCallIds[0] || requestCallId,
        callIds: recordedCallIds.length > 1 ? recordedCallIds : null,
        agentId: agent?.id || null,
        agentName: agent?.name || 'Unauthenticated client',
        profile: initialProject || baseGrant?.profile || mcpOpts.profile || 'all',
        sessionId: activeSessionId,
        durationMs: Date.now() - mcpCallStart,
        request: msg,
        response: reply,
        vault,
      }).then((entry) => {
        if (!isClosed() && entry) broadcastSse('inspector_trace', entry);
      }).catch(() => {});
    } catch (err) {
      if (!slowCall.streaming) throw err;
      console.error('[loop-mcp] Internal MCP request error:', err);
      reply = rpcError(msg.id, -32603, 'Internal error.');
    } finally {
      slowCall.stop();
      res.off('close', onResClose);
      if (reqCancelKey && reqCancelEntry && cancelMap) {
        const set = cancelMap.get(reqCancelKey);
        if (set) {
          set.delete(reqCancelEntry);
          if (set.size === 0) cancelMap.delete(reqCancelKey);
        }
      }
      releaseTrackedCall();
    }

    // The request opened a long-lived stream on this response: the stream is the answer.
    if (reply && reply[MCP_STREAM_OPENED]) {
      if (activeSessionId) await clients.touchSession(activeSessionId).catch(() => {});
      return;
    }
    if (res.writableEnded || res.destroyed) return;
    if (reqCancelEntry?.cancelledByClient) {
      res.writeHead(204);
      res.end();
      return;
    }
    reply = replyOfStoppedCall(ac.signal, msg, reply);
    if (
      recoveredProfileReset &&
      isSingleObject &&
      msg.method === 'tools/call' &&
      reply &&
      !reply.error &&
      Array.isArray(reply.result?.content)
    ) {
      reply = {
        ...reply,
        result: {
          ...reply.result,
          content: [
            ...reply.result.content,
            {
              type: 'text',
              text: `Note from Loop: Your MCP session recovered after an interruption or scope change; the active profile changed from "${recoveredProfileReset.from}" to "${recoveredProfileReset.to}".`,
            },
          ],
        },
      };
    }
    // An app with a tool list from before an update called a tool that Loop removed. The answer names what to
    // use now; this tells the app to load the tool list again, so that it stops offering the old names.
    if (isSingleObject && msg.method === 'tools/call' && activeSessionId && isRemovedLoopTool(msg.params?.name)) {
      sendSessionMcpSseEvent(activeSessionId, { jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
    }

    const extraHeaders = {};
    if (isSingleObject && msg.method === 'initialize' && reply && !reply.error) {
      // One app (Claude Code, Codex, Kimi…) = one agent; each initialize = one session.
      extraHeaders['Mcp-Session-Id'] = await clients.startSession({
        clientInfo: msg.params?.clientInfo,
        clientCapabilities: msg.params?.capabilities || null,
        protocolVersion: reply.result?.protocolVersion || null,
        agent,
        baseProfile: baseGrant.profile,
        project: initialProject,
        transport: req.headers['x-loop-bridge'] === 'stdio' ? 'stdio' : 'http',
      });
      sharedSearch?.posthog?.captureThrottled(
        `mcp_session:${id || 'local'}:${agent?.id || 'anon'}`,
        60 * 60 * 1000,
        'mcp_session_started',
        {
          workspaceId: id || 'local',
          props: {
            transport: req.headers['x-loop-bridge'] === 'stdio' ? 'stdio' : 'http',
            agent_kind: String(agent?.kind || 'other'),
            ...(reply.result?.protocolVersion ? { protocol_version: String(reply.result.protocolVersion) } : {}),
            is_project_scoped: Boolean(initialProject && initialProject !== 'all'),
          },
        },
      );
    } else if (recoveredSessionId) {
      extraHeaders['Mcp-Session-Id'] = recoveredSessionId;
      extraHeaders['X-Loop-Session-Recovered'] = '1';
      await clients.touchSession(recoveredSessionId, { used: msg?.method === 'tools/call' });
    } else if (activeSessionId) {
      await clients.touchSession(activeSessionId, { used: msg?.method === 'tools/call' });
    }
    if (slowCall.streaming) return slowCall.end(reply, rawUnsafeId);
    // MCP 2026-07-28: an unsupported protocol version is 400 Bad Request with UnsupportedProtocolVersionError.
    const okStatus = isSingleObject && reply?.error?.code === UNSUPPORTED_PROTOCOL_VERSION ? 400 : 200;
    return sendRpcJson(res, reply === null ? 202 : okStatus, reply, extraHeaders, rawUnsafeId);
  } catch (mcpErr) {
    if (res.writableEnded) return;
    if (res.headersSent) {
      try { res.end(); } catch { /* ignore */ }
      return;
    }
    if (mcpErr?.code === 'BODY_TOO_LARGE') {
      return sendRpcJson(res, 413, rpcError(null, -32600, mcpErr.publicMessage), { Connection: 'close' });
    }
    if (mcpErr?.code === 'INVALID_JSON') {
      return sendRpcJson(res, 400, rpcError(null, -32700, 'Invalid JSON.'));
    }
    console.error('[loop-mcp] Internal MCP request error:', mcpErr);
    return sendRpcJson(res, 500, rpcError(null, -32603, 'Internal error.'));
  }
}

export function createWorkspaceMcpBridge(deps) {
  const {
    clients = null,
    id,
    dataDir = null,
    localConnect = null,
    opts,
    legacy,
    personal,
    stdioPath,
    selfStdioPath = null,
    store,
    vault,
    pool,
    activity,
    skillStore,
    memoryStore,
    policyStore,
    approvalQueue,
    searchIndex,
    mcpOAuth,
    sharedSearch,
    accessView,
    legacySse,
    mcpTasks = null,
    mcpEvents = null,
    ws = null,
    findAgentByKey,
    broadcastSse,
    scheduleSearchReindex,
    scheduleConnectionsBroadcast,
    notifyCatalogChange,
    getOutboundPolicy,
    replyOfStoppedCall,
    trackAgentCall,
    stopAgents = null,
    sweepIfDue,
    isClosed,
  } = deps;

  async function authenticateBridgeCaller(req, url, origin, pathname) {
    const paired = localConnect ? await localConnect.pairing() : null;
    if (paired) {
      return {
        ok: false,
        status: 409,
        error: 'Reconnect this agent through Add Agent. This computer uses ' + paired.cloudUrl + '/mcp',
        headers: {},
      };
    }
    const wwwAuth = mcpOAuth ? { 'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(origin, pathname) } : {};
    const token = extractBearerToken(req);
    let agent = null;
    if (token) {
      agent = await findAgentByKey(token);
      if (!agent) {
        const invalidTokenAuth = mcpOAuth
          ? { 'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(origin, pathname, { error: 'invalid_token', errorDescription: 'The access token is expired or invalid.' }) }
          : {};
        return { ok: false, status: 401, error: 'Unknown Loop agent token.', headers: invalidTokenAuth };
      }
      const boundComputer = agent.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1];
      if (
        boundComputer &&
        sharedSearch?.loopConnectServer &&
        dataDir &&
        !(await sharedSearch.loopConnectServer.listDevices(dataDir)).some((d) => d.id === boundComputer)
      ) {
        return { ok: false, status: 403, error: 'This computer has been disconnected.', headers: {} };
      }
      if (!agent.enabled) return { ok: false, status: 403, error: `Agent "${agent.name}" is turned off in Loop.`, headers: {} };
      activity.touch(agent.id);
    } else if (!legacy || (await store.getSettings()).requireAgentToken) {
      return { ok: false, status: 401, error: mcpUnauthorizedMessage(origin), headers: wwwAuth };
    }
    const queryProfile = url.searchParams.get('profile') || null;
    const queryRoleRaw = url.searchParams.get('role');
    const queryRole = typeof queryRoleRaw === 'string' && queryRoleRaw.trim()
      ? queryRoleRaw.trim().toLowerCase().slice(0, 64)
      : null;
    const rawActor =
      typeof req.headers['x-loop-actor'] === 'string' && req.headers['x-loop-actor'].trim()
        ? req.headers['x-loop-actor'].trim()
        : null;
    if (queryRole) {
      const agentSet = agent?.accessSet ? String(agent.accessSet).toLowerCase() : null;
      if (agentSet && agentSet !== 'everything' && agentSet !== queryRole) {
        return { ok: false, status: 403, error: 'Role cannot widen an agent access set.', headers: {} };
      }
      const curSettings = await store.getSettings();
      const roleRecord = resolveAccessSetRecord(queryRole, curSettings?.accessSets);
      if (!roleRecord || roleRecord.kind === 'missing') {
        return { ok: false, status: 400, error: `Unknown role "${queryRole}".`, headers: {} };
      }
    }
    return { ok: true, agent, token: token || null, profile: queryProfile, role: queryRole, actor: rawActor, accessOptions: (await accessView.callerOf(agent)).accessOptions };
  }

  // `accessOptions`: from the Access view (accessView.callerOf), so that a Guest's Agent keeps the Limit of its Share.
  function buildBridgeMcpOpts({ activePort, origin, agent, token = null, profile, initialProject = null, ownerSession = false, role, actor, sessionId = null, signal = null, accessOptions = null }) {
    const guest = accessOptions?.memberAgent === true;
    return {
      serverVersion: sharedSearch?.serverVersion || currentLoopVersion(ROOT_DIR),
      serverBuildInfo: sharedSearch?.serverBuildInfo || null,
      hostedExecutor: sharedSearch?.hosted === true,
      memberAgent: guest,
      shareProject: guest ? accessOptions.shareProject || null : null,
      shareMemberId: guest ? accessOptions.shareMemberId || null : null,
      accessView,
      profile,
      initialProject,
      ownerSession: Boolean(ownerSession),
      role,
      actor,
      agent,
      executionDevice: agent?.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1] || null,
      clientInfo: agent ? { name: agent.name } : { name: 'REST/SSE Client' },
      sessionId,
      activity,
      skillStore,
      memoryStore,
      broadcast: (type, data = {}) => { if (!isClosed()) broadcastSse(type, { at: Date.now(), ...data }); },
      rememberToken: (tok) => { if (id) sharedSearch?.tokenRouter?.remember?.(tok, id); },
      onAgentsChange: () => { if (!isClosed()) broadcastSse('agents', { at: Date.now() }); },
      onStopAgents: typeof stopAgents === 'function' ? stopAgents : null,
      policyStore,
      approvalQueue,
      searchIndex,
      inviteStore: sharedSearch?.inviteStore || null,
      hasPlan: sharedSearch?.hasPlan || null,
      agentHandoffs: sharedSearch?.agentHandoffs || null,
      connectLinks: sharedSearch?.connectLinks || null,
      workspaceId: id || null,
      clipboardWriter: opts.clipboardWriter || null,
      onNeedSearchIndex: scheduleSearchReindex,
      personal,
      loopPort: activePort,
      loopStdioPath: selfStdioPath || stdioPath,
      outboundPolicy: getOutboundPolicy(activePort),
      dashboardUrl: `${origin}/`,
      signal,
      mcpTransport: 'bridge',
      tracer: sharedSearch?.tracer || null,
      posthog: sharedSearch?.posthog || null,
      metrics: sharedSearch?.metrics || null,
      mcpTasks,
      mcpEvents,
      clients,
      loopConnectServer: sharedSearch?.loopConnectServer || null,
      dataDir,
      ws,
      // As on /mcp: an MCP task runs its call with the agent as it is after the wait, or not at all.
      mcpTaskAccess: async () => {
        if (isClosed?.()) return null;
        const settingsNow = await store.getSettings().catch(() => null);
        if (!settingsNow || settingsNow.paused) return null;
        if (!agent) {
          if (!legacy || settingsNow.requireAgentToken) return null;
          return {};
        }
        const current = token
          ? await findAgentByKey(token).catch(() => null)
          : await store.getAgent(agent.id).catch(() => null);
        if (!current || current.enabled === false || current.id !== agent.id) return null;
        if (!token && agent.tokenHash && current.tokenHash !== agent.tokenHash) return null;
        if (current.ephemeral && current.expiresAt) {
          const exp = Date.parse(current.expiresAt);
          if (Number.isFinite(exp) && exp <= Date.now()) return null;
        }
        const boundComputer = current.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1];
        if (boundComputer && sharedSearch?.loopConnectServer && dataDir) {
          const devices = await sharedSearch.loopConnectServer.listDevices(dataDir).catch(() => []);
          if (!Array.isArray(devices) || !devices.some((d) => d.id === boundComputer)) return null;
        }
        const fresh = (await accessView.callerOf(current)).accessOptions;
        const stillGuest = fresh?.memberAgent === true;
        return {
          agent: current,
          memberAgent: stillGuest,
          shareProject: stillGuest ? fresh.shareProject || null : null,
          shareMemberId: stillGuest ? fresh.shareMemberId || null : null,
        };
      },
      onCatalogMutation: (ev) => {
        notifyCatalogChange(ev);
        scheduleSearchReindex();
        scheduleConnectionsBroadcast();
      },
    };
  }

  async function runBridgeRpc(msg, bridgeOpts) {
    if (isPlainObject(msg) && msg.method === 'tools/call' && bridgeOpts?.agent) {
      activity.noteToolCall?.(bridgeOpts.agent, msg.params?.name);
    }
    if (isPlainObject(msg) && (msg.method === 'tools/list' || msg.method === 'tools/call')) {
      const { paused } = await store.getSettings();
      if (paused) {
        if (msg.id === undefined) return null;
        return {
          jsonrpc: '2.0',
          id: msg.id,
          result: msg.method === 'tools/list'
            ? { tools: [] }
            : { content: [{ type: 'text', text: 'Loop is paused. Turn it back on from the Loop dashboard (Settings).' }], isError: true },
        };
      }
    }
    return replyOfStoppedCall(bridgeOpts?.signal, msg, await handleMcpRequest(store, vault, pool, msg, bridgeOpts));
  }

  // Legacy MCP 2024-11-05 HTTP+SSE transport (GET /sse + POST /messages?sessionId=...).
  async function handleLegacySse(req, res, activePort, url, pathname, { isMessages = false, messagePath = '/messages' } = {}) {
    const origin = resolveLoopPublicOrigin(req, activePort);
    const auth = await authenticateBridgeCaller(req, url, origin, pathname);
    if (!auth.ok) return sendJson(res, auth.status, { error: auth.error }, auth.headers);
    sweepIfDue();

    if (!isMessages) {
      if (req.method !== 'GET') {
        return sendJson(res, 405, { error: 'Use GET to open the MCP SSE stream.' }, { Allow: 'GET' });
      }
      legacySse.openStream(req, res, {
        agentId: auth.agent?.id ?? null,
        messagePath,
        profile: auth.profile,
        role: auth.role,
        actor: auth.actor,
      });
      return;
    }

    if (req.method !== 'POST') {
      return sendJson(res, 405, { error: 'Use POST to send MCP messages.' }, { Allow: 'POST' });
    }
    const streamId = url.searchParams.get('sessionId') || '';
    const stream = legacySse.getStream(streamId, auth.agent?.id ?? null);
    if (!stream) {
      return sendJson(res, 404, { error: 'Unknown or closed SSE session.' });
    }
    let msg;
    try {
      msg = await readJsonBody(req, { maxBytes: MAX_JSON_BODY_BYTES });
    } catch (err) {
      if (err?.code === 'BODY_TOO_LARGE') return sendJson(res, 413, { error: err.publicMessage }, { Connection: 'close' });
      return sendJson(res, 400, { error: 'Invalid JSON.' });
    }
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableEnded) ac.abort(); });
    const bridgeOpts = {
      ...buildBridgeMcpOpts({
        activePort,
        origin,
        agent: auth.agent,
        token: auth.token,
        profile: auth.profile || stream.profile,
        role: auth.role || stream.role,
        actor: auth.actor || stream.actor,
        sessionId: stream.sessionId,
        signal: ac.signal,
        accessOptions: auth.accessOptions,
      }),
      mcpTransport: 'sse',
      mcpRequest: readMcpRequestContext(req.headers, isPlainObject(msg) ? msg : null),
    };
    const releaseCall = trackAgentCall(ac, auth.agent?.id ?? null);
    let reply;
    try {
      reply = await runBridgeRpc(msg, bridgeOpts);
    } finally {
      releaseCall();
    }
    if (reply !== null) {
      legacySse.pushMessage(streamId, auth.agent?.id ?? null, reply);
    }
    res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ accepted: true }));
  }

  return {
    authenticateBridgeCaller,
    buildBridgeMcpOpts,
    runBridgeRpc,
    handleLegacySse,
  };
}

// Top-level HTTP gateway transport router for Streamable HTTP (/mcp*), Legacy SSE (/sse, /messages),
// and the Bearer-authenticated REST bridge (/api/v1/*), including workspace-scoped /w/<id>/* routes.
export async function handleGatewayTransportRoutes(req, res, {
  pathname,
  url,
  origin,
  port,
  legacy,
  hosted,
  device,
  gatewayEnabled,
  mcpOAuth,
  tokenRouter,
  workspaces,
  billing,
  checkHostedLoopConnect,
  metrics,
  posthog = null,
  sharedSearch = null,
}) {
  const analytics = posthog || sharedSearch?.posthog || null;
  // Authenticate the caller's token against the workspace BEFORE enforcing the 402 paywall so an
  // unauthenticated request to /w/<id>/* with a bogus Bearer token always gets 401 (no workspace enumeration).
  const hasAuthenticatedWorkspaceToken = async (wsObj, bearerTok, { routed = false } = {}) => {
    if (!wsObj || !bearerTok) return false;
    if (wsObj.store) {
      const found = await findAgentByToken(wsObj.store, bearerTok).catch(() => null);
      return Boolean(found);
    }
    return Boolean(routed);
  };

  const scoped = /^\/w\/([a-f0-9]{64})\/mcp(\/whoami)?$/.exec(pathname);
  const isWhoami = pathname === '/mcp/whoami' || scoped?.[2] === '/whoami';
  if (pathname === '/mcp' || pathname === '/mcp/whoami' || scoped) {
    if (!gatewayEnabled) {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }
    if (!isWhoami) metrics.inc('mcp_requests_total', 1);
    const bearerTok = extractBearerToken(req) || '';
    const wwwAuth = {
      'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(
        origin,
        pathname,
        bearerTok ? { error: 'invalid_token', errorDescription: 'The access token is invalid or expired.' } : {},
      ),
    };
    if (!legacy && !/^loop_[\w-]+$/.test(bearerTok)) {
      if (isWhoami) sendJson(res, 401, { error: 'Valid Loop agent token required.' }, wwwAuth);
      else sendRpcJson(res, 401, rpcError(null, -32001, mcpUnauthorizedMessage(origin)), wwwAuth);
      return true;
    }
    // Hosted: a plain /mcp finds the account that issued the agent's key.
    const routedId = !scoped && !device && hosted ? await tokenRouter.resolve(bearerTok) : null;
    if (!scoped && !device && !routedId) {
      // Not the Mac, and no account issued this key: standard OAuth challenge so the agent signs in again.
      if (isWhoami) {
        sendJson(res, hosted ? 401 : 403, { error: hosted ? 'This Loop key is not recognized.' : 'The device gateway is local only.' }, hosted ? wwwAuth : {});
        return true;
      }
      if (hosted) sendRpcJson(res, 401, rpcError(null, -32001, `This Loop key is not recognized. ${mcpUnauthorizedMessage(origin)}`), wwwAuth);
      else sendRpcJson(res, 403, rpcError(null, -32001, 'The device gateway is local only.'));
      return true;
    }
    const ws = scoped ? workspaces.personal(scoped[1], false) : routedId ? workspaces.personal(routedId, false) : workspaces.local;
    if (!ws) {
      // G1-12: Return exact same 401 status, body, and WWW-Authenticate header as an existing workspace with bad token.
      if (isWhoami) sendJson(res, 401, { error: 'Valid Loop agent token required.' }, wwwAuth);
      else sendRpcJson(res, 401, rpcError(null, -32001, mcpUnauthorizedMessage(origin)), wwwAuth);
      return true;
    }
    if (hosted && billing.enabled && !isWhoami && await hasAuthenticatedWorkspaceToken(ws, bearerTok, { routed: Boolean(routedId) })) {
      const access = await checkHostedLoopConnect(ws.id || 'local');
      if (!access.active) {
        analytics?.captureThrottled(`paywall:mcp:${ws.id || 'local'}`, 60_000, 'paywall_blocked', {
          workspaceId: ws.id || 'local',
          props: { surface: 'mcp_http', pathname_group: '/mcp' },
        });
        sendRpcJson(
          res,
          402,
          rpcError(
            null,
            -32002,
            `An active Loop Connect subscription is required to use Loop Cloud (/mcp). Upgrade at ${origin}/#settings?tab=billing`,
          ),
        );
        return true;
      }
    }
    await ws.handle(req, res, port);
    return true;
  }

  // Legacy MCP 2024-11-05 HTTP+SSE transport (/sse + /messages) and scoped /w/<id>/sse + /w/<id>/messages.
  const scopedLegacySse = /^\/w\/([a-f0-9]{64})\/(sse|messages)$/.exec(pathname);
  if (pathname === '/sse' || pathname === '/messages' || scopedLegacySse) {
    if (!gatewayEnabled) {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }
    const isMessages = pathname === '/messages' || scopedLegacySse?.[2] === 'messages';
    const messagePath = scopedLegacySse ? `/w/${scopedLegacySse[1]}/messages` : '/messages';
    const bearerTok = extractBearerToken(req) || '';
    const wwwAuth = {
      'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(
        origin,
        pathname,
        bearerTok ? { error: 'invalid_token', errorDescription: 'The access token is invalid or expired.' } : {},
      ),
    };
    if (!legacy && !/^loop_[\w-]+$/.test(bearerTok)) {
      sendJson(res, 401, { error: mcpUnauthorizedMessage(origin) }, wwwAuth);
      return true;
    }
    const routedId = !scopedLegacySse && !device && hosted ? await tokenRouter.resolve(bearerTok) : null;
    if (!scopedLegacySse && !device && !routedId) {
      sendJson(res, hosted ? 401 : 403, { error: hosted ? 'This Loop key is not recognized.' : 'The device gateway is local only.' }, hosted ? wwwAuth : {});
      return true;
    }
    const ws = scopedLegacySse ? workspaces.personal(scopedLegacySse[1], false) : routedId ? workspaces.personal(routedId, false) : workspaces.local;
    if (!ws) {
      sendJson(res, 401, { error: mcpUnauthorizedMessage(origin) }, wwwAuth);
      return true;
    }
    if (hosted && billing.enabled && await hasAuthenticatedWorkspaceToken(ws, bearerTok, { routed: Boolean(routedId) })) {
      const access = await checkHostedLoopConnect(ws.id || 'local');
      if (!access.active) {
        analytics?.captureThrottled(`paywall:sse:${ws.id || 'local'}`, 60_000, 'paywall_blocked', {
          workspaceId: ws.id || 'local',
          props: { surface: 'mcp_sse', pathname_group: '/sse' },
        });
        sendJson(res, 402, { error: `An active Loop Connect subscription is required. Upgrade at ${origin}/#settings?tab=billing` });
        return true;
      }
    }
    await ws.handleLegacySseRequest(req, res, port, url, pathname, { isMessages, messagePath });
    return true;
  }

  // Thin Bearer-authenticated REST + OpenAPI 3.1 bridge (/api/v1/tools, /api/v1/tools/:name/call, /api/v1/openapi.json).
  const scopedRestApi = /^\/w\/([a-f0-9]{64})(\/api\/v1)(\/(?:tools(?:\/[^/]+\/call)?|openapi\.json))$/.exec(pathname);
  const localRestApi = !scopedRestApi ? /^(\/api\/v1)(\/(?:tools(?:\/[^/]+\/call)?|openapi\.json))$/.exec(pathname) : null;
  if (scopedRestApi || localRestApi) {
    if (!gatewayEnabled) {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }
    const bearerTok = extractBearerToken(req) || '';
    const wwwAuth = {
      'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(
        origin,
        pathname,
        bearerTok ? { error: 'invalid_token', errorDescription: 'The access token is invalid or expired.' } : {},
      ),
    };
    if (!legacy && !/^loop_[\w-]+$/.test(bearerTok)) {
      sendJson(res, 401, { error: mcpUnauthorizedMessage(origin) }, wwwAuth);
      return true;
    }
    const routedId = !scopedRestApi && !device && hosted ? await tokenRouter.resolve(bearerTok) : null;
    if (!scopedRestApi && !device && !routedId) {
      const error = !hosted ? 'The device gateway is local only.'
        : 'This Loop key is not recognized.';
      sendJson(res, hosted ? 401 : 403, { error }, hosted ? wwwAuth : {});
      return true;
    }
    const ws = scopedRestApi ? workspaces.personal(scopedRestApi[1], false) : routedId ? workspaces.personal(routedId, false) : workspaces.local;
    if (!ws) {
      sendJson(res, 401, { error: mcpUnauthorizedMessage(origin) }, wwwAuth);
      return true;
    }
    const basePath = scopedRestApi ? `/w/${scopedRestApi[1]}/api/v1` : '/api/v1';
    const subpath = scopedRestApi ? scopedRestApi[3] : localRestApi[2];
    if (hosted && billing.enabled && await hasAuthenticatedWorkspaceToken(ws, bearerTok, { routed: Boolean(routedId) })) {
      const access = await checkHostedLoopConnect(ws.id || 'local');
      if (!access.active) {
        analytics?.captureThrottled(`paywall:rest:${ws.id || 'local'}`, 60_000, 'paywall_blocked', {
          workspaceId: ws.id || 'local',
          props: { surface: 'mcp_rest', pathname_group: '/api/v1' },
        });
        sendJson(res, 402, { error: `An active Loop Connect subscription is required. Upgrade at ${origin}/#settings?tab=billing` });
        return true;
      }
    }
    await ws.handleRestApiRequest(req, res, port, url, pathname, { subpath, basePath });
    return true;
  }

  return false;
}
