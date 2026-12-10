// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The page of an agent link, and the key that the link gives (lib/agent-handoff.mjs). No sign-in: the one-use code of
// the link is the proof, and each network address has a limit (`mayCall`).
//   POST /api/agent-handoff/preview   what the link gives
//   POST /api/agent-handoff/status    did the agent come
//   POST /api/agent-handoff/claim     the key of the agent, one time
import { computerNameOf } from '../agents.mjs';
import { isRawInternalError, readFormOrJsonBody, sendJson } from '../http/transport.mjs';

export async function handleAgentHandoffRoutes(req, res, {
  pathname, origin, clientIp, agentHandoffs, workspaces, tokenRouter, posthog, smsAgentClient, mayCall,
}) {
  const isView = pathname === '/api/agent-handoff/preview' || pathname === '/api/agent-handoff/status';
  if (!isView && pathname !== '/api/agent-handoff/claim') return false;
  // Each "too many" answer says how long to wait: the one of the limit here, and the ones of the link store.
  const answer = (status, body, headers = {}) => {
    sendJson(res, status, body, { ...(status === 429 ? { 'Retry-After': '60' } : {}), ...headers });
    return true;
  };
  if (req.method !== 'POST') return answer(405, { error: 'Method not allowed.' }, { Allow: 'POST' });
  if (!(await mayCall())) {
    return answer(429, { error: 'Too many requests. Wait a minute and try again.', code: 'RATE_LIMITED' }, { Pragma: 'no-cache' });
  }

  if (isView) {
    try {
      const params = await readFormOrJsonBody(req);
      const link = agentHandoffs.peekLink({ id: params?.id || '', claimCode: params?.claimCode || '', clientIp });
      const ws = link.workspaceId ? workspaces.personal(link.workspaceId, false) : workspaces.local;
      const agent = ws && link.agentId ? await ws.shareContext.store.getAgent(link.agentId) : link.pendingAgent;
      if (!ws || !agent || agent.enabled === false) {
        return answer(404, { error: 'This link has ended. Ask for a new one.' }, { Pragma: 'no-cache' });
      }
      if (pathname.endsWith('/status')) {
        const lastSeenAt = agent.id ? await ws.activity.lastSeenFor(agent.id) : null;
        return answer(200, { claimed: link.claimed, connected: link.claimed && Date.parse(lastSeenAt) >= link.claimedAt }, { Pragma: 'no-cache' });
      }
      if (link.claimed) {
        return answer(200, {
          agent: { name: agent.name || 'Agent', kind: agent.kind || 'other' },
          from: link.from,
          expiresAt: link.expiresAt,
          claimed: true,
        }, { Pragma: 'no-cache' });
      }
      return answer(200, {
        agent: await ws.agentLinkView(agent),
        from: link.from,
        expiresAt: link.expiresAt,
        claimed: link.claimed,
        mcpUrl: `${origin}/mcp`,
      }, { Pragma: 'no-cache' });
    } catch (err) {
      if (isRawInternalError(err)) throw err;
      return answer(err?.status || 400, { error: err?.publicMessage || 'This link has ended. Ask for a new one.' }, { Pragma: 'no-cache' });
    }
  }

  // claim
  try {
    const params = await readFormOrJsonBody(req);
    const ticket = agentHandoffs.claim({
      id: params?.id || '',
      claimCode: params?.claimCode || params?.claim_code || params?.code || '',
      agentName: params?.agentName || params?.agent_name || '',
      clientId: params?.clientId || params?.client_id || '',
      clientIp,
    });
    const ws = ticket.workspaceId ? workspaces.personal(ticket.workspaceId, false) : workspaces.local;
    if (!ws) {
      return answer(404, { error: 'Workspace not found.' }, { Pragma: 'no-cache' });
    }
    const clientTag = ticket.agentKind && ticket.agentKind !== 'other' ? `handoff:${ticket.id}:${ticket.agentKind}` : null;
    const computer = computerNameOf(params?.computer);
    const issued = ticket.agentId
      ? await ws.claimAgentLink(ticket.agentId, ticket.agentKind, computer)
      : await ws.issueOAuthAgentToken(ticket.name, clientTag, {
        byOwner: true,
        computer,
        profile: ticket.profile || 'all',
        // One-prompt handoff writes a static Bearer key with no refresh_token.
        accessTtlMs: null,
        access: {
          canManage: ticket.canManage,
          memoryAccess: ticket.memoryAccess,
          ...(ticket.accountChoice ? { accountChoice: ticket.accountChoice } : {}),
          ...(ticket.accessSet ? { accessSet: ticket.accessSet } : {}),
          ...(ticket.approvalMode ? { approvalMode: ticket.approvalMode } : {}),
          ...(ticket.allowedConnections ? { allowedConnections: ticket.allowedConnections } : {}),
        },
        template: ticket.template || null,
      });
    if (!issued) return answer(404, { error: 'This link has ended. Ask for a new one.' }, { Pragma: 'no-cache' });
    const { agent, token } = issued;
    agentHandoffs.recordClaimedAgent(ticket.id, agent.id);
    if (ticket.workspaceId) tokenRouter.remember(token, ticket.workspaceId);
    ws.activity?.record?.({
      // A link only hands over the key: the agent itself has not called Loop yet.
      agentId: null,
      agentName: agent.name,
      method: 'agent/handoff_claim',
      target: `${agent.name} (${agent.profile || 'all'})`,
      ok: true,
    });
    ws.broadcast?.('agents', { at: Date.now() });
    posthog.capture('agent_handoff_claimed', {
      workspaceId: ticket.workspaceId || 'local',
      props: {
        agent_kind: String(agent.kind || 'other'),
        existing_agent_link: Boolean(ticket.agentId),
        is_project_scoped: Boolean((ticket.agentId ? agent.profile : ticket.profile) && (ticket.agentId ? agent.profile : ticket.profile) !== 'all'),
      },
    });
    const baseMcpUrl = `${origin}/mcp`;
    const claimedProfile = ticket.agentId ? agent.profile : ticket.profile;
    const mcpUrl = claimedProfile && claimedProfile !== 'all'
      ? `${baseMcpUrl}?project=${encodeURIComponent(claimedProfile)}`
      : baseMcpUrl;
    if (smsAgentClient.enabled) {
      void smsAgentClient.nudge({
        workspaceId: ticket.workspaceId || 'local',
        message: `${agent.name} claimed its Loop setup key. Its first request will appear under Agents.`,
        idempotencyKey: `agent-claimed:${ticket.id}`,
      }).catch(() => {});
    }
    return answer(200, {
      ok: true,
      token_type: 'Bearer',
      access_token: token,
      mcp_url: mcpUrl,
      agent: {
        id: agent.id,
        name: agent.name,
        kind: agent.kind,
        profile: agent.profile || 'all',
        canManage: agent.canManage === true,
        memoryAccess: agent.memoryAccess || 'read_write',
      },
    }, { Pragma: 'no-cache' });
  } catch (err) {
    if (err?.code === 'BODY_TOO_LARGE') {
      return answer(413, { error: err.publicMessage }, { Pragma: 'no-cache', Connection: 'close' });
    }
    if (isRawInternalError(err)) throw err;
    return answer(err?.status || 400, {
      error: err?.publicMessage || err?.message || 'Could not claim connect code.',
      ...(err?.code ? { code: err.code } : {}),
    }, { Pragma: 'no-cache' });
  }
}
