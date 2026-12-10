// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// HTTP route handlers for MCP OAuth 2.1 public endpoints and consent requests.
import { agentTokenVaultKey, hashAgentToken, isAgentTokenFormat, resolveOAuthAccessTtlSeconds } from '../agents.mjs';
import { workspaceId as identityWorkspaceId } from '../workspace-id.mjs';
import { bounceSignInCallback, sendOAuthErrorHtml } from '../app/helpers.mjs';
import { VERIFIED_CATALOG } from '../catalog-routes.mjs';
import { isRawInternalError, readFormOrJsonBody, readJsonBody, sendJson } from '../http/transport.mjs';
import { isOAuthReconnectable, oauthRotation } from '../store.mjs';
import { hashRefreshToken, inferAgentKind, workspaceRevocations } from '../mcp-oauth.mjs';
import { clientFamily } from '../posthog.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from '../profiles.mjs';
import { buildServicesView, listAllAccessSets } from '../services.mjs';
import { approvalModeRefusal } from './approval-mode-guard.mjs';
import { exchangeDeviceCodeToken } from './device-auth.mjs';

const CONSENT_NOT_FOUND_MSG = 'This sign-in request has expired. Click Authenticate again in your agent.';
const WORKSPACE_HEX_RE = /^[0-9a-f]{64}$/;
const graceRefreshPayloadsByStore = new WeakMap();

function gracePayloadMapFor(mcpOAuth) {
  let map = graceRefreshPayloadsByStore.get(mcpOAuth);
  if (!map) {
    map = new Map();
    graceRefreshPayloadsByStore.set(mcpOAuth, map);
  }
  return map;
}

function sanitizeOAuthRefreshError(err) {
  const raw = String(err?.oauthDescription || err?.oauthError || err?.message || 'Refresh failed.').trim();
  const scrubbed = raw
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\bloop_(?:rt_|rc_|enr_)?[A-Za-z0-9_-]{8,}\b/g, '[redacted]')
    .replace(/[\r\n\t]+/g, ' ')
    .slice(0, 200);
  return scrubbed || 'Refresh failed.';
}

// The personal workspace id of a verified Clerk identity, or null (legacy local password sessions).
export function ownWorkspaceIdOf(identity, legacy = false) {
  if (legacy || !identity || typeof identity.userId !== 'string' || !identity.userId || typeof identity.issuer !== 'string') return null;
  const id = identityWorkspaceId(identity);
  return WORKSPACE_HEX_RE.test(id) ? id : null;
}

// A callback that only an app on the Owner's own computer can receive: a loopback address, or a custom scheme that
// the operating system hands to the installed app. A remote https callback can be any website that calls itself
// "Cursor", so it never takes over an agent that exists.
export function isNativeCallback(raw) {
  if (typeof raw !== 'string' || !raw) return false;
  try {
    const u = new URL(raw);
    if (u.protocol === 'http:') return ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(u.hostname.toLowerCase());
    return u.protocol !== 'https:' && !/^(?:javascript|data|vbscript|blob|file|about):$/i.test(u.protocol);
  } catch {
    return false;
  }
}

// The agents of the workspace that a new sign-in of this app may reconnect, so it keeps its Vault keys and
// permissions instead of becoming "<Name> (2)". Only for an app whose kind Loop knows, that runs on the Owner's
// computer (isNativeCallback); only the Owner picks one.
export function reconnectableAgentsFor(agents, clientName, redirectUri) {
  if (!isNativeCallback(redirectUri)) return [];
  const kind = inferAgentKind(clientName);
  if (kind === 'other' || !Array.isArray(agents)) return [];
  return agents.filter((a) => a?.kind === kind && isOAuthReconnectable(a));
}

const reconnectSummary = (a) => ({
  id: a.id,
  name: a.name,
  kind: a.kind,
  profile: a.profile || 'all',
  canManage: a.canManage === true,
  memoryAccess: a.memoryAccess,
  secretsCount: Array.isArray(a.secrets) ? a.secrets.length : 0,
  toolGrants: Boolean(a.toolGrants),
});

export async function handleOAuthConsentApi(req, res, {
  pathname,
  workspace,
  identity,
  device,
  legacy,
  hosted,
  workspaces,
  mcpOAuth,
  posthog = null,
}) {
  const match = pathname.match(/^\/api\/oauth\/requests\/([^/]+)(?:\/(approve|deny|status|switch-workspace))?$/);
  if (!match) return false;
  let txId;
  try { txId = decodeURIComponent(match[1]); }
  catch { sendJson(res, 400, { error: 'Invalid authorization request id.' }); return true; }
  const action = match[2] || '';
  // The 64-hex personal workspace id of the signed-in Clerk identity. Null for the legacy local password
  // session. Only this identity's own workspace can ever be switched to (tenant isolation).
  const ownerWorkspaceId = ownWorkspaceIdOf(identity, legacy);
  if (action === 'switch-workspace' && req.method === 'POST') {
    try {
      const result = mcpOAuth.switchConsentWorkspace(txId, { ownerWorkspaceId });
      sendJson(res, 200, result);
    } catch (err) {
      sendJson(res, err.status || 400, { error: (err.status || 400) === 404 ? CONSENT_NOT_FOUND_MSG : err.message });
    }
    return true;
  }
  // After "Switch workspace and continue", this consent request uses the owner's own workspace.
  const switchedId = mcpOAuth.switchedConsentWorkspace(txId, ownerWorkspaceId);
  const activeWorkspace = workspace;
  const consentWs = switchedId && switchedId !== activeWorkspace.id ? (workspaces.personal(switchedId) || activeWorkspace) : activeWorkspace;
  workspace = consentWs;
  if (action === 'status' && req.method === 'GET') {
    let handoff = mcpOAuth.getHandoffStatus(txId, { workspaceId: activeWorkspace.id });
    // A switched request finished in the owner's own workspace: the owner may still follow it.
    if (!handoff && ownerWorkspaceId && ownerWorkspaceId !== activeWorkspace.id) {
      handoff = mcpOAuth.getHandoffStatus(txId, { workspaceId: ownerWorkspaceId });
    }
    if (!handoff) { sendJson(res, 404, { error: CONSENT_NOT_FOUND_MSG }); return true; }
    sendJson(res, 200, handoff);
    return true;
  }
  if (!action && req.method === 'GET') {
    const localAvailable =
      !legacy && device && !workspaces.claimed && !workspaces.claimCorrupt && await workspaces.local.owner.isSetUp();
    const pending = mcpOAuth.getPending(txId, {
      workspaceId: workspace.id,
      allowLocalRestore: workspace === activeWorkspace && localAvailable,
    });
    if (!pending) {
      const mismatch = workspace === activeWorkspace
        ? mcpOAuth.describeWorkspaceMismatch(txId, { workspaceId: workspace.id, ownerWorkspaceId })
        : null;
      if (!mismatch) { sendJson(res, 404, { error: CONSENT_NOT_FOUND_MSG }); return true; }
      // Never the target's 64-hex id, resource path or callback: only words the page can show.
      sendJson(res, 200, {
        request: mismatch.ownsTarget ? { clientName: mismatch.clientName } : {},
        workspace: workspace.id ? 'personal' : 'local',
        canApprove: false,
        needsLocalRestore: false,
        workspaceMismatch: true,
        canSwitchWorkspace: mismatch.ownsTarget,
        ...(mismatch.ownsTarget ? { targetWorkspaceName: 'Personal workspace' } : {}),
      });
      return true;
    }
    const targetWs = pending.targetWorkspaceId;
    const needsLocalRestore = targetWs === null && workspace.id !== null && localAvailable;
    const canApprove = (targetWs === null && (workspace.id === null || (hosted && !legacy && Boolean(workspace.id)))) || (targetWs !== null && workspace.id === targetWs);
    const profileData = typeof workspace.getProfileData === 'function'
      ? await workspace.getProfileData().catch(() => ({ profiles: ['all'], profileRecords: [] }))
      : { profiles: ['all'], profileRecords: [] };
    // An app that signs in again keeps its agent: the screen starts from what that agent may do now.
    const agentNow = canApprove ? await workspace.agentForClient?.(mcpOAuth.pendingClientId(txId)) : null;
    const [wsSettings, wsConns, wsAgents] = canApprove && workspace.store
      ? await Promise.all([
          workspace.store.getSettings().catch(() => ({})),
          workspace.store.list({ clone: false }).catch(() => []),
          workspace.store.listAgents().catch(() => []),
        ])
      : [{}, [], []];
    const accessSets = listAllAccessSets(wsSettings.accessSets, wsAgents);
    const existingAgents = canApprove && !agentNow
      ? reconnectableAgentsFor(wsAgents, pending.clientName, pending.redirectUri).map(reconnectSummary)
      : [];
    const multiAccountServices = buildServicesView({
      connections: wsConns,
      agents: wsAgents,
      catalog: VERIFIED_CATALOG,
    }).services.filter((s) => s.accounts.length > 1);
    sendJson(res, 200, {
      request: pending,
      ...(agentNow ? {
        agent: { canManage: agentNow.canManage, memoryAccess: agentNow.memoryAccess },
        agentAccess: {
          profile: agentNow.profile || 'all',
          ...(agentNow.toolGrants ? { toolGrants: agentNow.toolGrants } : {}),
          allowedConnections: Array.isArray(agentNow.allowedConnections) ? [...agentNow.allowedConnections] : null,
          allowedSkills: Array.isArray(agentNow.allowedSkills) ? [...agentNow.allowedSkills] : null,
          secrets: Array.isArray(agentNow.secrets) ? [...agentNow.secrets] : [],
          accessSet: agentNow.accessSet || null,
          approvalMode: agentNow.approvalMode || null,
          accountChoice: agentNow.accountChoice || {},
          // The consent page shows them, so a new sign-in does not hide what the Owner set (2.6d).
          modules: agentNow.modules || null,
          mounts: agentNow.mounts || {},
        },
      } : {}),
      ...(existingAgents.length ? { existingAgents } : {}),
      accessSets,
      services: multiAccountServices,
      workspace: workspace.id ? 'personal' : 'local',
      workspaceId: workspace.id,
      canApprove,
      needsLocalRestore,
      localAvailable,
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
    });
    return true;
  }
  if (action === 'approve' && req.method === 'POST') {
    try {
      const body = await readJsonBody(req);
      let profile = 'all';
      if (body?.profile !== undefined && body.profile !== null && body.profile !== '') {
        if (typeof body.profile !== 'string' || PROFILE_CONTROL_RE.test(body.profile)) {
          sendJson(res, 400, { error: 'Profile must be a valid string without control characters.' });
          return true;
        }
        profile = normalizeProfileTag(body.profile) || 'all';
      }
      let access = null;
      const rawAccess = body?.access && typeof body.access === 'object' && !Array.isArray(body.access) ? body.access : body;
      if (rawAccess && typeof rawAccess === 'object') {
        const nextAccess = {};
        if (rawAccess.allowedConnections !== undefined) nextAccess.allowedConnections = rawAccess.allowedConnections;
        if (rawAccess.allowedSkills !== undefined) nextAccess.allowedSkills = rawAccess.allowedSkills;
        if (rawAccess.toolGrants !== undefined) {
          if (!mcpOAuth.getPending(txId, { workspaceId: workspace.id })) {
            sendJson(res, 404, { error: CONSENT_NOT_FOUND_MSG }); return true;
          }
          await workspace.validateOAuthToolGrants(rawAccess.toolGrants, profile);
          nextAccess.toolGrants = rawAccess.toolGrants;
        }
        if (rawAccess.toolMode !== undefined) nextAccess.toolMode = rawAccess.toolMode;
        if (rawAccess.memoryAccess !== undefined) nextAccess.memoryAccess = rawAccess.memoryAccess;
        if (rawAccess.modules !== undefined) nextAccess.modules = rawAccess.modules;
        if (rawAccess.mounts !== undefined) nextAccess.mounts = rawAccess.mounts;
        if (rawAccess.canManage !== undefined) nextAccess.canManage = rawAccess.canManage;
        if (rawAccess.secrets !== undefined) nextAccess.secrets = rawAccess.secrets;
        if (rawAccess.accessSet !== undefined) nextAccess.accessSet = rawAccess.accessSet;
        if (rawAccess.approvalMode !== undefined) nextAccess.approvalMode = rawAccess.approvalMode;
        if (rawAccess.accountChoice !== undefined) nextAccess.accountChoice = rawAccess.accountChoice;
        if (Object.keys(nextAccess).length > 0) access = nextAccess;
      }
      // The Owner chose to reconnect an agent that exists: it must be one that this page offered for this request.
      let existingAgentId = null;
      // The agent that this sign-in keeps: the one that the Owner chose, or the one that the app has already.
      let keptAgent = null;
      if (body?.existingAgentId !== undefined && body.existingAgentId !== null && body.existingAgentId !== '') {
        if (typeof body.existingAgentId !== 'string') {
          sendJson(res, 400, { error: 'existingAgentId must be an agent id.' });
          return true;
        }
        const pending = mcpOAuth.getPending(txId, { workspaceId: workspace.id });
        if (!pending) { sendJson(res, 404, { error: CONSENT_NOT_FOUND_MSG }); return true; }
        const agentsNow = workspace.store ? await workspace.store.listAgents() : [];
        const exact = await workspace.agentForClient?.(mcpOAuth.pendingClientId(txId));
        const target = reconnectableAgentsFor(agentsNow, pending.clientName, pending.redirectUri).find((a) => a.id === body.existingAgentId);
        if ((exact && exact.id !== body.existingAgentId) || (!exact && !target)) {
          sendJson(res, 400, { error: 'That agent cannot be reconnected here. Connect this app as a new agent instead.' });
          return true;
        }
        if (!exact) {
          // An agent with chosen actions keeps them and its profile: this approval cannot widen or change them.
          if (target.toolGrants) {
            if (access) {
              sendJson(res, 400, { error: 'This agent has chosen actions. Reconnect it unchanged, then edit it in Agents.' });
              return true;
            }
            profile = target.profile || 'all';
          }
          existingAgentId = target.id;
          keptAgent = target;
        }
      }
      if (access?.approvalMode !== undefined) {
        // The sign-in must not take that agent off Guard, or put one on Guard, with no Vault PIN.
        keptAgent = keptAgent || await workspace.agentForClient?.(mcpOAuth.pendingClientId(txId)) || null;
        const refusal = await approvalModeRefusal({
          before: keptAgent?.approvalMode, after: access.approvalMode, body, target: keptAgent ? `agent:${keptAgent.id}` : 'agent',
          guardSetupRefusal: workspace.guardSetupRefusal, guardPasswordRefusal: workspace.guardPasswordRefusal,
        });
        if (refusal) {
          sendJson(res, refusal.status, refusal.body);
          return true;
        }
      }
      const result = mcpOAuth.approvePending(txId, {
        workspaceId: workspace.id,
        userId: identity?.userId || 'local',
        profile,
        access,
        ...(existingAgentId ? { existingAgentId } : {}),
      });
      posthog?.capture('oauth_consent_approved', {
        workspaceId: workspace.id || 'local',
        props: {
          has_custom_access: Boolean(access),
          has_tool_grants: Boolean(access?.toolGrants),
          ...(access?.approvalMode ? { approval_mode: String(access.approvalMode) } : {}),
          is_project_scoped: profile !== 'all',
        },
      });
      sendJson(res, 200, result);
    } catch (err) {
      const status = err.status || 400;
      sendJson(res, status, {
        error: status === 404
          ? CONSENT_NOT_FOUND_MSG
          : err.oauthDescription || err.message || 'Could not approve request.',
      });
    }
    return true;
  }
  if (action === 'deny' && req.method === 'POST') {
    try {
      const denied = mcpOAuth.denyPending(txId, { workspaceId: workspace.id });
      posthog?.capture('oauth_consent_denied', { workspaceId: workspace.id || 'local' });
      sendJson(res, 200, denied);
    } catch (err) {
      const status = err.status || 400;
      sendJson(res, status, {
        error: status === 404
          ? CONSENT_NOT_FOUND_MSG
          : err.oauthDescription || err.message || 'Could not deny request.',
      });
    }
    return true;
  }
  sendJson(res, 405, { error: 'Method not allowed.' });
  return true;
}

// Public MCP OAuth 2.1 Discovery, DCR, Authorize, Revoke, and Token endpoints.
export async function handleMcpOAuthPublicRoutes(req, res, {
  pathname,
  url,
  origin,
  clientIp,
  hosted,
  legacy = false,
  mcpOAuth,
  deviceAuth = null,
  loopConnectServer = null,
  resolveConnectWorkspace = null,
  workspaces,
  tokenRouter,
  inFlightRefreshes,
  posthog = null,
}) {
  const requirePersonalWorkspace = (hosted === true && !legacy) || mcpOAuth?.hostedRoot === true;
  // MCP OAuth 2.1 Protected Resource Metadata
  const prmMatch = pathname.match(/^\/\.well-known\/oauth-protected-resource(\/mcp|\/w\/[a-f0-9]{64}\/mcp)?$/);
  if (prmMatch && (req.method === 'GET' || req.method === 'HEAD')) {
    const body = mcpOAuth.protectedResourceMetadata(origin, prmMatch[1] || '/mcp');
    if (req.method === 'HEAD') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end();
      return true;
    }
    sendJson(res, 200, body);
    return true;
  }

  // Root & workspace-scoped RFC 8414 / OIDC Authorization Server Metadata (G4a-13)
  const scopedAsMatch =
    pathname.match(/^\/\.well-known\/(?:oauth-authorization-server|openid-configuration)\/w\/([a-f0-9]{64})$/) ||
    pathname.match(/^\/w\/([a-f0-9]{64})\/\.well-known\/(?:oauth-authorization-server|openid-configuration)$/);
  if (
    (pathname === '/.well-known/oauth-authorization-server' ||
      pathname === '/.well-known/openid-configuration' ||
      scopedAsMatch) &&
    (req.method === 'GET' || req.method === 'HEAD')
  ) {
    const body = mcpOAuth.authorizationServerMetadata(origin, scopedAsMatch ? scopedAsMatch[1] : null);
    if (req.method === 'HEAD') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end();
      return true;
    }
    sendJson(res, 200, body);
    return true;
  }

  const scopedRegisterMatch = pathname.match(/^\/w\/([a-f0-9]{64})\/oauth\/register$/);
  if (pathname === '/oauth/register' || pathname === '/register' || scopedRegisterMatch) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed.' });
      return true;
    }
    try {
      const clientInfo = mcpOAuth.registerClient(await readJsonBody(req), { clientIp });
      posthog?.capture('oauth_client_registered', {
        ...(scopedRegisterMatch ? { workspaceId: scopedRegisterMatch[1] } : { processPersonProfile: false }),
        props: {
          client_family: clientFamily(clientInfo?.client_name),
          auth_method: String(clientInfo?.token_endpoint_auth_method || 'none'),
          redirect_uri_count: Array.isArray(clientInfo?.redirect_uris) ? clientInfo.redirect_uris.length : 0,
          workspace_scoped: Boolean(scopedRegisterMatch),
        },
      });
      sendJson(res, 201, clientInfo);
    } catch (err) {
      if (err?.code === 'BODY_TOO_LARGE') {
        sendJson(res, 413, { error: 'invalid_client_metadata', error_description: err.publicMessage }, { Connection: 'close' });
        return true;
      }
      if (isRawInternalError(err)) throw err;
      posthog?.capture('oauth_client_register_failed', {
        ...(scopedRegisterMatch ? { workspaceId: scopedRegisterMatch[1] } : { processPersonProfile: false }),
        props: {
          oauth_error: String(err.oauthError || 'invalid_client_metadata'),
          http_status: Number(err.status || 400),
          workspace_scoped: Boolean(scopedRegisterMatch),
        },
      });
      sendJson(res, err.status || 400, {
        error: err.oauthError || 'invalid_client_metadata',
        error_description: err.oauthDescription || err.message,
      });
    }
    return true;
  }

  const scopedAuthorizeMatch = pathname.match(/^\/w\/([a-f0-9]{64})\/oauth\/authorize$/);
  if (pathname === '/oauth/authorize' || scopedAuthorizeMatch) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' });
      return true;
    }
    const started = await mcpOAuth.startAuthorizationWithCimd(url.searchParams, origin, {
      ...(scopedAuthorizeMatch ? { defaultWorkspaceId: scopedAuthorizeMatch[1] } : {}),
      clientIp,
    });
    if (started.txId) {
      if (req.method !== 'HEAD') {
        const rawClientId = String(url.searchParams.get('client_id') || '');
        posthog?.capture('oauth_authorize_started', {
          ...(scopedAuthorizeMatch ? { workspaceId: scopedAuthorizeMatch[1] } : { processPersonProfile: false }),
          props: {
            is_cimd: /^https:\/\//i.test(rawClientId),
            workspace_scoped: Boolean(scopedAuthorizeMatch),
          },
        });
      }
      res.writeHead(302, { Location: `/?loop-oauth=${encodeURIComponent(started.txId)}` });
      res.end();
      return true;
    }
    if (req.method !== 'HEAD') {
      posthog?.capture('oauth_authorize_failed', {
        ...(scopedAuthorizeMatch ? { workspaceId: scopedAuthorizeMatch[1] } : { processPersonProfile: false }),
        props: {
          oauth_error: String(started.error || 'invalid_request'),
          http_status: Number(started.status || 400),
          workspace_scoped: Boolean(scopedAuthorizeMatch),
        },
      });
    }
    if (started.redirectErrorUrl) {
      res.writeHead(302, { Location: started.redirectErrorUrl });
      res.end();
      return true;
    }
    // G4a-08: Never redirect unconfirmed DCR clients; render an escaped HTML error page on Loop.
    sendOAuthErrorHtml(res, started.status || 400, started.error, started.error_description, req.method === 'HEAD');
    return true;
  }

  const scopedRevokeMatch = pathname.match(/^\/w\/([a-f0-9]{64})\/oauth\/revoke$/);
  if (pathname === '/oauth/revoke' || scopedRevokeMatch) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'invalid_request' }, { Allow: 'POST' });
      return true;
    }
    let params;
    try {
      params = await readFormOrJsonBody(req);
    } catch (err) {
      sendJson(res, err.status || 400, { error: 'invalid_request' });
      return true;
    }
    let authedRevoke;
    try {
      const rawRevokeClientId = typeof params.client_id === 'string' ? params.client_id.trim() : '';
      let resolvedRevokeClient = null;
      if (rawRevokeClientId && !mcpOAuth.getClient(rawRevokeClientId) && /^https:\/\//i.test(rawRevokeClientId)) {
        try {
          resolvedRevokeClient = await mcpOAuth.resolveClient(rawRevokeClientId, { clientIp });
        } catch (err) {
          if (err?.code === 'CIMD_RATE_LIMITED') {
            sendJson(res, 429, { error: 'temporarily_unavailable' }, { 'Retry-After': '600' });
            return true;
          }
          resolvedRevokeClient = null;
        }
      }
      authedRevoke = mcpOAuth.authenticateClient(params, {
        authorizationHeader: req.headers.authorization || '',
        requireRegistered: true,
        resolvedClient: resolvedRevokeClient,
      });
    } catch {
      sendJson(res, 400, { error: 'invalid_client' });
      return true;
    }
    if (typeof params.token !== 'string' || !params.token) {
      sendJson(res, 400, { error: 'invalid_request' });
      return true;
    }
    let tokenKind = 'unknown';
    let revokeWorkspaceId = scopedRevokeMatch?.[1] || '';
    if (params.token.startsWith('loop_rt_')) {
      tokenKind = 'refresh_token';
      mcpOAuth.revokeRefreshTokens({
        token: params.token,
        clientId: authedRevoke.clientId,
        ...(scopedRevokeMatch ? { workspaceId: scopedRevokeMatch[1] } : {}),
      });
    } else if (isAgentTokenFormat(params.token)) {
      tokenKind = 'access_token';
      const workspaceId = scopedRevokeMatch?.[1] || await tokenRouter.resolve(params.token, { includeDisabledOAuth: true });
      if (workspaceId) revokeWorkspaceId = workspaceId;
      const ws = workspaceId ? workspaces.personal(workspaceId, false) : (requirePersonalWorkspace ? null : workspaces.local);
      await ws?.revokeOAuthAccessToken(authedRevoke.clientId, params.token);
    }
    posthog?.capture('oauth_token_revoked', {
      ...(revokeWorkspaceId ? { workspaceId: revokeWorkspaceId } : { processPersonProfile: false }),
      props: { token_kind: tokenKind, workspace_scoped: Boolean(scopedRevokeMatch) },
    });
    sendJson(res, 200, {}, { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    return true;
  }

  const scopedTokenMatch = pathname.match(/^\/w\/([a-f0-9]{64})\/oauth\/token$/);
  if (pathname === '/oauth/token' || scopedTokenMatch) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed.' });
      return true;
    }
    let grant = null;
    let isRefresh = false;
    const refreshMeta = {
      workspaceId: scopedTokenMatch ? scopedTokenMatch[1] : null,
      agentId: null,
      clientId: null,
      clientName: null,
    };
    try {
      const params = await readFormOrJsonBody(req);
      if (String(params?.grant_type || '') === 'urn:ietf:params:oauth:grant-type:device_code') {
        if (!deviceAuth) {
          sendJson(res, 400, { error: 'unsupported_grant_type', error_description: 'Device authorization grant is not enabled.' }, { Pragma: 'no-cache' });
          return true;
        }
        return exchangeDeviceCodeToken(req, res, {
          params,
          scopedWorkspaceId: scopedTokenMatch ? scopedTokenMatch[1] : null,
          origin,
          hosted,
          legacy,
          deviceAuth,
          loopConnectServer,
          resolveConnectWorkspace,
          workspaces,
          tokenRouter,
          posthog,
        });
      }
      const expectedClientId = mcpOAuth.peekGrantClientId(params);
      const authed = mcpOAuth.authenticateClient(params, {
        authorizationHeader: req.headers.authorization || '',
        requireRegistered: false,
        expectedClientId,
      });
      const effectiveParams = authed.clientId && !params.client_id
        ? { ...params, client_id: authed.clientId }
        : params;
      isRefresh = String(effectiveParams?.grant_type || '') === 'refresh_token';
      if (effectiveParams?.client_id) {
        refreshMeta.clientId = String(effectiveParams.client_id).trim() || null;
        refreshMeta.clientName = mcpOAuth.getClient(refreshMeta.clientId)?.client_name || null;
      }
      const expectedWs = scopedTokenMatch ? scopedTokenMatch[1] : null;
      const resolveWsRefreshTtlMs = async (ws) => {
        const wsStore = ws?.store || ws?.shareContext?.store || null;
        const wsSettings = typeof wsStore?.getSettings === 'function'
          ? await wsStore.getSettings().catch(() => null)
          : null;
        const days = wsSettings?.oauthRefreshTtlDays;
        if (Number.isInteger(days) && days >= 1) return days * 24 * 60 * 60 * 1000;
        return undefined;
      };

      if (isRefresh) {
        const rawRt = String(effectiveParams?.refresh_token || '').trim();
        const rtHash = rawRt ? hashRefreshToken(rawRt) : '';
        const peekWsId = expectedWs ?? mcpOAuth.peekRefreshWorkspace(rawRt);
        if (peekWsId !== undefined) refreshMeta.workspaceId = peekWsId;
        // Client authentication and expectedClientId binding already passed above; include
        // the bound client_id in flightKey so mismatched/unauthenticated callers can never coalesce.
        const flightClientId = authed.clientId || expectedClientId || '';
        const flightKey = rtHash ? `${expectedWs || ''}::${flightClientId}::${rtHash}` : '';
        if (flightKey && inFlightRefreshes.has(flightKey)) {
          const sharedPayload = await inFlightRefreshes.get(flightKey);
          sendJson(res, 200, sharedPayload, { Pragma: 'no-cache' });
          return true;
        }
        const runRefresh = (async () => {
          const graceMap = gracePayloadMapFor(mcpOAuth);
          // 1. Validate refresh token read-only BEFORE rotating it or marking it used.
          const inspected = mcpOAuth.inspectRefreshToken(
            effectiveParams,
            expectedWs ? { expectedWorkspaceId: expectedWs } : {},
          );

          if (inspected.status === 'replay') {
            refreshMeta.agentId = inspected.usedInfo?.agentId || refreshMeta.agentId;
            refreshMeta.clientId = inspected.usedInfo?.clientId || refreshMeta.clientId;
            if (inspected.usedInfo?.workspaceId !== undefined) refreshMeta.workspaceId = inspected.usedInfo.workspaceId;
            // Execute replay revocation (deletes family and throws err.replay = true).
            mcpOAuth.exchangeRefreshToken(
              effectiveParams,
              expectedWs ? { expectedWorkspaceId: expectedWs } : {},
            );
          }

          if (inspected.status === 'grace') {
            grant = inspected.grant;
            refreshMeta.agentId = grant.agentId || refreshMeta.agentId;
            refreshMeta.clientId = grant.clientId || refreshMeta.clientId;
            refreshMeta.clientName = grant.clientName || refreshMeta.clientName;
            if (grant.workspaceId !== undefined) refreshMeta.workspaceId = grant.workspaceId;

            const ws = grant.workspaceId ? workspaces.personal(grant.workspaceId, false) : (requirePersonalWorkspace ? null : workspaces.local);
            if (!ws) {
              throw Object.assign(new Error('Workspace not found.'), { status: 400, oauthError: 'invalid_grant', oauthDescription: 'Workspace not found.' });
            }
            const wsStore = ws.store || ws.shareContext?.store || null;
            if (typeof wsStore?.checkOAuthAgentRefreshEligible === 'function') {
              const eligible = await wsStore.checkOAuthAgentRefreshEligible({
                agentId: grant.agentId,
                clientId: grant.clientId,
              });
              refreshMeta.agentId = eligible.id;
              refreshMeta.clientName = eligible.name;
            }
            const cachedMem = rtHash ? graceMap.get(rtHash) : null;
            const reusedPayload =
              inspected.rotatedToPayload?.refresh_token === grant.refreshToken
                ? inspected.rotatedToPayload
                : cachedMem && cachedMem.expiresAt > Date.now() && cachedMem.payload?.refresh_token === grant.refreshToken
                  ? cachedMem.payload
                  : null;
            if (reusedPayload) {
              if (grant.workspaceId && reusedPayload.access_token) {
                tokenRouter.remember(reusedPayload.access_token, grant.workspaceId);
              }
              return reusedPayload;
            }
            // Fallback if a grace record has no saved access token payload yet.
            const accessTtlSeconds = resolveOAuthAccessTtlSeconds();
            const { agent, token } = await ws.renewOAuthAgentToken(grant.clientId, {
              agentId: grant.agentId,
              accessTtlMs: accessTtlSeconds * 1000,
            });
            refreshMeta.agentId = agent.id;
            refreshMeta.clientName = agent.name;
            const payload = {
              access_token: token,
              refresh_token: grant.refreshToken,
              expires_in: accessTtlSeconds,
              token_type: 'Bearer',
              scope: grant.scope,
              ...(grant.workspaceId ? { workspace_id: grant.workspaceId } : {}),
            };
            if (grant.workspaceId) tokenRouter.remember(token, grant.workspaceId);
            mcpOAuth.saveRefreshGracePayload(rawRt, payload);
            if (rtHash && mcpOAuth.refreshGraceMs > 0) {
              graceMap.set(rtHash, { expiresAt: Date.now() + mcpOAuth.refreshGraceMs, payload });
            }
            return payload;
          }

          // 2. Live refresh token: check workspace & renew agent token BEFORE rotating refresh token.
          // If renewal fails (disabled/deleted/frozen/revoked agent or transient storage error),
          // the old refresh token stays untouched and the family is NOT replay-revoked.
          const liveEntry = inspected.entry;
          refreshMeta.agentId = liveEntry.agentId || refreshMeta.agentId;
          refreshMeta.clientId = liveEntry.clientId || refreshMeta.clientId;
          refreshMeta.clientName = liveEntry.clientName || refreshMeta.clientName;
          if (liveEntry.workspaceId !== undefined) refreshMeta.workspaceId = liveEntry.workspaceId;

          const ws = liveEntry.workspaceId ? workspaces.personal(liveEntry.workspaceId, false) : (requirePersonalWorkspace ? null : workspaces.local);
          if (!ws) {
            throw Object.assign(new Error('Workspace not found.'), { status: 400, oauthError: 'invalid_grant', oauthDescription: 'Workspace not found.' });
          }
          const wsTtlMs = await resolveWsRefreshTtlMs(ws);
          const accessTtlSeconds = resolveOAuthAccessTtlSeconds();
          const { agent, token } = await oauthRotation.run(liveEntry.accessTokenHash, () =>
            ws.renewOAuthAgentToken(liveEntry.clientId, {
              agentId: liveEntry.agentId,
              accessTtlMs: accessTtlSeconds * 1000,
            }));
          refreshMeta.agentId = agent.id;
          refreshMeta.clientName = agent.name;
          const wsStore = ws.store || ws.shareContext?.store || null;
          const wsVault = ws.vault || ws.shareContext?.vault || null;

          // 3. Atomically rotate the refresh token and persist the durable grace payload in SQLite.
          const nextAccessHash = hashAgentToken(token);
          const rollbackMintedToken = async (clientId) => {
            if (typeof wsStore?.revokeOAuthToken === 'function') {
              await wsStore.revokeOAuthToken(clientId, nextAccessHash).catch(() => {});
            }
            if (typeof wsVault?.delete === 'function') {
              await wsVault.delete(agentTokenVaultKey(agent.id), null, { expectedValue: token }).catch(() => {});
            }
          };
          try {
            grant = mcpOAuth.exchangeRefreshToken(
              effectiveParams,
              {
                ...(expectedWs ? { expectedWorkspaceId: expectedWs } : {}),
                ...(wsTtlMs !== undefined ? { ttlMs: wsTtlMs } : {}),
                accessTokenHash: nextAccessHash,
                buildRotatedPayload: (nextGrant) => ({
                  access_token: token,
                  refresh_token: nextGrant.refreshToken,
                  expires_in: accessTtlSeconds,
                  token_type: 'Bearer',
                  scope: nextGrant.scope,
                  ...(nextGrant.workspaceId ? { workspace_id: nextGrant.workspaceId } : {}),
                }),
              },
            );
          } catch (err) {
            await rollbackMintedToken(liveEntry.clientId);
            throw err;
          }

          // Multi-process race or mismatched rotated payload: revoke the newly minted token before returning.
          if (grant.rotatedToPayload && grant.rotatedToPayload.access_token !== token) {
            await rollbackMintedToken(grant.clientId || liveEntry.clientId);
            if (grant.workspaceId && grant.rotatedToPayload.access_token) {
              tokenRouter.remember(grant.rotatedToPayload.access_token, grant.workspaceId);
            }
            return grant.rotatedToPayload;
          }

          const payload = grant.rotatedToPayload || {
            access_token: token,
            refresh_token: grant.refreshToken,
            expires_in: accessTtlSeconds,
            token_type: 'Bearer',
            scope: grant.scope,
            ...(grant.workspaceId ? { workspace_id: grant.workspaceId } : {}),
          };
          if (grant.workspaceId) tokenRouter.remember(payload.access_token, grant.workspaceId);
          if (rtHash && mcpOAuth.refreshGraceMs > 0) {
            const now = Date.now();
            if (graceMap.size >= 256) {
              for (const [k, v] of graceMap) {
                if (v.expiresAt <= now) graceMap.delete(k);
              }
            }
            graceMap.set(rtHash, { expiresAt: now + mcpOAuth.refreshGraceMs, payload });
          }
          return payload;
        })();
        if (flightKey) inFlightRefreshes.set(flightKey, runRefresh);
        try {
          const payload = await runRefresh;
          posthog?.captureThrottled(
            `oauth_refresh:${payload?.workspace_id || refreshMeta.workspaceId || 'local'}:${refreshMeta.agentId || 'agent'}`,
            30 * 60 * 1000,
            'oauth_token_refreshed',
            {
              workspaceId: payload?.workspace_id || refreshMeta.workspaceId || 'local',
              props: {
                grant_type: 'refresh_token',
                client_family: clientFamily(refreshMeta.clientName),
                workspace_scoped: Boolean(scopedTokenMatch),
              },
            },
          );
          sendJson(res, 200, payload, { Pragma: 'no-cache' });
          return true;
        } finally {
          if (flightKey && inFlightRefreshes.get(flightKey) === runRefresh) {
            inFlightRefreshes.delete(flightKey);
          }
        }
      }

      grant = mcpOAuth.exchangeCode(
        effectiveParams,
        origin,
        expectedWs ? { expectedWorkspaceId: expectedWs } : {},
      );
      const ws = grant.workspaceId ? workspaces.personal(grant.workspaceId, false) : (requirePersonalWorkspace ? null : workspaces.local);
      if (!ws) {
        if (grant.txId) mcpOAuth.failHandoff(grant.txId, 'Workspace not found.');
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'Workspace not found.' }, { Pragma: 'no-cache' });
        return true;
      }
      const accessTtlSeconds = resolveOAuthAccessTtlSeconds();
      const { agent, token } = await ws.issueOAuthAgentToken(grant.clientName, grant.clientId, {
        profile: grant.profile || 'all',
        accessTtlMs: accessTtlSeconds * 1000,
        ...(grant.access ? { access: grant.access } : {}),
        ...(grant.existingAgentId ? { existingAgentId: grant.existingAgentId } : {}),
      });
      if (grant.workspaceId) tokenRouter.remember(token, grant.workspaceId);
      const wsTtlMs = await resolveWsRefreshTtlMs(ws);
      const refreshOut = mcpOAuth.issueRefreshToken({
        agentId: agent.id,
        clientId: grant.clientId,
        clientName: grant.clientName,
        workspaceId: grant.workspaceId,
        scope: grant.scope,
        accessTokenHash: hashAgentToken(token),
        ...(wsTtlMs !== undefined ? { ttlMs: wsTtlMs } : {}),
      }).refreshToken;
      posthog?.capture('oauth_token_issued', {
        workspaceId: grant.workspaceId || 'local',
        props: {
          grant_type: 'authorization_code',
          client_family: clientFamily(grant.clientName),
          agent_kind: String(agent?.kind || 'other'),
          is_project_scoped: Boolean(grant.profile && grant.profile !== 'all'),
          workspace_scoped: Boolean(scopedTokenMatch),
        },
      });
      sendJson(res, 200, {
        access_token: token,
        refresh_token: refreshOut,
        expires_in: accessTtlSeconds,
        token_type: 'Bearer',
        scope: grant.scope,
        ...(grant.workspaceId ? { workspace_id: grant.workspaceId } : {}),
      }, { Pragma: 'no-cache' });
      return true;
    } catch (err) {
      if (err?.replay === true && err.agentId) {
        posthog?.capture('oauth_refresh_replay_detected', {
          workspaceId: err.workspaceId || refreshMeta.workspaceId || 'local',
          props: {
            client_family: clientFamily(err.clientName || refreshMeta.clientName),
            workspace_scoped: Boolean(scopedTokenMatch),
          },
        });
        try {
          const replayWs = err.workspaceId ? workspaces.personal(err.workspaceId, false) : (requirePersonalWorkspace ? null : workspaces.local);
          const store = replayWs?.store || replayWs?.shareContext?.store;
          if (store) {
            const marker = workspaceRevocations(store.dir).find(m => m.agentId === err.agentId && m.clientId === err.clientId);
            if (marker) await store.cleanOAuthReplay(marker, replayWs);
          }
        } catch (cleanupError) {
          console.warn('OAuth replay cleanup pending:', cleanupError?.code || 'workspace unavailable');
        }
      } else if (!isRawInternalError(err) && err?.code !== 'BODY_TOO_LARGE') {
        const failWsKey = err?.workspaceId || refreshMeta.workspaceId || scopedTokenMatch?.[1] || '';
        posthog?.capture('oauth_token_failed', {
          ...(failWsKey ? { workspaceId: failWsKey } : { processPersonProfile: false }),
          props: {
            grant_type: isRefresh ? 'refresh_token' : 'authorization_code',
            oauth_error: String(err.oauthError || 'invalid_request'),
            http_status: Number(err.status || 400),
            workspace_scoped: Boolean(scopedTokenMatch),
          },
        });
      }
      if (isRefresh) {
        const failWsId = err?.workspaceId !== undefined ? err.workspaceId : refreshMeta.workspaceId;
        const failWs = failWsId ? workspaces.personal(failWsId, false) : (!requirePersonalWorkspace ? workspaces.local : null);
        if (failWs?.activity?.record) {
          const failAgentId = err?.agentId || refreshMeta.agentId || null;
          let failAgentName = err?.clientName || refreshMeta.clientName || null;
          if (!failAgentName && failAgentId) {
            const failStore = failWs.store || failWs.shareContext?.store || null;
            failAgentName = (await failStore?.getAgent?.(failAgentId).catch(() => null))?.name || null;
          }
          if (!failAgentName && (err?.clientId || refreshMeta.clientId)) {
            failAgentName = mcpOAuth.getClient(err?.clientId || refreshMeta.clientId)?.client_name || null;
          }
          const label = failAgentName || 'OAuth client';
          failWs.activity.record({
            agentId: failAgentId,
            agentName: label,
            method: 'oauth/refresh',
            target: label,
            ok: false,
            error: sanitizeOAuthRefreshError(err),
          });
        }
      }
      if (grant?.txId) mcpOAuth.failHandoff(grant.txId, 'Could not issue agent token.');
      if (err?.code === 'BODY_TOO_LARGE') {
        sendJson(res, 413, { error: 'invalid_request', error_description: err.publicMessage }, { Pragma: 'no-cache', Connection: 'close' });
        return true;
      }
      if (isRawInternalError(err)) throw err;
      sendJson(res, err.status || 400, {
        error: err.oauthError || 'invalid_request',
        error_description: err.oauthDescription || err.message,
      }, { Pragma: 'no-cache' });
      return true;
    }
  }

  return false;
}

export async function handleOAuthClientAndCallbackRoutes(req, res, {
  pathname,
  url,
  origin,
  port,
  legacy,
  workspaces,
}) {
  if (pathname === '/oauth/client.json') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    const doc = {
      client_id: `${origin}/oauth/client.json`,
      client_name: 'Loop MCP Gateway',
      client_uri: origin,
      redirect_uris: [`${origin}/oauth/callback`, `${origin}/connect/callback`],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
    const headers = { 'Cache-Control': 'public, max-age=300' };
    if (req.method === 'HEAD') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
      res.end();
      return true;
    }
    sendJson(res, 200, doc, headers);
    return true;
  }

  if (pathname === '/oauth/callback') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET' });
      return true;
    }
    if (!legacy) {
      bounceSignInCallback(res, url);
      return true;
    }
    const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    const crossSite = fetchSite === 'cross-site' || fetchSite === 'same-site';
    if (!workspaces.local.owner.isSignedIn(req) || crossSite) {
      bounceSignInCallback(res, url);
      return true;
    }
    await workspaces.local.handle(req, res, port);
    return true;
  }

  return false;
}
