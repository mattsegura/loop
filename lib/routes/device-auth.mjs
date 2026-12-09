// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// HTTP route handlers for Device Authorization Grant public endpoints and approval UI.
import { VERIFIED_CATALOG } from '../catalog-routes.mjs';
import { isRawInternalError, readFormOrJsonBody, readJsonBody, sendJson } from '../http/transport.mjs';
import { clientFamily } from '../posthog.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from '../profiles.mjs';
import { buildServicesView, listAllAccessSets } from '../services.mjs';

const DEVICE_NOT_FOUND_MSG = 'This sign-in code is invalid or expired. Start connect again in your terminal.';

export async function handleDeviceAuthApi(req, res, {
  pathname,
  workspace,
  identity,
  clientIp,
  deviceAuth,
  posthog = null,
}) {
  const match = pathname.match(/^\/api\/oauth\/device\/([^/]+)(?:\/(approve|deny))?$/);
  if (!match) return false;
  let codeParam;
  try { codeParam = decodeURIComponent(match[1]); }
  catch { sendJson(res, 400, { error: 'Invalid device code.' }); return true; }
  const action = match[2] || '';
  if (!action && req.method === 'GET') {
    try {
      const pending = await deviceAuth.getPendingByUserCode(codeParam, { workspaceId: workspace.id, clientIp });
      if (!pending) { sendJson(res, 404, { error: DEVICE_NOT_FOUND_MSG }); return true; }
      const profileData = typeof workspace.getProfileData === 'function'
        ? await workspace.getProfileData().catch(() => ({ profiles: ['all'], profileRecords: [] }))
        : { profiles: ['all'], profileRecords: [] };
      const [wsSettings, wsConns, wsAgents] = workspace.store
        ? await Promise.all([
            workspace.store.getSettings().catch(() => ({})),
            workspace.store.list({ clone: false }).catch(() => []),
            workspace.store.listAgents().catch(() => []),
          ])
        : [{}, [], []];
      const accessSets = listAllAccessSets(wsSettings.accessSets, wsAgents);
      const multiAccountServices = buildServicesView({
        connections: wsConns,
        agents: wsAgents,
        catalog: VERIFIED_CATALOG,
      }).services.filter((s) => s.accounts.length > 1);
      sendJson(res, 200, {
        request: pending,
        workspace: workspace.id ? 'personal' : 'local',
        workspaceId: workspace.id,
        canApprove: true,
        accessSets,
        services: multiAccountServices,
        profiles: profileData.profiles,
        profileRecords: profileData.profileRecords,
        // The apps of this request that are connected already. They keep their Profile and limits (see the
        // token step below), and the page says so.
        connectedAgents: (Array.isArray(pending?.agents) ? pending.agents : [])
          .filter((item) => item?.id && item.id !== 'other' && wsAgents.some((a) => a.enabled && (
            a.oauthClientId === `device:${item.id}` ||
            (pending.pairedDevice && a.oauthClientId === `paired:${pending.pairedDevice}:${item.id}`)
          )))
          .map((item) => item.id),
      });
    } catch (err) {
      sendJson(res, err.status || 400, { error: err.oauthDescription || err.message || DEVICE_NOT_FOUND_MSG });
    }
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
      const selectedAgentIds = Array.isArray(body?.agents) ? body.agents : null;
      const result = await deviceAuth.approveByUserCode(codeParam, {
        workspaceId: workspace.id,
        userId: identity?.userId || 'local',
        profile,
        access,
        selectedAgentIds,
      });
      posthog?.capture('device_auth_approved', {
        workspaceId: workspace.id || 'local',
        props: {
          selected_agent_count: Array.isArray(selectedAgentIds) ? selectedAgentIds.length : 0,
          has_custom_access: Boolean(access),
          is_project_scoped: profile !== 'all',
        },
      });
      sendJson(res, 200, result);
    } catch (err) {
      const status = err.status || 400;
      sendJson(res, status, {
        error: status === 404 ? DEVICE_NOT_FOUND_MSG : err.oauthDescription || err.message || 'Could not approve device.',
      });
    }
    return true;
  }
  if (action === 'deny' && req.method === 'POST') {
    try {
      const denied = await deviceAuth.denyByUserCode(codeParam, { workspaceId: workspace.id });
      posthog?.capture('device_auth_denied', { workspaceId: workspace.id || 'local' });
      sendJson(res, 200, denied);
    } catch (err) {
      const status = err.status || 400;
      sendJson(res, status, {
        error: status === 404 ? DEVICE_NOT_FOUND_MSG : err.oauthDescription || err.message || 'Could not deny device.',
      });
    }
    return true;
  }
  sendJson(res, 405, { error: 'Method not allowed.' });
  return true;
}

// Public RFC 8628 Device Authorization Grant endpoints (/oauth/device/code and /oauth/device/token).
export async function handleDeviceAuthPublicRoutes(req, res, {
  pathname,
  origin,
  clientIp,
  hosted = false,
  deviceAuth,
  loopConnectServer,
  resolveConnectWorkspace,
  workspaces,
  tokenRouter,
  posthog = null,
}) {
  const isHosted = hosted === true || deviceAuth?.hostedRoot === true;
  const scopedDeviceCodeMatch = pathname.match(/^\/w\/([a-f0-9]{64})\/oauth\/device\/code$/);
  if (pathname === '/oauth/device/code' || scopedDeviceCodeMatch) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed.' });
      return true;
    }
    try {
      const params = await readFormOrJsonBody(req);
      const pairedAuth = req.headers.authorization
        ? await loopConnectServer.authenticateDevice(req, resolveConnectWorkspace)
        : null;
      if (pairedAuth && scopedDeviceCodeMatch && scopedDeviceCodeMatch[1] !== pairedAuth.workspaceKey) {
        sendJson(res, 403, { error: 'invalid_target' });
        return true;
      }
      const started = await deviceAuth.startDeviceAuth(params, origin, {
        ...(pairedAuth ? { defaultWorkspaceId: pairedAuth.workspaceKey === 'local' ? null : pairedAuth.workspaceKey, pairedDevice: pairedAuth.device.id } : {}),
        ...(scopedDeviceCodeMatch ? { defaultWorkspaceId: scopedDeviceCodeMatch[1] } : {}),
        clientIp,
      });
      const deviceWsKey = pairedAuth?.workspaceKey || scopedDeviceCodeMatch?.[1] || '';
      posthog?.capture('device_auth_started', {
        ...(deviceWsKey ? { workspaceId: deviceWsKey } : { processPersonProfile: false }),
        props: {
          client_family: clientFamily(params?.client_name || params?.client_id),
          agent_count: Array.isArray(params?.agents) ? params.agents.length : 1,
          paired_device: Boolean(pairedAuth),
          workspace_scoped: Boolean(scopedDeviceCodeMatch),
        },
      });
      sendJson(res, 200, started, { Pragma: 'no-cache' });
    } catch (err) {
      if (err?.code === 'BODY_TOO_LARGE') {
        sendJson(res, 413, { error: 'invalid_request', error_description: err.publicMessage }, { Pragma: 'no-cache', Connection: 'close' });
        return true;
      }
      if (isRawInternalError(err)) throw err;
      sendJson(res, err.status || 400, {
        error: err.oauthError || 'invalid_request',
        error_description: err.oauthDescription || err.message,
      }, { Pragma: 'no-cache' });
    }
    return true;
  }

  const scopedDeviceTokenMatch = pathname.match(/^\/w\/([a-f0-9]{64})\/oauth\/device\/token$/);
  if (pathname === '/oauth/device/token' || scopedDeviceTokenMatch) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed.' });
      return true;
    }
    try {
      const params = await readFormOrJsonBody(req);
      const grant = await deviceAuth.pollDeviceToken(
        params,
        scopedDeviceTokenMatch ? { expectedWorkspaceId: scopedDeviceTokenMatch[1] } : {},
      );
      const ws = grant.workspaceId ? workspaces.personal(grant.workspaceId, false) : (isHosted ? null : workspaces.local);
      if (!ws) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'Workspace not found.' }, { Pragma: 'no-cache' });
        return true;
      }
      if (grant.pairedDevice && !(await loopConnectServer.listDevices(ws.connectContext.dataDir)).some((d) => d.id === grant.pairedDevice)) {
        sendJson(res, 403, { error: 'invalid_grant', error_description: 'This computer was disconnected.' });
        return true;
      }
      const issuedAgents = [];
      // One approval covers each app of the computer, and `loop connect` asks for all of them each time. An
      // app that is connected already keeps the Profile and the limits that the owner gave it: this grant
      // must not make them wider or narrower without a word. The owner changes them for one agent in the
      // dashboard. The app gets a new key; its other keys stay good, because its rights do not change.
      const agentsNow = typeof ws.store?.listAgents === 'function' ? await ws.store.listAgents().catch(() => []) : [];
      for (const item of grant.agents) {
        const clientTag = grant.pairedDevice ? `paired:${grant.pairedDevice}:${item.id}` : item.id && item.id !== 'other' ? `device:${item.id}` : null;
        const existing = clientTag ? agentsNow.find((a) => a.enabled && a.oauthClientId === clientTag) : null;
        const { agent, token } = await ws.issueOAuthAgentToken(item.name, clientTag, {
          profile: existing ? existing.profile || 'all' : grant.profile || 'all',
          // Device Flow returns no refresh_token; keep the issued agent key persistent until revoked.
          accessTtlMs: null,
          ...(!existing && grant.access ? { access: grant.access } : {}),
        });
        if (grant.workspaceId) tokenRouter.remember(token, grant.workspaceId);
        issuedAgents.push({
          id: item.id,
          agent_id: agent.id,
          name: agent.name,
          kind: agent.kind,
          access_token: token,
          ...(existing ? { kept_access: true } : {}),
        });
      }
      const baseMcpUrl = scopedDeviceTokenMatch && grant.workspaceId
        ? `${origin}/w/${grant.workspaceId}/mcp`
        : `${origin}/mcp`;
      // No `?project=` in the address: each agent is bound to its Profile in its own record. An address
      // with the name of a Profile goes stale when the owner moves the agent or deletes that Profile.
      const mcpUrl = baseMcpUrl;
      posthog?.capture('device_auth_token_issued', {
        workspaceId: grant.workspaceId || 'local',
        props: {
          agent_count: issuedAgents.length,
          paired_device: Boolean(grant.pairedDevice),
          is_project_scoped: Boolean(grant.profile && grant.profile !== 'all'),
          workspace_scoped: Boolean(scopedDeviceTokenMatch),
        },
      });
      sendJson(res, 200, {
        token_type: 'Bearer',
        mcp_url: mcpUrl,
        access_token: issuedAgents[0]?.access_token || '',
        agents: issuedAgents,
        ...(grant.workspaceId ? { workspace_id: grant.workspaceId } : {}),
      }, { Pragma: 'no-cache' });
    } catch (err) {
      if (err?.code === 'BODY_TOO_LARGE') {
        sendJson(res, 413, { error: 'invalid_request', error_description: err.publicMessage }, { Pragma: 'no-cache', Connection: 'close' });
        return true;
      }
      if (isRawInternalError(err)) throw err;
      const oauthErr = String(err.oauthError || 'invalid_request');
      // Never emit routine RFC 8628 polling states.
      if (oauthErr !== 'authorization_pending' && oauthErr !== 'slow_down') {
        posthog?.capture('device_auth_failed', {
          ...(scopedDeviceTokenMatch ? { workspaceId: scopedDeviceTokenMatch[1] } : { processPersonProfile: false }),
          props: {
            oauth_error: oauthErr,
            http_status: Number(err.status || 400),
            workspace_scoped: Boolean(scopedDeviceTokenMatch),
          },
        });
      }
      sendJson(res, err.status || 400, {
        error: err.oauthError || 'invalid_request',
        error_description: err.oauthDescription || err.message,
        ...(err.interval ? { interval: err.interval } : {}),
      }, { Pragma: 'no-cache' });
    }
    return true;
  }

  return false;
}
