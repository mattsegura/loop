// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// HTTP route handlers for Device Authorization Grant public endpoints and approval UI.
import { computerNameOf } from '../agents.mjs';
import { VERIFIED_CATALOG } from '../catalog-routes.mjs';
import { JOIN_AS_NEW_DEVICE } from '../device-auth.mjs';
import { isRawInternalError, readFormOrJsonBody, readJsonBody, sendJson } from '../http/transport.mjs';
import { clientFamily } from '../posthog.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from '../profiles.mjs';
import { buildServicesView, listAllAccessSets } from '../services.mjs';
import { approvalModeRefusal } from './approval-mode-guard.mjs';

const DEVICE_NOT_FOUND_MSG = 'This sign-in code is invalid or expired. Start connect again in your terminal.';

// A paired computer has workspace-level Loop Connect authority, so pairing is refused on Profile-scoped or
// access-restricted device grants.
function isRestrictedPairGrant(profile, access) {
  if (profile && profile !== 'all') return true;
  if (!access || typeof access !== 'object') return false;
  if (Array.isArray(access.allowedConnections)) return true;
  if (Array.isArray(access.allowedSkills)) return true;
  if (access.toolGrants && typeof access.toolGrants === 'object' && Object.keys(access.toolGrants).length > 0) return true;
  if (access.canManage === false) return true;
  if (access.memoryAccess === 'none' || access.memoryAccess === 'read') return true;
  if (access.modules && typeof access.modules === 'object') return true;
  if (access.mounts && typeof access.mounts === 'object') return true;
  if (Array.isArray(access.secrets)) return true;
  if (access.accessSet) return true;
  return false;
}

async function resolvePairEligibility({ isHosted, workspaceId, loopConnectServer, resolveConnectWorkspace }) {
  if (!isHosted || !workspaceId || typeof resolveConnectWorkspace !== 'function') {
    return { canPair: false, reason: 'not_hosted' };
  }
  const target = await resolveConnectWorkspace(workspaceId).catch(() => null);
  if (!target?.wsCtx?.dataDir || !target.loopConnectActive) {
    return { canPair: false, reason: 'upgrade_required' };
  }
  const maxDevices = target.maxDevices === undefined ? 2 : target.maxDevices;
  let devices = [];
  if (typeof loopConnectServer?.listDevices === 'function') {
    // Fail closed: with no list, Loop does not know the limit, or which computer this one replaces.
    const devs = await loopConnectServer.listDevices(target.wsCtx.dataDir).catch(() => null);
    if (!Array.isArray(devs)) return { canPair: false, reason: 'unavailable' };
    devices = devs;
  }
  const currentDevices = devices.length;
  if (maxDevices !== null && currentDevices >= maxDevices) {
    return { canPair: false, reason: 'device_limit_reached', currentDevices, maxDevices, devices };
  }
  return { canPair: true, reason: null, currentDevices, maxDevices, devices };
}

// The name of the paired computer that asks, for the page of a request that shares a program.
async function pairedDeviceNameOf({ deviceId, workspace, loopConnectServer }) {
  const dataDir = workspace?.connectContext?.dataDir;
  if (!deviceId || !dataDir || typeof loopConnectServer?.listDevices !== 'function') return '';
  const devices = await loopConnectServer.listDevices(dataDir).catch(() => []);
  const found = (Array.isArray(devices) ? devices : []).find((d) => d?.id === deviceId);
  return typeof found?.name === 'string' ? found.name : '';
}

export async function handleDeviceAuthApi(req, res, {
  pathname,
  workspace,
  identity,
  clientIp,
  hosted = false,
  deviceAuth,
  loopConnectServer = null,
  resolveConnectWorkspace = null,
  posthog = null,
}) {
  const isHosted = hosted === true || deviceAuth?.hostedRoot === true;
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
      let pairInfo = null;
      let request = pending;
      if (pending.pairRequest && isHosted && workspace.id) {
        const elig = await resolvePairEligibility({
          isHosted,
          workspaceId: workspace.id,
          loopConnectServer,
          resolveConnectWorkspace,
        });
        // The computer that this one replaces, by the name that the owner knows.
        const replaced = elig.devices?.find((d) => d.id === pending.pairRequest.existingDeviceId);
        if (replaced) request = { ...pending, pairRequest: { ...pending.pairRequest, existingDeviceName: replaced.name } };
        pairInfo = {
          requested: true,
          deviceName: pending.pairRequest.deviceName,
          canPair: elig.canPair,
          ...(elig.reason ? { reason: elig.reason } : {}),
          ...(elig.currentDevices !== undefined ? { currentDevices: elig.currentDevices } : {}),
          ...(elig.maxDevices !== undefined ? { maxDevices: elig.maxDevices } : {}),
        };
      }
      // A request that shares a program (`loop share <cli>`): the page shows the program and the computer
      // that it is on. That computer is paired already, or it asks to be paired in this same request.
      const pairedDeviceName = pending.shareCli
        ? (pending.pairedDevice
            ? await pairedDeviceNameOf({ deviceId: pending.pairedDevice, workspace, loopConnectServer })
            : pairInfo?.deviceName || pending.pairRequest?.deviceName || '')
        : '';
      sendJson(res, 200, {
        request,
        ...(pending.shareCli ? { shareCli: pending.shareCli } : {}),
        ...(pairedDeviceName ? { pairedDeviceName } : {}),
        workspace: workspace.id ? 'personal' : 'local',
        workspaceId: workspace.id,
        canApprove: true,
        accessSets,
        services: multiAccountServices,
        profiles: profileData.profiles,
        profileRecords: profileData.profileRecords,
        ...(pairInfo ? { pairInfo } : {}),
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
        if (rawAccess.toolGrants !== undefined) nextAccess.toolGrants = rawAccess.toolGrants;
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
      // An app that is connected already keeps its own mode (the token step below): only a new agent takes this one.
      const modeRefusal = await approvalModeRefusal({
        after: access?.approvalMode, body, guardSetupRefusal: workspace.guardSetupRefusal, guardPasswordRefusal: workspace.guardPasswordRefusal,
      });
      if (modeRefusal) {
        sendJson(res, modeRefusal.status, modeRefusal.body);
        return true;
      }
      const selectedAgentIds = Array.isArray(body?.agents) ? body.agents : null;
      // The owner's yes to the share of a program. With no agent in the request, no key is issued: no
      // Profile and no limits apply, so those of the page must not stop the pairing below. Without this
      // yes, a request that shares a program is refused in approveByUserCode (fail closed).
      const approveShareCli = body?.approveShareCli === true;
      if (approveShareCli) {
        const sharePending = await deviceAuth.getPendingByUserCode(codeParam, { workspaceId: workspace.id });
        if (sharePending?.shareCli && !sharePending.agents?.length) {
          profile = 'all';
          access = null;
        }
      }
      // Fail closed: pairing requires explicit owner consent (`pairComputer: true`), full workspace access,
      // and an eligible hosted Loop Connect plan.
      let approvePair = false;
      let confirmedDeviceId = typeof body?.confirmedDeviceId === 'string' ? body.confirmedDeviceId : null;
      if (body?.pairComputer === true && isHosted && workspace.id && !isRestrictedPairGrant(profile, access)) {
        const elig = await resolvePairEligibility({
          isHosted,
          workspaceId: workspace.id,
          loopConnectServer,
          resolveConnectWorkspace,
        });
        approvePair = elig.canPair;
        const wanted = approvePair
          ? (await deviceAuth.getPendingByUserCode(codeParam, { workspaceId: workspace.id }))?.pairRequest?.existingDeviceId
          : null;
        const replaced = wanted ? elig.devices.find((d) => d.id === wanted) : null;
        if (replaced && confirmedDeviceId !== wanted) {
          sendJson(res, 409, {
            code: 'CONFIRM_DEVICE_REPLACE',
            error: `This sign-in replaces "${replaced.name}", a computer that Loop has already. Confirm that computer, or connect without it.`,
            device: { id: replaced.id, name: replaced.name },
          });
          return true;
        }
        // Loop does not have the computer that it names (any more): nothing is replaced.
        if (wanted && !replaced) confirmedDeviceId = JOIN_AS_NEW_DEVICE;
      }
      const result = await deviceAuth.approveByUserCode(codeParam, {
        workspaceId: workspace.id,
        userId: identity?.userId || 'local',
        profile,
        access,
        selectedAgentIds,
        approvePair,
        confirmedDeviceId,
        approveShareCli,
        shareRemoteAccess: body?.shareRemoteAccess,
        shareAllow: body?.shareAllow,
      });
      posthog?.capture('device_auth_approved', {
        workspaceId: workspace.id || 'local',
        props: {
          selected_agent_count: Array.isArray(selectedAgentIds) ? selectedAgentIds.length : 0,
          has_custom_access: Boolean(access),
          is_project_scoped: profile !== 'all',
          pair_approved: Boolean(result?.pairApproved),
          share_cli_approved: Boolean(result?.shareApproved),
        },
      });
      sendJson(res, 200, result);
    } catch (err) {
      const status = err.status || 400;
      sendJson(res, status, {
        error: status === 404 ? DEVICE_NOT_FOUND_MSG : err.oauthDescription || err.message || 'Could not approve device.',
        ...(err.code === 'CONFIRM_DEVICE_REPLACE' ? { code: err.code } : {}),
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

export async function exchangeDeviceCodeToken(req, res, {
  params = null,
  scopedWorkspaceId = null,
  origin,
  hosted = false,
  legacy = false,
  deviceAuth,
  loopConnectServer,
  resolveConnectWorkspace,
  workspaces,
  tokenRouter,
  posthog = null,
}) {
  const isHosted = hosted === true || deviceAuth?.hostedRoot === true;
  const requirePersonalWorkspace = (hosted === true && !legacy) || deviceAuth?.hostedRoot === true;
  try {
    const body = params && typeof params === 'object' ? params : await readFormOrJsonBody(req);
    const grant = await deviceAuth.pollDeviceToken(
      body,
      scopedWorkspaceId ? { expectedWorkspaceId: scopedWorkspaceId } : {},
    );
    const ws = grant.workspaceId
      ? workspaces.personal(grant.workspaceId, false)
      : (requirePersonalWorkspace ? null : workspaces.local);
    if (!ws) {
      sendJson(res, 400, { error: 'invalid_grant', error_description: 'Workspace not found.' }, { Pragma: 'no-cache' });
      return true;
    }
    if (grant.pairedDevice && !(await loopConnectServer.listDevices(ws.connectContext.dataDir)).some((d) => d.id === grant.pairedDevice)) {
      sendJson(res, 403, { error: 'invalid_grant', error_description: 'This computer was disconnected.' });
      return true;
    }
    const baseMcpUrl = scopedWorkspaceId && grant.workspaceId
      ? `${origin}/w/${grant.workspaceId}/mcp`
      : `${origin}/mcp`;
    // No `?project=` in the address: each agent is bound to its Profile in its own record. An address
    // with the name of a Profile goes stale when the owner moves the agent or deletes that Profile.
    const mcpUrl = baseMcpUrl;

    // Pair the computer FIRST when the owner explicitly approved pairing on the sign-in screen.
    // When the CLI provided the computer's public key upfront, register the device now so every agent
    // issued below immediately gets `paired:<deviceId>:<id>` on the first run. Older Local Loops without
    // `device_public_key` fall back to a single-use pair code.
    let newlyPairedDeviceId = null;
    let pairedComputer = null;
    let autoPairCode = '';
    if (
      isHosted &&
      grant.workspaceId &&
      !grant.pairedDevice &&
      grant.pairApproved === true &&
      grant.pairRequest &&
      !isRestrictedPairGrant(grant.profile, grant.access) &&
      typeof resolveConnectWorkspace === 'function'
    ) {
      try {
        if (grant.pairRequest.publicKeyPem && typeof loopConnectServer?.registerDevice === 'function') {
          const paired = await loopConnectServer.registerDevice({
            workspaceKey: grant.workspaceId,
            name: grant.pairRequest.deviceName,
            platform: grant.pairRequest.platform,
            deviceId: grant.pairRequest.existingDeviceId || undefined,
            publicKeyPem: grant.pairRequest.publicKeyPem,
            resolveWorkspace: resolveConnectWorkspace,
          });
          if (paired?.device?.id && paired?.token) {
            newlyPairedDeviceId = paired.device.id;
            pairedComputer = {
              device: paired.device,
              token: paired.token,
              ...(paired.callEnvelopeKey ? { callEnvelopeKey: paired.callEnvelopeKey } : {}),
              mcp_url: mcpUrl,
            };
          }
        } else if (typeof loopConnectServer?.createPairCode === 'function') {
          const target = await resolveConnectWorkspace(grant.workspaceId);
          if (target?.wsCtx?.dataDir && target.loopConnectActive) {
            const pair = await loopConnectServer.createPairCode({
              workspaceKey: grant.workspaceId,
              wsDir: target.wsCtx.dataDir,
              // As in redeemPairCode: no value means the default limit, null means a plan with no limit.
              ...(target.maxDevices !== undefined ? { maxDevices: target.maxDevices } : {}),
            });
            if (pair?.code) autoPairCode = String(pair.code);
          }
        }
      } catch {
        // The sign-in of the agents must not fail because pairing hit a race (e.g. device limit).
      }
    }

    const effectivePairedDevice = grant.pairedDevice || newlyPairedDeviceId;
    const issuedAgents = [];
    // One approval covers each app of the computer, and `loop connect` asks for all of them each time. An
    // app that is connected already keeps the Profile and the limits that the owner gave it: this grant
    // must not make them wider or narrower without a word. The owner changes them for one agent in the
    // dashboard. The app gets a new key; its other keys stay good, because its rights do not change.
    const agentsNow = typeof ws.store?.listAgents === 'function' ? await ws.store.listAgents().catch(() => []) : [];
    for (const item of grant.agents) {
      const clientTag = effectivePairedDevice
        ? `paired:${effectivePairedDevice}:${item.id}`
        : item.id && item.id !== 'other' ? `device:${item.id}` : null;
      const existing = clientTag ? agentsNow.find((a) => a.enabled && a.oauthClientId === clientTag) : null;
      const { agent, token } = await ws.issueOAuthAgentToken(item.name, clientTag, {
        profile: existing ? existing.profile || 'all' : grant.profile || 'all',
        // Device Flow returns no refresh_token; keep the issued agent key persistent until revoked.
        accessTtlMs: null,
        // A paired computer is known by its id. Else the `loop` command says the name of its computer.
        ...(effectivePairedDevice ? {} : { computer: computerNameOf(/^Loop CLI \((.+)\)$/.exec(grant.clientName)?.[1]) }),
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
    posthog?.capture('device_auth_token_issued', {
      workspaceId: grant.workspaceId || 'local',
      props: {
        agent_count: issuedAgents.length,
        paired_device: Boolean(effectivePairedDevice),
        newly_paired: Boolean(newlyPairedDeviceId),
        share_cli_approved: Boolean(grant.shareApproved?.approved),
        is_project_scoped: Boolean(grant.profile && grant.profile !== 'all'),
        workspace_scoped: Boolean(scopedWorkspaceId),
      },
    });
    sendJson(res, 200, {
      token_type: 'Bearer',
      mcp_url: mcpUrl,
      access_token: issuedAgents[0]?.access_token || '',
      agents: issuedAgents,
      ...(grant.workspaceId ? { workspace_id: grant.workspaceId } : {}),
      ...(pairedComputer ? { paired_computer: pairedComputer } : {}),
      ...(autoPairCode ? { pair_code: autoPairCode } : {}),
      // The owner's yes to share a program (`share_cli` at the start). No field means no approval.
      ...(grant.shareApproved?.approved === true ? { share_cli: grant.shareApproved, share_user_code: grant.shareUserCode } : {}),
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
        ...(scopedWorkspaceId ? { workspaceId: scopedWorkspaceId } : { processPersonProfile: false }),
        props: {
          oauth_error: oauthErr,
          http_status: Number(err.status || 400),
          workspace_scoped: Boolean(scopedWorkspaceId),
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

// Public RFC 8628 Device Authorization Grant endpoints (/oauth/device/code and /oauth/device/token).
export async function handleDeviceAuthPublicRoutes(req, res, {
  pathname,
  origin,
  clientIp,
  hosted = false,
  legacy = false,
  deviceAuth,
  loopConnectServer,
  resolveConnectWorkspace,
  workspaces,
  tokenRouter,
  posthog = null,
}) {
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
          share_cli: Boolean(params?.share_cli || params?.shareCli),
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
    return exchangeDeviceCodeToken(req, res, {
      scopedWorkspaceId: scopedDeviceTokenMatch ? scopedDeviceTokenMatch[1] : null,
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

  return false;
}
