// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { isMemoryAccess, normalizeMemoryAccess } from '../memory.mjs';
import {
  INSTALLABLE_HARNESSES,
  agentInstallTargets,
  detectInstallableAgents,
  installLoopIntoAgent,
  preflightInstallLoopIntoAgent,
} from '../agent-installer.mjs';
import { installCanonicalLoopSkill, uninstallAgentHooks } from '../agent-hooks.mjs';
import {
  agentTokenVaultKey,
  hashAgentToken,
  issueAgentToken,
  publicAgent,
  readAgentToken,
} from '../agents.mjs';
import { readJsonBody, sendJson } from '../http/transport.mjs';
import { parseRelayUrl } from '../loop-connect.mjs';
import { discoverSources, homeRelativePath, importCandidates, publicSources } from '../importers.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from '../profiles.mjs';
import { removeWithUndo } from '../undo.mjs';
import { approvalModeRefusal } from './approval-mode-guard.mjs';
import { mountsRefusal as mountsRefusalText } from '../access-fields.mjs';
import { rethrowServerFault } from '../server-faults.mjs';

// `mounts` maps Connection ids to `mount`, `yield` or `coexist` (GLOSSARY.md: Mount). Only the Owner sets it.
function mountsRefusal(value) {
  const error = mountsRefusalText(value);
  return error ? { error, code: 'invalid_mounts' } : null;
}

// A change of one of these fields changes what an app sees of Loop (lib/mcp/surface-compiler.mjs).
const SURFACE_FIELDS = ['toolMode', 'modules', 'mounts', 'canManage', 'memoryAccess', 'memoryOff', 'accessSet', 'allowedConnections', 'allowedSkills', 'toolGrants', 'accountChoice', 'profile'];

const pairedFinishHooked = new WeakSet();

function attachPairedFinishHooks(localConnect, { installerHome, installerEnv, broadcastSse } = {}) {
  if (!localConnect || typeof localConnect.finishAgents !== 'function' || pairedFinishHooked.has(localConnect)) {
    return;
  }
  pairedFinishHooked.add(localConnect);
  const originalFinish = localConnect.finishAgents.bind(localConnect);
  localConnect.finishAgents = async function finishAgentsWithHooks(requestId) {
    const out = await originalFinish(requestId);
    const okIds = Array.isArray(out?.results)
      ? out.results.filter((r) => r?.ok && typeof r.id === 'string').map((r) => r.id)
      : [];
    if (okIds.length > 0) {
      await installCanonicalLoopSkill({
        ...(installerHome ? { home: installerHome } : {}),
        ...(installerEnv ? { env: installerEnv } : {}),
      }).catch(() => {});
      await uninstallAgentHooks({
        agents: okIds,
        skill: false,
        ...(installerHome ? { home: installerHome } : {}),
        ...(installerEnv ? { env: installerEnv } : {}),
      }).catch(() => {});
      broadcastSse?.('agents', { at: Date.now() });
    }
    return out;
  };
}

// The Agents that these Agents made, and the Agents that those made (`parentAgentId`), without the first ones.
export function childAgentsOf(agents, parentIds) {
  const line = new Set(parentIds);
  const found = [];
  for (let before = -1; before !== found.length;) {
    before = found.length;
    for (const agent of agents) {
      if (line.has(agent.id) || !line.has(agent.parentAgentId)) continue;
      line.add(agent.id);
      found.push(agent);
    }
  }
  return found;
}

export async function handleAgentsRoute(req, res, ctx) {
  const {
    endAgents,
    stopAgents,
    turnOffChildAgents,
    pathname,
    url,
    method,
    id,
    dataDir,
    opts,
    origin,
    endpoint,
    activePort,
    stdioPath,
    // The true path of Loop's own program (server.mjs). In a hosted workspace `stdioPath` is only a name.
    selfStdioPath = null,
    personal,
    paired,
    localConnect,
    sharedSearch,
    store,
    vault,
    pool,
    clients,
    activity,
    agentPictures,
    mcpOAuth,
    agentsPayload,
    listConnectedApps,
    issueOAuthAgentToken,
    pickAgentFields,
    guardSetupRefusal,
    guardPasswordRefusal,
    unfinishedSignIns,
    signInRowPrefix = 'signin:',
    getOutboundPolicy,
    syncInBackground,
    sanitizeMcp,
    track,
    broadcastSse,
    broadcastMcpNotification,
  } = ctx;

  // Agents: one identity, token and set of permissions per MCP client
  if (pathname === '/api/agents' && method === 'GET') {
    sendJson(res, 200, await agentsPayload(activePort, endpoint));
    return true;
  }

  if (pathname === '/api/agents/installable' && method === 'GET') {
    if (personal || sharedSearch?.hosted) {
      sendJson(res, 403, { error: 'Direct agent install is only available on a local Mac workspace.' });
      return true;
    }
    const installOpts = {
      endpoint,
      ...(opts.installerHome ? { home: opts.installerHome } : {}),
      ...(opts.installerPlatform ? { platform: opts.installerPlatform } : {}),
      ...(opts.installerEnv ? { env: opts.installerEnv } : {}),
    };
    const [detected, existingAgents, apps] = paired
      ? [await detectInstallableAgents(installOpts), [], []]
      : await Promise.all([
          detectInstallableAgents(installOpts),
          store.listAgents(),
          listConnectedApps(activePort),
        ]);
    const enabledIds = new Set(existingAgents.filter((a) => a.enabled !== false).map((a) => a.id));
    const signedIn = new Set(
      apps
        .filter((app) => app.configuredIn && enabledIds.has(app.agentId))
        .flatMap((app) => [app.name, app.clientName])
        .map((name) => String(name || '').toLowerCase()),
    );
    const byDirectClient = new Map();
    for (const a of existingAgents) {
      if (a.enabled !== false && typeof a.oauthClientId === 'string' && a.oauthClientId.startsWith('direct:')) {
        byDirectClient.set(a.oauthClientId.slice('direct:'.length), a);
      }
    }
    const agents = detected.map((item) => {
      const base = {
        ...item,
        configuredUrl: item.configuredUrl || null,
        endpointMismatch: Boolean(item.endpointMismatch),
        extraLoopEntries: Array.isArray(item.extraLoopEntries) ? item.extraLoopEntries : [],
      };
      if (paired) {
        return {
          ...base,
          managedInCloud: true,
        };
      }
      const bound = byDirectClient.get(item.id);
      const bySignIn = item.configuredWithoutToken && (signedIn.has(item.id) || signedIn.has(item.name.toLowerCase()));
      return {
        ...base,
        ...(bySignIn ? { connected: true, configuredWithoutToken: false } : {}),
        ...(bound ? { agentId: bound.id, agentName: bound.name, profile: bound.profile || 'all' } : {}),
      };
    });
    sendJson(res, 200, {
      endpoint,
      agents,
      paired: Boolean(paired),
      cloudUrl: paired?.cloudUrl || null,
    });
    return true;
  }

  if (pathname === '/api/agents/install' && method === 'POST') {
    if (personal || sharedSearch?.hosted) {
      sendJson(res, 403, { error: 'Direct agent install is only available on a local Mac workspace.' });
      return true;
    }
    const body = await readJsonBody(req);
    const rawTargets = Array.isArray(body?.targets) ? body.targets : [];
    const allowedSet = new Set(INSTALLABLE_HARNESSES);
    const targetIds = [];
    const seenTargets = new Set();
    for (const raw of rawTargets) {
      const clean = String(raw || '').trim().toLowerCase();
      if (!allowedSet.has(clean)) {
        sendJson(res, 400, { error: `Unsupported agent target "${clean}".` });
        return true;
      }
      if (!seenTargets.has(clean)) {
        seenTargets.add(clean);
        targetIds.push(clean);
      }
    }
    if (targetIds.length === 0) {
      sendJson(res, 400, { error: 'Choose at least one agent to connect.' });
      return true;
    }

    let requestedProfile = 'all';
    const rawProfile = body?.profile !== undefined && body.profile !== null && body.profile !== ''
      ? body.profile
      : body?.project;
    if (rawProfile !== undefined && rawProfile !== null && rawProfile !== '') {
      if (typeof rawProfile !== 'string' || PROFILE_CONTROL_RE.test(rawProfile)) {
        sendJson(res, 400, { error: 'Profile must be a valid string without control characters.' });
        return true;
      }
      requestedProfile = normalizeProfileTag(rawProfile) || 'all';
    }
    const serverName = typeof body?.serverName === 'string' && body.serverName.trim()
      ? body.serverName.trim()
      : 'loop';
    const createNew = body?.createNew === true;
    const customAgentName = typeof body?.name === 'string' ? body.name.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80) : '';
    const serverSlug = serverName.toLowerCase().replace(/[^a-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 32) || 'loop';
    const directClientIdOf = (targetId) => (serverSlug !== 'loop' ? `direct:${targetId}:${serverSlug}` : `direct:${targetId}`);
    let requestedAccess = null;
    if (isMemoryAccess(body?.memoryAccess)) {
      requestedAccess = { memoryAccess: normalizeMemoryAccess(body.memoryAccess) };
    }
    if (body?.access && typeof body.access === 'object' && !Array.isArray(body.access)) {
      requestedAccess = { ...(requestedAccess || {}), ...body.access };
    }

    const installEnvOpts = {
      ...(opts.installerHome ? { home: opts.installerHome } : {}),
      ...(opts.installerPlatform ? { platform: opts.installerPlatform } : {}),
      ...(opts.installerEnv ? { env: opts.installerEnv } : {}),
    };
    const targetDefs = new Map(agentInstallTargets(installEnvOpts).map((t) => [t.id, t]));
    let named = null;
    if (body?.agentId !== undefined) {
      named = typeof body.agentId === 'string' && !paired ? await store.getAgent(body.agentId) : null;
      if (!named) {
        sendJson(res, 404, { error: 'Agent not found.' });
        return true;
      }
      if (targetIds.length !== 1) {
        sendJson(res, 400, { error: 'Install one agent into one app.' });
        return true;
      }
      requestedProfile = normalizeProfileTag(named.profile) || 'all';
    }
    const targetUrl = requestedProfile !== 'all'
      ? `${endpoint}${endpoint.includes('?') ? '&' : '?'}project=${encodeURIComponent(requestedProfile)}`
      : endpoint;

    if (paired) {
      attachPairedFinishHooks(localConnect, {
        dataDir,
        installerHome: opts.installerHome,
        installerEnv: opts.installerEnv,
        broadcastSse,
      });
      const handoff = await localConnect.beginAgents(
        targetIds.map((tid) => ({ id: tid, name: targetDefs.get(tid).name })),
        requestedProfile,
        serverName,
      );
      sendJson(res, 202, handoff);
      return true;
    }
    // `access` changes the approval mode of the agents of this Loop that the app has already, as a new sign-in does.
    if (!named && requestedAccess?.approvalMode !== undefined) {
      const direct = createNew ? [] : (await store.listAgents()).filter((a) => targetIds.some((targetId) => a.oauthClientId === directClientIdOf(targetId)));
      for (const before of [null, ...direct.map((a) => a.approvalMode)]) {
        const modeRefusal = await approvalModeRefusal({ before, after: requestedAccess.approvalMode, body, guardSetupRefusal, guardPasswordRefusal });
        if (modeRefusal) {
          sendJson(res, modeRefusal.status, modeRefusal.body);
          return true;
        }
      }
    }
    const results = [];
    for (const targetId of targetIds) {
      const def = targetDefs.get(targetId);
      let issuedAgent = null;
      let prevNamedState = null;
      let prevNamedVaultToken = null;
      let prevDirectAgent = null;
      let createdNewAgent = false;
      try {
        await preflightInstallLoopIntoAgent(targetId, {
          url: targetUrl,
          serverName,
          ...installEnvOpts,
        });
        const directClientId = createNew
          ? `direct:${targetId}:${serverSlug}_${Date.now().toString(36)}`
          : directClientIdOf(targetId);
        if (named) {
          prevNamedState = await store.getAgent(named.id);
          prevNamedVaultToken = await vault.getInternal(agentTokenVaultKey(named.id)).catch(() => null);
        } else if (!createNew) {
          prevDirectAgent = (await store.listAgents()).find((a) => a.oauthClientId === directClientId) || null;
          prevNamedVaultToken = prevDirectAgent
            ? await vault.getInternal(agentTokenVaultKey(prevDirectAgent.id)).catch(() => null)
            : null;
        }
        const installAgentName = customAgentName
          || (requestedProfile !== 'all' && createNew ? `${def.name} (${requestedProfile})` : def.name);
        const existingNamedHasRealOAuth = Boolean(
          prevNamedState?.oauthClientId && !prevNamedState.oauthClientId.startsWith('direct:'),
        );
        const { agent, token } = named
          ? await issueAgentToken(store, vault, named.id, { keepExisting: existingNamedHasRealOAuth })
          : await issueOAuthAgentToken(installAgentName, directClientId, {
              byOwner: true,
              profile: requestedProfile,
              // Direct local install writes a static Bearer key with no refresh_token.
              accessTtlMs: null,
              ...(requestedAccess ? { access: requestedAccess } : {}),
            });
        issuedAgent = agent;
        createdNewAgent = !named && !prevDirectAgent;
        const written = await installLoopIntoAgent(targetId, {
          url: targetUrl,
          token,
          serverName,
          ...(body?.unifyScopes === true ? { unifyScopes: true } : {}),
          ...installEnvOpts,
        });
        if (named) {
          const namedClientId = directClientIdOf(targetId);
          if (existingNamedHasRealOAuth) {
            // Preserve the agent's active OAuth client binding so direct install never breaks OAuth refresh
            // or clears oauthClientId on unrelated agents.
            await store.updateAgent(agent.id, { kind: def.kind });
          } else {
            for (const other of await store.listAgents()) {
              if (
                other.id !== agent.id
                && other.oauthClientId === namedClientId
                && typeof other.oauthClientId === 'string'
                && other.oauthClientId.startsWith('direct:')
              ) {
                await store.updateAgent(other.id, { oauthClientId: null });
              }
            }
            await store.updateAgent(agent.id, { oauthClientId: namedClientId, kind: def.kind });
          }
          sharedSearch?.agentHandoffs?.revokeLink(id || null, agent.id);
        }
        activity.record({
          agentId: null,
          agentName: agent.name,
          method: 'agent/install',
          target: def.name,
          ok: true,
        });
        results.push({
          ok: true,
          id: targetId,
          name: def.name,
          kind: def.kind,
          agentId: agent.id,
          configPath: written.configPath,
          ...(written.backupPath ? { backupPath: written.backupPath } : {}),
        });
      } catch (err) {
        if (issuedAgent) {
          try {
            if (createdNewAgent) {
              await store.removeAgent(issuedAgent.id).catch(() => {});
              await vault.delete(agentTokenVaultKey(issuedAgent.id)).catch(() => {});
            } else {
              const prev = named ? prevNamedState : prevDirectAgent;
              if (prev) {
                await store.updateAgent(prev.id, {
                  tokenHash: prev.tokenHash ?? null,
                  tokenHint: prev.tokenHint ?? null,
                  tokenHashes: Array.isArray(prev.tokenHashes) ? prev.tokenHashes : [],
                  tokenExpiries: prev.tokenExpiries && typeof prev.tokenExpiries === 'object' ? prev.tokenExpiries : {},
                }).catch(() => {});
                if (prevNamedVaultToken) {
                  await vault.set(agentTokenVaultKey(prev.id), prevNamedVaultToken, { type: 'api_key', internal: true }).catch(() => {});
                }
              }
            }
          } catch {
            /* best-effort rollback */
          }
        }
        results.push({
          ok: false,
          id: targetId,
          name: def?.name || targetId,
          error: err?.message || 'Could not update agent config.',
        });
      }
    }
    broadcastSse('agents', { at: Date.now() });
    const anyOk = results.some((r) => r.ok);
    sharedSearch?.posthog?.capture('agent_installed', {
      workspaceId: id || 'local',
      props: {
        ok: anyOk,
        agent_count: results.length,
        paired_device: Boolean(paired),
      },
    });
    sendJson(res, anyOk ? 200 : 400, { endpoint: targetUrl, results });
    return true;
  }

  if (pathname === '/api/agents/handoff' && method === 'POST') {
    if (!sharedSearch?.agentHandoffs) {
      sendJson(res, 503, { error: 'Agent handoffs are unavailable.' });
      return true;
    }
    const body = await readJsonBody(req);
    const modeRefusal = await approvalModeRefusal({ after: body?.approvalMode, body, guardSetupRefusal, guardPasswordRefusal });
    if (modeRefusal) {
      sendJson(res, modeRefusal.status, modeRefusal.body);
      return true;
    }
    try {
      const handoff = sharedSearch.agentHandoffs.create({
        workspaceId: id || null,
        name: body?.name || body?.kind || 'Agent',
        agentKind: body?.kind || '',
        profile: body?.profile || 'all',
        canManage: body?.canManage === true,
        memoryAccess: body?.memoryAccess || 'read_write',
        ...(body?.accountChoice ? { accountChoice: body.accountChoice } : {}),
        ...(body?.accessSet ? { accessSet: body.accessSet } : {}),
        ...(body?.approvalMode ? { approvalMode: body.approvalMode } : {}),
        ...(Array.isArray(body?.allowedConnections) ? { allowedConnections: body.allowedConnections } : {}),
        createdBy: 'Owner',
        origin,
      });
      activity.record({
        agentId: null,
        agentName: 'Owner',
        method: 'agent/invite',
        target: `${handoff.name} (${handoff.profile})`,
        ok: true,
      });
      sharedSearch?.posthog?.capture('agent_handoff_created', {
        workspaceId: id || 'local',
        props: {
          agent_kind: String(body?.kind || 'other'),
          is_project_scoped: Boolean(handoff.profile && handoff.profile !== 'all'),
        },
      });
      sendJson(res, 201, { ok: true, handoff });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err?.status || 400, { error: err?.publicMessage || err?.message || 'Could not create agent connect link.' });
      return true;
    }
  }

  if (pathname === '/api/agents' && method === 'POST') {
    const body = await readJsonBody(req);
    const mountsBad = mountsRefusal(body?.mounts);
    if (mountsBad) {
      sendJson(res, 400, mountsBad);
      return true;
    }
    const fields = pickAgentFields(body);
    const modeRefusal = await approvalModeRefusal({ after: fields.approvalMode, body, guardSetupRefusal, guardPasswordRefusal });
    if (modeRefusal) {
      sendJson(res, modeRefusal.status, modeRefusal.body);
      return true;
    }
    const created = await store.addAgent(fields);
    try {
      let made = created;
      if (body?.picture !== undefined) {
        made = await store.updateAgent(created.id, { picture: await agentPictures.save(created.id, body.picture) });
      }
      if (body?.key === false) {
        broadcastSse('agents', { at: Date.now() });
        sharedSearch?.posthog?.capture('agent_created', {
          workspaceId: id || 'local',
          props: {
            creation_source: 'dashboard',
            agent_kind: String(made?.kind || 'other'),
            is_project_scoped: Boolean(made?.profile && made.profile !== 'all'),
          },
        });
        sendJson(res, 201, { agent: publicAgent(made, { pictureUrl: await agentPictures.url(made) }) });
        return true;
      }
      const { agent, token } = await issueAgentToken(store, vault, created.id);
      if (id) sharedSearch.tokenRouter?.remember(token, id);
      sharedSearch?.posthog?.capture('agent_created', {
        workspaceId: id || 'local',
        props: {
          creation_source: 'dashboard',
          agent_kind: String(agent?.kind || 'other'),
          is_project_scoped: Boolean(agent?.profile && agent.profile !== 'all'),
        },
      });
      sendJson(res, 201, { agent: publicAgent(agent), token });
      return true;
    } catch (err) {
      await store.removeAgent(created.id).catch(() => {});
      await agentPictures.remove(created.id);
      await vault.delete(agentTokenVaultKey(created.id)).catch(() => {});
      throw err;
    }
  }

  const agentLinkMatch = pathname.match(/^\/api\/agents\/([a-z0-9_]+)\/link$/);
  if (agentLinkMatch && method === 'POST') {
    if (!sharedSearch?.agentHandoffs) {
      sendJson(res, 503, { error: 'Agent links are unavailable.' });
      return true;
    }
    const agent = await store.getAgent(agentLinkMatch[1]);
    if (!agent) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    if (agent.enabled === false) {
      sendJson(res, 409, { error: 'Turn this agent on first.' });
      return true;
    }
    const body = await readJsonBody(req);
    const link = sharedSearch.agentHandoffs.create({
      workspaceId: id || null,
      agentId: agent.id,
      name: agent.name,
      agentKind: agent.kind,
      profile: agent.profile || 'all',
      canManage: agent.canManage === true,
      memoryAccess: agent.memoryAccess,
      from: typeof body?.from === 'string' ? body.from : '',
      origin,
    });
    activity.record({ agentId: null, agentName: 'Owner', method: 'agent/invite', target: agent.name, ok: true });
    sendJson(res, 201, {
      url: `${link.setupUrl}#${link.claimCode}`,
      command: link.cliCommand,
      expiresAt: link.expiresAt,
      thisComputerOnly: !personal && !sharedSearch?.hosted,
    });
    return true;
  }
  if (agentLinkMatch && method === 'DELETE') {
    sendJson(res, 200, { ended: Boolean(sharedSearch?.agentHandoffs?.revokeLink(id || null, agentLinkMatch[1])) });
    return true;
  }

  const agentTokenMatch = pathname.match(/^\/api\/agents\/([a-z0-9_]+)\/token$/);
  if (agentTokenMatch && method === 'GET') {
    const agent = await store.getAgent(agentTokenMatch[1]);
    if (!agent) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    const token = await readAgentToken(vault, agent.id);
    if (!token || hashAgentToken(token) !== agent.tokenHash) {
      sendJson(res, 404, { error: 'No token stored. Rotate to create one.' });
      return true;
    }
    sendJson(res, 200, { token });
    return true;
  }

  const agentRotateMatch = pathname.match(/^\/api\/agents\/([a-z0-9_]+)\/rotate$/);
  if (agentRotateMatch && method === 'POST') {
    const existing = await store.getAgent(agentRotateMatch[1]);
    if (!existing) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    const { agent, token } = await issueAgentToken(store, vault, existing.id);
    mcpOAuth?.revokeRefreshTokens({ agentId: existing.id, workspaceId: id || null });
    sharedSearch?.posthog?.capture('agent_key_rotated', {
      workspaceId: id || 'local',
      props: { agent_kind: String(agent?.kind || 'other') },
    });
    if (id) sharedSearch.tokenRouter?.remember(token, id);
    sendJson(res, 200, { agent: publicAgent(agent), token });
    return true;
  }

  // The keys of one agent (frame D2): an opaque id for each key, never its hash or its value.
  const agentKeysMatch = pathname.match(/^\/api\/agents\/([a-z0-9_]+)\/keys(?:\/(key_[0-9a-f]{16}))?$/);
  if (agentKeysMatch && ((method === 'GET' && !agentKeysMatch[2]) || (method === 'DELETE' && agentKeysMatch[2]))) {
    const agent = await store.getAgent(agentKeysMatch[1]);
    if (!agent) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    const keyIdOf = (hash) => `key_${createHash('sha256').update(`loop-agent-key-id\n${hash}`).digest('hex').slice(0, 16)}`;
    const hashes = [...new Set([...(agent.tokenHashes || []), agent.tokenHash].filter(Boolean))];
    if (method === 'GET') {
      const now = Date.now();
      const keys = hashes.map((hash) => {
        const exp = Number(agent.tokenExpiries?.[hash]);
        const issued = Number(agent.tokenIssuedAt?.[hash]);
        return {
          id: keyIdOf(hash),
          createdAt: Number.isFinite(issued) ? new Date(issued).toISOString() : null,
          // Loop does not count the use of each key.
          lastUsedAt: null,
          expiresAt: Number.isFinite(exp) ? new Date(exp).toISOString() : null,
          // An app's sign-in key (OAuth) ends after a time; a key made on the Loop page does not.
          where: Number.isFinite(exp) ? 'oauth' : 'key',
          live: !Number.isFinite(exp) || exp > now,
          current: hash === agent.tokenHash,
          ...(hash === agent.tokenHash && agent.tokenHint ? { hint: agent.tokenHint } : {}),
          ...(agent.tokenPlaces?.[hash] ? { computer: agent.tokenPlaces[hash] } : {}),
        };
      });
      sendJson(res, 200, { keys });
      return true;
    }
    const hash = hashes.find((h) => keyIdOf(h) === agentKeysMatch[2]);
    if (!hash) {
      sendJson(res, 404, { error: 'This key is not there any more.' });
      return true;
    }
    const oauthKey = Number.isFinite(Number(agent.tokenExpiries?.[hash]));
    const updated = await store.revokeAgentTokenHash(agent.id, hash);
    if (!updated) {
      sendJson(res, 404, { error: 'This key is not there any more.' });
      return true;
    }
    const hasOtherKeys = Boolean(updated.tokenHash) || (Array.isArray(updated.tokenHashes) && updated.tokenHashes.length > 0);
    // An app's sign-in key also ends its refresh family, so the app cannot get a new key without a new sign-in.
    if (oauthKey && agent.oauthClientId) {
      mcpOAuth?.revokeRefreshTokens({
        agentId: agent.id,
        clientId: agent.oauthClientId,
        workspaceId: id || null,
        accessTokenHash: hash,
        fallbackAllForAgent: !hasOtherKeys,
      });
    }
    // The copy of the key that Loop keeps for the agent page, when it is this key.
    const kept = await vault.getInternal(agentTokenVaultKey(agent.id)).catch(() => null);
    if (kept && hashAgentToken(kept) === hash) await vault.delete(agentTokenVaultKey(agent.id)).catch(() => {});
    activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'agent/key-remove', target: agent.name || agent.id, ok: true });
    broadcastSse('agents', { at: Date.now() });
    sendJson(res, 200, { ok: true, signedOut: !hasOtherKeys });
    return true;
  }

  const agentItemMatch = pathname.match(/^\/api\/agents\/([a-z0-9_]+)$/);
  if (agentItemMatch && method === 'PATCH') {
    const existing = await store.getAgent(agentItemMatch[1]);
    if (!existing) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    const body = await readJsonBody(req);
    const patch = pickAgentFields(body);
    // "Make permanent" (frame D2): only false is allowed. No route makes an agent temporary again.
    if (body?.ephemeral !== undefined) {
      if (body.ephemeral !== false) {
        sendJson(res, 400, { error: 'ephemeral can only be false (make the agent permanent).' });
        return true;
      }
      patch.ephemeral = false;
    }
    // "Let it use all" takes the limit to single tools off, and its Undo puts it back.
    if (body?.toolGrants !== undefined) patch.toolGrants = body.toolGrants;
    const mountsBad = mountsRefusal(patch.mounts);
    if (mountsBad) {
      sendJson(res, 400, mountsBad);
      return true;
    }
    const modeRefusal = await approvalModeRefusal({
      before: existing.approvalMode, after: patch.approvalMode, body, target: `agent:${existing.id}`, guardSetupRefusal, guardPasswordRefusal,
    });
    if (modeRefusal) {
      sendJson(res, modeRefusal.status, modeRefusal.body);
      return true;
    }
    if (body?.picture !== undefined) {
      patch.picture = await agentPictures.save(agentItemMatch[1], body.picture);
    }
    const updated = await store.updateAgent(agentItemMatch[1], patch);
    if (!updated) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    // Owner-made permission edits apply live on every MCP request and must not force OAuth sign-out;
    // revoke refresh tokens only when the agent is disabled or its OAuth client binding changes.
    if (updated.enabled === false || (existing.oauthClientId && updated.oauthClientId !== existing.oauthClientId)) {
      mcpOAuth?.revokeRefreshTokens({ agentId: updated.id, workspaceId: id || null });
    }
    // Re-enabled agent: immediately restore its token route so hosted requests within the 3s rescan cooldown do not 401.
    if (updated.enabled !== false && existing?.enabled === false && id && sharedSearch?.tokenRouter?.remember) {
      const liveTok = await vault.getInternal(agentTokenVaultKey(updated.id)).catch(() => null);
      if (liveTok) sharedSearch.tokenRouter.remember(liveTok, id);
    }
    // Turned off: what it runs now stops too, not only its next call.
    if (updated.enabled === false && existing?.enabled !== false) stopAgents?.([updated.id]);
    // The agents that it made go off too, also when the owner says it again (a first try can stop half way).
    if (patch.enabled === false) await turnOffChildAgents([updated.id]);
    if (body.enabled === false || SURFACE_FIELDS.some((field) => patch[field] !== undefined)) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
    broadcastSse('agents', { at: Date.now() });
    sendJson(res, 200, {
      agent: publicAgent(updated, {
        pictureUrl: await agentPictures.url(updated),
      }),
    });
    return true;
  }

  if (agentItemMatch && method === 'DELETE') {
    const existing = await store.getAgent(agentItemMatch[1]);
    // The agent ends at once: record, token, sign-ins, links, calls, streams, approvals, picture.
    const { done: removed, undo } = existing
      ? await removeWithUndo(store, 'agent', existing.id, () => endAgents([existing.id]))
      : {};
    if (!removed) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    sendJson(res, 200, { removed: true, ...(undo ? { undo } : {}) });
    return true;
  }

  const agentAppMatch = pathname.match(/^\/api\/clients\/(.+)$/);
  if (agentAppMatch && method === 'DELETE') {
    let key;
    try {
      key = decodeURIComponent(agentAppMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid app id.' });
      return true;
    }
    if (key.startsWith(signInRowPrefix)) {
      const name = key.slice(signInRowPrefix.length);
      const known = unfinishedSignIns().some((attempt) => attempt.name.toLowerCase() === name.toLowerCase());
      if (!known || !mcpOAuth.forgetUnfinishedSignIns(name)) {
        sendJson(res, 404, { error: 'That sign-in is in progress or already gone.' });
        return true;
      }
      sendJson(res, 200, { removed: true });
      return true;
    }
    if (!(await clients.forget(key))) {
      sendJson(res, 404, { error: 'App not found.' });
      return true;
    }
    sendJson(res, 200, { removed: true });
    return true;
  }

  if (pathname === '/api/activity' && method === 'GET') {
    const limit = Number(url.searchParams.get('limit') || 100);
    const offset = Number(url.searchParams.get('offset') || 0);
    const agentId = url.searchParams.get('agent') || null;
    const actor = url.searchParams.get('actor') || '';
    const filter = url.searchParams.get('filter') || '';
    const outcome = url.searchParams.get('outcome') || '';
    const before = url.searchParams.get('before') || '';
    const callId = url.searchParams.get('callId') || url.searchParams.get('ref') || '';
    const query = url.searchParams.get('q') || '';
    // One Connection (?connection=), or the Connections that run on one computer (?device=dev_...).
    const connectionId = (url.searchParams.get('connection') || '').trim();
    const deviceId = (url.searchParams.get('device') || '').trim().toLowerCase();
    let connectionIds = null;
    if (connectionId || deviceId) {
      const conns = deviceId ? await store.list() : [];
      const onDevice = deviceId ? conns.filter((c) => parseRelayUrl(c?.url)?.deviceId === deviceId).map((c) => c.id) : null;
      connectionIds = connectionId
        ? (onDevice ? onDevice.filter((cid) => cid === connectionId) : [connectionId])
        : onDevice;
    }
    sendJson(res, 200, await activity.listPage({ agentId, actor, filter, outcome, before, callId, connectionIds, query, limit, offset }));
    return true;
  }

  if (pathname === '/api/import/sources' && method === 'GET') {
    const sources = await discoverSources(store, { loopPort: activePort, loopStdioPath: selfStdioPath || stdioPath, vault });
    sendJson(res, 200, { sources: publicSources(sources) });
    return true;
  }

  if (pathname === '/api/import/sources' && method === 'POST') {
    const body = await readJsonBody(req);
    const wanted = new Set(Array.isArray(body.keys) ? body.keys.map(String) : []);
    if (wanted.size === 0) {
      sendJson(res, 400, { error: 'Choose at least one server to import.' });
      return true;
    }
    // The connection the new accounts join: `serviceKey` for all of them, `serviceKeys` ({ [server key]: key })
    // for one. Each must be a connection of this workspace. Import never changes the agent's own settings.
    const callServiceKey = typeof body.serviceKey === 'string' && body.serviceKey.trim() ? body.serviceKey.trim() : '';
    const perItemKeys = body.serviceKeys && typeof body.serviceKeys === 'object' && !Array.isArray(body.serviceKeys)
      ? body.serviceKeys
      : {};
    for (const key of new Set([callServiceKey, ...Object.values(perItemKeys)])) {
      if (key === '' || key === null || key === undefined) continue;
      if (typeof key !== 'string' || (key.trim() && !(await store.isKnownServiceKey(key)))) {
        sendJson(res, 400, { error: `Unknown connection "${String(key).slice(0, 80)}": choose a connection of this workspace.` });
        return true;
      }
    }
    const sources = await discoverSources(store, { loopPort: activePort, loopStdioPath: selfStdioPath || stdioPath, vault });
    const items = [];
    for (const source of sources) {
      for (const server of source.servers) {
        if (!wanted.has(server.key)) continue;
        if (server.status === 'self' || server.status === 'unsupported') {
          items.push({ name: server.name, label: `${source.label} ${server.name}`, skipReason: server.reason });
          continue;
        }
        const itemServiceKey = typeof perItemKeys[server.key] === 'string' ? perItemKeys[server.key].trim() : '';
        items.push({
          name: server.name,
          label: `${source.label} ${server.name}`,
          candidate: server.candidate,
          enabled: server.enabled,
          warnings: server.warnings,
          ...(server.updateTargetId ? { updateTargetId: server.updateTargetId } : {}),
          ...(itemServiceKey ? { serviceKey: itemServiceKey } : {}),
          // Where Loop found it, for the dashboard (home-relative; never the user's full path).
          source: { agent: source.label, path: homeRelativePath(source.path) },
        });
      }
    }
    const { added, updated = [], skipped } = await importCandidates(store, vault, items, {
      profile: body.profile || 'all',
      policy: getOutboundPolicy(activePort),
      updateExisting: true,
      ...(callServiceKey ? { serviceKey: callServiceKey } : {}),
    });
    for (const u of updated) {
      if (u.entry.enabled === false) await pool.invalidate(u.entry.id);
      else await pool.retire(u.entry.id);
    }
    const syncIds = [...added, ...updated].filter((a) => a.entry.enabled !== false).map((a) => a.entry.id);
    if (syncIds.length) track(syncInBackground(pool, syncIds));
    if (added.length > 0 || updated.length > 0) broadcastMcpNotification('notifications/tools/list_changed');
    // Place fields as on Home (lib/connection-place.mjs); a Loop that is not hosted runs the hub on this computer.
    const placeOptions = { personal, hubOnComputer: !personal };
    sendJson(res, 200, {
      added: added.map((a) => ({ ...sanitizeMcp(a.entry, placeOptions), secretsMoved: a.secretsMoved, warnings: a.warnings })),
      updated: updated.map((u) => ({ ...sanitizeMcp(u.entry, placeOptions), secretsMoved: u.secretsMoved, warnings: u.warnings })),
      skipped,
      secretsMoved: [...added, ...updated].reduce((n, a) => n + a.secretsMoved, 0),
    });
    return true;
  }

  return false;
}
