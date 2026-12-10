#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { connectionReadiness } from './lib/connection-readiness.mjs';
import { vaultCover } from './lib/mcp/handlers/shared.mjs';
import { listNamedActionsForConnection, publicNamedAction } from './lib/named-actions.mjs';
import http from 'node:http';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, watch } from 'node:fs';
import { access, constants as fsConstants } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LOOP, YOU, runAs } from './lib/actor.mjs';
import { parseLoopHost, parseLoopPort } from './lib/json-file-store.mjs';
import { Vault, defaultDataDir, requireHostedVaultKek } from './lib/vault.mjs';
import { CAPTURE_KEY_RE } from './lib/vault-intake.mjs';
import { readBackupStatus } from './lib/backup-status.mjs';
import { AGENT_KINDS, LoopStore, isToolEnabled } from './lib/store.mjs';
import { ConnectionPool } from './lib/mcp-client.mjs';
import { executeApiTransportTool } from './lib/api-transports.mjs';
import { createCredentialRefreshService } from './lib/credential-refresh.mjs';
import { runLentTool, isTokenRejected, rpcError } from './lib/mcp-server.mjs';
import { approvedAddedBy, isNamePending, memoryPinnedBy } from './lib/context-names.mjs';
import { InspectorTraceStore } from './lib/mcp-inspector.mjs';
import { finishOAuthFlow, startOAuthFlow } from './lib/oauth.mjs';
import { inferAgentKind, McpOAuthServer } from './lib/mcp-oauth.mjs';
import { newOAuthAgentDefaults } from './lib/agents/host-identities.mjs';
import { DeviceAuthServer } from './lib/device-auth.mjs';
import { AgentHandoffStore } from './lib/agent-handoff.mjs';
import { AgentPictureStore } from './lib/agent-pictures.mjs';
import { detectInstallableAgents, installLoopIntoAgent } from './lib/agent-installer.mjs';
import { computerImportJobs } from './lib/connect-computer-jobs.mjs';
import { ActivityLog } from './lib/activity.mjs';
import { ClientRegistry } from './lib/clients.mjs';
import {
  agentTokenVaultKey,
  computerNameOf,
  extractBearerToken,
  findAgentByToken,
  generateAgentToken,
  hashAgentToken,
  tokenHint,
  issueAgentToken,
  publicAgent,
} from './lib/agents.mjs';
import {
  guardRequest,
  hasExplicitBearerHeader,
  isBearerMcpCorsPath,
  isLocalDeviceRequest,
  isOAuthPublicCorsPath,
  resolveClientIp,
  SECURITY_HEADERS,
  validateAllowedHosts,
} from './lib/security.mjs';
import { OwnerAuth, PIN_RESET_WINDOW_MS } from './lib/owner.mjs';
import { HAS_CLOUD_EXTENSION, cloud } from './lib/cloud.mjs';
import { workspaceId as deriveIdentityWorkspaceId } from './lib/workspace-id.mjs';
import { fromThisComputer, isPublicDeployment, localProgramsAllowed, ownerComputerWorkspace } from './lib/owner-computer.mjs';
import { LoopConnectClient, parseRelayUrl, relayAccountName } from './lib/loop-connect.mjs';
import { LocalInstallStore, ToolSetupStore, removeSetupOfRemovedProgram } from './lib/tool-setups.mjs';
import { SearchIndex } from './lib/search-index.mjs';
import { assertPersonalStoredConnection } from './lib/personal-upstreams.mjs';
import { buildSelfIdentity, createOutboundPolicy } from './lib/outbound-policy.mjs';
import { admitConnectionWrite } from './lib/connection-admission.mjs';
import { nameAccount } from './lib/connection-whose.mjs';
import { AppPictures, LogoStore } from './lib/logos.mjs';
import { credentialChangeNeeds } from './lib/credential-modes.mjs';
import { discoverConnectedLocalAgents } from './lib/importers.mjs';
import { SkillStore } from './lib/skills.mjs';
import { MemoryStore } from './lib/memory.mjs';
import { TokenRouter } from './lib/storage/token-index.mjs';
import {
  ApprovalQueue,
  PolicyStore,
  vaultItemLeavesGuard,
  vaultItemMode,
  useApprovalFingerprintKey,
} from './lib/policies.mjs';
import {
  PROFILE_CONTROL_RE,
  connectionMatchesProfile,
  normalizeProfileTag,
} from './lib/profiles.mjs';
import {
  formatErrorResponse,
  isRawInternalError,
  readFormOrJsonBody,
  readJsonBody,
  readRawBody,
  resolveLoopPublicOrigin,
  sendJson,
  sendJsonPacked,
  wantsMarkdown,
} from './lib/http/transport.mjs';
import { serverFaultBody, serverFaultOf } from './lib/server-faults.mjs';
import { hostPlaceOf, withHostPlace } from './lib/host-place.mjs';
import { logger } from './lib/http/logger.mjs';
import {
  currentLoopVersion,
  parseReleaseFile,
  readServerBuildInfo,
  resolveReleasesDir,
} from './lib/release.mjs';
import { describeBuiltinSurface } from './lib/mcp/surface-registry.mjs';
import { HOST_TOOL_SPECS } from './lib/mcp/tool-schemas.mjs';
import { createAccessView } from './lib/access-view.mjs';
import { handleOnboardingRoute } from './lib/routes/onboarding.mjs';
import { handleAgentsRoute } from './lib/routes/agents.mjs';
import { handleApprovalsAndPoliciesRoute } from './lib/routes/approvals-and-policies.mjs';
import { handleMemoryAndProfilesRoute } from './lib/routes/memory-and-profiles.mjs';
import { createResultSpill } from './lib/mcp/result-spill.mjs';
import { SpillStore } from './lib/mcp/spill-store.mjs';
import { handleConnectionsAndSkillsRoute } from './lib/routes/connections-and-skills.mjs';
import { handleVaultAndSettingsRoute, isProtectedVaultItem } from './lib/routes/vault-and-settings.mjs';
import { handleCardMakerRoute } from './lib/routes/card-maker.mjs';
import { handleOnePasswordRoute, onePasswordState } from './lib/routes/one-password.mjs';
import { OnePassword, sourceError } from './lib/one-password.mjs';
import { handleInspectorRoute } from './lib/routes/inspector.mjs';
import { handleRemovedRoute } from './lib/routes/removed.mjs';
import { handlePublicShare, handleShareLinksRoute } from './lib/routes/share-links.mjs';
import { handleOnThisMacRoute } from './lib/routes/on-this-mac.mjs';
import { handleSignInPlacesRoute } from './lib/routes/sign-in-places.mjs';
import { handleDeleteLoopRoute } from './lib/routes/delete-loop.mjs';
import { bringLoopBack, deletedLoop, staysOpen } from './lib/deleted-loop.mjs';
import { ShareLinks, copyOf } from './lib/share-links.mjs';
import { Undo } from './lib/undo.mjs';
import {
  handleMcpOAuthPublicRoutes,
  handleOAuthClientAndCallbackRoutes,
  handleOAuthConsentApi,
} from './lib/routes/oauth-consent.mjs';
import {
  handleDeviceAuthApi,
  handleDeviceAuthPublicRoutes,
} from './lib/routes/device-auth.mjs';
import { handleCatalogAndV3Routes } from './lib/catalog-routes.mjs';
import { MetricsCollector } from './lib/metrics.mjs';
import { emitApprovalEvent, McpEventLog } from './lib/mcp/mcp-events.mjs';
import { McpTaskRegistry } from './lib/mcp/mcp-tasks.mjs';
import { McpSubscriptionHub } from './lib/mcp/subscriptions.mjs';
import { createOtelTracerFromEnv } from './lib/otel.mjs';
import {
  classifyErrorCode,
  classifyRouteGroup,
  classifySyncError,
  createPosthogClientFromEnv,
  loadOrCreateLocalAnalyticsKey,
  sanitizeToolName,
} from './lib/posthog.mjs';
import { createPosthogProxyHandler } from './lib/app/posthog-proxy.mjs';
import { closeAllWorkspaceDbs, closeWorkspaceDbsInDir } from './lib/storage/workspace-db.mjs';
import { LegacyMcpSseManager } from './lib/mcp-sse-legacy.mjs';
import { handleRestBridgeRequest } from './lib/rest-bridge.mjs';
import { MemoryCoordinator } from './lib/runtime/memory-coord.mjs';
import { registerProcessLocalCache, unregisterProcessLocalCache } from './lib/runtime/cache-registry.mjs';
import { createDeploymentCapabilities, createWorkspaceCapabilities } from './lib/app/capabilities.mjs';
import { ShutdownOrder, createShutdownCoordinator } from './lib/app/shutdown.mjs';
import { loadEnabledServices, parseEnabledServices } from './lib/services/index.mjs';
import {
  SIGN_IN_ROW_PREFIX,
  buildExportPayload,
  buildProfileRecords,
  decorateMcp,
  deleteConnectionOAuthKeys,
  deriveInviteIdentity,
  isSafeAuthorizeUrl,
  mapOAuthCallbackErrorCode,
  parseProfileQueryParam,
  pickAgentFields,
  sanitizeMcp,
  stripRedactedRecord,
  syncInBackground,
} from './lib/app/helpers.mjs';
import {
  blobConnectOriginForEnv,
  createConnectCliBundleBuilder,
  handleDistributionRoutes,
  handlePublicWebPages,
  servePublic,
} from './lib/app/static-files.mjs';
import { buildHomeFeed } from './lib/app/home-feed.mjs';
import {
  createWorkspaceMcpBridge,
  handleGatewayTransportRoutes,
  handleWorkspaceMcpHttp,
  handleWorkspaceMcpWhoami,
} from './lib/app/mcp-http.mjs';
import { isMainModule } from './lib/main-module.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(here, 'public');

// A workspace is a handler and its own stores, never another listening server.
// What a page of Loop changes shows at once on each page that is open: the name of the live change, or null. The
// routes of the agents, the skills, the notes and the profiles say it themselves.
const LIVE_OF = { mcps: 'connections', vault: 'vault', policies: 'policies', settings: 'settings' };
const ONLY_LOOKS = /\/(?:probe|test|start|reveal|code|capture)$/;
function changedIn(method, pathname) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(method) || !pathname.startsWith('/api/') || ONLY_LOOKS.test(pathname)) return null;
  const part = pathname.split('/')[2];
  return Object.hasOwn(LIVE_OF, part) ? LIVE_OF[part] : null;
}

function createWorkspace(opts, dataDir, id, legacy, mcpOAuth = null, getServerPort = null, sharedSearch = null) {
  let closed = false;
  const personal = !!id;
  const posthog = sharedSearch?.posthog || null;
  const wsAnalyticsKey = id || sharedSearch?.localAnalyticsKey || 'local';
  // On a hosted Loop that is not public, the workspace of the person whose computer this is: it runs
  // local programs for work that the computer itself asks for (lib/owner-computer.mjs).
  const localPrograms = personal && sharedSearch?.ownerWorkspace?.() === id;
  // The skill stub files of the agents on this computer, under the home folder that this server writes
  // (opts.installerHome: an explicit `home` of startServer, else the account that runs Loop; lib/host-place.mjs).
  const syncSkillStubs = () => import('./lib/skill-stubs.mjs')
    .then(({ syncLocalSkillStubs }) => syncLocalSkillStubs(skillStore, hostPlaceOf(opts)))
    .catch(() => {});
  const deploymentCapabilities =
    sharedSearch?.capabilities ||
    createDeploymentCapabilities({
      hosted: Boolean(sharedSearch?.hosted),
      clerkMode: !legacy,
    });
  const workspaceCapabilities = createWorkspaceCapabilities(deploymentCapabilities, {
    personal,
    isLocalOwnerComputer: localPrograms,
    directLoopbackRequest: false,
  });
  const cronServiceEnabled = sharedSearch?.enabledServices ? sharedSearch.enabledServices.has('cron') : true;
  const workerServiceEnabled = sharedSearch?.enabledServices ? sharedSearch.enabledServices.has('worker') : true;
  const stdioPath = personal ? 'stdio.mjs' : path.join(here, 'stdio.mjs');
  // A workspace that starts programs must know Loop's own program by its true path, to refuse it.
  const selfStdioPath = localPrograms ? path.join(here, 'stdio.mjs') : stdioPath;
  const portRef = { current: typeof getServerPort === 'function' ? getServerPort() : getServerPort };
  const setPort = (p) => {
    if (p != null && Number.isFinite(Number(p)) && Number(p) > 0) {
      portRef.current = Number(p);
    }
  };
  const resolvePort = (activePort = null) =>
    activePort ?? portRef.current ?? (typeof getServerPort === 'function' ? getServerPort() : null);
  const getSelfIdentity = (activePort = null) =>
    buildSelfIdentity({ port: resolvePort(activePort), stdioPath: selfStdioPath });
  const getOutboundPolicy = (activePort = null) =>
    createOutboundPolicy({ personal, hosted: Boolean(sharedSearch?.hosted), localPrograms, selfIdentity: getSelfIdentity(activePort) });
  const dynamicSelfIdentity = {
    get port() {
      return resolvePort();
    },
    isSelfUrl: (raw) => getSelfIdentity().isSelfUrl(raw),
    isSelfStdio: (cmd, args) => getSelfIdentity().isSelfStdio(cmd, args),
  };

  const vault = new Vault(dataDir, {
    hosted: Boolean(sharedSearch?.hosted),
    ...(sharedSearch?.vaultKek !== undefined ? { kek: sharedSearch.vaultKek } : {}),
  });
  const isHostedWorkspace = Boolean(personal || sharedSearch?.hosted);
  // 1Password is a program on the computer of the owner: only that computer can ask it, as with every local program.
  const onePassword = new OnePassword();
  const onePasswordHere = () => !isHostedWorkspace || localProgramsAllowed(localPrograms);
  vault.sources = {
    async read(_source, ref) {
      if (!onePasswordHere()) throw sourceError('elsewhere');
      if ((await onePasswordState(vault)).off === true) throw sourceError('off');
      return onePassword.read(ref);
    },
    known: (_source, ref) => onePassword.known(ref),
  };
  const inNodeTest = process.execArgv.includes('--test');
  const store = new LoopStore(dataDir);
  // A deleted profile leaves no session inside it.
  const projectGone = async (project) => {
    if (!project || project === 'all') return;
    await clients.leaveProject(project);
  };
  const skillStore = new SkillStore(dataDir, {
    coverVersionSecrets: () => vaultCover(vault),
    ...(opts.bundledSkillsDir !== undefined ? { bundledDir: opts.bundledSkillsDir } : {}),
    personal,
    hosted: sharedSearch?.hosted,
    stripPaths: personal || sharedSearch?.hosted,
  });
  const memoryStore = new MemoryStore(dataDir);
  const activeMcpRequests = new Map(); // `${sessionId || '__stateless'}::${requestId}` -> { ac, agentId, cancelledByClient }
  // A running call of an Agent that the owner can stop (stopAgentsNow). A call by REST, by the legacy stream
  // or in a batch has no id that the client can cancel, so it gets a key of its own. Returns the release.
  const trackAgentCall = (ac, agentId) => {
    if (!agentId) return () => {};
    const key = `__call:${randomBytes(8).toString('hex')}`;
    const entry = { ac, agentId, cancelledByClient: false };
    activeMcpRequests.set(key, entry);
    return () => {
      if (activeMcpRequests.get(key) === entry) activeMcpRequests.delete(key);
    };
  };
  const accessView = createAccessView({ workspaceId: id || null });
  // The reply of a call that the owner stopped (stopAgentsNow) says why, so that the agent does not try again.
  const replyOfStoppedCall = (signal, msg, reply) => {
    const reason = signal?.aborted ? signal.reason : null;
    if (reason?.code !== 'AGENT_STOPPED' || reply === null || reply === undefined) return reply;
    return rpcError(msg?.id ?? null, -32001, reason.message);
  };
  const policyStore = new PolicyStore(dataDir, {
    listConnections: () => store.list({ clone: false }),
    onChange: ({ ownerConfirmed }) => {
      posthog?.capture('policy_updated', {
        workspaceId: wsAnalyticsKey,
        props: { owner_confirmed: Boolean(ownerConfirmed) },
      });
    },
  });
  store.beforeAgentGoes = (agentId) => {
    approvalQueue.needsYou?.clear('agent_stuck', agentId, agentId);
    return policyStore.deleteAgent(agentId);
  };
  const agentPictures = new AgentPictureStore(dataDir);
  const approvalQueue = new ApprovalQueue({
    dir: dataDir,
    coordinator: sharedSearch?.coordinator || null,
    workspaceId: id || 'local',
    onTelemetry: (eventType, approval) => {
      if (!posthog?.enabled) return;
      const evName = eventType === 'approval.expired' ? 'approval_expired' : eventType === 'approval.consumed' ? 'approval_consumed' : '';
      if (!evName) return;
      posthog.capture(evName, {
        workspaceId: wsAnalyticsKey,
        props: {
          approval_kind: String(approval?.kind || ''),
          status: String(approval?.status || ''),
        },
      });
    },
  });
  // Lexical search only: the embedder and the reranker were removed in Stage 1 (REVAMP_PLAN.md).
  const searchIndex = new SearchIndex(dataDir, {
    embedder: opts.embedder || null,
    hosted: Boolean(sharedSearch?.hosted || personal),
    onTelemetry: (ev) => {
      if (!posthog?.enabled || !ev?.event) return;
      posthog.captureThrottled(`search_tel:${wsAnalyticsKey}:${ev.event}`, 60_000, ev.event, {
        workspaceId: wsAnalyticsKey,
        props: {
          ...(ev.phase ? { phase: String(ev.phase) } : {}),
          ...(ev.fallbackGear ? { fallback_gear: String(ev.fallbackGear) } : {}),
          ...(ev.errorCode ? { error_code: String(ev.errorCode) } : {}),
        },
      });
    },
    ...(opts.searchIndexOptions || {}),
  });
  let searchReindexTimer = null;
  const runSearchReindex = async () => {
    if (closed) return null;
    try {
      const [conns, skills, memories] = await Promise.all([
        store.list({ clone: false }),
        skillStore.list({ includeContent: true }).catch(() => []),
        memoryStore.list().catch(() => []),
      ]);
      return await searchIndex.syncIndex({
        connections: conns,
        skills,
        memories,
      });
    } catch (err) {
      posthog?.captureThrottled(`bg_reindex_fail:${wsAnalyticsKey}`, 5 * 60_000, 'bg_search_reindex_failed', {
        workspaceId: wsAnalyticsKey,
        props: { error_code: classifyErrorCode(err) },
      });
      return null;
    }
  };
  const scheduleSearchReindex = () => {
    if (closed || !searchIndex.embedder?.isAvailable()) return;
    if (searchReindexTimer) return;
    searchReindexTimer = setTimeout(() => {
      searchReindexTimer = null;
      if (!closed) track(runSearchReindex());
    }, 300);
    searchReindexTimer.unref?.();
  };
  let syncBroadcastTimer = null;
  const scheduleConnectionsBroadcast = () => {
    if (syncBroadcastTimer) return;
    syncBroadcastTimer = setTimeout(() => {
      syncBroadcastTimer = null;
      broadcastSse('connections', { at: Date.now() });
    }, 250);
    syncBroadcastTimer.unref?.();
  };
  // Connection logos are found in the background and cached here; a new one refreshes open dashboards.
  const logos = new LogoStore(dataDir, { hosted: Boolean(personal), allowLocalApps: !personal && process.platform === 'darwin' });
  const refreshLogos = (conns) => {
    const list = (Array.isArray(conns) ? conns : [conns]).filter(Boolean);
    if (!list.length) return;
    track(logos.resolveAll(list, { onChange: () => { if (!closed) scheduleConnectionsBroadcast(); } }).catch(() => {}));
  };
  const findWhose = (conn) => {
    track(nameAccount(conn, { store, pool, vault }).then((name) => { if (name && !closed) scheduleConnectionsBroadcast(); }, () => {}));
  };
  const toolSetupStore = new ToolSetupStore(dataDir);
  const localInstallStore = new LocalInstallStore(dataDir);
  const hostedRelayDispatcher =
    sharedSearch?.hosted && sharedSearch?.loopConnectServer
      ? sharedSearch.loopConnectServer.createHostedRelayDispatcher(dataDir, id || 'local', { getConnection: (connId) => store.get(connId) })
      : null;
  let localRelayRef = null;
  const pool = new ConnectionPool(store, vault, {
    personal,
    localPrograms,
    selfIdentity: dynamicSelfIdentity,
    ...(opts.upstreamFetch ? { upstreamFetch: opts.upstreamFetch } : {}),
    // A web API connection with an OAuth grant: a token that a call renews is saved in the connection record.
    apiExecutor: (callOpts) => executeApiTransportTool({ ...callOpts, oauth: { store } }),
    sharedDispatcher: id && sharedSearch?.hosted && sharedSearch.people && cloud?.people?.createSharedDispatcher
      ? cloud.people.createSharedDispatcher({
        people: sharedSearch.people,
        workspaceId: id,
        openWorkspace: (wsId) => sharedSearch.openWorkspace?.(wsId) || null,
        hasPlan: (wsId) => sharedSearch.hasPlan(wsId),
      })
      : null,
    relayDispatcher: hostedRelayDispatcher || {
      handles: (conn) => Boolean(localRelayRef?.handles(conn)),
      listCloudRoutes: () => localRelayRef?.listCloudRoutes?.() || localInstallStore.listCloudRoutes(),
      catalogFor: async (devId) => localRelayRef?.catalogFor(devId) || {},
      callCloudTool: (conn, toolName, args, callOpts) => localRelayRef.callCloudTool(conn, toolName, args, callOpts),
      callTool: (conn, toolName, args, callOpts) => localRelayRef.callTool(conn, toolName, args, callOpts),
    },
    onSync: (updated) => {
      if (closed) return;
      scheduleConnectionsBroadcast();
      // Each account that runs on this computer is in the catalog that Loop gets (lib/loop-connect.mjs).
      if (updated) localConnect?.scheduleCatalog();
      refreshLogos(updated);
      findWhose(updated);
      scheduleSearchReindex();
      if (posthog?.enabled && updated) {
        const failed = Boolean(updated.lastError || (Number(updated.syncFailures) || 0) > 0);
        const safeConnId = sanitizeToolName(updated.id);
        if (failed && Number(updated.syncFailures) <= 1) {
          posthog.capture('connection_sync_failed', {
            workspaceId: wsAnalyticsKey,
            props: {
              ...(safeConnId ? { connection_id: safeConnId } : {}),
              ...(updated.catalogId ? { catalog_id: String(updated.catalogId), is_catalog: true } : { is_catalog: false }),
              transport: String(updated.transport || 'http'),
              ...(updated.hubProvider ? { hub_provider: String(updated.hubProvider) } : {}),
              error_code: classifySyncError(updated.lastError),
              failures: Number(updated.syncFailures) || 1,
            },
          });
        } else if (!failed && updated.syncFailures === 0) {
          posthog.captureThrottled(`conn_sync_ready:${wsAnalyticsKey}:${updated.id}`, 6 * 60 * 60 * 1000, 'connection_sync_ready', {
            workspaceId: wsAnalyticsKey,
            props: {
              ...(safeConnId ? { connection_id: safeConnId } : {}),
              ...(updated.catalogId ? { catalog_id: String(updated.catalogId), is_catalog: true } : { is_catalog: false }),
              transport: String(updated.transport || 'http'),
              ...(updated.hubProvider ? { hub_provider: String(updated.hubProvider) } : {}),
              tool_count: Array.isArray(updated.tools) ? updated.tools.length : 0,
            },
          });
        }
      }
    },
    onCatalogChanged: ({ toolsChanged, resourcesChanged, promptsChanged, skillsChanged }) => {
      if (closed) return;
      if (toolsChanged) {
        broadcastMcpNotification('notifications/tools/list_changed');
        scheduleSearchReindex();
      }
      if (resourcesChanged) broadcastMcpNotification('notifications/resources/list_changed');
      if (promptsChanged) broadcastMcpNotification('notifications/prompts/list_changed');
      if (skillsChanged) {
        scheduleSearchReindex();
        broadcastSse('skills', { at: Date.now() });
      }
    },
  });
  pool.signIns.onChange = () => {
    if (closed) return;
    scheduleConnectionsBroadcast();
    broadcastMcpNotification('notifications/tools/list_changed');
  };
  pool.onReadEvidenceChange = () => { if (!closed) scheduleConnectionsBroadcast(); };
  // Large tool results go to this workspace's spill folder; the agent gets a preview and a handle that
  // loop__inspect type "result" pages (lib/mcp/spill-store.mjs).
  const spillStore = new SpillStore(dataDir);
  pool.resultSpill = createResultSpill({ spillStore, env: opts.storageEnv || process.env });
  vault.onWrite = (before, after) => {
    pool.clearReadEvidence();
    store.history.secretsSaved(before, after);
  };
  // Background token refresh and credential health (lib/credential-refresh.mjs): it renews OAuth tokens
  // before their end and writes what it finds to the connection record, so readiness reads the record
  // and Home calls no provider. It runs while this workspace is loaded.
  const credentialRefresh = createCredentialRefreshService({
    store,
    vault,
    policy: () => getOutboundPolicy(),
    ...(opts.upstreamFetch ? { fetchImpl: opts.upstreamFetch } : {}),
    ...(Number.isFinite(Number(opts.credentialRefreshIntervalMs)) && Number(opts.credentialRefreshIntervalMs) > 0
      ? { intervalMs: Number(opts.credentialRefreshIntervalMs) }
      : {}),
    onChange: () => { if (!closed) scheduleConnectionsBroadcast(); },
    onTelemetry: ({ event, conn, reason, failures, wasAsking }) => {
      if (event === 'credential_refresh_failed' || event === 'credential_refresh_exhausted' || event === 'credential_revoked') {
        sharedSearch?.metrics?.inc?.('oauth_refresh_failures_total');
      }
      posthog?.capture(event, {
        workspaceId: wsAnalyticsKey,
        props: {
          ...(conn?.oauth?.provider ? { provider: String(conn.oauth.provider) } : {}),
          ...(reason ? { reason: String(reason) } : {}),
          ...(Number.isFinite(Number(failures)) ? { failures: Number(failures) } : {}),
          ...(wasAsking !== undefined ? { was_asking: Boolean(wasAsking) } : {}),
        },
      });
    },
  });
  const credentialRefreshEnabled = cronServiceEnabled && (
    opts.credentialRefresh !== undefined
      ? Boolean(opts.credentialRefresh)
      : !inNodeTest && opts.authMode !== 'local-test' && opts.port !== 0
  );
  if (credentialRefreshEnabled) {
    credentialRefresh.start({
      delayMs: Number.isFinite(Number(opts.credentialRefreshDelayMs)) ? Math.max(0, Number(opts.credentialRefreshDelayMs)) : 30_000,
    });
  }
  const connectionRuntimeStatus = (conn) => {
    const appSignIns = pool.signIns.list(conn);
    const readEvidence = pool.readEvidence(conn);
    const namedActions = listNamedActionsForConnection(conn, { appSignIns }).map(publicNamedAction);
    return {
      ...(appSignIns.length ? { appSignIns } : {}),
      ...(readEvidence ? { readEvidence } : {}),
      ...(namedActions.length ? { namedActions } : {}),
    };
  };
  const activity = new ActivityLog(dataDir, {
    writeMirror: !isHostedWorkspace,
    keepsFacts: async () => (await store.getSettings()).activityFacts === true,
    onFirstToolCall: ({ agent, toolName }) => {
      posthog?.capture('mcp_agent_first_call', {
        workspaceId: wsAnalyticsKey,
        props: {
          agent_kind: String(agent?.kind || 'other'),
          is_builtin: Boolean(toolName && toolName.startsWith('loop__')),
        },
      });
    },
  });
  const resolveMcpAgent = (token) => (token ? findAgentByKey(token) : null);
  // MCP 2026-07-28 for this workspace: the open `subscriptions/listen` streams, the MCP tasks of the calls that
  // wait for an approval or a sign-in, and the event log of approvals and the inbox (docs/mcp-protocol.md).
  const mcpSubscriptions = new McpSubscriptionHub();
  const mcpTasks = new McpTaskRegistry({ workspaceId: wsAnalyticsKey });
  const mcpEvents = new McpEventLog({ persistDir: dataDir });
  mcpTasks.onChange((_owner, task) => { mcpSubscriptions.publishTask(task); });
  const wsDispatchRef = {
    id: id || null,
    workspaceId: wsAnalyticsKey,
    dataDir,
    personal,
    store,
    mcpEvents,
    mcpTasks,
    get clients() {
      return clients;
    },
    activity,
    broadcast: (type, data = {}) => {
      if (!closed) broadcastSse(type, { at: Date.now(), ...data });
    },
    get port() {
      return resolvePort();
    },
    get publicOrigin() {
      return sharedSearch?.publicOrigin || null;
    },
    get mcpUrl() {
      const base = sharedSearch?.publicOrigin || `http://127.0.0.1:${resolvePort() || 8799}`;
      return `${base}${id ? `/w/${id}` : ''}/mcp`;
    },
  };
  const unsubscribeApprovalEvents = approvalQueue.onEvent((eventType, approval) => {
    if (posthog?.enabled) {
      const evName =
        eventType === 'approval.requested'
          ? 'approval_requested'
          : eventType === 'approval.decided'
            ? 'approval_decided'
            : eventType === 'approval.expired'
              ? 'approval_expired'
              : eventType === 'approval.consumed'
                ? 'approval_consumed'
                : '';
      if (evName) {
        posthog.capture(evName, {
          workspaceId: wsAnalyticsKey,
          props: {
            approval_kind: String(approval.kind || ''),
            status: String(approval.status || ''),
            ...(approval.decision ? { decision: String(approval.decision) } : {}),
            ...(approval.channel ? { channel: String(approval.channel) } : {}),
          },
        });
      }
    }
    const base = sharedSearch?.publicOrigin || (portRef.current ? `http://127.0.0.1:${portRef.current}` : 'http://127.0.0.1:8799');
    if (!closed) emitApprovalEvent(mcpEvents, eventType, approval, { approveUrl: `${base}/#approvals?id=${encodeURIComponent(approval.id)}` });
  });

  const clients = new ClientRegistry(dataDir);
  const inspectorTrace = new InspectorTraceStore(
    isHostedWorkspace ? { maxEntries: 15, maxPreviewChars: 2000 } : {},
  );
  const pendingInspectorElicitations = new Map(); // elicitId -> { resolve, timer }
  const owner = new OwnerAuth(dataDir);
  const codeShownAt = new Map(); // the key of a login → when its one-time code was shown
  const background = new Set();
  const track = (promise) => {
    background.add(promise);
    promise.finally(() => background.delete(promise));
  };
  // G4a-10: Migrate any legacy inline OAuth secrets out of config.json into Vault on startup.
  track(store.migrateLegacyOAuthSecrets(vault).catch(() => {}));

  // Upstream sign-in: each pending flow is saved in this workspace's own data directory and bound
  // to this workspace, with outbound policy and self-identity enforced in both local and hosted modes.
  const signInOptions = (connUrl = null, activePort = portRef.current) => {
    const policy = getOutboundPolicy(activePort);
    return {
      dataDir,
      workspace: id || 'local',
      vault,
      selfIdentity: policy.selfIdentity,
      // In local finishOAuthFlow (connUrl === null), omit `network` so oauth.mjs binds the
      // network policy to flow.connUrl while still enforcing policy.selfIdentity.
      ...(personal || connUrl ? { network: policy.oauthNetwork(connUrl) } : {}),
    };
  };

  async function finishSignIn(code, state, { iss = undefined, activePort = portRef.current } = {}) {
    const { connId, connUrl, oauth } = await finishOAuthFlow(code, state, vault, {
      ...signInOptions(null, activePort),
      ...(iss !== undefined ? { iss } : {}),
    });
    let prevOAuth = null;
    let rejection = null;
    let updated;
    try {
      updated = await store.updateIf(
        connId,
        (current) => {
          if (connUrl && current.url) {
            let sameOrigin = false;
            try { sameOrigin = new URL(current.url).origin === new URL(connUrl).origin; } catch { sameOrigin = false; }
            if (!sameOrigin) {
              rejection = Object.assign(new Error('This connection changed while you were signing in. Start the sign-in again.'), { status: 400 });
              return false;
            }
          } else if (personal) {
            rejection = Object.assign(new Error('This connection changed while you were signing in. Start the sign-in again.'), { status: 400 });
            return false;
          }
          if (personal) {
            try {
              assertPersonalStoredConnection({ ...current, oauth }, { selfIdentity: getSelfIdentity(activePort) });
            } catch (err) {
              rejection = err?.status ? err : Object.assign(new Error(err?.message || 'Unsupported personal MCP connection.'), { status: 400 });
              return false;
            }
          }
          prevOAuth = current.oauth || null;
          return true;
        },
        {
          oauth,
          authRequired: false,
          signInRejectedCall: false,
          signInBroken: null,
          lastError: null,
        },
      );
      if (rejection) throw rejection;
      if (!updated) {
        throw Object.assign(new Error('This connection no longer exists.'), { status: 404 });
      }
      if (isNamePending(updated)) {
        const approved = await store.update(connId, { addedBy: approvedAddedBy(updated.addedBy) }).catch(() => null);
        if (approved) updated = approved;
      }
    } catch (err) {
      const mintedKeys = [oauth?.accessTokenVaultKey, oauth?.refreshTokenVaultKey, oauth?.clientSecretVaultKey].filter(Boolean);
      if (mintedKeys.length > 0) {
        for (const k of mintedKeys) await vault.delete(k).catch(() => {});
      } else {
        await deleteConnectionOAuthKeys(vault, connId, { oauth });
      }
      throw err;
    }
    if (prevOAuth) {
      const keepKeys = new Set(
        [oauth?.accessTokenVaultKey, oauth?.refreshTokenVaultKey, oauth?.clientSecretVaultKey].filter(Boolean),
      );
      for (const oldKey of [prevOAuth.accessTokenVaultKey, prevOAuth.refreshTokenVaultKey, prevOAuth.clientSecretVaultKey]) {
        if (oldKey && !keepKeys.has(oldKey)) {
          await vault.delete(oldKey).catch(() => {});
        }
      }
    }
    const beforeSeq = toolsBroadcastSeq;
    await pool.retire(connId);
    let syncError = null;
    const syncedFromPool = await pool.sync(connId).catch((err) => {
      syncError = err?.message || 'Could not discover tools.';
      return null;
    });
    const synced = syncedFromPool || (await store.get(connId)) || updated;
    if (toolsBroadcastSeq === beforeSeq) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
    const readiness = connectionReadiness(synced, { tokenRejected: isTokenRejected(synced) });
    const readEvidence = pool.readEvidence(synced);
    const discoveryError = readiness.ready
      ? null
      : (synced.lastError || syncError || readiness.nextStep || readiness.label || 'Could not discover tools.');
    posthog?.capture('oauth_upstream_completed', {
      workspaceId: wsAnalyticsKey,
      props: {
        ok: Boolean(readiness.ready),
        ...(oauth?.provider ? { provider: String(oauth.provider) } : {}),
        ...(oauth?.clientOrigin ? { client_origin: String(oauth.clientOrigin) } : {}),
        state: String(readiness.state || ''),
      },
    });
    return {
      connId,
      ready: Boolean(readiness.ready),
      readiness,
      readEvidence,
      discoveryError,
      mcp: { ...sanitizeMcp(synced), ...connectionRuntimeStatus(synced) },
    };
  }

  async function listConnectedApps(activePort) {
    const [seenApps, localAgents] = await Promise.all([
      clients.list(),
      personal || opts.detectLocalAgents === false
        ? []
        : discoverConnectedLocalAgents({
            home: opts.home,
            loopPort: activePort,
            loopStdioPath: stdioPath,
          }).catch(() => []),
    ]);

    const merged = seenApps.map((app) => ({ ...app, configuredIn: null }));
    for (const loc of localAgents) {
      // The key in its settings says which agent it is, also before it connects for the first time.
      const agentId = (await findAgentByToken(store, loc.token))?.id ?? null;
      const targetName = String(loc.name || '').trim().toLowerCase();
      const existing = merged.find(
        (a) => agentId ? a.agentId === agentId :
          String(a.name || '').trim().toLowerCase() === targetName ||
          String(a.clientName || '').trim().toLowerCase() === String(loc.id || '').toLowerCase(),
      );
      if (existing) {
        existing.configuredIn = loc.configPath;
      } else {
        merged.push({
          key: `config:${loc.id}`,
          name: loc.name,
          clientName: loc.id,
          clientVersion: null,
          agentId,
          transport: loc.transport || 'http',
          configuredIn: loc.configPath,
          firstSeenAt: null,
          lastSeenAt: null,
          sessionsActive: 0,
          sessionsTotal: 0,
        });
      }
    }

    // Sign-ins an app started and never finished, so a half-finished install is visible:
    // on that app's row when it has one, otherwise as a row of its own.
    const attempts = unfinishedSignIns();
    if (attempts.length) {
      const agents = await store.listAgents().catch(() => []);
      const sameApp = (attempt, name) =>
        attempt.kind === 'other'
          ? String(name || '').trim().toLowerCase() === attempt.name.toLowerCase()
          : inferAgentKind(name) === attempt.kind;
      for (const attempt of attempts) {
        // An agent of this kind has a key already: the earlier tries no longer matter.
        const hasKey = agents.some((agent) =>
          attempt.kind === 'other' ? sameApp(attempt, agent.name) : agent.kind === attempt.kind);
        if (hasKey) continue;
        const signIn = { attempts: attempt.attempts, lastAttemptAt: attempt.lastAttemptAt };
        const rows = merged.filter(
          (app) => !app.agentId && (sameApp(attempt, app.name) || sameApp(attempt, app.clientName)),
        );
        if (rows.length) {
          for (const row of rows) row.signIn = signIn;
          continue;
        }
        merged.push({
          key: `${SIGN_IN_ROW_PREFIX}${attempt.name}`,
          name: attempt.name,
          clientName: attempt.kind === 'other' ? attempt.name : attempt.kind,
          clientVersion: null,
          agentId: null,
          transport: 'http',
          configuredIn: null,
          firstSeenAt: null,
          lastSeenAt: null,
          sessionsActive: 0,
          sessionsTotal: 0,
          signIn,
        });
      }
    }

    return merged.sort(
      (a, b) =>
        b.sessionsActive - a.sessionsActive ||
        Date.parse(b.lastSeenAt || 0) - Date.parse(a.lastSeenAt || 0) ||
        String(a.name || '').localeCompare(String(b.name || '')),
    );
  }

  // Local hub only: on a hosted server a registration belongs to no account until one
  // approves it, so it cannot be shown to (or forgotten by) any one of them.
  function unfinishedSignIns() {
    if (!mcpOAuth || personal || mcpOAuth.hostedRoot) return [];
    try {
      return mcpOAuth.unfinishedSignIns();
    } catch {
      return [];
    }
  }

  async function agentsPayload(activePort, endpoint) {
    let vaultError = false;
    const [agents, connected, secrets] = await Promise.all([
      store.listAgents(),
      listConnectedApps(activePort),
      vault.list().catch((err) => {
        console.error('[loop-server] Failed to read vault while listing agents:', err);
        vaultError = true;
        return [];
      }),
    ]);
    const profileData = await buildProfileRecords({
      store,
      skillStore,
      memoryStore,
      vault,
      agents,
      secrets,
    });
    const list = [];
    const nowMs = Date.now();
    for (const a of agents) {
      if (a.ephemeral && a.expiresAt && Date.parse(a.expiresAt) <= nowMs) continue;
      list.push(
        publicAgent(a, {
          pictureUrl: await agentPictures.url(a),
          lastSeenAt: await activity.lastSeenFor(a.id),
        }),
      );
    }
    return {
      agents: list,
      connected,
      totalConnected: connected.length,
      kinds: AGENT_KINDS,
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
      secrets: secrets.map((x) => ({
        key: x.key,
        description: x.description,
        type: x.type,
        approval: x.approval,
        profiles: x.profiles,
      })),
      ...(vaultError ? { vaultError: true } : {}),
      localHooksAvailable: !personal,
      endpoint,
      port: activePort,
      stdioPath,
    };
  }

  const bootId = String(sharedSearch?.bootId || '').trim() || randomBytes(8).toString('hex');
  const workspaceInstanceId = randomBytes(8).toString('hex');
  const sseClients = new Map(); // response -> a function that checks its session is still valid
  const coordinator = sharedSearch?.coordinator || null;
  const sseChannel = `ws:${id || 'local'}:dashboard-events`;
  let sseUnsubscribe = null;
  let sseSubGen = 0;
  const writeLocalSse = (eventName, data) => {
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const [client, active] of sseClients) {
      try {
        if (!active()) {
          sseClients.delete(client);
          client.end();
          continue;
        }
        client.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
  };
  const ensureSseSubscription = () => {
    if (!coordinator || sseUnsubscribe || closed) return;
    const gen = ++sseSubGen;
    void coordinator
      .subscribe(sseChannel, (msg) => {
        if (closed || !msg || typeof msg !== 'object') return;
        if (msg.origin && msg.origin === coordinator.instanceId) return;
        if (typeof msg.eventName === 'string') writeLocalSse(msg.eventName, msg.data);
      })
      .then((unsub) => {
        if (closed || gen !== sseSubGen || sseClients.size === 0) {
          return Promise.resolve(unsub?.()).catch(() => {});
        }
        sseUnsubscribe = unsub;
        return undefined;
      })
      .catch(() => {});
  };
  const releaseSseSubscription = () => {
    sseSubGen += 1;
    const unsub = sseUnsubscribe;
    sseUnsubscribe = null;
    if (unsub) void Promise.resolve(unsub()).catch(() => {});
  };
  const broadcastSse = (eventName, data) => {
    writeLocalSse(eventName, data);
    if (coordinator && !closed) {
      void coordinator
        .publish(sseChannel, { origin: coordinator.instanceId, eventName, data })
        .catch(() => {});
    }
  };
  const mcpSseClients = new Map(); // sessionId -> Set<{ res, agentId, heartbeat }>
  const legacySse = new LegacyMcpSseManager();
  const pendingElicitations = new Map(); // rpcId -> { sessionId, agentId, resolve, timer }
  let toolsBroadcastSeq = 0;
  const cancelPendingElicitationsForSession = (sessionId) => {
    if (!sessionId) return;
    for (const [rpcId, entry] of [...pendingElicitations.entries()]) {
      if (entry.sessionId !== sessionId) continue;
      clearTimeout(entry.timer);
      entry.resolve(null);
      pendingElicitations.delete(rpcId);
    }
  };
  const cancelAllPendingElicitations = () => {
    for (const [rpcId, entry] of [...pendingElicitations.entries()]) {
      clearTimeout(entry.timer);
      entry.resolve(null);
      pendingElicitations.delete(rpcId);
    }
  };
  const sendSessionMcpSseEvent = (sessionId, payload) => {
    if (!sessionId) return false;
    const set = mcpSseClients.get(sessionId);
    if (!set || set.size === 0) return false;
    const wire = `event: message\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const entry of [...set]) {
      if (entry.res.writableEnded || entry.res.destroyed) {
        removeMcpSseEntry(sessionId, entry);
        continue;
      }
      try {
        entry.res.write(wire);
        return true;
      } catch {
        removeMcpSseEntry(sessionId, entry);
        try { entry.res.end(); } catch { /* ignore */ }
      }
    }
    return false;
  };
  const removeMcpSseEntry = (sessionId, entry) => {
    clearInterval(entry.heartbeat);
    const set = mcpSseClients.get(sessionId);
    if (!set) return;
    set.delete(entry);
    if (set.size === 0) mcpSseClients.delete(sessionId);
  };
  const broadcastMcpNotification = (method) => {
    if (method === 'notifications/tools/list_changed') {
      scheduleSearchReindex();
    }
    if (closed) return;
    if (method === 'notifications/tools/list_changed') toolsBroadcastSeq += 1;
    // The `subscriptions/listen` streams that opted in to this type (MCP 2026-07-28), with their subscription id.
    mcpSubscriptions.publishListChanged(method);
    if (mcpSseClients.size === 0) return;
    const payload = `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', method })}\n\n`;
    for (const [sid, set] of [...mcpSseClients.entries()]) {
      for (const entry of [...set]) {
        if (entry.res.writableEnded || entry.res.destroyed) {
          removeMcpSseEntry(sid, entry);
          continue;
        }
        try {
          entry.res.write(payload);
        } catch {
          removeMcpSseEntry(sid, entry);
          try { entry.res.end(); } catch { /* ignore */ }
        }
      }
    }
  };
  const closeMcpSseSession = (sessionId) => {
    cancelPendingElicitationsForSession(sessionId);
    if (!sessionId) return;
    const set = mcpSseClients.get(sessionId);
    if (!set) return;
    mcpSseClients.delete(sessionId);
    for (const entry of [...set]) {
      clearInterval(entry.heartbeat);
      try {
        if (!entry.res.writableEnded && !entry.res.destroyed) entry.res.end();
      } catch {
        // ignore
      }
    }
  };
  // Stops what these Agents run now: their calls, their open streams, and the questions that wait for
  // their client. The Agents stay (an Agent that the owner turns off). Returns how many things stopped.
  function stopAgentsNow(agentIds, { reason = 'The owner turned this agent off in Loop.' } = {}) {
    const gone = agentIds instanceof Set ? agentIds : new Set(agentIds || []);
    let stopped = 0;
    for (const entry of activeMcpRequests.values()) {
      if (!gone.has(entry.agentId)) continue;
      try { entry.ac.abort(Object.assign(new Error(reason), { code: 'AGENT_STOPPED' })); stopped += 1; } catch { /* already stopped */ }
    }
    for (const [sid, set] of [...mcpSseClients.entries()]) {
      if ([...set].some((entry) => gone.has(entry.agentId))) {
        closeMcpSseSession(sid);
        stopped += 1;
      }
    }
    stopped += legacySse.closeForAgents(gone);
    for (const agentId of gone) {
      mcpSubscriptions.closeFor(`agent:${agentId}`);
      // A call of this agent that waits as an MCP task must not run after the agent is off.
      stopped += mcpTasks.endFor(`agent:${agentId}`);
    }
    for (const [rpcId, entry] of [...pendingElicitations.entries()]) {
      if (!gone.has(entry.agentId)) continue;
      clearTimeout(entry.timer);
      entry.resolve(null);
      pendingElicitations.delete(rpcId);
      stopped += 1;
    }
    return stopped;
  }

  // Ends Agents at once: an Agent the owner removes, the Agents of a Guest who leaves or is removed from a
  // Share, the Agents of a deleted Project (arch-v2 step 2.3). First no new call can start (the record,
  // the token, OAuth sign-ins and agent links go); then what runs stops (calls, streams, questions to the
  // client); then what waits for the owner ends (approvals, Offers). Returns how many Agents existed.
  async function endAgentsNow(agentIds, { reason = 'The owner removed this agent from Loop.' } = {}) {
    const ids = [...new Set((Array.isArray(agentIds) ? agentIds : []).filter((x) => typeof x === 'string' && x))];
    if (ids.length === 0) return 0;
    const gone = new Set(ids);
    let existed = 0;
    for (const agentId of ids) {
      if (await store.removeAgent(agentId).catch(() => null)) existed += 1;
      await vault.delete(agentTokenVaultKey(agentId)).catch(() => {});
      try { mcpOAuth?.revokeRefreshTokens?.({ agentId, workspaceId: id || null }); } catch { /* sign-ins of this agent end with its record */ }
      try { sharedSearch?.agentHandoffs?.revokeLink?.(id || null, agentId); } catch { /* the link ends with its agent */ }
    }
    stopAgentsNow(gone, { reason });
    for (const approval of approvalQueue.listPending()) {
      if (gone.has(approval.agentId)) {
        try { approvalQueue.deny(approval.id); } catch { /* it was decided meanwhile */ }
      }
    }
    for (const agentId of ids) {
      await clients.forget(`agent:${agentId}`).catch(() => {});
      await agentPictures.remove(agentId).catch(() => {});
    }
    broadcastSse('agents', { at: Date.now() });
    if (existed > 0) {
      posthog?.capture('agent_deleted', {
        workspaceId: wsAnalyticsKey,
        props: { agent_count: existed },
      });
    }
    return existed;
  }

  // The owner deleted this Loop (lib/deleted-loop.mjs): what runs, waits or is open in it ends now.
  async function endEverything() {
    stopAgentsNow((await store.listAgents()).map((agent) => agent.id), { reason: 'The owner deleted this Loop.' });
    for (const approval of approvalQueue.listPending()) {
      try { approvalQueue.deny(approval.id); } catch { /* it was decided meanwhile */ }
    }
    broadcastSse('settings', { at: Date.now() }); // the pages of who is signed out end with it
    if (id) sharedSearch?.shutWorkspace?.(id);
  }

  // The Agent of the key of a call, or null.
  const findAgentByKey = (token) => findAgentByToken(store, token);

  const closeAllMcpSse = () => {
    cancelAllPendingElicitations();
    for (const sid of [...mcpSseClients.keys()]) {
      closeMcpSseSession(sid);
    }
    // Each `subscriptions/listen` and `events/stream` request gets its closing result before its stream ends.
    mcpSubscriptions.closeAll();
    mcpTasks.close();
    mcpEvents.close();
  };
  // A connection left Loop. An account of a computer: the Loop that keeps the records of the computers notes it,
  // so that the next catalog of the computer does not add it again (lib/loop-connect.mjs). A connection of Loop
  // itself that was the copy of such an account: that link ends.
  const relayAccountRemoved = sharedSearch?.hosted && sharedSearch?.loopConnectServer
    ? async (conn) => {
        const parsed = parseRelayUrl(conn?.url);
        if (!parsed) return sharedSearch.loopConnectServer.unlinkTwin(dataDir, conn?.id).catch(() => false);
        return sharedSearch.loopConnectServer.markRelayAccountRemoved(dataDir, parsed.deviceId, parsed.connId, {
          removed: true, name: relayAccountName(conn),
        });
      }
    : null;

  // What was removed can come back for 30 days: each remove of the person or of an agent goes through it.
  store.undo = new Undo({
    store, memoryStore, skillStore, vault, policyStore, toolSetupStore, agentPictures, logos,
    relayOf: (conn) => parseRelayUrl(conn?.url),
    // An account of a computer: the next catalog of the computer keeps it again. False when the computer is gone.
    relayBack: async (conn) => {
      const parsed = relayAccountRemoved && parseRelayUrl(conn?.url);
      return !parsed || sharedSearch.loopConnectServer.markRelayAccountRemoved(dataDir, parsed.deviceId, parsed.connId, { removed: false });
    },
    shareLinkGone: (kind, itemId, isGone) => sharedSearch?.shareLinks?.links.gone(id || 'local', kind, itemId, isGone),
  });
  const appIsBack = async (connId) => {
    const conn = await store.get(connId);
    const parsed = relayAccountRemoved && parseRelayUrl(conn?.url);
    if (parsed) track(sharedSearch.loopConnectServer.requestDeviceCatalog(parsed.deviceId));
    else if (conn && !conn.authRequired) track(syncInBackground(pool, [connId]));
    localConnect?.scheduleCatalog?.();
  };

  const notifyCatalogChange = (change = null) => {
    if (closed) return;
    // An agent removed a connection (lib/mcp/handlers/save.mjs): the same steps as after a removal on the page
    // (DELETE /api/mcps/:id in lib/routes/connections-and-skills.mjs).
    if (change && typeof change === 'object' && change.action === 'delete' && change.removedConnection && typeof change.removedConnection === 'object') {
      const gone = change.removedConnection;
      if (relayAccountRemoved) track(Promise.resolve().then(() => relayAccountRemoved(gone)).catch(() => {}));
      track(removeSetupOfRemovedProgram({ toolSetupStore, store, conn: gone, relayOf: (c) => parseRelayUrl(c?.url) }).catch(() => false));
    }
    if (typeof change === 'string' && change.startsWith('notifications/')) {
      broadcastMcpNotification(change);
      return;
    }
    if (!change || typeof change !== 'object') {
      broadcastMcpNotification('notifications/tools/list_changed');
      return;
    }
    if (typeof change.method === 'string' && change.method.startsWith('notifications/')) {
      broadcastMcpNotification(change.method);
      return;
    }
    const toolsChanged = change.toolsChanged ?? change.tools;
    const resourcesChanged = change.resourcesChanged ?? change.resources;
    const promptsChanged = change.promptsChanged ?? change.prompts;
    if (toolsChanged) broadcastMcpNotification('notifications/tools/list_changed');
    if (resourcesChanged) broadcastMcpNotification('notifications/resources/list_changed');
    if (promptsChanged) broadcastMcpNotification('notifications/prompts/list_changed');
    if (change.skillId && (!isHostedWorkspace || localPrograms) && process.env.LOOP_NO_SKILL_STUBS !== '1') {
      syncSkillStubs();
    }
    if (
      toolsChanged === undefined &&
      resourcesChanged === undefined &&
      promptsChanged === undefined
    ) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
  };
  const unsubscribeApprovals = approvalQueue.subscribe((pending) => {
    broadcastSse('approvals', { count: pending.length });
  });
  // An open Vault form is a key request on the Needs you list: the page reads the list again when one opens or closes.
  const unsubscribeCaptureForms = typeof vault?.onCaptureFormsChange === 'function'
    ? vault.onCaptureFormsChange(() => broadcastSse('approvals', { count: approvalQueue.listPending().length }))
    : () => {};
  const unsubscribeClients = clients.subscribe(() => {
    broadcastSse('agents', { at: Date.now() });
  });
  const unsubscribeActivity = activity.subscribe((entry) => {
    broadcastSse('activity', { agentId: entry?.agentId || null, at: entry?.at || new Date().toISOString() });
  });
  const unsubscribeMemory = memoryStore.subscribe(({ was, now }) => {
    if (was || now) store.history.noteSaved(was, now);
    broadcastSse('memory', { at: Date.now() });
    scheduleSearchReindex();
  });
  let reloadTimer = null;
  let startupSyncTimer = null;
  let publicWatcher = null;
  // Connections are re-synced when the workspace is used, not on a clock: one sweep shortly after
  // the workspace loads, then one whenever a signed-in request arrives and the last sweep is older
  // than the interval. A workspace nobody is using does no background work and holds no timer.
  const autoSyncEnabled = workerServiceEnabled && (opts.autoSync !== undefined ? Boolean(opts.autoSync) : opts.authMode !== 'local-test' && opts.port !== 0);
  const sweepIntervalMs = Number.isFinite(Number(opts.autoSyncIntervalMs)) ? Math.max(1000, Number(opts.autoSyncIntervalMs)) : 30 * 60 * 1000;
  let lastSweepAt = Date.now();
  const sweepStaleConnections = () => {
    lastSweepAt = Date.now();
    // The sweep is Loop's own work on this computer, whatever request or timer set it off. It only
    // refreshes connections that are already saved, and a local program is saved from this computer.
    const sweep = () => pool.syncStale();
    track((localPrograms ? fromThisComputer(true, sweep) : sweep()).catch(() => {}));
  };
  const sweepIfDue = () => {
    if (autoSyncEnabled && !closed && Date.now() - lastSweepAt >= sweepIntervalMs) sweepStaleConnections();
  };
  if (autoSyncEnabled) {
    const startDelay = Number.isFinite(Number(opts.autoSyncDelayMs)) ? Math.max(0, Number(opts.autoSyncDelayMs)) : 1200;
    startupSyncTimer = setTimeout(() => {
      startupSyncTimer = null;
      if (!closed) {
        sweepStaleConnections();
        scheduleSearchReindex();
      }
    }, startDelay);
    startupSyncTimer.unref?.();
  } else if (searchIndex.embedder?.isAvailable()) {
    scheduleSearchReindex();
  }
  try {
    if (!personal) publicWatcher = watch(publicDir, { persistent: false }, () => {
      if (reloadTimer) clearTimeout(reloadTimer);
      reloadTimer = setTimeout(() => {
        reloadTimer = null;
        broadcastSse('reload', Date.now());
      }, 80);
    });
  } catch {
    publicWatcher = null;
  }

  // Guard. The owner's yes counts only with the Vault PIN, checked for this one request.
  // The PIN never signs in, and the sign-in password never opens Vault or Guard. The wire field stays `password`.
  // Each of these answers null to go on, or what to send back.
  async function guardSetupRefusal() {
    if (await owner.hasPin()) return null;
    return { status: 409, body: { code: 'guard_no_password', error: 'Guard needs a Vault PIN. Set one up in Settings, under Vault PIN.' } };
  }

  const wrongPin = async () => ({ code: 'guard_password', error: 'Wrong PIN.', triesLeft: await owner.pinTriesLeft() });

  async function guardPasswordRefusal(body, target) {
    const refusal = await guardSetupRefusal();
    if (refusal) return refusal;
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!password) return { status: 403, body: { code: 'guard_password', error: 'Enter your Vault PIN.' } };
    if (await owner.verifyVault(password)) return null;
    activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'approval/approve', target, ok: false, error: 'wrong PIN' });
    return { status: 403, body: await wrongPin() };
  }

  /**
   * Replaces a forgotten Vault PIN after the caller proved a fresh sign-in. Every Guard request that waits is
   * cancelled: a yes to it needs the PIN, and the person who reset the PIN may not be the owner.
   */
  async function resetVaultPin(next) {
    await owner.resetPin(String(next ?? ''));
    let cancelled = 0;
    for (const approval of approvalQueue.listPending()) {
      if (!approval?.guard) continue;
      try {
        approvalQueue.deny(approval.id);
        cancelled += 1;
      } catch { /* it was decided meanwhile */ }
    }
    activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'vault/pin-reset', target: 'vault-pin', ok: true, ...(cancelled ? { note: `${cancelled} Guard request(s) cancelled` } : {}) });
    return { changed: true, vaultPinSet: true, cancelledGuardRequests: cancelled };
  }

  /**
   * A Step-up credential (lib/credential-modes.mjs) is a Guard step for each use. To set one needs a Vault PIN;
   * to leave one needs the PIN, as leaving Guard does. Returns undefined when the change has no Step-up part.
   */
  async function credentialGuardRefusal(before, body) {
    if (body?.credential === undefined) return undefined;
    const needs = credentialChangeNeeds(before, body.credential);
    if (needs === 'guard') return guardSetupRefusal();
    if (needs === 'password') return guardPasswordRefusal(body, 'credential');
    return undefined;
  }

  /** A Vault item that goes onto Guard needs a password to exist; one that leaves it needs the password. */
  async function vaultGuardRefusal(key, body) {
    const before = await vault.getMeta(key);
    const stepUpRefusal = await credentialGuardRefusal(before?.credential, body);
    if (stepUpRefusal) return stepUpRefusal;
    const protectedBefore = isProtectedVaultItem(await policyStore.get(), before);
    const touchesSensitive =
      body.value !== undefined ||
      body.otp !== undefined ||
      body.allowedSinks !== undefined ||
      body.kind !== undefined ||
      body.argBindings !== undefined ||
      body.dayLimit !== undefined ||
      body.profiles !== undefined ||
      body.projects !== undefined;
    if (protectedBefore && touchesSensitive) {
      return guardPasswordRefusal(body, `vault:${key}`);
    }
    // The PIN keeps every secret: without it, nobody replaces one, sends it to another place or lets it pay more.
    const replaces = body.value === undefined
      ? ['otp', 'allowedSinks', 'kind', 'argBindings', 'dayLimit'].some((field) => body[field] !== undefined)
      : body.overwrite === true;
    if (before && replaces && (await owner.hasPin())) return guardPasswordRefusal(body, `vault:${key}`);
    if (body.approval === 'guard') return guardSetupRefusal();
    if (body.approval === undefined && body.type === undefined) return null;
    if (!before) return null;
    const after = { type: body.type ?? before.type, approval: body.approval ?? before.approval };
    if (!vaultItemLeavesGuard(await policyStore.get(), before, after)) return null;
    return guardPasswordRefusal(body, `vault:${key}`);
  }

  /** "Always allow" never takes anything off Guard: the one request runs, the rule stays. */
  async function alwaysAllowRule(patch) {
    try {
      await policyStore.update(patch);
      return true;
    } catch (err) {
      if (err?.code === 'guard_password') return false;
      throw err;
    }
  }

  // Lets AppWorkspaces drop this workspace from memory once it has been unused for a while: nothing
  // may be going on in it (requests, open dashboards, syncs, calls, approvals waiting for an answer).
  let inFlight = 0;
  let lastUsedAt = Date.now();
  const isIdle = (idleMs, now = Date.now()) =>
    !closed && inFlight === 0 && sseClients.size === 0 && mcpSseClients.size === 0 && mcpSubscriptions.size === 0 && mcpTasks.size === 0 && background.size === 0 &&
    now - lastUsedAt >= idleMs && pool.isIdle() && approvalQueue.listPending().length === 0;

  async function handle(req, res, activePort, identity = null) {
    setPort(activePort);
    inFlight += 1;
    lastUsedAt = Date.now();
    res.once('close', () => {
      inFlight -= 1;
      lastUsedAt = Date.now();
    });
    const origin = resolveLoopPublicOrigin(req, activePort);
    const paired = localConnect ? await localConnect.pairing() : null;
    const endpoint = paired ? paired.cloudUrl + '/mcp' : `${origin}${id ? `/w/${id}` : ''}/mcp`;

    try {
      const url = new URL(req.url, `http://127.0.0.1:${activePort}`);
      const pathname = (id && url.pathname === `/w/${id}/mcp`)
        ? '/mcp'
        : (id && url.pathname === `/w/${id}/mcp/whoami`)
          ? '/mcp/whoami'
          : url.pathname;
      const method = req.method;

      // Import from the agents on this computer (/api/import/sources, /api/on-this-mac) reads their files here. A
      // hosted workspace may do it only when it may already start programs on this computer: the three checks of
      // lib/owner-computer.mjs (server not public, the workspace that restored this computer's Loop, and a
      // request this computer sent straight to itself). Every other hosted request keeps the refusal.
      const agentImport = pathname === '/api/import/sources' || /^\/api\/on-this-mac(?:\/|$)/.test(pathname);
      if (isHostedWorkspace && ((agentImport && !localProgramsAllowed(localPrograms === true)) || pathname === '/api/memory/import/sources' ||
          /\/tools\/test$/.test(pathname))) {
        return sendJson(res, 403, { error: 'This operation is only available in the local device workspace.' });
      }

      if (legacy) {
      // Owner sign-in. Everything under /api/ except these needs a signed-in session.
      if (pathname === '/api/auth/status' && method === 'GET') {
        const mine = owner.isSignedIn(req);
        const gone = mine ? deletedLoop(dataDir) : null;
        const signedIn = mine && !gone;
        const ownerName = signedIn ? ((await store.getSettings().catch(() => null))?.ownerName || '') : '';
        return sendJson(res, 200, {
          setUp: await owner.isSetUp(),
          signedIn,
          ...(gone ? { deleted: { until: gone.until } } : {}),
          ...(signedIn ? {
            name: ownerName,
            vaultPinSet: await owner.hasPin(),
            vaultPinDigits: await owner.pinDigits(),
            vaultPinOff: await owner.pinOff(),
            ...(posthog?.enabled ? { analyticsId: posthog.analyticsId(wsAnalyticsKey) } : {}),
          } : {}),
        });
      }

      if (pathname === '/api/auth/setup' && method === 'POST') {
        const body = await readJsonBody(req);
        const token = await owner.setup(String(body.password ?? ''));
        posthog?.capture('workspace_created', {
          workspaceId: wsAnalyticsKey,
          props: { hosted: false, workspace_kind: 'local' },
        });
        return sendJson(res, 200, { signedIn: true }, { 'Set-Cookie': owner.cookie(token) });
      }

      if (pathname === '/api/auth/login' && method === 'POST') {
        const body = await readJsonBody(req);
        const token = await owner.login(String(body.password ?? ''));
        return sendJson(res, 200, { signedIn: true }, { 'Set-Cookie': owner.cookie(token) });
      }

      if (pathname === '/api/auth/logout' && method === 'POST') {
        const saved = owner.logout(req);
        const headers = { 'Set-Cookie': owner.clearCookie() };
        if (!saved) {
          return sendJson(res, 500, {
            code: 'sign_out_not_saved',
            signedIn: false,
            error: 'Loop could not save the sign-out to disk. Try again.',
          }, headers);
        }
        return sendJson(res, 200, { signedIn: false }, headers);
      }

      if ((pathname.startsWith('/api/') || pathname === '/events' || pathname === '/oauth/callback') && !owner.isSignedIn(req)) {
        return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
      }
      if (pathname === '/api/auth/password' && method === 'POST') {
        const body = await readJsonBody(req);
        try {
          const token = await owner.changePassword(String(body.current ?? ''), String(body.next ?? ''));
          return sendJson(res, 200, { changed: true }, { 'Set-Cookie': owner.cookie(token) });
        } catch (err) {
          if (err?.code === 'sign_out_not_saved') {
            return sendJson(res, 500, { code: 'sign_out_not_saved', error: err.message }, { 'Set-Cookie': owner.clearCookie() });
          }
          throw err;
        }
      }
      if (pathname === '/api/auth/bring-back' && method === 'POST') {
        await bringLoopBack(dataDir);
        return sendJson(res, 200, { signedIn: true });
      }
      if (pathname.startsWith('/api/auth/places') && handleSignInPlacesRoute(req, res, { pathname, method, owner, broadcastSse })) return;

      // A forgotten Vault PIN: the sign-in password, typed again now, is the fresh sign-in.
      if (pathname === '/api/auth/vault-pin/reset' && method === 'POST') {
        const body = await readJsonBody(req);
        if (!(await owner.verify(String(body.password ?? '')))) {
          activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'vault/pin-reset', target: 'vault-pin', ok: false, error: 'wrong password' });
          return sendJson(res, 403, { code: 'fresh_sign_in', error: 'Wrong sign-in password.' });
        }
        return sendJson(res, 200, await resetVaultPin(body.next));
      }

      } else if ((pathname.startsWith('/api/') || pathname === '/events' || pathname === '/oauth/callback') && !identity) {
        return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
      }

      // The owner is using the dashboard.
      if (pathname.startsWith('/api/') || pathname === '/events') sweepIfDue();

      if (pathname === '/api/auth/delete-loop') {
        return await handleDeleteLoopRoute(req, res, {
          method, id, legacy, identity, paired, dataDir, owner, store, skillStore, memoryStore, vault, activity,
          guardPasswordRefusal, sharedSearch, stopHere: endEverything,
        });
      }

      if (!legacy && pathname === '/api/auth/vault-password' && method === 'POST') {
        const body = await readJsonBody(req);
        await owner.setVaultPassword(String(body.current ?? ''), String(body.next ?? ''));
        return sendJson(res, 200, { changed: true });
      }

      // Sets or changes the Vault PIN (both modes). Changing an existing PIN needs the current PIN; never signs in.
      // Never emit analytics for Vault PIN or Vault secret reveal operations.
      if (pathname === '/api/auth/vault-pin' && method === 'POST') {
        const body = await readJsonBody(req);
        try {
          await owner.setPin(String(body.current ?? ''), String(body.next ?? ''));
        } catch (err) {
          if (err?.code === 'fresh_sign_in') return sendJson(res, 403, { code: 'fresh_sign_in', error: err.message });
          if (err?.status !== 401) throw err;
          return sendJson(res, 401, { error: err.message, triesLeft: await owner.pinTriesLeft() });
        }
        return sendJson(res, 200, { changed: true, vaultPinSet: true });
      }
      if (pathname === '/api/auth/vault-pin/off' && method === 'POST') {
        const body = await readJsonBody(req);
        const done = await owner.turnPinOff(String(body.password ?? ''));
        activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'vault/pin-off', target: 'vault-pin', ok: done, ...(done ? {} : { error: 'wrong PIN' }) });
        return done ? sendJson(res, 200, { changed: true, vaultPinSet: false, vaultPinOff: true }) : sendJson(res, 403, await wrongPin());
      }

      // Showing a secret value, or the one-time code of a login, always needs the owner's Vault PIN again (never the
      // sign-in password). An owner who turned the PIN off sees what is not on Guard without it.
      const revealMatch = pathname.match(/^\/api\/vault\/([^/]+)\/(reveal|code)$/);
      if (revealMatch && method === 'POST') {
        let key;
        try {
          key = decodeURIComponent(revealMatch[1]);
        } catch {
          return sendJson(res, 400, { error: 'Invalid secret key encoding.' });
        }
        const body = await readJsonBody(req);
        const open = (await owner.pinOff()) && !isProtectedVaultItem(await policyStore.get(), await vault.getMeta(key));
        if (!open && !(await owner.hasPin())) {
          return sendJson(res, 409, { code: 'guard_no_password', error: 'Set up a PIN in Settings, under Vault PIN.' });
        }
        const ok = open || (await owner.verifyVault(String(body.password ?? '')));
        if (!ok || key.startsWith('__')) {
          activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'secret/reveal', target: key, ok: false, error: ok ? 'reserved' : 'wrong PIN' });
          return ok ? sendJson(res, 400, { error: 'This secret is managed by Loop.' }) : sendJson(res, 401, await wrongPin());
        }
        let value;
        let now;
        try {
          if (revealMatch[2] === 'code') now = await vault.code(key);
          else value = await vault.get(key);
        } catch (err) {
          if (err?.code !== 'VAULT_SOURCE') throw err;
          return sendJson(res, 409, { code: 'vault_source', error: err.message });
        }
        if (revealMatch[2] === 'code') {
          if (!now) return sendJson(res, 404, { error: 'There is no one-time code for this login.' });
          // An open page asks again for each new code: one line in the activity is enough.
          if (Date.now() - (codeShownAt.get(key) || 0) > 15 * 60 * 1000) {
            codeShownAt.set(key, Date.now());
            activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'secret/reveal', target: key, ok: true });
          }
          return sendJson(res, 200, now);
        }
        if (value === null) return sendJson(res, 404, { error: 'Secret not found.' });
        activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'secret/reveal', target: key, ok: true });
        return sendJson(res, 200, { key, value });
      }

      if (pathname === '/events' && method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-store',
          Connection: 'keep-alive',
          'X-Loop-Workspace-Instance': workspaceInstanceId,
        });
        res.write(`event: hello\ndata: ${bootId}\n\n`);
        const active = identity ? () => identity.expiresAt > Date.now() : () => owner.isSignedIn(req);
        const timer = identity ? setTimeout(() => res.end(), Math.max(1, Math.min(3600000, identity.expiresAt - Date.now()))) : null;
        timer?.unref();
        sseClients.set(res, active);
        if (sseClients.size === 1) ensureSseSubscription();
        req.on('close', () => {
          clearTimeout(timer);
          sseClients.delete(res);
          if (sseClients.size === 0) releaseSseSubscription();
        });
        return;
      }

      if (paired && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
        const shared = /^\/api\/(?:memory|skills|tasks|vault|profiles|defaults|agents|policies|setup|shares?|on-this-mac)(?:\/|$)/.test(pathname);
        const deviceAction = pathname === '/api/agents/install';
        if (shared && !deviceAction) {
          return sendJson(res, 409, { code: 'USE_CLOUD_WORKSPACE', cloudUrl: paired.cloudUrl,
            error: 'Open ' + paired.cloudUrl + ' to edit the shared workspace.' });
        }
      }
      const what = changedIn(method, pathname);
      if (what) res.once('finish', () => { if (res.statusCode < 400) broadcastSse(what, { at: Date.now() }); });
      // Agent self-inspection endpoint: returns caller identity and scope without any secret values.
      if (pathname === '/mcp/whoami' && method === 'GET') {
        return await handleWorkspaceMcpWhoami(req, res, {
          url,
          legacy,
          personal,
          store,
          accessView,
          resolveMcpAgent,
        });
      }

      // Single Loop MCP Gateway endpoint
      if (pathname === '/mcp') {
        return await handleWorkspaceMcpHttp(req, res, {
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
          selfStdioPath,
          isClosed: () => closed,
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
          mcpSubscriptions,
          mcpTasks,
          mcpEvents,
          ws: wsDispatchRef,
          pendingElicitations,
          resolveMcpAgent,
          sweepIfDue,
          trackAgentCall,
          stopAgents: stopAgentsNow,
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
        });
      }

      // A Loop on one computer: the link holds the list, and opens the Loop on the computer of the person.
      if (!id && (pathname === '/api/people' || pathname.startsWith('/api/people/'))) {
        if (cloud?.people?.handleLocalPeople) {
          return await cloud.people.handleLocalPeople({ req, res, pathname, method, ctx: peopleContext, origin, readJsonBody, sendJson });
        }
        if (pathname === '/api/people' && method === 'GET') {
          return sendJson(res, 200, { available: false, local: true, owner: '', canAdd: false, people: [], invites: [], from: [] });
        }
        return sendJson(res, 404, { error: 'People sharing is available in hosted Loop Cloud.' });
      }

      if (
        pathname === '/api/agents' ||
        pathname.startsWith('/api/agents/') ||
        pathname.startsWith('/api/clients/') ||
        pathname === '/api/activity' ||
        pathname === '/api/import/sources'
      ) {
        if (await handleAgentsRoute(req, res, {
          pathname, url, method, id, dataDir, opts, origin, endpoint, activePort, stdioPath,
          // Import from the agents on this computer leaves Loop's own program out: it needs its true path.
          selfStdioPath,
          personal, paired, localConnect, sharedSearch, store, vault, pool, clients, activity,
          agentPictures, mcpOAuth, agentsPayload, listConnectedApps, issueOAuthAgentToken,
          pickAgentFields, guardSetupRefusal, guardPasswordRefusal, unfinishedSignIns,
          signInRowPrefix: SIGN_IN_ROW_PREFIX, getOutboundPolicy, syncInBackground, sanitizeMcp,
          track, broadcastSse, broadcastMcpNotification, endAgents: endAgentsNow, stopAgents: stopAgentsNow,
        })) return;
      }

      if (
        pathname === '/api/approvals' ||
        pathname.startsWith('/api/approvals/') ||
        pathname === '/api/policies' ||
        pathname === '/api/policies/check'
      ) {
        if (await handleApprovalsAndPoliciesRoute(req, res, {
          pathname, method, store, skillStore, policyStore, vault, memoryStore,
          approvalQueue, activity, guardSetupRefusal, guardPasswordRefusal, vaultGuardRefusal, alwaysAllowRule,
          // "Always allow" on a call that waits because "Other computers" of a computer account is Ask
          // (lib/loop-connect.mjs): only the Loop that keeps the records of the computers can set the level.
          allowOtherComputers: sharedSearch?.hosted && sharedSearch?.loopConnectServer
            ? async (connId) => {
                const parsed = parseRelayUrl((await store.get(connId))?.url);
                if (!parsed) return false;
                await sharedSearch.loopConnectServer.setRelayAccountLevel({
                  wsCtx: connectContext, deviceId: parsed.deviceId, connId: parsed.connId, remoteAccess: 'remote_auto',
                });
                return true;
              }
            : null,
          // The computers and whether each is online now, for the "could not reach" rows of Needs you.
          listComputers: sharedSearch?.hosted && sharedSearch?.loopConnectServer
            ? () => sharedSearch.loopConnectServer.getDevicesInfo(dataDir)
            : null,
          broadcastSse,
        })) return;
      }

      if (
        pathname === '/api/profiles' ||
        pathname.startsWith('/api/profiles/') ||
        pathname === '/api/memory' ||
        pathname.startsWith('/api/memory/') ||
        pathname === '/api/defaults' ||
        pathname.startsWith('/api/defaults/') ||
        pathname === '/api/capability-map'
      ) {
        if (await handleMemoryAndProfilesRoute(req, res, {
          pathname, url, method, id, origin, sharedSearch, store, vault, skillStore, memoryStore,
          buildProfileRecords, parseProfileQueryParam, projectGone,
          broadcastSse, broadcastMcpNotification, pool, personal, localPrograms, accessView,
          policyStore, outboundPolicy: getOutboundPolicy(activePort), selfIdentity: getSelfIdentity(activePort),
          scheduleSearchReindex, syncInBackground, track,
          listPlaces: sharedSearch?.hosted && sharedSearch?.loopConnectServer
            ? () => sharedSearch.loopConnectServer.getDevicesInfo(dataDir)
            : null,
        })) return;
      }

      if (pathname === '/api/removed' || pathname.startsWith('/api/removed/')) {
        if (await handleRemovedRoute(req, res, {
          pathname, method, undo: store.undo, policyStore, guardPasswordRefusal, broadcastSse, notifyCatalogChange, appIsBack,
        })) return;
      }

      if (pathname === '/api/on-this-mac' || pathname === '/api/on-this-mac/add') {
        if (await handleOnThisMacRoute(req, res, {
          pathname, method, searchIndex, broadcastSse, broadcastMcpNotification,
          here: { dir: dataDir, skillStore, memoryStore, home: opts.installerHome || opts.home, env: opts.installerEnv },
        })) return;
      }

      if (pathname === '/api/shares' || pathname.startsWith('/api/shares/') || pathname.startsWith('/api/share/')) {
        if (await handleShareLinksRoute(req, res, {
          pathname, url, method, origin, workspaceId: id || 'local', shareLinks: sharedSearch?.shareLinks || null, copyHere,
        })) return;
      }

      // Copy on Loop: a second account that runs in Loop Cloud; the one on this computer stays as it is.
      // Answers { ok: true, connectionId } or { ok: false, error, code }.
      const copyToCloudMatch = pathname.match(/^\/api\/local\/mcps\/([a-z0-9_]+)\/copy-to-cloud$/);
      if (copyToCloudMatch) {
        if (method !== 'POST') return sendJson(res, 405, { ok: false, error: 'Method not allowed.' }, { Allow: 'POST' });
        if (!(await store.get(copyToCloudMatch[1]))) {
          return sendJson(res, 404, { ok: false, error: 'Connection not found.', code: 'NOT_FOUND' });
        }
        if (!localConnect || typeof localConnect.copyToCloud !== 'function') {
          return sendJson(res, 409, {
            ok: false,
            error: 'Copy on Loop needs Loop on a computer that is paired with Loop Cloud. This Loop has no Loop Cloud to copy to.',
            code: 'NOT_AVAILABLE',
          });
        }
        try {
          // { signInOnLoop: true }: an account that signs in on this computer gets a copy with no sign-in, and
          // the owner signs in on Loop one time.
          const copyBody = await readJsonBody(req).catch(() => ({}));
          return sendJson(res, 200, await localConnect.copyToCloud(copyToCloudMatch[1], { signInOnLoop: copyBody?.signInOnLoop === true }));
        } catch (err) {
          if (!err?.code || !err?.status) throw err;
          return sendJson(res, err.status, { ok: false, error: err.publicMessage || err.message, code: err.code });
        }
      }

      if (
        pathname === '/api/catalog' ||
        pathname.startsWith('/api/catalog/') ||
        pathname === '/api/mcps/import-api' ||
        pathname === '/api/access-sets' ||
        pathname.startsWith('/api/access-sets/') ||
        pathname === '/api/services' ||
        pathname.startsWith('/api/services/') ||
        pathname === '/api/setup/status'
      ) {
        const handledV3 = await handleCatalogAndV3Routes({
          req,
          res,
          url,
          pathname,
          method,
          store,
          vault,
          pool,
          activity,
          personal,
          selfIdentity: getSelfIdentity(activePort),
          outboundPolicy: getOutboundPolicy(activePort),
          sanitizeMcp: (conn) => sanitizeMcp(conn, { personal, localPrograms: localPrograms === true, hubOnComputer: !personal }),
          origin,
          startUpstreamOAuth: async (conn) =>
            startOAuthFlow(conn, `${origin}/oauth/callback`, {
              network: getOutboundPolicy(activePort).oauthNetwork(conn.url),
              selfIdentity: getSelfIdentity(activePort),
              dataDir,
              workspace: id || 'local',
              vault,
            }),
          readJsonBody,
          sendJson,
          broadcast: (type, data = {}) => broadcastSse(type, { at: Date.now(), ...data }),
          toolsChanged: () => broadcastMcpNotification('notifications/tools/list_changed'),
          scheduleSearchReindex,
          posthog,
          workspaceId: wsAnalyticsKey,
          // "Someone else signs in" for a new app from the Catalog (POST /api/catalog/:id/connect-link).
          connectLinks: sharedSearch?.connectLinks || null,
          appPictures: sharedSearch?.appPictures || null,
          linkWorkspaceId: id || 'local',
          ownerName: (await store.getSettings().catch(() => null))?.ownerName || identity?.name || 'Owner',
          // The Services view: where each account runs.
          localPrograms: localPrograms === true,
          listDevices: sharedSearch?.hosted && sharedSearch?.loopConnectServer
            ? async () => (await sharedSearch.loopConnectServer.getDevicesInfo(dataDir))?.devices || []
            : null,
          // Copy on Loop: only a Loop that is not hosted and is linked to Loop Cloud (no network call).
          copyToLoopLinked: localConnect && typeof localConnect.canCopyToCloud === 'function'
            ? () => localConnect.canCopyToCloud()
            : null,
          memoryStore,
        });
        if (handledV3) return;
      }

      // Overview
      if (pathname === '/api/overview' && method === 'GET') {
        const [settings, mcps, secrets, agents, skills, memories, policies, apps] =
          await Promise.all([
            store.getSettings(),
            store.list(),
            vault.list(),
            store.listAgents(),
            skillStore.list(),
            memoryStore.list(),
            policyStore.get(),
            listConnectedApps(activePort),
          ]);
        const profileData = await buildProfileRecords({
          store,
          skillStore,
          memoryStore,
          vault,
          mcps,
          skills,
          memories,
          secrets,
          agents,
        });

        let toolsTotal = 0;
        let toolsEnabled = 0;
        for (const m of mcps) {
          const tools = Array.isArray(m.tools) ? m.tools : [];
          const disabled = new Set(Array.isArray(m.disabledTools) ? m.disabledTools : []);
          toolsTotal += tools.length;
          if (m.enabled) {
            for (const t of tools) {
              if (!disabled.has(t.name)) toolsEnabled += 1;
            }
          }
        }

        const pendingApprovals = approvalQueue.listPending().length;
        const logoMap = await logos.publicMap();
        refreshLogos(mcps);
        const home = await buildHomeFeed({ activity, secrets });

        const cloudRoutes = !personal ? await localInstallStore.listCloudRoutes().catch(() => []) : [];
        const localStatus = localConnect ? await localConnect.getStatus().catch(() => ({ linked: false })) : null;
        const toolSetups = localConnect
          ? await localConnect.listToolSetupsForThisComputer().catch(() => [])
          : await toolSetupStore.list().catch(() => []);
        const connectDevicesInfo = sharedSearch?.hosted && sharedSearch?.loopConnectServer
          ? await sharedSearch.loopConnectServer.getDevicesInfo(dataDir).catch(() => ({ devices: [], defaultDeviceId: null }))
          : null;

        // Place and Copy on Loop (lib/connection-place.mjs): a Loop that is not hosted runs the hub on this
        // computer; `cloudLinked` reads only the saved link, never the network.
        const cloudLinked = localConnect && typeof localConnect.canCopyToCloud === 'function'
          ? await localConnect.canCopyToCloud()
          : false;
        const placeOptions = { personal, localPrograms, hubOnComputer: !personal, cloudLinked };
        const decoratedMcps = mcps.map((m) => ({ ...decorateMcp(m, policies, { ...placeOptions, devices: connectDevicesInfo?.devices || null }), ...connectionRuntimeStatus(m), logo: logoMap[m.id] || null }));
        const seenMcpIds = new Set(decoratedMcps.map((m) => m.id));
        for (const r of cloudRoutes) {
          if (!r || seenMcpIds.has(r.id)) continue;
          const virtualConn = {
            id: r.id,
            name: r.name,
            description: r.description || '',
            transport: r.transport || 'http',
            url: r.url || `https://cloud.useloop.sh/c/${r.cloudConnId || r.id}`,
            home: 'cloud',
            cloudRouted: true,
            profiles: r.profiles || ['all'],
            enabled: r.enabled !== false,
            tools: Array.isArray(r.tools) ? r.tools : [],
            lastSyncAt: r.movedAt || null,
          };
          decoratedMcps.push({ ...decorateMcp(virtualConn, policies, placeOptions), logo: logoMap[r.id] || null });
        }

        return await sendJsonPacked(req, res, 200, {
          endpoint,
          port: activePort,
          stdioPath,
          settings: legacy ? settings : { ...settings, requireAgentToken: true },
          profiles: profileData.profiles,
          profileRecords: profileData.profileRecords,
          pendingApprovals,
          policies,
          toolSetups,
          localConnectLinked: Boolean(localStatus?.linked),
          ...(localStatus?.linked ? { cloudWorkspaceUrl: localStatus.cloudUrl, localDeviceId: localStatus.deviceId } : {}),
          ...(connectDevicesInfo ? { connectDevices: connectDevicesInfo.devices, defaultDeviceId: connectDevicesInfo.defaultDeviceId } : {}),
          ...(id && sharedSearch?.hosted && sharedSearch.people && cloud?.people?.fromViews
            ? { from: await cloud.people.fromViews(sharedSearch.people, { id, peopleContext }).catch(() => []) }
            : {}),
          stats: {
            connectionsTotal: decoratedMcps.length,
            connectionsEnabled: decoratedMcps.filter((m) => m.enabled).length,
            connectionsHealthy: decoratedMcps.filter((m) => m.readiness.ready).length,
            toolsTotal,
            toolsEnabled,
            skillsTotal: skills.length,
            memoryTotal: memories.length,
            // Only the owner's pins put a note in the startup context; an agent's pin is a request that waits for them.
            memoryPinned: memories.filter((m) => memoryPinnedBy(m) === 'owner').length,
            memoryPinRequests: memories.filter((m) => memoryPinnedBy(m) === 'agent').length,
            vaultSecrets: secrets.length,
            agentsTotal: apps.length,
            agentsActive: apps.filter((a) => a.sessionsActive > 0).length,
            agentKeysTotal: agents.length,
            agentKeysEnabled: agents.filter((a) => a.enabled).length,
            pendingApprovals,
          },
          // ?schemas=0: no input schemas of the tools, which are most of this answer and which only "Try it" needs.
          mcps: url.searchParams.get('schemas') === '0'
            ? decoratedMcps.map((m) => (Array.isArray(m.tools) ? { ...m, tools: m.tools.map(({ inputSchema, ...tool }) => tool) } : m))
            : decoratedMcps,
          agents: apps,
          agentKeys: await Promise.all(
            agents.map(async (a) => ({
              ...publicAgent(a),
              pictureUrl: await agentPictures.url(a),
              lastSeenAt: await activity.lastSeenFor(a.id),
            })),
          ),
          home,
        });
      }

      if (
        (pathname.startsWith('/api/mcps/') && pathname.endsWith('/connect-links')) ||
        (pathname.startsWith('/api/mcps/') && pathname.endsWith('/connect-link-notice/dismiss')) ||
        pathname.startsWith('/api/connect-links/')
      ) {
        if (!cloud?.routes?.connectLinks?.handleOwnerConnectLinkRoute) {
          return sendJson(res, 404, { error: 'Connect Links are available in hosted Loop Cloud.' });
        }
        const ownerDisplay = (await store.getSettings().catch(() => null))?.ownerName || identity?.name || 'Owner';
        if (await cloud.routes.connectLinks.handleOwnerConnectLinkRoute(req, res, {
          pathname, method, id, origin, activePort,
          ownerName: ownerDisplay,
          store, vault, pool, activity,
          connectLinks: sharedSearch?.connectLinks || null,
          getOutboundPolicy, scheduleConnectionsBroadcast, sanitizeMcp,
        })) return;
      }

      if (
        pathname === '/api/skills' ||
        pathname.startsWith('/api/skills/') ||
        pathname === '/api/mcps' ||
        pathname.startsWith('/api/mcps/') ||
        pathname === '/oauth/callback'
      ) {
        if (await handleConnectionsAndSkillsRoute(req, res, {
          pathname, url, method, origin, endpoint, activePort, personal, localPrograms, legacy,
          store, vault, pool, skillStore, memoryStore, policyStore, toolSetupStore,
          localInstallStore, localConnect, logos, searchIndex, activity, parseProfileQueryParam,
          buildProfileRecords, decorateMcp, connectionRuntimeStatus,
          refreshLogos, sanitizeMcp, getOutboundPolicy, getSelfIdentity, signInOptions,
          isSafeAuthorizeUrl, mapOAuthCallbackErrorCode, finishSignIn,
          getToolsBroadcastSeq: () => toolsBroadcastSeq, scheduleSearchReindex,
          scheduleConnectionsBroadcast, track, broadcastSse, broadcastMcpNotification, credentialGuardRefusal, approvalQueue,
          posthog, workspaceId: wsAnalyticsKey, syncSkillStubs,
          // The owner removed a connection from Loop (see relayAccountRemoved above).
          relayAccountRemoved,
          listPlaceDevices: sharedSearch?.hosted && sharedSearch?.loopConnectServer
            ? async () => (await sharedSearch.loopConnectServer.getDevicesInfo(dataDir))?.devices || []
            : null,
        })) return;
      }

      if (pathname === '/api/onboarding' && await handleOnboardingRoute(req, res, {
        pathname, method, dataDir, workspaceId: id || 'local', mcpUrl: endpoint, hosted: Boolean(sharedSearch?.hosted), store, activity,
        onOwnerNameChange: (name) => sharedSearch?.onOwnerNameChange?.(id || 'local', name),
        posthog,
      })) return;

      if (pathname.startsWith('/api/vault/sources/privacy')) {
        if (await handleCardMakerRoute(req, res, { pathname, method, url, vault, owner, guardPasswordRefusal, broadcastSse })) return;
      }
      if (pathname.startsWith('/api/vault/sources/1password')) {
        if (await handleOnePasswordRoute(req, res, { pathname, method, vault, store, policyStore, onePassword, onePasswordHere, guardPasswordRefusal, broadcastSse })) return;
      }

      if (
        pathname === '/api/vault' ||
        pathname.startsWith('/api/vault/') ||
        pathname === '/api/search/status' ||
        pathname === '/api/search/reindex' ||
        pathname === '/api/settings' ||
        pathname === '/api/export' ||
        pathname === '/api/restore'
      ) {
        if (await handleVaultAndSettingsRoute(req, res, {
          pathname, url, method, id, endpoint, activePort, stdioPath, personal, legacy,
          sharedSearch, store, activity, vault, pool, skillStore, memoryStore, policyStore, searchIndex,
          parseProfileQueryParam, buildProfileRecords, vaultGuardRefusal, guardSetupRefusal, guardPasswordRefusal,
          runSearchReindex, buildExportPayload, stripRedactedRecord, getOutboundPolicy,
          syncInBackground, sanitizeMcp, track, broadcastSse, broadcastMcpNotification,
          onOwnerNameChange: (name) => sharedSearch?.onOwnerNameChange?.(id || 'local', name),
        })) return;
      }

      if (pathname.startsWith('/api/inspector/')) {
        if (await handleInspectorRoute(req, res, {
          pathname, url, method, id, opts, origin, endpoint, activePort, stdioPath, selfStdioPath, personal,
          sharedSearch, isClosed: () => closed, store, vault, pool, clients, activity,
          skillStore, memoryStore, spillStore, policyStore,
          approvalQueue, searchIndex,
          mcpOAuth, inspectorTrace, pendingInspectorElicitations,
          projectGone,
          getOutboundPolicy, notifyCatalogChange, scheduleSearchReindex,
          scheduleConnectionsBroadcast, sanitizeMcp, broadcastSse, accessView,
        })) return;
      }

      if (method !== 'GET' && method !== 'HEAD') {
        return sendJson(res, 405, { error: 'Method not allowed.' });
      }

      return sendJson(res, 404, { error: 'Not found.' });
    } catch (err) {
      if (res.writableEnded) return;
      if (res.headersSent) {
        try { res.end(); } catch { /* ignore */ }
        return;
      }
      const { status, message, extraHeaders, fields } = formatErrorResponse(err);
      sendJson(res, status, { error: message, ...(fields || {}) }, extraHeaders);
    }
  }

  async function close({ isCurrentOwner = () => true, dbGeneration = null } = {}) {
    if (closed) return;
    closed = true;
    owner.close();
    mcpTasks.close();
    await localConnect?.close().catch(() => {});
    unsubscribeApprovals();
    unsubscribeCaptureForms();
    unsubscribeApprovalEvents();
    unsubscribeClients();
    unsubscribeActivity();
    unsubscribeMemory();
    if (reloadTimer) {
      clearTimeout(reloadTimer);
      reloadTimer = null;
    }
    if (syncBroadcastTimer) {
      clearTimeout(syncBroadcastTimer);
      syncBroadcastTimer = null;
    }
    if (startupSyncTimer) {
      clearTimeout(startupSyncTimer);
      startupSyncTimer = null;
    }
    await credentialRefresh.stop().catch(() => {});
    if (searchReindexTimer) {
      clearTimeout(searchReindexTimer);
      searchReindexTimer = null;
    }
    if (publicWatcher) {
      publicWatcher.close();
      publicWatcher = null;
    }
    releaseSseSubscription();
    for (const client of sseClients.keys()) {
      try {
        client.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
    cancelAllPendingElicitations();
    for (const [elicitId, entry] of [...pendingInspectorElicitations.entries()]) {
      pendingInspectorElicitations.delete(elicitId);
      clearTimeout(entry.timer);
      entry.resolve(null);
    }
    closeAllMcpSse();
    legacySse.closeAll();
    await approvalQueue.close().catch(() => {});
    await pool.closeAll().catch(() => {});
    await Promise.allSettled([...background]);
    await searchIndex.close().catch(() => {});
    await activity.flush().catch(() => {});
    await clients.flush().catch(() => {});
    if (isCurrentOwner()) {
      closeWorkspaceDbsInDir(dataDir, { generation: dbGeneration });
    }
  }

  const agentOfClient = (agents, clientId) =>
    clientId ? agents.find((a) => a.enabled !== false && a.oauthClientId === clientId) || null : null;
  const agentForClient = async (clientId) => agentOfClient(await store.listAgents(), clientId);

  async function revokeOAuthAccessToken(clientId, token) {
    const tokenHash = hashAgentToken(token);
    const agent = await store.revokeOAuthToken(clientId, tokenHash);
    if (!agent) return;
    const hasOtherTokens = Boolean(agent.tokenHash) || (Array.isArray(agent.tokenHashes) && agent.tokenHashes.length > 0);
    mcpOAuth?.revokeRefreshTokens({
      agentId: agent.id,
      clientId,
      workspaceId: id || null,
      accessTokenHash: tokenHash,
      fallbackAllForAgent: !hasOtherTokens,
    });
    await vault.delete(agentTokenVaultKey(agent.id), null, { expectedValue: token });
    activity.record({ agentId: agent.id, agentName: agent.name, method: 'oauth/revoke', target: agent.name, ok: true });
    broadcastSse('agents', { at: Date.now() });
  }

  async function revokeAllOAuthAccessTokens(agentId, clientId = null) {
    const agent = await store.revokeAllOAuthAgentTokens(agentId, clientId);
    if (!agent) return;
    await vault.delete(agentTokenVaultKey(agent.id)).catch(() => {});
    activity.record({ agentId: agent.id, agentName: agent.name, method: 'oauth/replay-revoke', target: agent.name, ok: true });
    broadcastSse('agents', { at: Date.now() });
  }

  async function renewOAuthAgentToken(clientId, { agentId = null, expectedRightsDigest = null, accessTtlMs = undefined } = {}) {
    lastUsedAt = Date.now();
    const token = generateAgentToken();
    const agent = await store.renewOAuthAgentToken({
      agentId,
      clientId,
      expectedRightsDigest,
      accessTtlMs,
      tokenHash: hashAgentToken(token),
      tokenHint: tokenHint(token),
      appSignIns: (conn) => pool.signIns.list(conn),
    }, (boundId) => vault.set(agentTokenVaultKey(boundId), token, 'Loop agent token'));
    activity.record({
      agentId: agent.id,
      agentName: agent.name,
      method: 'oauth/refresh',
      target: agent.name,
      ok: true,
    });
    broadcastSse('agents', { at: Date.now() });
    return { agent, token };
  }

  async function issueOAuthAgentToken(clientName, clientId = null, options = {}) {
    lastUsedAt = Date.now();
    const cleanName = String(clientName || 'MCP Client').replace(/\s+/g, ' ').trim().slice(0, 80) || 'MCP Client';
    const cleanClientId = typeof clientId === 'string' && clientId.trim() ? clientId.trim() : null;
    const requestedProfile =
      typeof options?.profile === 'string' && !PROFILE_CONTROL_RE.test(options.profile)
        ? normalizeProfileTag(options.profile) || 'all'
        : 'all';
    const requestedAccess = options?.access && typeof options.access === 'object' ? options.access : null;
    const token = generateAgentToken();
    const agentKind = inferAgentKind(cleanName);
    const agent = await store.bindOAuthAgent({
      name: cleanName, kind: agentKind, clientId: cleanClientId,
      profile: requestedProfile, access: requestedAccess,
      newAgentDefaults: newOAuthAgentDefaults(agentKind),
      ...(options?.accessTtlMs !== undefined ? { accessTtlMs: options.accessTtlMs } : {}),
      ...(options?.computer ? { computer: options.computer } : {}),
      // The Owner chose on the consent page to reconnect this agent (store.bindOAuthAgent checks it again).
      ...(typeof options?.existingAgentId === 'string' && options.existingAgentId ? { existingAgentId: options.existingAgentId } : {}),
      tokenHash: hashAgentToken(token), tokenHint: tokenHint(token),
      appSignIns: (conn) => pool.signIns.list(conn),
    }, (agentId) => vault.set(agentTokenVaultKey(agentId), token, 'Loop agent token'));
    activity.record({
      agentId: options?.byOwner ? null : agent.id,
      agentName: agent.name,
      method: 'oauth/token',
      target: agent.name,
      ok: true,
    });
    // A bot set up from a template keeps the template and its release on its own record.
    const tagged = options?.template ? await store.updateAgent(agent.id, { template: options.template }).catch(() => null) : null;
    broadcastSse('agents', { at: Date.now() });
    return { agent: tagged || agent, token };
  }

  const getProfileData = () => buildProfileRecords({ store, skillStore, memoryStore, vault });

  // What somebody who opens an agent's link sees before they add it: what the owner shared with it.
  async function agentLinkView(agent) {
    const profile = normalizeProfileTag(agent.profile) || 'all';
    const [mcps, skills, secrets, policies] = await Promise.all([
      store.list(),
      skillStore.list({ profile }).catch(() => []),
      vault.list().catch(() => []),
      policyStore.get(),
    ]);
    const picked = (list, allowed) => (Array.isArray(allowed) ? list.filter((item) => allowed.includes(item.id)) : list);
    const connections = picked(mcps.filter((m) => connectionMatchesProfile(m, profile)), agent.allowedConnections);
    return {
      name: agent.name,
      kind: agent.kind,
      picture: agent.picture,
      pictureUrl: await agentPictures.url(agent),
      connections: connections.map((m) => m.name || m.id).sort((a, b) => a.localeCompare(b)).slice(0, 2),
      connectionCount: connections.length,
      futureConnections: !Array.isArray(agent.allowedConnections),
      // The skills of the owner; Loop's own guides come with every agent.
      skillCount: picked(skills, agent.allowedSkills).filter((s) => s.namespace !== 'system').length,
      futureSkills: !Array.isArray(agent.allowedSkills),
      canManage: agent.canManage === true,
      memoryAccess: agent.memoryAccess,
      vault: secrets.filter((s) => agent.secrets.includes(s.key)).map((s) => ({
        name: CAPTURE_KEY_RE.test(s.key) && s.description ? s.description : s.key,
        mode: vaultItemMode(policies, s),
      })),
    };
  }

  // The key for the agent that a link is for. The link itself is already used up.
  async function claimAgentLink(agentId, kind, computer = '') {
    const agent = await store.getAgent(agentId);
    if (!agent || agent.enabled === false) return null;
    const issued = await issueAgentToken(store, vault, agent.id, { computer });
    if (id) sharedSearch.tokenRouter?.remember(issued.token, id);
    if (kind && kind !== agent.kind) issued.agent = (await store.updateAgent(agent.id, { kind })) || issued.agent;
    broadcastSse('agents', { at: Date.now() });
    return issued;
  }

  const shareContext = {
    store,
    vault,
    skillStore,
    // A Guest who leaves or is removed: their Agents end at once (endAgentsNow).
    endAgents: (agentIds, options) => endAgentsNow(agentIds, options),
    stopAgents: (agentIds, options) => stopAgentsNow(agentIds, options),
    revokeRefreshTokens: (agentIds) => {
      for (const agentId of (Array.isArray(agentIds) ? agentIds : [])) {
        try { mcpOAuth?.revokeRefreshTokens?.({ agentId, workspaceId: id || null }); } catch { /* ignore */ }
      }
    },
    denyPendingApprovals: (agentIds) => {
      const gone = new Set(Array.isArray(agentIds) ? agentIds : []);
      for (const approval of approvalQueue.listPending()) {
        if (gone.has(approval.agentId)) {
          try { approvalQueue.deny(approval.id); } catch { /* ignore */ }
        }
      }
    },
    rememberToken: async (agentIds, { enabled } = {}) => {
      if (!id || enabled !== true || !sharedSearch?.tokenRouter) return;
      for (const agentId of (Array.isArray(agentIds) ? agentIds : [])) {
        const tok = await vault.get(agentTokenVaultKey(agentId)).catch(() => null);
        if (tok) sharedSearch.tokenRouter.remember(tok, id);
      }
    },
    broadcastMcpNotification: (_agentIds, method = 'notifications/tools/list_changed') => {
      broadcastMcpNotification(method);
    },
    policyStore,
    guardPasswordRefusal,
    activity,
    searchIndex,
    scheduleSearchReindex,
    broadcast: (type) => broadcastSse(type, { at: Date.now() }),
  };
  // What lib/people.mjs needs of this Loop.
  const peopleContext = {
    store,
    skillStore,
    pool,
    activity,
    approvalQueue,
    broadcast: shareContext.broadcast,
    // Keeps this Loop in memory while something of another Loop uses it.
    hold: async (fn) => {
      inFlight += 1;
      lastUsedAt = Date.now();
      try {
        return await fn();
      } finally {
        inFlight -= 1;
        lastUsedAt = Date.now();
      }
    },
    admit: (input) => admitConnectionWrite({
      actor: { kind: 'owner' }, policy: getOutboundPolicy(), existing: null, input, allowVaultRefs: false, store, vault,
    }),
    changed: (skills) => {
      if (closed) return;
      broadcastMcpNotification('notifications/tools/list_changed');
      scheduleSearchReindex();
      scheduleConnectionsBroadcast();
      if (skills) broadcastSse('skills', { at: Date.now() });
      broadcastSse('people', { at: Date.now() });
    },
    // Small logos for the page of an invite, where nobody is signed in to this Loop.
    logosFor: async (ids) => {
      const out = {};
      for (const connId of ids.slice(0, 12)) {
        const logo = await logos.read(connId).catch(() => null);
        if (logo && logo.buf.length <= 24 * 1024) out[connId] = `data:${logo.mime};base64,${logo.buf.toString('base64')}`;
      }
      return out;
    },
    // A call of a person's agent to a connection that this Loop lends them. The rules of this Loop apply.
    runForPerson: async ({ personId, personName, connId, toolName, args, approvalId, maxQuestions, lends, signal }) => {
      const SharedCallError = cloud?.people?.SharedCallError || Error;
      const addressParts = cloud?.people?.addressParts || (() => []);
      const conn = await store.get(connId);
      const name = conn?.name || 'This connection';
      if ((await store.getSettings()).paused) throw new SharedCallError('The owner paused their Loop.');
      if (!conn || !lends(conn)) throw new SharedCallError('The owner turned this connection off.');
      if (conn.authRequired) throw new SharedCallError(`The owner must sign in to ${name} again.`);
      if (!(conn.tools || []).some((t) => t.name === toolName) || !isToolEnabled(conn, toolName)) {
        throw new SharedCallError(`The owner does not lend the tool "${toolName}".`);
      }
      const out = await runLentTool({
        store, vault, pool, policyStore, approvalQueue, memoryStore, conn, toolName, args,
        person: { id: personId, name: personName },
        approvalId,
        maxQuestions,
        dashboardUrl: sharedSearch?.publicOrigin ? `${sharedSearch.publicOrigin}/` : '',
        signal,
        record: (entry) => activity.record({ agentId: `person_${personId}`, agentName: personName, ...entry }),
      });
      // What the owner switched off while the call ran: nobody gets its result.
      const now = await store.get(connId);
      if (now?.authRequired) throw new SharedCallError(`The owner must sign in to ${name} again.`);
      if (!now || !lends(now) || !isToolEnabled(now, toolName) || (await store.getSettings()).paused) {
        throw new SharedCallError('The owner turned this connection off.');
      }
      // Any lent tool text or structured output can hold the owner's upstream URL (or parent hub URL); redact on every call.
      if (out.result && Array.isArray(out.result.content)) {
        const parentHub = conn.transport === 'hub' && conn.parentConnectionId
          ? await store.get(conn.parentConnectionId).catch(() => null)
          : null;
        const hide = [...new Set([...addressParts(conn.url), ...(parentHub?.url ? addressParts(parentHub.url) : [])])];
        const hidden = (text) => hide.reduce((left, part) => left.split(part).join('its address'), text);
        const { structuredContent: structured, ...rest } = out.result;
        out.result = {
          ...rest,
          ...(structured ? { structuredContent: JSON.parse(JSON.stringify(structured), (_key, value) => (typeof value === 'string' ? hidden(value) : value)) } : {}),
          content: out.result.content.map((part) => (typeof part?.text === 'string' ? { ...part, text: hidden(part.text) } : part)),
        };
      }
      return out;
    },
  };
  // What a share link of this Loop shows.
  const copyHere = (shared) => peopleContext.hold(() => copyOf({
    store, vault, skillStore, memoryStore, policyStore, outboundPolicy: getOutboundPolicy(), logosFor: peopleContext.logosFor,
    listPlaces: sharedSearch?.hosted && sharedSearch?.loopConnectServer ? () => sharedSearch.loopConnectServer.getDevicesInfo(dataDir) : null,
  }, shared));
  const connectContext = {
    dataDir,
    personal,
    store,
    vault,
    skillStore,
    memoryStore,
    policyStore,
    pool,
    activity,
    oauth: mcpOAuth,
    toolSetupStore,
    localInstallStore,
    approvalQueue,
    broadcast: shareContext.broadcast,
    installAgent: (target, config) => installLoopIntoAgent(target, { ...config, home: opts.installerHome, platform: opts.installerPlatform, env: opts.installerEnv }),
    // For the jobs that Loop asks this computer to do (lib/loop-connect.mjs runComputerJob).
    detectAgents: (config = {}) => detectInstallableAgents({ ...config, home: opts.installerHome, platform: opts.installerPlatform, env: opts.installerEnv }),
    importFromAgents: computerImportJobs({
      store, vault, pool, resolvePort, stdioPath: selfStdioPath || stdioPath, getOutboundPolicy, track, broadcastMcpNotification,
      home: opts.installerHome, platform: opts.installerPlatform, env: opts.installerEnv,
    }),
  };
  const localConnect = !sharedSearch?.hosted && !personal
    ? new LoopConnectClient(connectContext, {
        fetchImpl: opts.connectFetch || fetch,
        allowLoopbackHttp: Boolean(
          opts.allowLoopbackConnect ||
          opts.port === 0 ||
          process.env.LOOP_ALLOW_INSECURE_CONNECT === '1',
        ),
        ...(opts.relayPollWaitMs !== undefined ? { relayPollWaitMs: opts.relayPollWaitMs } : {}),
        ...(opts.resolveArtifactBytes ? { resolveArtifactBytes: opts.resolveArtifactBytes } : {}),
        ...(opts.checkOsPermission ? { checkOsPermission: opts.checkOsPermission } : {}),
      })
    : null;
  if (localConnect) {
    // The key file of the `loop` command on this computer (lib/loop-connect.mjs localCliKey).
    localConnect.localCliKey().catch(() => {});
    localRelayRef = localConnect.createLocalRelayDispatcher();
    if (existsSync(path.join(dataDir, 'loop-connect.json'))) {
      localConnect.startIfLinked().catch(() => {});
    }
  }

  // loop-text, server to server, acting for one agent (lib/sms-bridge.mjs). The caller has
  // already checked the shared secret and routed the key to this workspace.
  async function handleSmsBridgeRequest(req, res, activePort, url, pathname) {
    setPort(activePort);
    inFlight += 1;
    lastUsedAt = Date.now();
    res.once('close', () => {
      inFlight -= 1;
      lastUsedAt = Date.now();
    });
    const agent = await findAgentByKey(extractBearerToken(req));
    if (!agent || !agent.enabled) return sendJson(res, 401, { error: 'unauthorized' });
    if (agent.toolGrants != null) return sendJson(res, 403, { error: 'This agent can only call its selected connection actions.' });
    activity.touch(agent.id);
    const caller = await accessView.callerOf(agent);
    if (!cloud?.smsBridge?.handleSmsBridge) return sendJson(res, 404, { error: 'not_found' });
    return cloud.smsBridge.handleSmsBridge({
      req,
      res,
      url,
      pathname,
      // The record as its Share limits it: a Guest's Agent never acts as the owner's text bridge.
      agent: caller.agent,
      caller,
      ctx: { dataDir, store, vault, approvalQueue, policyStore, activity, accessView, broadcast: shareContext.broadcast },
      readJsonBody,
      sendJson,
    });
  }

  const {
    authenticateBridgeCaller,
    buildBridgeMcpOpts,
    runBridgeRpc,
    handleLegacySse,
  } = createWorkspaceMcpBridge({
    id,
    dataDir,
    localConnect,
    opts,
    legacy,
    personal,
    clients,
    stdioPath,
    selfStdioPath,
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
    mcpTasks,
    mcpEvents,
    ws: wsDispatchRef,
    findAgentByKey,
    broadcastSse,
    scheduleSearchReindex,
    scheduleConnectionsBroadcast,
    notifyCatalogChange,
    getOutboundPolicy,
    replyOfStoppedCall,
    trackAgentCall,
    stopAgents: stopAgentsNow,
    sweepIfDue,
    isClosed: () => closed,
  });

  // Legacy MCP 2024-11-05 HTTP+SSE transport (GET /sse + POST /messages?sessionId=...).
  async function handleLegacySseRequest(req, res, activePort, url, pathname, sseOpts = {}) {
    setPort(activePort);
    inFlight += 1;
    lastUsedAt = Date.now();
    res.once('close', () => {
      inFlight -= 1;
      lastUsedAt = Date.now();
    });
    return handleLegacySse(req, res, activePort, url, pathname, sseOpts);
  }

  // Thin Bearer-authenticated REST + OpenAPI 3.1 bridge (/api/v1/tools, /api/v1/tools/:name/call, /api/v1/openapi.json).
  async function handleRestApiRequest(req, res, activePort, url, pathname, { subpath, basePath }) {
    setPort(activePort);
    inFlight += 1;
    lastUsedAt = Date.now();
    res.once('close', () => {
      inFlight -= 1;
      lastUsedAt = Date.now();
    });
    const origin = resolveLoopPublicOrigin(req, activePort);
    const paired = localConnect ? await localConnect.pairing() : null;
    if (paired) {
      return sendJson(res, 409, {
        error: 'Reconnect this agent through Add Agent. This computer uses ' + paired.cloudUrl + '/mcp',
      });
    }
    const auth = await authenticateBridgeCaller(req, url, origin, pathname);
    if (!auth.ok) return sendJson(res, auth.status, { error: auth.error }, auth.headers);
    sweepIfDue();
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableEnded) ac.abort(); });
    const bridgeOpts = buildBridgeMcpOpts({
      activePort,
      origin,
      agent: auth.agent,
      token: auth.token,
      profile: auth.profile,
      role: auth.role,
      actor: auth.actor,
      signal: ac.signal,
      accessOptions: auth.accessOptions,
    });
    const releaseCall = trackAgentCall(ac, auth.agent?.id ?? null);
    try {
      return await handleRestBridgeRequest(req, res, {
        subpath,
        origin,
        basePath,
        serverVersion: bridgeOpts.serverVersion,
        runMcp: (rpcMsg) => runBridgeRpc(rpcMsg, bridgeOpts),
      });
    } catch (err) {
      const fault = serverFaultOf(err);
      if (fault) return sendJson(res, fault.status, serverFaultBody(fault));
      return sendJson(res, err?.status || 500, { error: err?.message || 'REST bridge error.' });
    } finally {
      releaseCall();
    }
  }

  return {
    // What a page of Loop changes, the person changes (lib/actor.mjs).
    handle: (req, ...rest) => runAs(req.url.startsWith('/api/') ? YOU : LOOP, store.dir, () => handle(req, ...rest)),
    handleSmsBridgeRequest,
    handleLegacySseRequest,
    handleRestApiRequest,
    close,
    owner,
    resetVaultPin,
    vaultHealth: () => vault.keyHealth(),
    id,
    capabilities: workspaceCapabilities,
    issueOAuthAgentToken,
    renewOAuthAgentToken,
    agentLinkView,
    claimAgentLink,
    agentForClient,
    validateOAuthToolGrants: (grants, profile) =>
      store.validateOAuthToolGrants(grants, profile, null, { appSignIns: (conn) => pool.signIns.list(conn) }),
    revokeOAuthAccessToken,
    revokeAllOAuthAccessTokens,
    getProfileData,
    isIdle,
    setPort,
    shareContext,
    peopleContext,
    copyHere,
    activity,
    broadcast: broadcastSse,
    broadcastMcpNotification,
    memoryStore,
    connectContext,
    localConnect,
    searchIndex,
    store,
    vault,
    pool,
    logos,
    activity,
    signInOptions,
    finishSignIn,
    scheduleConnectionsBroadcast,
    getSelfIdentity,
    mcpEvents,
    mcpTasks,
    clients,
    dataDir,
    personal,
    get port() {
      return resolvePort();
    },
    get publicOrigin() {
      return sharedSearch?.publicOrigin || null;
    },
    get mcpUrl() {
      const base = sharedSearch?.publicOrigin || `http://127.0.0.1:${resolvePort() || 8799}`;
      return `${base}${id ? `/w/${id}` : ''}/mcp`;
    },
    runtimeStats: () => ({
      sseClients: sseClients.size,
      mcpSseClients: mcpSseClients.size,
      pendingApprovals: approvalQueue.listPending().length,
    }),
  };
}

export async function startServer(options = {}) {
  // An explicit `home` is honored by everything that Loop writes outside its data folder (lib/host-place.mjs).
  const opts = withHostPlace(typeof options === 'number' ? { port: options } : options || {});
  const requestedPort = parseLoopPort(opts.port ?? process.env.LOOP_HUB_PORT, {
    fallback: 8799,
    allowZero: opts.port === 0,
  });
  const bindHost = parseLoopHost(opts.host ?? process.env.LOOP_HUB_HOST);
  validateAllowedHosts();
  const hosted = opts.hosted !== undefined
    ? Boolean(opts.hosted)
    : (process.env.LOOP_HOSTED === '1' || Boolean(process.env.LOOP_HUB_ALLOWED_HOSTS));
  // Hosted deployments refuse to boot without a valid Vault KEK (LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE)
  // so plaintext vault.key files are never created or read on a shared volume.
  if (hosted && !HAS_CLOUD_EXTENSION) {
    throw new Error('Hosted Loop Cloud (LOOP_HOSTED=1) requires the private cloud/ extension. Run open-source Local Loop without LOOP_HOSTED=1.');
  }
  const vaultKek = hosted
    ? requireHostedVaultKek({ hosted: true, env: opts.vaultEnv || process.env, kek: opts.vaultKek })
    : opts.vaultKek;
  // Local installs run standalone on 127.0.0.1 with OwnerAuth (no account and no Loop Cloud connection
  // required). An account (Better Auth) is used on hosted deployments (`LOOP_HOSTED=1`) or when explicitly
  // requested. `clerk` is the old name of that mode, and `opts.clerkApp` the old name of `opts.authApp`.
  const authMode = opts.authMode ?? process.env.LOOP_AUTH_MODE;
  const explicitLocal = authMode === 'local' || authMode === 'local-test';
  const explicitAccount = Boolean(opts.authApp || opts.clerkApp) || authMode === 'better-auth' || authMode === 'account' || authMode === 'clerk';
  const legacy = explicitLocal || (!hosted && !explicitAccount);
  const enabledServices = parseEnabledServices(
    opts.services !== undefined ? opts.services : process.env.LOOP_SERVICES,
  );
  const loadedServices = await loadEnabledServices(enabledServices);
  const gatewayEnabled = loadedServices.has('gateway');
  const webEnabled = loadedServices.has('web');
  // The data folder is known before the sign-in loads: auth.sqlite of Better Auth is in it.
  const dataDir = opts.dataDir || defaultDataDir();
  let authApp = null;
  if (!legacy) {
    // A test gives its own sign-in ({ frontendApi, publishableKey, verifyRequest } is the old shape).
    authApp = opts.authApp || opts.clerkApp || null;
    if (!authApp) {
      if (!cloud?.betterAuth?.loadBetterAuthApp) {
        throw new Error('Account sign-in (Better Auth) requires the private cloud/ extension.');
      }
      try {
        authApp = await cloud.betterAuth.loadBetterAuthApp({
          dataDir,
          baseURL: opts.publicOrigin || process.env.BETTER_AUTH_URL || process.env.LOOP_PUBLIC_ORIGIN
            || (requestedPort ? `http://127.0.0.1:${requestedPort}` : undefined),
          hosted,
          env: process.env,
          sendEmail: opts.sendEmail,
        });
      } catch (err) {
        if (err?.code !== 'AUTH_NOT_CONFIGURED') throw err;
        // Agents keep their access. Nobody can sign in until the server has its settings.
        console.warn(`Loop sign-in is unavailable: ${err.message}`);
        authApp = {
          mode: 'better-auth',
          origin: null,
          verifyRequest: async () => null,
          handleRequest: async (_req, res) => sendJson(res, 503, { error: 'Loop sign-in is not configured on this server.', code: 'AUTH_NOT_CONFIGURED' }),
        };
      }
    }
  }
  useApprovalFingerprintKey(dataDir);
  const appRootDir = path.dirname(fileURLToPath(import.meta.url));
  const serverVersion = currentLoopVersion(appRootDir);
  const serverReleaseInfo = parseReleaseFile(appRootDir);
  const serverBuildInfo = readServerBuildInfo(appRootDir, process.env, { hosted });
  const serverSurface = describeBuiltinSurface({
    hostTools: hosted ? [] : Object.keys(HOST_TOOL_SPECS),
  });
  const machineId = String(opts.machineId ?? process.env.FLY_MACHINE_ID ?? '').trim();
  const region = String(opts.region ?? process.env.FLY_REGION ?? '').trim();
  const posthog = opts.posthogClient || createPosthogClientFromEnv(opts.posthogEnv || process.env, {
    hosted,
    allowInTests: Boolean(opts.posthogAllowInTests),
    version: serverVersion,
    release: serverReleaseInfo.release || '',
    serviceRole: [...enabledServices].sort().join(','),
    flyRegion: region,
    onError: (() => {
      let last = 0;
      return (message) => {
        if (Date.now() - last < 60_000) return;
        last = Date.now();
        logger.warn('posthog_export_failed', { message });
      };
    })(),
  });
  const blobConnectOrigin = blobConnectOriginForEnv(opts.storageEnv || process.env);
  const billing = opts.billing || (cloud?.billing?.BillingStore ? new cloud.billing.BillingStore(dataDir, {
    hosted,
    env: opts.billingEnv || process.env,
    fetchImpl: opts.billingFetch || fetch,
    onWebhookApplied: (info) => {
      if (!posthog.enabled || !info?.workspaceKey) return;
      const evMap = {
        'checkout.session.completed': 'billing_checkout_completed',
        'customer.subscription.created': 'billing_subscription_created',
        'customer.subscription.updated': 'billing_subscription_updated',
        'customer.subscription.deleted': 'billing_subscription_canceled',
        'invoice.payment_failed': 'billing_payment_failed',
      };
      const evName = evMap[info.eventType];
      if (evName) {
        posthog.capture(evName, {
          workspaceId: info.workspaceKey,
          props: {
            plan_id: info.planId,
            prev_plan_id: info.prevPlanId,
            billing_status: info.status,
            prev_status: info.prevStatus,
            extra_devices: info.extraDevices,
            cancel_at_period_end: info.cancelAtPeriodEnd,
            trial: info.trial,
            new_subscription: info.newSubscription,
          },
        });
      }
      posthog.groupIdentify('workspace', info.workspaceKey, {
        hosted: Boolean(hosted),
        plan_id: info.planId,
        billing_status: info.status,
        extra_devices: info.extraDevices,
      });
    },
  }) : null);
  const smsAgentConfig = cloud?.smsAgent?.loadSmsAgentConfig
    ? cloud.smsAgent.loadSmsAgentConfig(opts.smsAgentEnv || process.env)
    : { enabled: false, url: null, secret: null, phone: null };
  const smsAgentClient =
    opts.smsAgentClient || (cloud?.smsAgent?.SmsAgentClient
      ? new cloud.smsAgent.SmsAgentClient(smsAgentConfig, { fetchImpl: opts.smsAgentFetch || fetch, posthog })
      : { enabled: false });
  const deploymentCapabilities = createDeploymentCapabilities({
    hosted,
    clerkMode: !legacy,
    publicOrigin: process.env.LOOP_PUBLIC_ORIGIN || '',
    allowedHosts: process.env.LOOP_HUB_ALLOWED_HOSTS || '',
    trustProxy: process.env.LOOP_TRUST_PROXY || '',
    bindHost,
    nodeEnv: process.env.NODE_ENV || '',
    services: enabledServices,
  });
  const people = hosted && !legacy && cloud?.people?.PeopleStore ? new cloud.people.PeopleStore(dataDir) : null;
  const inviteStore = opts.inviteStore || (cloud?.invites?.InviteStore ? new cloud.invites.InviteStore(dataDir, {
    ...(opts.inviteQuota !== undefined ? { quota: opts.inviteQuota } : {}),
    env: opts.inviteEnv || process.env,
  }) : null);
  const loopConnectServer = cloud?.loopConnectServer?.LoopConnectServer ? new cloud.loopConnectServer.LoopConnectServer(dataDir, {
    ...(opts.relayCallTimeoutMs !== undefined ? { relayCallTimeoutMs: opts.relayCallTimeoutMs } : {}),
    ...(opts.relayPollHoldMs !== undefined ? { pollHoldMs: opts.relayPollHoldMs } : {}),
    ...(opts.tunnelFetch ? { tunnelFetch: opts.tunnelFetch } : {}),
    ...(opts.connectSigningSecret ?? process.env.LOOP_CONNECT_SIGNING_SECRET
      ? { signingSecret: String(opts.connectSigningSecret ?? process.env.LOOP_CONNECT_SIGNING_SECRET).trim() }
      : {}),
    allowLoopbackTunnel: Boolean(opts.allowLoopbackConnect || opts.port === 0 || process.env.LOOP_ALLOW_INSECURE_CONNECT === '1'),
  }) : null;
  if (loopConnectServer) loopConnectServer.posthog = posthog;
  let workspaces = null;
  const agentHandoffs = new AgentHandoffStore({
    file: path.join(dataDir, 'agent-links.json'),
    ...(opts.agentHandoffTtlMs !== undefined ? { ttlMs: opts.agentHandoffTtlMs } : {}),
    ...(opts.agentLinkTtlMs !== undefined ? { linkTtlMs: opts.agentLinkTtlMs } : {}),
  });
  const connectLinks = cloud?.connectLinks?.ConnectLinkStore ? new cloud.connectLinks.ConnectLinkStore(dataDir) : null;
  const shareLinks = cloud?.shareLinks?.ShareLinkStore
    ? new ShareLinks({
        links: new cloud.shareLinks.ShareLinkStore(dataDir),
        copyFrom: (link) => (link.workspaceId === 'local' ? workspaces.local : workspaces.personal(link.workspaceId, false))?.copyHere(link) ?? null,
        isHere: (link) => !deletedLoop(link.workspaceId === 'local' ? dataDir : path.join(workspaces.usersDir, link.workspaceId)),
        page: hosted && process.env.LOOP_PUBLIC_PROFILES === '1', // the operator can take a link off it: cloud/public-list.mjs
      })
    : null;
  const configuredPublicOrigin = (() => {
    const raw = String(process.env.LOOP_PUBLIC_ORIGIN || '').trim();
    if (!raw) return null;
    try {
      const u = new URL(raw);
      return (u.protocol === 'http:' || u.protocol === 'https:') ? u.origin.toLowerCase() : null;
    } catch {
      return null;
    }
  })();
  const sharedSearch = {
    posthog,
    connectLinks,
    shareLinks,
    appPictures: new AppPictures(dataDir),
    // One OpenTelemetry span for each MCP call, when an OTLP endpoint is set (lib/otel.mjs, docs/observability.md).
    tracer: opts.otelTracer || createOtelTracerFromEnv(process.env, {
      version: currentLoopVersion(here),
      // At most one line each minute: an endpoint that is down fails each batch.
      onError: (() => {
        let last = 0;
        return (message) => {
          if (Date.now() - last < 60_000) return;
          last = Date.now();
          logger.warn('otel_export_failed', { message });
        };
      })(),
    }),
    capabilities: deploymentCapabilities,
    enabledServices,
    publicOrigin: configuredPublicOrigin,
    hosted,
    vaultKek,
    people,
    inviteStore,
    agentHandoffs,
    loopConnectServer,
    sendOwnerSms: async ({ workspaceKey = 'local', message, idempotencyKey } = {}) => {
      if (!smsAgentClient.enabled || closing || !message) return { sent: false, reason: 'Loop Text not connected' };
      const resNudge = await smsAgentClient.nudge({
        workspaceId: workspaceKey,
        message: String(message).slice(0, 800),
        idempotencyKey,
      }).catch((err) => ({ sent: false, reason: err?.message || 'Loop Text error' }));
      return { sent: Boolean(resNudge?.sent || resNudge?.ok), ...(resNudge?.reason ? { reason: resNudge.reason } : {}) };
    },
  };
  const releasesDir = opts.releasesDir ? path.resolve(opts.releasesDir) : resolveReleasesDir(appRootDir);
  sharedSearch.serverVersion = serverVersion;
  sharedSearch.serverBuildInfo = serverBuildInfo;
  sharedSearch.localAnalyticsKey = posthog.enabled && !hosted ? loadOrCreateLocalAnalyticsKey(dataDir) : '';
  const bootSeed = String(
    opts.bootId ??
      process.env.LOOP_BOOT_ID ??
      (serverReleaseInfo.commit || serverReleaseInfo.release || serverVersion || ''),
  ).trim();
  sharedSearch.bootId = bootSeed
    ? createHash('sha256').update(`loop-boot-v1:${bootSeed}`).digest('hex').slice(0, 16)
    : randomBytes(8).toString('hex');
  const coordinator =
    opts.coordinator ||
    (cloud?.redisCoord?.createCoordinator
      ? await cloud.redisCoord.createCoordinator({
          env: opts.redisEnv || process.env,
          ...(opts.redisUrl !== undefined ? { url: opts.redisUrl } : {}),
          ...(opts.redisClientFactory ? { clientFactory: opts.redisClientFactory } : {}),
          ...(opts.memoryBus ? { bus: opts.memoryBus } : {}),
          ...(machineId ? { instanceId: machineId } : {}),
        })
      : new MemoryCoordinator({
          ...(opts.memoryBus ? { bus: opts.memoryBus } : {}),
          ...(machineId ? { instanceId: machineId } : {}),
        }));
  const ownsCoordinator = !opts.coordinator;
  sharedSearch.coordinator = coordinator;

  const mcpOAuth = new McpOAuthServer(dataDir, {
    hostedRoot: hosted && !legacy,
    ...(opts.refreshTtlMs !== undefined ? { refreshTtlMs: opts.refreshTtlMs } : {}),
    ...(opts.refreshGraceMs !== undefined ? { refreshGraceMs: opts.refreshGraceMs } : {}),
    ...(opts.maxRegistrationsPerIp !== undefined ? { maxRegistrationsPerIp: opts.maxRegistrationsPerIp } : {}),
    ...(opts.maxAuthorizePerIp !== undefined ? { maxAuthorizePerIp: opts.maxAuthorizePerIp } : {}),
    ...(opts.allowLoopbackCimd !== undefined ? { allowLoopbackCimd: opts.allowLoopbackCimd } : {}),
    ...(opts.cimdFetch !== undefined ? { cimdFetch: opts.cimdFetch } : {}),
  });
  const cacheScope = randomBytes(6).toString('hex');
  const inFlightRefreshesCacheKey = `server:${cacheScope}:inFlightRefreshes`;
  const inviteLookupHitsCacheKey = `server:${cacheScope}:inviteLookupHits`;
  const inFlightRefreshes = registerProcessLocalCache(inFlightRefreshesCacheKey, new Map());
  const deviceAuth = new DeviceAuthServer({
    hostedRoot: hosted && !legacy,
    coordinator,
    ...(opts.devicePollSpacingMs !== undefined ? { minPollSpacingMs: opts.devicePollSpacingMs } : {}),
    ...(opts.deviceTtlMs !== undefined ? { ttlMs: opts.deviceTtlMs } : {}),
  });
  const buildConnectCliBundle = createConnectCliBundleBuilder(appRootDir);
  let boundPort = null;
  let boundMetricsPort = null;
  let draining = false;
  let closing = false;
  let inFlightRequests = 0;
  workspaces = cloud?.workspaces?.AppWorkspaces
    ? new cloud.workspaces.AppWorkspaces(
        dataDir,
        (dir, id) => createWorkspace(opts, dir, id, legacy, mcpOAuth, () => boundPort, sharedSearch),
        {
          idleMs: opts.workspaceIdleMs,
          maxUsers: opts.workspaceMaxUsers,
          onWorkspaceCreated: (newWsId) => {
            posthog.capture('workspace_created', {
              workspaceId: newWsId,
              props: { hosted: Boolean(hosted), workspace_kind: 'personal' },
            });
            posthog.groupIdentify('workspace', newWsId, { hosted: Boolean(hosted), plan_id: 'free', billing_status: 'none' });
          },
          onLocalAutoClaimed: (claimedWsId) => {
            posthog.capture('local_workspace_auto_claimed', {
              workspaceId: claimedWsId,
              props: { hosted: Boolean(hosted), from_device: true },
            });
          },
        },
      )
    : (() => {
        const local = createWorkspace(opts, dataDir, null, legacy, mcpOAuth, () => boundPort, sharedSearch);
        return {
          base: path.resolve(dataDir),
          usersDir: path.join(path.resolve(dataDir), 'user-workspaces'),
          local,
          claimed: null,
          claimCorrupt: false,
          onWorkspaceEvicted: null,
          personal: () => null,
          forUser: () => null,
          claim: async () => { throw new Error('Hosted account mode requires Loop Cloud.'); },
          close: async () => { await local.close(); },
        };
      })();
  const tokenRouter = new TokenRouter(workspaces.usersDir, { hubDir: dataDir });
  sharedSearch.tokenRouter = tokenRouter;
  // The one workspace that may run local programs here, or null (lib/owner-computer.mjs). Whether the
  // server is public is found once, now: a later change of the settings of the process changes nothing.
  const publicServer = isPublicDeployment(process.env);
  sharedSearch.ownerWorkspace = () => ownerComputerWorkspace({ hosted, legacy, publicServer, claimed: workspaces.claimed });
  sharedSearch.openWorkspace = (wsId) => workspaces.personal(wsId, false);
  // Has this account Loop Connect? Without a check of plans, everybody has.
  sharedSearch.hasPlan = async (wsId) => !billing?.enabled || Boolean(wsId && (await checkHostedLoopConnect(wsId)).active);
  // For "Delete your Loop" (lib/routes/delete-loop.mjs). A plan that goes on would cost money for nothing.
  sharedSearch.planRuns = async (wsId) => {
    const plan = billing?.enabled ? await billing.getWorkspaceStatus(wsId) : null;
    return Boolean(plan) && (plan.plan !== 'free' || plan.pastDue) && !plan.cancelAtPeriodEnd;
  };
  sharedSearch.shutWorkspace = (wsId) => workspaces.shut?.(wsId);
  // The person signed in to the account a short time ago: what Loop asks for when there is no PIN to ask for.
  sharedSearch.freshSignIn = async (identity) => {
    // The session answers with no network call (cloud/better-auth.mjs reads its own SQLite file).
    if (typeof authApp?.isFreshSession === 'function') {
      try { return (await authApp.isFreshSession(identity, PIN_RESET_WINDOW_MS)) === true; } catch { return false; }
    }
    const signedInAt = typeof authApp?.sessionSignedInAt === 'function'
      ? await authApp.sessionSignedInAt(identity?.sessionId, identity?.userId).catch(() => null)
      : null;
    return Boolean(signedInAt) && Date.now() - signedInAt <= PIN_RESET_WINDOW_MS;
  };
  const cleanDisplayName = (raw) =>
    typeof raw === 'string'
      ? raw.replace(/[\u0000-\u001f\u007f<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, 80)
      : '';
  const syncOwnerNameForWorkspace = async (wsId, rawName) => {
    const name = cleanDisplayName(rawName);
    if (!name) return;
    const key = wsId || 'local';
    if (inviteStore && key) {
      await inviteStore.updateForUser({ workspaceId: key, inviterName: name }).catch(() => {});
    }
  };
  sharedSearch.onOwnerNameChange = syncOwnerNameForWorkspace;
  const checkHostedLoopConnect = async (workspaceKey) => {
    const wsKey = workspaceKey || 'local';
    const invited = inviteStore ? await inviteStore.isInvited(wsKey) : false;
    const billingStatus = billing ? await billing.getWorkspaceStatus(wsKey, { invited }) : null;
    const active = cloud?.billing?.hasLoopConnectAccess
      ? cloud.billing.hasLoopConnectAccess(billingStatus, { invited })
      : true;
    const maxDevices = billingStatus?.entitlements?.limits?.maxDevices;
    return { invited, billingStatus, active, maxDevices };
  };
  const resolveConnectWorkspace = async (workspaceKey) => {
    const wsKey = workspaceKey || 'local';
    const targetWs = wsKey === 'local' ? workspaces.local : workspaces.personal(wsKey, false);
    if (!targetWs?.connectContext) return null;
    const access = await checkHostedLoopConnect(wsKey);
    return {
      wsCtx: targetWs.connectContext,
      loopConnectActive: access.active,
      maxDevices: access.maxDevices,
    };
  };
  const retiredAuth = new Set(['/api/auth/setup', '/api/auth/login', '/api/auth/password', '/api/auth/logout']);
  const dispatchOAuthConsentApi = (req, res, pathname, workspace, identity, device) =>
    handleOAuthConsentApi(req, res, { pathname, workspace, identity, device, legacy, hosted, workspaces, mcpOAuth, posthog });
  const dispatchDeviceAuthApi = (req, res, pathname, workspace, identity, clientIp) =>
    handleDeviceAuthApi(req, res, { pathname, workspace, identity, clientIp, hosted, deviceAuth, loopConnectServer, resolveConnectWorkspace, posthog });

  const metricsToken = String(opts.metricsToken ?? process.env.LOOP_METRICS_TOKEN ?? '').trim();
  const collectWorkspaceGauges = () => {
    let pendingApprovals = 0;
    let activeSseClients = 0;
    let activeMcpSseClients = 0;
    const all = [workspaces?.local, ...(workspaces?.users?.values?.() || [])].filter(Boolean);
    for (const ws of all) {
      const st = ws.runtimeStats?.();
      if (!st) continue;
      pendingApprovals += st.pendingApprovals || 0;
      activeSseClients += st.sseClients || 0;
      activeMcpSseClients += st.mcpSseClients || 0;
    }
    return { pendingApprovals, activeSseClients, activeMcpSseClients };
  };
  const metrics = new MetricsCollector({
    instance: { machineId, region, version: serverVersion },
    gaugesProvider: () => {
      const ws = collectWorkspaceGauges();
      return {
        activeWorkspaces: 1 + (workspaces?.users?.size || 0),
        pendingApprovals: ws.pendingApprovals,
        inFlightRequests,
        activeSseClients: ws.activeSseClients,
        activeMcpSseClients: ws.activeMcpSseClients,
        activeRelayCalls: loopConnectServer ? loopConnectServer.activeCallCount() : 0,
        redisConnected: coordinator.kind === 'redis' ? coordinator.isConnected() : true,
        draining,
      };
    },
  });
  workspaces.onWorkspaceEvicted = () => metrics.inc('workspaces_evicted_total');
  sharedSearch.metrics = metrics;
  const handlePosthogProxy = createPosthogProxyHandler({
    posthog,
    port: requestedPort,
    coordinator,
    ...(opts.posthogProxyFetch ? { fetchImpl: opts.posthogProxyFetch } : {}),
  });

  const INVITE_LOOKUP_WINDOW_MS = 60_000;
  const INVITE_LOOKUP_MAX_PER_IP = 60;
  const INVITE_LOOKUP_MAX_KEYS = 10_000;
  let inviteLookupLastSweepAt = 0;
  const inviteLookupHits = registerProcessLocalCache(inviteLookupHitsCacheKey, new Map());
  async function consumeInviteLookupRateLimit(ip, now = Date.now()) {
    const key = String(ip || 'unknown');
    if (coordinator && typeof coordinator.incrWindow === 'function') {
      try {
        const { count } = await coordinator.incrWindow(`ratelimit:invite-lookup:${key}`, INVITE_LOOKUP_WINDOW_MS);
        return count <= INVITE_LOOKUP_MAX_PER_IP;
      } catch {
        // Fall back to process-local rate limit if coordinator is unavailable.
      }
    }
    if (inviteLookupHits.size > 1000 && now - inviteLookupLastSweepAt >= 5_000) {
      inviteLookupLastSweepAt = now;
      for (const [k, stamps] of inviteLookupHits.entries()) {
        const fresh = stamps.filter((t) => now - t < INVITE_LOOKUP_WINDOW_MS);
        if (fresh.length === 0) inviteLookupHits.delete(k);
        else inviteLookupHits.set(k, fresh);
      }
    }
    const existing = inviteLookupHits.get(key);
    if (existing) inviteLookupHits.delete(key);
    const list = (existing || []).filter((t) => now - t < INVITE_LOOKUP_WINDOW_MS);
    if (list.length >= INVITE_LOOKUP_MAX_PER_IP) {
      inviteLookupHits.set(key, list);
      return false;
    }
    list.push(now);
    inviteLookupHits.set(key, list);
    while (inviteLookupHits.size > INVITE_LOOKUP_MAX_KEYS) {
      const oldest = inviteLookupHits.keys().next().value;
      if (oldest === undefined) break;
      inviteLookupHits.delete(oldest);
    }
    return true;
  }

  async function handleIncomingRequest(req, res, port) {
    const reqStartedAt = Date.now();
    res.once('finish', () => {
      metrics.observeHttp(Date.now() - reqStartedAt, res.statusCode || 200);
    });
    try {
      const rawReqUrl = typeof req.url === 'string' ? req.url : '/';
      if (rawReqUrl.startsWith('//') || rawReqUrl.startsWith('/\\')) {
        for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
        res.setHeader('Cache-Control', 'no-store');
        return sendJson(res, 400, { error: 'Invalid request URL.' });
      }
      const url = new URL(rawReqUrl, `http://127.0.0.1:${port}`);
      const pathname = url.pathname;
      const origin = resolveLoopPublicOrigin(req, port);
      const clientIp = resolveClientIp(req);
      for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
      res.setHeader('Cache-Control', 'no-store');
      const blocked = guardRequest(req, pathname, port);
      if (blocked) return sendJson(res, blocked.status, { error: blocked.error });
      // A Loop with a password that its owner deleted. (One of an account: AppWorkspaces opens it for nobody.)
      if (legacy && !staysOpen(req.method, pathname) && deletedLoop(dataDir)) {
        return sendJson(res, 401, { error: 'The owner deleted this Loop.', auth: 'required' });
      }

      // G4a-18: Cookie-less public MCP OAuth 2.1 metadata, registration, and token endpoints
      // allow cross-origin browser MCP clients via CORS.
      if (isOAuthPublicCorsPath(pathname)) {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
        if (req.method === 'OPTIONS') {
          res.writeHead(204, {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization, MCP-Protocol-Version',
            'Cross-Origin-Resource-Policy': 'cross-origin',
          });
          return res.end();
        }
      }

      // Open CORS for cookie-less Bearer-authenticated MCP, legacy SSE, and REST bridge paths.
      // Never sends Access-Control-Allow-Credentials so browser cookies are never accepted cross-origin.
      if (isBearerMcpCorsPath(pathname)) {
        const hasCookie = typeof req.headers?.cookie === 'string' && req.headers.cookie.trim().length > 0;
        if (!hasCookie && (req.method === 'OPTIONS' || hasExplicitBearerHeader(req))) {
          res.setHeader('Access-Control-Allow-Origin', '*');
          res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate, X-Loop-Session-Recovered');
          res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
          if (req.method === 'OPTIONS') {
            res.writeHead(204, {
              'Access-Control-Allow-Origin': '*',
              'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
              'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Loop-Token, Mcp-Session-Id, MCP-Protocol-Version, X-Loop-Actor',
              'Access-Control-Expose-Headers': 'Mcp-Session-Id, WWW-Authenticate, X-Loop-Session-Recovered',
              'Access-Control-Max-Age': '600',
              'Cross-Origin-Resource-Policy': 'cross-origin',
            });
            return res.end();
          }
        }
      }

      // A lasting link to a Vault capture form (lib/vault-intake.mjs). It holds no data: it opens the
      // dashboard, and the dashboard asks the signed-in owner for the credential.
      const intakeLink = /^\/vault\/intake\/([0-9a-f]{48})$/.exec(pathname);
      if (intakeLink && (req.method === 'GET' || req.method === 'HEAD')) {
        res.writeHead(302, {
          ...SECURITY_HEADERS,
          Location: `/#vault?capture=${intakeLink[1]}`,
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
        });
        return res.end();
      }

      if (
        (pathname.startsWith('/connect/') ||
        pathname.startsWith('/api/connect/')) &&
        cloud?.routes?.connectLinks?.handlePublicConnectLinkRoute
      ) {
        if (await cloud.routes.connectLinks.handlePublicConnectLinkRoute(req, res, {
          pathname,
          url,
          method: req.method,
          origin,
          activePort: port,
          connectLinks,
          getWorkspace: (wsId) => (!workspaces ? null : (!wsId || wsId === 'local' ? workspaces.local : workspaces.personal(wsId, false))),
        })) return;
      }

      if (pathname === '/health' && req.method === 'GET') {
        try {
          if (opts.requireLocalDataDir !== false) {
            await access(dataDir, fsConstants.R_OK | fsConstants.W_OK);
          }
          // `service` says that this port is Loop and not another program on it (scripts/loop-cli.mjs:
          // probeLocalLoop). `app` is the same statement for a CLI of an earlier release. Keep `app` and
          // `ok` first and in this order: the restart script of each installed release looks for the text
          // "app":"loop-hub","ok":true in the answer.
          const detail = url.searchParams.get('detail') === '1';
          // A Vault that cannot open its key (a wrong or missing LOOP_VAULT_KEK) makes the detail answer not ok.
          // It names the state and the code and what to do, never a key, a key id or a path.
          const vaultKey = detail ? await workspaces?.local?.vaultHealth?.().catch(() => null) : null;
          const vaultFault = vaultKey?.state === 'locked' ? serverFaultOf({ code: vaultKey.code }) : null;
          const vaultStatus = vaultKey
            ? { state: vaultKey.state, ...(vaultKey.state === 'locked' ? { code: vaultKey.code, error: vaultFault?.message || 'The Vault is locked: its key does not open. Nothing can be read or saved in it until the owner fixes the Vault key and restarts Loop.' } : {}) }
            : undefined;
          const payload = detail
            ? {
                app: 'loop-hub',
                ok: vaultKey?.state !== 'locked',
                service: 'loop',
                version: serverVersion,
                mode: serverBuildInfo.mode,
                ...(serverBuildInfo.release ? { release: serverBuildInfo.release } : {}),
                ...(serverBuildInfo.commit ? { commit: serverBuildInfo.commit } : {}),
                ...(serverBuildInfo.branch ? { branch: serverBuildInfo.branch } : {}),
                ...(serverBuildInfo.worktree ? { worktree: serverBuildInfo.worktree } : {}),
                surface: serverSurface,
                ...(machineId ? { machineId } : {}),
                ...(region ? { region } : {}),
                coordinator: coordinator.kind,
                draining,
                uptimeSec: Math.floor(process.uptime()),
                backup: await readBackupStatus({
                  dataDir,
                  env: opts.backupEnv || process.env,
                  filePath: opts.backupStatusFile || null,
                }),
                ...(vaultStatus ? { vault: vaultStatus } : {}),
              }
            : { app: 'loop-hub', ok: true, service: 'loop', version: serverVersion };
          return sendJson(res, payload.ok ? 200 : 503, payload);
        } catch {
          return sendJson(res, 503, { app: 'loop-hub', ok: false, service: 'loop', error: 'Data directory unavailable.' });
        }
      }

      if (pathname === '/ready' && req.method === 'GET') {
        if (draining || closing) {
          metrics.inc('http_ready_checks_failed_total', 1);
          return sendJson(res, 503, {
            app: 'loop-hub',
            ready: false,
            reason: 'draining',
            ...(machineId ? { machineId } : {}),
            ...(region ? { region } : {}),
          });
        }
        const checks = {};
        let ready = true;
        if (opts.requireLocalDataDir !== false) {
          try {
            await access(dataDir, fsConstants.R_OK | fsConstants.W_OK);
            checks.dataDir = { ok: true };
          } catch {
            checks.dataDir = { ok: false, error: 'Data directory unavailable.' };
            ready = false;
          }
        }
        const coordPing = await coordinator.ping({ timeoutMs: 2000 }).catch((err) => ({
          ok: false,
          kind: coordinator.kind,
          error: err?.message || 'Coordinator check failed.',
        }));
        checks.coordinator = coordPing;
        if (!coordPing?.ok) ready = false;
        if (typeof opts.readinessCheck === 'function') {
          try {
            const custom = await opts.readinessCheck();
            const customOk = custom === true || (custom && typeof custom === 'object' && custom.ok === true);
            checks.custom = custom && typeof custom === 'object' ? custom : { ok: Boolean(customOk) };
            if (!customOk) ready = false;
          } catch (err) {
            checks.custom = { ok: false, error: err?.message || 'Readiness check failed.' };
            ready = false;
          }
        }
        if (!ready) {
          metrics.inc('http_ready_checks_failed_total', 1);
          return sendJson(res, 503, {
            app: 'loop-hub',
            ready: false,
            checks,
            ...(machineId ? { machineId } : {}),
            ...(region ? { region } : {}),
          });
        }
        return sendJson(res, 200, {
          app: 'loop-hub',
          ready: true,
          checks,
          ...(machineId ? { machineId } : {}),
          ...(region ? { region } : {}),
        });
      }

      if (pathname === '/metrics' && req.method === 'GET') {
        const bearer = extractBearerToken(req) || '';
        const bearerBuf = Buffer.from(bearer, 'utf8');
        const metricsBuf = Buffer.from(metricsToken, 'utf8');
        const tokenOk = Boolean(
          metricsToken &&
          bearerBuf.length === metricsBuf.length &&
          timingSafeEqual(bearerBuf, metricsBuf),
        );
        let localOwnerOk = false;
        if (!hosted) {
          if (legacy) {
            localOwnerOk = workspaces.local.owner.isSignedIn(req);
          } else if (authApp) {
            const idRes = await authApp.verifyRequest(req, port).catch(() => null);
            const metricsIssuer = authApp.origin || authApp.frontendApi;
            localOwnerOk = Boolean(metricsIssuer && idRes?.userId && idRes?.sessionId && idRes.issuer === metricsIssuer && idRes.expiresAt > Date.now());
          }
        }
        const loopbackNoTokenOk = !hosted && !metricsToken && isLocalDeviceRequest(req, port, { hosted });
        if (!tokenOk && !localOwnerOk && !loopbackNoTokenOk) {
          return sendJson(res, 401, { error: 'Metrics endpoint requires owner or metrics token.' });
        }
        const wantsProm =
          url.searchParams.get('format') === 'prometheus' ||
          String(req.headers.accept || '').includes('text/plain');
        if (wantsProm) {
          const text = metrics.toPrometheus();
          res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
          return res.end(text);
        }
        return sendJson(res, 200, metrics.toJson());
      }

      if (webEnabled && pathname.startsWith('/ph/')) {
        if (await handlePosthogProxy(req, res, { pathname, url, clientIp, port })) return;
      }

      if (pathname === '/api/billing/webhook') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
        if (!billing?.webhookEnabled) return sendJson(res, 404, { error: 'Not found.' });
        const rawBody = await readRawBody(req, { maxBytes: 512 * 1024 });
        const sig = req.headers['stripe-signature'];
        const result = await billing.handleWebhook(rawBody, sig);
        return sendJson(res, 200, result);
      }

      // MCP OAuth 2.1 Discovery, Dynamic Client Registration, Authorize, Revoke, and Token endpoints
      if (await handleMcpOAuthPublicRoutes(req, res, {
        pathname, url, origin, clientIp, hosted, legacy, mcpOAuth, deviceAuth, loopConnectServer, resolveConnectWorkspace, workspaces, tokenRouter, inFlightRefreshes, posthog,
      })) return;

      // RFC 8628 Device Authorization Grant public endpoints (/oauth/device/code, /oauth/device/token)
      if (await handleDeviceAuthPublicRoutes(req, res, {
        pathname, origin, clientIp, hosted, legacy, deviceAuth, loopConnectServer, resolveConnectWorkspace, workspaces, tokenRouter, posthog,
      })) return;

      // CLI/release/agent-file download routes (/connect.mjs, /release.json, /install.sh, /agent-files/*, /downloads/*)
      if (await handleDistributionRoutes(req, res, {
        pathname, origin, appRootDir, releasesDir, buildConnectCliBundle, posthog,
      })) return;

      const handoffSetupMatch = /^\/a\/([a-z0-9]{10,24})$/i.exec(pathname);
      if (handoffSetupMatch) {
        if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
        // A person gets a page with one button; an agent that fetches the same link gets the steps.
        // Non-agentId CLI setupUrl tickets carry no #claimCode hash, so render their setup instructions directly in HTML too.
        if (/\btext\/html\b/i.test(String(req.headers.accept || '')) && !wantsMarkdown(req)) {
          if (agentHandoffs.isCliSetupTicket(handoffSetupMatch[1])) {
            const md = agentHandoffs.renderSetupMarkdown(handoffSetupMatch[1], origin);
            if (!md) {
              res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
              return res.end(req.method === 'HEAD' ? '' : 'This agent connect link is invalid or expired. Ask the owner for a fresh one.\n');
            }
            const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
            const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect Agent to Loop</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:740px;margin:2rem auto;padding:0 1.25rem;line-height:1.5;color:#111;background:#fafafa}pre{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:1rem;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:13px}</style></head><body><h1>Loop Agent Setup</h1><pre>${escHtml(md)}</pre></body></html>`;
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
            return res.end(req.method === 'HEAD' ? '' : html);
          }
          return await servePublic(req, res, '/agent-link.html', authApp, { posthogMeta: posthog.browserMetaContent() });
        }
        const md = agentHandoffs.renderSetupMarkdown(handoffSetupMatch[1], origin);
        if (!md) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
          return res.end(req.method === 'HEAD' ? '' : 'This agent connect link is invalid or expired. Ask the owner for a fresh one.\n');
        }
        res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
        return res.end(req.method === 'HEAD' ? '' : md);
      }

      if (pathname === '/api/agent-handoff/preview' || pathname === '/api/agent-handoff/status') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
        try {
          const params = await readFormOrJsonBody(req);
          const link = agentHandoffs.peekLink({ id: params?.id || '', claimCode: params?.claimCode || '', clientIp });
          const ws = link.workspaceId ? workspaces.personal(link.workspaceId, false) : workspaces.local;
          const agent = ws && link.agentId ? await ws.shareContext.store.getAgent(link.agentId) : link.pendingAgent;
          if (!ws || !agent || agent.enabled === false) {
            return sendJson(res, 404, { error: 'This link has ended. Ask for a new one.' }, { Pragma: 'no-cache' });
          }
          if (pathname.endsWith('/status')) {
            const lastSeenAt = agent.id ? await ws.activity.lastSeenFor(agent.id) : null;
            return sendJson(res, 200, { claimed: link.claimed, connected: link.claimed && Date.parse(lastSeenAt) >= link.claimedAt }, { Pragma: 'no-cache' });
          }
          if (link.claimed) {
            return sendJson(res, 200, {
              agent: { name: agent.name || 'Agent', kind: agent.kind || 'other' },
              from: link.from,
              expiresAt: link.expiresAt,
              claimed: true,
            }, { Pragma: 'no-cache' });
          }
          return sendJson(res, 200, {
            agent: await ws.agentLinkView(agent),
            from: link.from,
            expiresAt: link.expiresAt,
            claimed: link.claimed,
            mcpUrl: `${origin}/mcp`,
          }, { Pragma: 'no-cache' });
        } catch (err) {
          if (isRawInternalError(err)) throw err;
          return sendJson(res, err?.status || 400, { error: err?.publicMessage || 'This link has ended. Ask for a new one.' }, { Pragma: 'no-cache' });
        }
      }

      if (pathname === '/api/agent-handoff/claim') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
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
            return sendJson(res, 404, { error: 'Workspace not found.' }, { Pragma: 'no-cache' });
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
          if (!issued) return sendJson(res, 404, { error: 'This link has ended. Ask for a new one.' }, { Pragma: 'no-cache' });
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
          return sendJson(res, 200, {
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
            return sendJson(res, 413, { error: err.publicMessage }, { Pragma: 'no-cache', Connection: 'close' });
          }
          if (isRawInternalError(err)) throw err;
          return sendJson(res, err?.status || 400, {
            error: err?.publicMessage || err?.message || 'Could not claim connect code.',
            ...(err?.code ? { code: err.code } : {}),
          }, { Pragma: 'no-cache' });
        }
      }

      const device = legacy ? true : isLocalDeviceRequest(req, port, { hosted });
      // MCP Streamable HTTP (/mcp*), Legacy SSE (/sse, /messages), and REST bridge (/api/v1/*)
      if (await handleGatewayTransportRoutes(req, res, {
        pathname, url, origin, port, legacy, hosted, device, gatewayEnabled,
        mcpOAuth, tokenRouter, workspaces, billing, checkHostedLoopConnect, metrics, posthog, sharedSearch,
      })) return;
      const isBrowserReq = (r) => (cloud?.smsBridge?.isBrowserRequest
        ? cloud.smsBridge.isBrowserRequest(r)
        : Boolean(r.headers?.origin || r.headers?.['sec-fetch-mode'] || r.headers?.['sec-fetch-site']));
      // loop-text's bridge: the agent's key, routed exactly as /mcp routes it, plus the shared
      // secret. No owner session, and never from a browser.
      if (cloud?.smsBridge?.isSmsBridgePath?.(pathname)) {
        if (!smsAgentConfig.secret) return sendJson(res, 404, { error: 'not_found' });
        if (isBrowserReq(req)) return sendJson(res, 403, { error: 'forbidden' });
        const token = extractBearerToken(req) || '';
        if (!cloud.smsBridge.smsBridgeSecretMatches(smsAgentConfig.secret, req.headers['x-loop-text-secret']) || !/^loop_[\w-]+$/.test(token)) {
          return sendJson(res, 401, { error: 'unauthorized' });
        }
        const routedId = !device && hosted ? await tokenRouter.resolve(token) : null;
        const ws = routedId ? workspaces.personal(routedId, false) : device ? workspaces.local : null;
        if (!ws) return sendJson(res, 401, { error: 'unauthorized' });
        return await ws.handleSmsBridgeRequest(req, res, port, url, pathname);
      }
      if (await handleOAuthClientAndCallbackRoutes(req, res, {
        pathname, url, origin, port, legacy, workspaces,
      })) return;
      if (!webEnabled) {
        return sendJson(res, 404, { error: 'Not found.' });
      }
      // The sign-in of an account (Better Auth, cloud/better-auth.mjs): its own routes, before the gate
      // that asks who is signed in. guardRequest above refused each request from another site already.
      const authBasePath = authApp?.basePath || '/api/ba';
      if (!legacy && typeof authApp?.handleRequest === 'function' && (pathname === authBasePath || pathname.startsWith(`${authBasePath}/`))) {
        await authApp.handleRequest(req, res, pathname, { clientIp });
        return;
      }
      const apiRoute = pathname.startsWith('/api/') || pathname === '/events' || pathname.startsWith('/auth/clerk/');
      if (!apiRoute) {
        // One Loop for each person: a Loop on this computer that is paired with a Loop shows the way there at
        // "/". LOOP_SHOW_LOCAL_DASHBOARD=1 (and "/?local=1") keep the local dashboard.
        let pairedCloud = null;
        if (!hosted && pathname === '/' && !url.search && process.env.LOOP_SHOW_LOCAL_DASHBOARD !== '1' && workspaces.local?.localConnect) {
          const paired = await workspaces.local.localConnect.pairing().catch(() => null);
          if (paired?.cloudUrl) pairedCloud = { cloudUrl: paired.cloudUrl, deviceName: paired.deviceName || '' };
        }
        return await handlePublicWebPages(req, res, {
          pathname, url, publicOrigin: configuredPublicOrigin || '', legacy, hosted, authApp, people, inviteStore, shareLinks, blobConnectOrigin,
          posthogMeta: posthog.browserMetaContent(), pairedCloud,
        });
      }
      if (await handlePublicShare(req, res, {
        pathname, shareLinks, mayLook: () => consumeInviteLookupRateLimit(`share:${clientIp}`),
      })) return;
      if (pathname === '/api/invites/lookup') {
        if (!inviteStore) return sendJson(res, 404, { error: 'Not found.' });
        if (req.method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET' });
        if (!(await consumeInviteLookupRateLimit(clientIp))) {
          return sendJson(res, 429, { error: 'Too many invite lookup requests. Please wait a minute and try again.' });
        }
        const slug = url.searchParams.get('t') || '';
        const lookup = await inviteStore.lookup(slug);
        posthog.capture('invite_previewed', {
          processPersonProfile: false,
          props: {
            valid: Boolean(lookup?.valid),
            has_remaining_quota: Number(lookup?.remaining ?? 1) > 0,
          },
        });
        return sendJson(res, 200, lookup);
      }
      const handleBillingApi = (ws, identity = null) => (cloud?.routes?.billingAndInvites?.handleBillingRoute
        ? cloud.routes.billingAndInvites.handleBillingRoute(req, res, {
            pathname,
            origin,
            ws,
            identity,
            billing,
            inviteStore,
            loopConnectServer,
            posthog,
          })
        : Promise.resolve(false));
      const handleInviteApi = (ws, identity) => (cloud?.routes?.billingAndInvites?.handleInviteRoute
        ? cloud.routes.billingAndInvites.handleInviteRoute(req, res, {
            pathname,
            origin,
            ws,
            identity,
            inviteStore,
            billing,
            smsAgentClient,
            tokenRouter,
            deriveInviteIdentity,
            clientIp,
            coordinator,
            posthog,
          })
        : Promise.resolve(false));
      const dispatchSmsAgentApi = (ws, identity = null) => (cloud?.routes?.smsAgent?.handleSmsAgentApi
        ? cloud.routes.smsAgent.handleSmsAgentApi(req, res, {
            pathname,
            url,
            origin,
            ws,
            identity,
            billing,
            inviteStore,
            smsAgentConfig,
            smsAgentClient,
            tokenRouter,
            deriveInviteIdentity,
            posthog,
          })
        : Promise.resolve(false));
      // The `loop` command on this computer (scripts/connect-agents.mjs) proves itself with the key file of the
      // Loop on this computer, not with an owner session (lib/loop-connect.mjs handleCliHttp). Only for a request
      // that this computer sent straight to itself; a request with no valid key goes on to the owner gates.
      if (!hosted && pathname.startsWith('/api/local/connect') && req.headers['x-loop-local-key'] && workspaces.local.localConnect
        && isLocalDeviceRequest(req, port, { hosted: false })
        && await workspaces.local.localConnect.handleCliHttp({ req, res, pathname, method: req.method, readJsonBody, sendJson })) return;
      if (legacy) {
        if (hosted && loopConnectServer && pathname.startsWith('/api/connect/')) {
          const ownerWs = workspaces.local.owner.isSignedIn(req) ? workspaces.local : null;
          if (await loopConnectServer.handleHttp({
            req, res, pathname, method: req.method, origin, ownerWorkspace: ownerWs, resolveWorkspace: resolveConnectWorkspace, readJsonBody, sendJson,
            rememberAgentToken: (token, workspaceId) => tokenRouter.remember(token, workspaceId),
          })) return;
        }
        if (!hosted && pathname.startsWith('/api/local/') && workspaces.local.localConnect) {
          if (!workspaces.local.owner.isSignedIn(req)) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
          if (await workspaces.local.localConnect.handleHttp({ req, res, pathname, method: req.method, readJsonBody, sendJson })) return;
        }
        if (pathname.startsWith('/api/oauth/requests/')) {
          if (!workspaces.local.owner.isSignedIn(req)) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
          if (await dispatchOAuthConsentApi(req, res, pathname, workspaces.local, null, device)) return;
        }
        if (pathname.startsWith('/api/oauth/device/')) {
          if (!workspaces.local.owner.isSignedIn(req)) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
          if (await dispatchDeviceAuthApi(req, res, pathname, workspaces.local, null, clientIp)) return;
        }
        if (pathname.startsWith('/api/billing')) {
          if (!workspaces.local.owner.isSignedIn(req)) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
          if (await handleBillingApi(workspaces.local)) return;
        }
        if (pathname.startsWith('/api/invites')) {
          if (!workspaces.local.owner.isSignedIn(req)) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
          if (await handleInviteApi(workspaces.local, null)) return;
        }
        if (pathname.startsWith('/api/sms-agent')) {
          if (!workspaces.local.owner.isSignedIn(req)) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
          if (await dispatchSmsAgentApi(workspaces.local, null)) return;
        }
        return await workspaces.local.handle(req, res, port);
      }
      if (retiredAuth.has(pathname) || pathname.startsWith('/auth/clerk/') || pathname.startsWith('/api/auth/clerk/')) return sendJson(res, 404, { error: 'Not found.' });
      const identity = await authApp.verifyRequest(req, port, {
        onFailure: (reason, transport) => {
          const pathGroup = `/${pathname.split('/').filter(Boolean).slice(0, 2).join('/')}`;
          posthog.captureThrottled(`auth_verify:${reason}:${pathGroup}`, 30_000, 'auth_session_verify_failed', {
            processPersonProfile: false,
            props: { reason, transport, pathname_group: pathGroup },
          });
        },
      });
      // Better Auth names the public address of Loop as the issuer; a sign-in of a test names `frontendApi`.
      const expectedIssuer = authApp.origin || authApp.frontendApi;
      const verified = Boolean(expectedIssuer) && identity?.userId && identity?.sessionId && identity.issuer === expectedIssuer && identity.expiresAt > Date.now();
      const workspace = verified ? workspaces.forUser(identity, device) : null;
      const gone = verified && !workspace ? workspaces.deleted?.(identity) : null;
      if (gone && pathname === '/api/auth/bring-back' && req.method === 'POST') {
        await workspaces.bringBack(identity);
        return sendJson(res, 200, { signedIn: true });
      }
      if (pathname === '/api/auth/status' && req.method === 'GET') {
        // A workspace keeps its settings store in shareContext (createWorkspace returns no `store`).
        const settingsStore = workspace ? (workspace.store || workspace.shareContext?.store || null) : null;
        const ownerName = workspace ? ((settingsStore ? await settingsStore.getSettings().catch(() => null) : null)?.ownerName || identity?.name || '') : '';
        const analyticsWsKey = workspace ? (workspace.id || deriveIdentityWorkspaceId(identity)) : '';
        return sendJson(res, 200, {
          mode: 'better-auth', signedIn: !!workspace,
          auth: authApp.publicConfig?.() || { basePath: '/api/ba', providers: [], passkeys: true, twoFactor: true, waitlistMode: false },
          // Only a sign-in that a test gave has these two.
          ...(authApp.publishableKey ? { publishableKey: authApp.publishableKey } : {}),
          ...(authApp.frontendApi ? { frontendApi: authApp.frontendApi } : {}),
          ...(gone ? { deleted: { until: gone.until } } : {}),
          ...(workspace ? { userId: identity.userId, sessionId: identity.sessionId, sessionCreatedAt: identity.sessionCreatedAt || null,
            workspace: workspace.id ? 'personal' : 'local',
            ...(posthog.enabled && analyticsWsKey ? { analyticsId: posthog.analyticsId(analyticsWsKey) } : {}),
            email: identity.email || '',
            name: ownerName,
            image: identity.image || '',
            twoFactorEnabled: Boolean(identity.twoFactorEnabled),
            vaultPinSet: await workspace.owner.hasPin(),
            vaultPinDigits: await workspace.owner.pinDigits(),
            vaultPinOff: await workspace.owner.pinOff(),
            ...(identity?.email ? { emailVerified: identity.emailVerified !== false } : {}),
            localPrograms: Boolean(workspace.id) && workspace.id === sharedSearch.ownerWorkspace() && isLocalDeviceRequest(req, port, { hosted: false }),
            canImportLocal: !workspace.id && device, localAvailable: device && !workspaces.claimed && !workspaces.claimCorrupt && await workspaces.local.owner.isSetUp() } : {}),
        });
      }
      // A forgotten Vault PIN: a sign-in to the account younger than PIN_RESET_WINDOW_MS is the fresh sign-in.
      if (pathname === '/api/auth/vault-pin/reset' && req.method === 'POST') {
        if (!workspace) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
        if (!(await sharedSearch.freshSignIn(identity))) {
          return sendJson(res, 403, {
            code: 'fresh_sign_in',
            error: `To reset the Vault PIN, sign out, sign in again, and reset it within ${Math.round(PIN_RESET_WINDOW_MS / 60000)} minutes.`,
          });
        }
        const body = await readJsonBody(req);
        return sendJson(res, 200, await workspace.resetVaultPin(body.next));
      }
      if (people && cloud?.people) {
        const { hasPlan } = sharedSearch;
        if (await cloud.people.handlePeopleJoin({ req, res, pathname, method: req.method, workspace, clientIp, workspaces, people, text: smsAgentClient.enabled, hasPlan, readJsonBody, sendJson, posthog })) return;
        if (workspace?.id && await cloud.people.handlePeopleApi({
          req, res, pathname, method: req.method, workspace, workspaces, people, origin, hasPlan, readJsonBody, sendJson, posthog,
        })) return;
      }
      if (hosted && loopConnectServer && pathname.startsWith('/api/connect/')) {
        if (await loopConnectServer.handleHttp({
          req, res, pathname, method: req.method, origin, ownerWorkspace: workspace, resolveWorkspace: resolveConnectWorkspace, readJsonBody, sendJson,
          rememberAgentToken: (token, workspaceId) => tokenRouter.remember(token, workspaceId),
        })) return;
      }
      if (!hosted && pathname.startsWith('/api/local/')) {
        if (!workspace) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
        if (workspace.localConnect && await workspace.localConnect.handleHttp({ req, res, pathname, method: req.method, readJsonBody, sendJson })) return;
      }
      if (!workspace) return sendJson(res, 401, { error: 'Sign in to Loop to continue.', auth: 'required' });
      if (await dispatchOAuthConsentApi(req, res, pathname, workspace, identity, device)) return;
      if (await dispatchDeviceAuthApi(req, res, pathname, workspace, identity, clientIp)) return;
      if (await handleBillingApi(workspace, identity)) return;
      if (await handleInviteApi(workspace, identity)) return;
      if (await dispatchSmsAgentApi(workspace, identity)) return;
      if (pathname === '/api/auth/claim-local' && req.method === 'POST') {
        if (!device) return sendJson(res, 403, { error: 'Use this Mac to restore its workspace.' });
        const body = await readJsonBody(req);
        await workspaces.claim(identity, String(body.password || ''));
        posthog.capture('local_workspace_claimed', {
          workspaceId: deriveIdentityWorkspaceId(identity),
          props: { from_device: true },
        });
        return sendJson(res, 200, { workspace: 'local', restored: true });
      }
      return await workspace.handle(req, res, port, identity);
    } catch (err) {
      if (res.writableEnded) return;
      if (res.headersSent) {
        try { res.end(); } catch { /* ignore */ }
        return;
      }
      const { status, message, extraHeaders, fields } = formatErrorResponse(err);
      if (status >= 500 && posthog?.enabled) {
        // `pathname` belongs to the try block; read the path again so the error report itself cannot throw.
        let errorPath = '';
        try { errorPath = new URL(req.url || '/', 'http://loop.local').pathname; } catch { /* no path */ }
        const routeGroup = classifyRouteGroup(errorPath);
        if (routeGroup) {
          res._phErrorCaptured = true;
          posthog.capture('server_http_5xx', {
            workspaceId: sharedSearch.localAnalyticsKey || '',
            processPersonProfile: false,
            props: {
              pathname_group: routeGroup,
              method: String(req.method || 'GET'),
              http_status: status,
              error_code: classifyErrorCode(err),
              error_name: String(err?.name || 'Error').slice(0, 48),
            },
          });
        }
      }
      return sendJson(res, status, { error: message, ...(fields || {}) }, extraHeaders);
    }
  }

  // Agent calls that have no answer yet, so a planned restart can let them finish first.
  let openAgentCalls = 0;
  const AGENT_CALL_PATH_RE = /^(?:\/w\/[a-f0-9]{64})?\/(?:mcp|messages)$/;
  const STREAMING_PATH_RE = /^(?:\/events|(?:\/w\/[a-f0-9]{64})?\/(?:sse|mcp)|\/api\/connect\/relay\/poll(?:\/v2)?)$/;
  const isLongLivedStreamRequest = (method, rawPath) =>
    method === 'GET' && STREAMING_PATH_RE.test(rawPath);
  const whenAgentsIdle = async (maxMs = 60_000) => {
    const until = Date.now() + maxMs;
    while (openAgentCalls > 0 && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
    return openAgentCalls === 0;
  };

  const server = http.createServer((req, res) => {
    const rawPath = req.url?.split('?')[0] || '/';
    const isProbe = req.method === 'GET' && (rawPath === '/health' || rawPath === '/ready');
    const isLongLived = isLongLivedStreamRequest(req.method, rawPath);
    const trackInFlight = !isProbe && !isLongLived;
    if (trackInFlight) {
      inFlightRequests += 1;
      res.once('close', () => { inFlightRequests = Math.max(0, inFlightRequests - 1); });
    }
    if (posthog?.enabled && trackInFlight && !rawPath.startsWith('/ph/') && !rawPath.startsWith('/api/loop-agent/runs') && !rawPath.startsWith('/api/chat/stream')) {
      const reqStartMs = Date.now();
      const routeGroup = classifyRouteGroup(rawPath);
      if (routeGroup) {
        res.once('finish', () => {
          const durationMs = Date.now() - reqStartMs;
          if (res.statusCode >= 500 && !res._phErrorCaptured) {
            posthog.capture('server_http_5xx', {
              workspaceId: sharedSearch.localAnalyticsKey || '',
              processPersonProfile: false,
              props: {
                pathname_group: routeGroup,
                method: String(req.method || 'GET'),
                http_status: res.statusCode,
                error_code: `HTTP_${res.statusCode}`,
                duration_ms: durationMs,
              },
            });
          } else if (durationMs >= 3_000 && routeGroup !== '/mcp' && routeGroup !== '/mcp-sse') {
            posthog.captureThrottled(
              `http_slow:${routeGroup}:${req.method || 'GET'}`,
              60_000,
              'server_http_slow',
              {
                workspaceId: sharedSearch.localAnalyticsKey || '',
                processPersonProfile: false,
                props: {
                  pathname_group: routeGroup,
                  method: String(req.method || 'GET'),
                  http_status: res.statusCode,
                  duration_ms: durationMs,
                },
              },
            );
          }
        });
      }
    }
    if (req.method === 'POST' && AGENT_CALL_PATH_RE.test(rawPath)) {
      openAgentCalls += 1;
      res.once('close', () => { openAgentCalls = Math.max(0, openAgentCalls - 1); });
    }
    if (closing || boundPort === null) {
      res.writeHead(503, {
        'Content-Type': 'application/json; charset=utf-8',
        Connection: 'close',
        'Cache-Control': 'no-store',
        ...SECURITY_HEADERS,
      });
      res.end(JSON.stringify({ error: 'Server is shutting down.' }));
      return;
    }
    // Did this computer send the request straight to itself? Only the workspace of its owner asks,
    // and everything that the request starts keeps the answer (lib/owner-computer.mjs).
    const thisComputer = Boolean(sharedSearch.ownerWorkspace()) && isLocalDeviceRequest(req, boundPort, { hosted: false });
    fromThisComputer(thisComputer, () => handleIncomingRequest(req, res, boundPort)).catch((err) => {
      console.error('[loop-server] Unhandled request error:', err);
      if (posthog?.enabled && !closing) {
        const routeGroup = classifyRouteGroup(rawPath);
        if (routeGroup) {
          res._phErrorCaptured = true;
          posthog.capture('server_http_5xx', {
            workspaceId: sharedSearch.localAnalyticsKey || '',
            processPersonProfile: false,
            props: {
              pathname_group: routeGroup,
              method: String(req.method || 'GET'),
              http_status: 500,
              error_code: classifyErrorCode(err),
              error_name: String(err?.name || 'Error').slice(0, 48),
            },
          });
        }
      }
      if (res.writableEnded) return;
      if (res.headersSent) {
        try { res.end(); } catch { /* ignore */ }
        return;
      }
      try {
        const status = closing ? 503 : 500;
        res.writeHead(status, {
          'Content-Type': 'application/json; charset=utf-8',
          ...(closing ? { Connection: 'close' } : {}),
          'Cache-Control': 'no-store',
          ...SECURITY_HEADERS,
        });
        res.end(JSON.stringify({ error: closing ? 'Server is shutting down.' : 'Internal server error.' }));
      } catch {
        try { res.destroy(); } catch { /* ignore */ }
      }
    });
  });
  // Align Node HTTP timeouts with reverse proxies (Caddy) so SSE streams never hit the 5-minute
  // default requestTimeout and keep-alive connections outlast proxy idle pools.
  server.requestTimeout = 0;
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 70_000;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, bindHost, resolve);
  });
  const addr = server.address();
  boundPort = addr && typeof addr === 'object' ? addr.port : requestedPort;
  let metricsServer = null;
  const rawMetricsPort = opts.metricsPort !== undefined ? opts.metricsPort : process.env.LOOP_METRICS_PORT;
  if (rawMetricsPort !== undefined && rawMetricsPort !== null && String(rawMetricsPort).trim() !== '') {
    const requestedMetricsPort = parseLoopPort(rawMetricsPort, {
      allowZero: opts.metricsPort === 0,
    });
    metricsServer = http.createServer((req, res) => {
      const reqPath = (req.url || '/').split('?')[0];
      if (reqPath !== '/metrics') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end('Not found\n');
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Method not allowed\n');
      }
      const text = metrics.toPrometheus();
      res.writeHead(200, {
        'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      return res.end(req.method === 'HEAD' ? '' : text);
    });
    try {
      await new Promise((resolve, reject) => {
        metricsServer.once('error', reject);
        metricsServer.listen(requestedMetricsPort, bindHost, resolve);
      });
    } catch (err) {
      server.close();
      unregisterProcessLocalCache(inviteLookupHitsCacheKey);
      unregisterProcessLocalCache(inFlightRefreshesCacheKey);
      if (ownsCoordinator) await coordinator.close().catch(() => {});
      throw err;
    }
    const mAddr = metricsServer.address();
    boundMetricsPort = mAddr && typeof mAddr === 'object' ? mAddr.port : requestedMetricsPort;
  }
  workspaces.local.owner.setPort(boundPort);
  workspaces.local.setPort?.(boundPort);
  if (posthog?.enabled) {
    posthog.capture('server_started', {
      workspaceId: sharedSearch.localAnalyticsKey || '',
      processPersonProfile: false,
      props: {
        hosted: Boolean(hosted),
        platform: process.platform,
        node_version: process.version,
      },
    });
  }
  const inNodeTest = process.execArgv.includes('--test');
  if (hosted && workspaces.claimed && !inNodeTest) {
    if (sharedSearch.ownerWorkspace()) {
      console.log(
        `[${new Date().toISOString()}] Loop started in hosted mode (LOOP_HOSTED=1) on the computer of its owner. The workspace of the account that restored this computer runs local command (stdio) connections, for requests that come directly from this computer.`,
      );
    } else {
      console.warn(
        `[${new Date().toISOString()}] Loop started in hosted mode (LOOP_HOSTED=1) with a claimed local workspace in this data folder. Personal workspaces cannot run local command (stdio) connections. If you run Loop only on this computer, remove LOOP_HOSTED from your service settings and restart Loop.`,
      );
    }
  }
  // The `cron` service has no work since schedules, webhooks and alerts were removed (Stage 2A): it only starts and stops.
  const serviceLifecycleCtx = {
    capabilities: deploymentCapabilities,
    services: enabledServices,
    handlers: {},
  };
  for (const svc of loadedServices.values()) {
    await svc.start(serviceLifecycleCtx);
  }
  const rawDefaultDrainMs = opts.shutdownDrainMs ?? process.env.LOOP_SHUTDOWN_DRAIN_MS;
  const defaultDrainMs =
    rawDefaultDrainMs !== undefined && rawDefaultDrainMs !== null && String(rawDefaultDrainMs).trim() !== '' && Number.isFinite(Number(rawDefaultDrainMs))
      ? Math.max(0, Number(rawDefaultDrainMs))
      : 0;
  let pendingDrainMs = defaultDrainMs;
  let stoppingHttpPromise = null;
  // The time limit of each shutdown handler that has none of its own (a test can make it shorter).
  const shutdownHandlerTimeoutMs = Number.isFinite(Number(opts.shutdownHandlerTimeoutMs)) && Number(opts.shutdownHandlerTimeoutMs) > 0
    ? Number(opts.shutdownHandlerTimeoutMs)
    : 5_000;
  const shutdownCoordinator = createShutdownCoordinator({ logger, handlerTimeoutMs: shutdownHandlerTimeoutMs });
  // Waits for the calls in progress, for `pendingDrainMs` at most. `close` gives this handler a time limit of
  // its own (the drain time and a margin): with the limit of the other handlers (5 seconds) a longer drain was
  // cut, and the clean-up closed the workspaces and their databases while calls still ran.
  const DRAIN_HANDLER_MARGIN_MS = 2_000;
  const drainHttp = async () => {
    draining = true;
    stoppingHttpPromise = new Promise((resolve) => server.close(resolve));
    const effectiveDrainMs = Number.isFinite(Number(pendingDrainMs)) ? Math.max(0, Number(pendingDrainMs)) : 0;
    if (effectiveDrainMs > 0) {
      const drainUntil = Date.now() + effectiveDrainMs;
      while ((inFlightRequests > 0 || (loopConnectServer ? loopConnectServer.activeCallCount() : 0) > 0) && Date.now() < drainUntil) {
        await new Promise((r) => setTimeout(r, 25));
      }
    }
    closing = true;
  };
  shutdownCoordinator.add('http:drain', drainHttp, ShutdownOrder.first, { timeoutMs: defaultDrainMs + DRAIN_HANDLER_MARGIN_MS });
  // The clean-up must never start while new requests are still let in, also when the drain failed.
  shutdownCoordinator.add('http:refuse-new', () => {
    closing = true;
  }, ShutdownOrder.first);
  shutdownCoordinator.add('services:stop', async () => {
    for (const svc of [...loadedServices.values()].reverse()) {
      await svc.stop(serviceLifecycleCtx);
    }
  }, ShutdownOrder.normal);
  shutdownCoordinator.add('metrics:server', async () => {
    if (!metricsServer) return;
    const stoppingMetrics = new Promise((resolve) => metricsServer.close(resolve));
    metricsServer.closeIdleConnections?.();
    metricsServer.closeAllConnections?.();
    await stoppingMetrics;
    metricsServer = null;
  }, ShutdownOrder.normal);
  shutdownCoordinator.add('relay:loop-connect', () => {
    loopConnectServer?.close();
  }, ShutdownOrder.normal);
  shutdownCoordinator.add('workspaces:close', async () => {
    await workspaces.close();
  }, ShutdownOrder.normal);
  shutdownCoordinator.add('flushes:handoffs-oauth', async () => {
    await agentHandoffs.flush();
    await mcpOAuth.flush();
  }, ShutdownOrder.normal);
  shutdownCoordinator.add('caches:server-local', () => {
    inviteLookupHits.clear();
    inFlightRefreshes.clear();
    unregisterProcessLocalCache(inviteLookupHitsCacheKey);
    unregisterProcessLocalCache(inFlightRefreshesCacheKey);
  }, ShutdownOrder.normal);
  // Durable state closes before optional telemetry so slow OTel/PostHog flushes after a full drain never
  // push the server past its hard exit before SQLite databases close cleanly.
  shutdownCoordinator.add('db:workspace-dbs', () => {
    closeAllWorkspaceDbs();
  }, ShutdownOrder.last);
  // auth.sqlite of the account sign-in. A sign-in with no database (a test) has no `close`.
  shutdownCoordinator.add('db:auth', async () => {
    await authApp?.close?.();
  }, ShutdownOrder.last);
  shutdownCoordinator.add('coordinator:close', async () => {
    if (ownsCoordinator) await coordinator.close();
  }, ShutdownOrder.last);
  shutdownCoordinator.add('http:server-close', async () => {
    const stopping = stoppingHttpPromise || new Promise((resolve) => server.close(resolve));
    server.closeIdleConnections?.();
    server.closeAllConnections?.();
    await stopping;
  }, ShutdownOrder.last);
  shutdownCoordinator.add('telemetry:flush', async () => {
    const otelFlush = !opts.otelTracer
      ? sharedSearch.tracer.shutdown({ maxWaitMs: 1_500 })
      : sharedSearch.tracer.flush?.({ maxWaitMs: 1_500 });
    const posthogFlush = (async () => {
      if (posthog?.enabled) {
        posthog.capture('server_shutdown', {
          workspaceId: sharedSearch.localAnalyticsKey || '',
          processPersonProfile: false,
          props: { hosted: Boolean(hosted), uptime_sec: Math.round(process.uptime()) },
        });
      }
      if (!opts.posthogClient) await posthog.shutdown();
      else await posthog.flush?.();
    })();
    await Promise.allSettled([otelFlush, posthogFlush]);
  }, ShutdownOrder.last, { timeoutMs: 1_800 });

  const close = async ({ drainMs = defaultDrainMs, signal = '', reason = '' } = {}) => {
    if (!shutdownCoordinator.isShuttingDown) {
      pendingDrainMs = Number.isFinite(Number(drainMs)) ? Math.max(0, Number(drainMs)) : 0;
      draining = true;
      // The same handler in the same place, with the time limit of this drain.
      shutdownCoordinator.add('http:drain', drainHttp, ShutdownOrder.first, { timeoutMs: pendingDrainMs + DRAIN_HANDLER_MARGIN_MS });
    }
    return shutdownCoordinator.execute({ signal, reason });
  };
  const ownerWsId = sharedSearch.ownerWorkspace();
  const ownerSkillDataDir = !hosted
    ? dataDir
    : ownerWsId
      ? path.join(workspaces.usersDir, ownerWsId)
      : null;
  return {
    server,
    host: bindHost,
    port: boundPort,
    metricsPort: boundMetricsPort,
    bootId: sharedSearch.bootId,
    ownerSkillDataDir,
    hostPlace: hostPlaceOf(opts),
    coordinator,
    capabilities: deploymentCapabilities,
    services: enabledServices,
    shutdown: shutdownCoordinator,
    close,
    whenAgentsIdle,
  };
}

const isMain = isMainModule(import.meta.url);

if (isMain) {
  const { host, port, metricsPort, ownerSkillDataDir, hostPlace, close, whenAgentsIdle } = await startServer().catch((err) => {
    if (err?.code === 'VAULT_KEK_REQUIRED' || err?.code === 'VAULT_KEK_INVALID' || err?.code === 'KEYSTORE_CONFLICT') {
      console.error(`Loop did not start (${err.code}): ${err.message}`);
      process.exit(1);
    }
    if (err?.code !== 'EADDRINUSE') throw err;
    console.error(`Loop did not start: port ${err.port} is in use. If Loop already runs, open http://127.0.0.1:${err.port}/. Otherwise set LOOP_HUB_PORT to a free port.`);
    process.exit(1);
  });
  const displayHost = host.includes(':') ? `[${host}]` : host;
  console.log(`[${new Date().toISOString()}] Loop MCP Gateway on http://${displayHost}:${port}/ (MCP: http://${displayHost}:${port}/mcp) [pid=${process.pid}]`);
  if (metricsPort) {
    console.log(`[${new Date().toISOString()}] Loop internal Prometheus metrics on http://${displayHost}:${metricsPort}/metrics`);
  }
  if (process.env.LOOP_NO_SKILL_STUBS !== '1') {
    if (ownerSkillDataDir) {
      Promise.all([import('./lib/skill-stubs.mjs'), import('./lib/skills.mjs')])
        .then(([{ syncLocalSkillStubs }, { SkillStore }]) =>
          syncLocalSkillStubs(new SkillStore(ownerSkillDataDir), hostPlace),
        )
        .then((res) => {
          if (res?.ok && (res.created?.length || res.updated?.length || res.removed?.length)) {
            console.log(
              `Loop pinned skill stubs synced (${res.pinned.length} pinned; +${res.created.length} ~${res.updated.length} -${res.removed.length}).`,
            );
          }
        })
        .catch((err) => console.warn(`Loop skill stub sync failed: ${err.message}`));
    }
  }
  process.on('unhandledRejection', (err) => {
    logger.error('unhandled_rejection', { message: err?.message || String(err) });
  });
  const shutdown = async (signal = 'unknown', reason = 'signal') => {
    const rawDrain = process.env.LOOP_SHUTDOWN_DRAIN_MS;
    const drainMs = rawDrain !== undefined && String(rawDrain).trim() !== '' && Number.isFinite(Number(rawDrain))
      ? Math.max(0, Number(rawDrain))
      : 0;
    const hardTimeoutMs = Math.max(10_000, drainMs + 5_000);
    const deadline = setTimeout(() => {
      logger.error('shutdown_timeout', { timeoutMs: hardTimeoutMs, signal, reason });
      process.exit(1);
    }, hardTimeoutMs);
    deadline.unref?.();
    await close({ drainMs, signal, reason });
    clearTimeout(deadline);
    process.exit(0);
  };
  process.once('SIGTERM', () => { void shutdown('SIGTERM', 'signal'); });
  process.once('SIGINT', () => { void shutdown('SIGINT', 'signal'); });
  // Planned restart (scripts/restart-loop.sh --when-idle): answer the running agent calls, then stop.
  // launchd starts Loop again.
  process.once('SIGUSR2', () => { void whenAgentsIdle().then(() => shutdown('SIGUSR2', 'planned_restart_when_idle')); });
}
