// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { vaultCover } from '../mcp/handlers/shared.mjs';
import { isApiTransport } from '../transports.mjs';
import { admitConnectionWrite, checkConnectionWrite, deleteConnection, disconnectOAuthGrant } from '../connection-admission.mjs';
import { connectionReadiness } from '../connection-readiness.mjs';
import { findDuplicateEndpointConnection, hasExplicitCredentials, isUnauthenticatedShell } from '../connection-dedup.mjs';
import { checkCredentialUse, credentialsOfConnectionCall } from '../credential-modes.mjs';
import { approvedAddedBy, isNamePending } from '../context-names.mjs';
import { isRawInternalError, readJsonBody, sendJson } from '../http/transport.mjs';
import { rebindGuardRefusal } from './rebind-guard.mjs';
import { classifyErrorCode } from '../posthog.mjs';
import { candidatesFromMcpJson, importCandidates } from '../importers.mjs';
import { LOGO_RESPONSE_HEADERS } from '../logos.mjs';
import { needsAutoSync } from '../mcp-client.mjs';
import { isTokenRejected } from '../mcp-server.mjs';
import { startOAuthFlow } from '../oauth.mjs';
import { probeConnection } from '../outbound-policy.mjs';
import { mayReadLink, placeOfLink, readSkillLink } from '../skill-link.mjs';
import { skillNeedsStatus, skillNotReadyText } from '../skill-needs.mjs';
import { hasSecret, hasSecretInBytes, secretInSkill, secretsToVault } from '../skill-secrets.mjs';
import { assertPersonalStoredConnection } from '../personal-upstreams.mjs';
import {
  accountsOfService,
  connectionAllowedByAccessSet,
  connectionAllowedByAccountChoice,
  derivedServiceKeyOf,
  resolveAccessSetRecord,
  serviceKeyOf,
} from '../services.mjs';
import { connectionMatchesProfile } from '../profiles.mjs';
import { isSharedConnection } from '../shared-connection.mjs';
import { publicSkillMeta } from '../skills.mjs';
import { removeWithUndo } from '../undo.mjs';
import { cloud } from '../cloud.mjs';
import { analyzeStdioPortability, defaultRemoteAccessFor, removeSetupOfRemovedProgram, slugifySetupId } from '../tool-setups.mjs';
import { parseRelayUrl } from '../loop-connect.mjs';
import {
  HUB_PROVIDER_DEFAULTS,
  authorizeHubApp,
  detectHubParent,
  findHubAlternativesForConnection,
  listHubAppTools,
  listHubApps,
  normalizeHubApp,
  normalizeHubMaxCostUsd,
  normalizeHubProvider,
  validateHubApiKey,
} from '../hubs/index.mjs';
import { rethrowServerFault } from '../server-faults.mjs';

// What the provider answered when Loop asked it to end a grant, without the detail of each token.
function publicRevocation(outcome) {
  if (!outcome || typeof outcome !== 'object') return null;
  return {
    status: outcome.status,
    reason: outcome.reason || null,
    provider: outcome.provider || null,
    endpointHost: outcome.endpointHost || null,
    at: outcome.at,
  };
}

// The outcome goes to the activity log: the connection record may be gone after a disconnect.
function recordRevocation(activity, conn, outcome, method) {
  if (!outcome || outcome.status === 'skipped' || typeof activity?.record !== 'function') return;
  const ok = outcome.status === 'revoked';
  try {
    activity.record({
      agentId: null,
      agentName: 'Owner',
      method,
      target: conn?.name || conn?.id || '',
      connectionId: conn?.id || null,
      outcome: ok ? 'revoked_upstream' : `upstream_revocation_${outcome.status}`,
      ok,
      ...(ok ? {} : { error: `The provider did not end the sign-in (${outcome.reason || outcome.status}). Loop removed its own copy of the tokens.` }),
    });
  } catch {
    // The disconnect matters more than its note.
  }
}

export async function handleConnectionsAndSkillsRoute(req, res, ctx) {
  const {
    pathname,
    url,
    method,
    origin,
    endpoint,
    activePort,
    personal,
    localPrograms,
    legacy,
    store,
    vault,
    pool,
    skillStore,
    memoryStore,
    policyStore,
    toolSetupStore,
    relayAccountRemoved = null,
    // The computers that this Loop keeps the records of, for the place of an account (lib/connection-place.mjs).
    listPlaceDevices = null,
    localInstallStore,
    localConnect,
    credentialGuardRefusal = null,
    vaultGuardRefusal,
    logos,
    searchIndex,
    activity,
    parseProfileQueryParam,
    buildProfileRecords,
    decorateMcp,
    connectionRuntimeStatus,
    refreshLogos,
    sanitizeMcp,
    getOutboundPolicy,
    getSelfIdentity,
    signInOptions,
    isSafeAuthorizeUrl,
    mapOAuthCallbackErrorCode,
    finishSignIn,
    peekSignInConnId,
    getToolsBroadcastSeq,
    scheduleConnectionsBroadcast,
    track,
    broadcastSse,
    broadcastMcpNotification,
    // The approval questions (lib/policies.mjs: ApprovalQueue): approving the name of an app answers its own.
    approvalQueue = null,
    posthog = null,
    workspaceId = 'local',
    syncSkillStubs = () => {},
  } = ctx;
  const wsKey = workspaceId || 'local';

  // The pages, the agents and the skill files on this computer hear of a saved skill. Gives what the page gets.
  const skillSaved = async (skill) => {
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    broadcastMcpNotification('notifications/prompts/list_changed');
    if ((!personal || localPrograms === true) && !skillStore.cloud && process.env.LOOP_NO_SKILL_STUBS !== '1') {
      syncSkillStubs();
    }
    return publicSkillMeta(skill, { stripPaths: personal });
  };

  const refuse = (err) => sendJson(res, err.status, { error: err.message, code: err.code });
  // A skill holds no key (lib/skill-secrets.mjs). Gives true when this one was refused.
  const refusedForKey = (body) => {
    const files = Array.isArray(body?.files) ? body.files.map((file) => file?.text) : [];
    if (!hasSecret([body?.content, body?.name, body?.description, ...files])) return false;
    refuse(secretInSkill());
    return true;
  };

  // Skills API
  if (pathname === '/api/skills' && method === 'GET') {
    const profileFilter = parseProfileQueryParam(url);
    const [skills, allSkills, mcps] = await Promise.all([
      skillStore.list({ profile: profileFilter }),
      profileFilter !== 'all' ? skillStore.list() : Promise.resolve(null),
      store.list(),
    ]);
    const profileData = await buildProfileRecords({
      store,
      skillStore,
      memoryStore,
      vault,
      mcps,
      skills: allSkills || skills,
    });
    // A Skill whose Connections do not work yet shows why (lib/skill-needs.mjs). The owner sees every Connection.
    const readinessOf = (c) => connectionReadiness(c, { tokenRejected: isTokenRejected(c), personal, localPrograms: localPrograms === true });
    const decorated = skills.map((s) => {
      const clean = publicSkillMeta(s, { stripPaths: personal });
      const needs = clean.needs?.length ? skillNeedsStatus(clean.needs, mcps, readinessOf) : null;
      return {
        ...clean,
        ...(needs && !needs.ready ? { notReady: skillNotReadyText(needs), needsStatus: needs.needs } : {}),
      };
    });
    sendJson(res, 200, {
      skills: decorated,
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
    });
    return true;
  }

  const skillItemMatch = pathname.match(/^\/api\/skills\/([^/]+)$/);
  if (skillItemMatch && method === 'GET') {
    let skillId;
    try {
      skillId = decodeURIComponent(skillItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid skill id.' });
      return true;
    }
    const skill = await skillStore.get(skillId);
    if (!skill) {
      sendJson(res, 404, { error: 'Skill not found.' });
      return true;
    }
    let secret = !skill.bundled && hasSecret([skill.content, skill.description]); // from before Loop refused such a skill
    if (!skill.bundled && !secret && Array.isArray(skill.files) && skill.files.length && typeof skillStore.readSkillFile === 'function') {
      for (const rel of skill.files) {
        const read = await skillStore.readSkillFile(skill.id, rel);
        if (read?.ok && hasSecretInBytes([read.buffer])) {
          secret = true;
          break;
        }
      }
    }
    sendJson(res, 200, { skill: { ...publicSkillMeta(skill, { stripPaths: personal }), ...(secret ? { secret } : {}) } });
    return true;
  }

  const skillFileMatch = pathname.match(/^\/api\/skills\/([^/]+)\/file$/);
  if (skillFileMatch && method === 'GET') {
    let skillId;
    try {
      skillId = decodeURIComponent(skillFileMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid skill id.' });
      return true;
    }
    const read = await skillStore.readSkillFile?.(skillId, url.searchParams.get('path') || '', { maxBytes: 512 * 1024 });
    if (!read?.ok) {
      const tooLarge = read?.code === 'too_large';
      sendJson(res, tooLarge ? 413 : 404, { error: tooLarge ? 'This file is too large to show here.' : 'File not found in this skill.' });
      return true;
    }
    // A file that is not text has no text to show.
    const cover = await vaultCover(vault);
    const raw = read.buffer.includes(0) ? null : read.buffer.toString('utf8');
    sendJson(res, 200, { path: read.relPath, text: raw === null || !cover ? raw : cover(raw) });
    return true;
  }

  // The skill of a link: the person reads it on the page, and POST /api/skills keeps it.
  if (pathname === '/api/skills/from-link' && method === 'POST') {
    const body = await readJsonBody(req);
    if (!mayReadLink(wsKey)) {
      sendJson(res, 429, { error: 'That was too fast. Wait a few minutes, then try again.' });
      return true;
    }
    try {
      sendJson(res, 200, await readSkillLink(body?.url, { policy: getOutboundPolicy(activePort) }));
    } catch (err) {
      if (!err?.status) throw err;
      refuse(err);
    }
    return true;
  }

  // The keys in the text of a skill go to the Vault: the same texts come back, with the names of the keys.
  if (pathname === '/api/skills/keys' && method === 'POST') {
    const { texts, skill, profiles } = await readJsonBody(req);
    if (!Array.isArray(texts) || texts.some((text) => typeof text !== 'string')) {
      sendJson(res, 400, { error: 'texts is a list of texts.' });
      return true;
    }
    try {
      sendJson(res, 200, await secretsToVault(texts, { vault, skill: String(skill || '').trim().slice(0, 60), profiles: Array.isArray(profiles) ? profiles : undefined }));
    } catch (err) {
      if (err?.code !== 'SECRET_STAYS') throw err;
      refuse(err);
    }
    return true;
  }

  if (pathname === '/api/skills' && method === 'POST') {
    const body = await readJsonBody(req);
    if (refusedForKey(body)) return true;
    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    const slug = typeof body?.id === 'string' && body.id.trim() ? body.id.trim() : name;
    if (!slug) {
      sendJson(res, 400, { error: 'Skill name or id is required.' });
      return true;
    }
    const content = typeof body?.content === 'string' ? body.content : '';
    if (!content.trim()) {
      sendJson(res, 400, { error: 'Skill markdown content is required.' });
      return true;
    }
    try {
      const saved = await skillStore.saveSkillMarkdown(slug, {
        name: name || slug,
        description: typeof body?.description === 'string' ? body.description.trim() : '',
        content,
        files: body?.files,
        needs: body?.needs,
        profiles: Array.isArray(body?.profiles) ? body.profiles : ['all'],
        source: 'Dashboard',
        ...placeOfLink(body?.from),
        addedBy: { kind: 'owner', name: 'Owner' },
        createOnly: body?.overwrite !== true,
      });
      sendJson(res, 201, { skill: await skillSaved(saved) });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err?.status || 400, { error: err?.message || 'Could not save skill.', ...(err?.code ? { code: err.code } : {}) });
      return true;
    }
  }

  if (skillItemMatch && method === 'PATCH') {
    let skillId;
    try {
      skillId = decodeURIComponent(skillItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid skill id.' });
      return true;
    }
    const body = await readJsonBody(req);
    if (refusedForKey(body)) return true;
    const hasContentPatch = ['content', 'name', 'description', 'files', 'needs'].some((field) => body[field] !== undefined);
    if (!hasContentPatch && body.profiles === undefined && body.pinned === undefined) {
      // The person looked at a skill that an agent saved, or read its scripts: nothing of the skill changes.
      const looked = body.seen === true || body.scriptsRead === true;
      const skill = looked ? await skillStore.updateMeta(skillId, { seen: body.seen, scriptsRead: body.scriptsRead }) : null;
      if (skill) sendJson(res, 200, { skill: publicSkillMeta(skill, { stripPaths: personal }) });
      else if (looked) sendJson(res, 404, { error: 'Skill not found.' });
      else sendJson(res, 400, { error: 'content, name, description, files, needs, profiles, pinned, or seen is required.' });
      return true;
    }
    let updated = null;
    if (hasContentPatch) {
      const existing = await skillStore.get(skillId);
      if (!existing) {
        sendJson(res, 404, { error: 'Skill not found.' });
        return true;
      }
      if (existing.bundled) {
        sendJson(res, 400, { error: 'Bundled Loop skills are read-only.' });
        return true;
      }
      try {
        updated = await skillStore.saveSkillMarkdown(existing.id, {
          name: typeof body.name === 'string' ? body.name.trim() : existing.name,
          description: typeof body.description === 'string' ? body.description.trim() : existing.description,
          content: typeof body.content === 'string' ? body.content : existing.content,
          files: body.files,
          needs: body.needs,
          ...(body.profiles !== undefined ? { profiles: body.profiles } : {}),
          ...(body.pinned !== undefined ? { pinned: body.pinned } : {}),
          source: existing.source || 'Dashboard',
          addedBy: { kind: 'owner', name: 'Owner' },
        });
      } catch (err) {
        rethrowServerFault(err);
        sendJson(res, err?.status || 400, { error: err?.message || 'Could not update skill.', ...(err?.code ? { code: err.code } : {}) });
        return true;
      }
    } else {
      const patch = {};
      if (body.profiles !== undefined) patch.profiles = body.profiles;
      if (body.pinned !== undefined) patch.pinned = body.pinned;
      if (body.seen === true) patch.seen = true;
      updated = await skillStore.updateMeta(skillId, patch);
    }
    if (!updated) {
      sendJson(res, 404, { error: 'Skill not found.' });
      return true;
    }
    sendJson(res, 200, { skill: await skillSaved(updated) });
    return true;
  }

  const versionsMatch = pathname.match(/^\/api\/skills\/([^/]+)\/versions(?:\/(ver_[0-9a-f]{24})\/restore)?$/);
  if (versionsMatch && method === (versionsMatch[2] ? 'POST' : 'GET')) {
    let skillId;
    try {
      skillId = decodeURIComponent(versionsMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid skill id.' });
      return true;
    }
    if (versionsMatch[2]) {
      let skill;
      try {
        skill = await skillStore.restoreVersion(skillId, versionsMatch[2]);
      } catch (err) {
        if (err?.code !== 'SECRET_IN_SKILL') throw err;
        refuse(err);
        return true;
      }
      if (skill) sendJson(res, 200, { skill: await skillSaved(skill) });
      else sendJson(res, 404, { error: 'Loop does not have that version any more.' });
      return true;
    }
    const versions = await skillStore.listVersions(skillId);
    // An older text can have a secret of the Vault in it that does not look like a key: it says [secret] there.
    const cover = versions?.length ? await vaultCover(vault) : null;
    const shown = (v) => (cover ? { ...v, name: cover(v.name), description: cover(v.description), content: cover(v.content) } : v);
    if (versions) sendJson(res, 200, { versions: versions.map(shown) });
    else if (await skillStore.get(skillId)) sendJson(res, 200, { versions: [] }); // a skill of Loop itself
    else sendJson(res, 404, { error: 'Skill not found.' });
    return true;
  }

  if (skillItemMatch && method === 'DELETE') {
    let skillId;
    try {
      skillId = decodeURIComponent(skillItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid skill id.' });
      return true;
    }
    const existing = await skillStore.get(skillId);
    if (!existing) {
      sendJson(res, 404, { error: 'Skill not found.' });
      return true;
    }
    if (existing.bundled) {
      sendJson(res, 400, { error: 'Bundled Loop skills cannot be deleted.' });
      return true;
    }
    const { done: removed, undo } = await removeWithUndo(store, 'skill', skillId, () => skillStore.remove(skillId));
    if (!removed) {
      sendJson(res, 404, { error: 'Skill not found.' });
      return true;
    }
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    broadcastMcpNotification('notifications/prompts/list_changed');
    if ((!personal || localPrograms === true) && !skillStore.cloud && process.env.LOOP_NO_SKILL_STUBS !== '1') {
      syncSkillStubs();
    }
    sendJson(res, 200, { removed: true, ...(undo ? { undo } : {}) });
    return true;
  }

  // REST API for managing upstream MCPs
  if (pathname === '/api/mcps' && method === 'GET') {
    const [mcps, policies, cloudRoutes, localStatus, placeDevices] = await Promise.all([
      store.list(),
      policyStore.get(),
      !personal ? localInstallStore.listCloudRoutes().catch(() => []) : Promise.resolve([]),
      localConnect ? localConnect.getStatus().catch(() => ({ linked: false })) : Promise.resolve(null),
      typeof listPlaceDevices === 'function' ? Promise.resolve().then(listPlaceDevices).catch(() => null) : Promise.resolve(null),
    ]);
    const profileData = await buildProfileRecords({ store, skillStore, memoryStore, vault, mcps });
    const logoMap = await logos.publicMap();
    refreshLogos(mcps);
    // Place and Copy on Loop as on Home (lib/connection-place.mjs); `cloudLinked` never calls the network.
    const cloudLinked = localConnect && typeof localConnect.canCopyToCloud === 'function'
      ? await localConnect.canCopyToCloud()
      : false;
    const placeOptions = { personal, localPrograms, hubOnComputer: !personal, cloudLinked, devices: Array.isArray(placeDevices) ? placeDevices : null };
    const list = mcps.map((m) => ({
      ...decorateMcp(m, policies, placeOptions),
      ...connectionRuntimeStatus(m),
      logo: logoMap[m.id] || null,
    }));
    const seen = new Set(list.map((m) => m.id));
    for (const r of cloudRoutes) {
      if (!r || seen.has(r.id)) continue;
      list.push({
        ...decorateMcp(
          {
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
          },
          policies,
          placeOptions,
        ),
        logo: logoMap[r.id] || null,
      });
    }
    sendJson(res, 200, {
      endpoint,
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
      toolApprovals: policies.tools,
      localConnectLinked: Boolean(localStatus?.linked),
      mcps: list,
    });
    return true;
  }

  if (pathname === '/api/mcps/probe' && method === 'POST') {
    const body = await readJsonBody(req);
    const transport =
      typeof body?.transport === 'string' && body.transport.trim()
        ? body.transport.trim().toLowerCase()
        : null;
    const result = await probeConnection(body?.url, {
      policy: getOutboundPolicy(activePort),
      transport,
      callbackUrl: `${origin}/oauth/callback`,
    });
    sendJson(res, 200, result);
    return true;
  }

  if (pathname === '/api/mcps' && method === 'POST') {
    const body = await readJsonBody(req);
    const isObj = body !== null && typeof body === 'object' && !Array.isArray(body);
    const skipSync = isObj && body.skipSync === true;
    // rebindSecrets: the owner confirmed (after a 409 VAULT_BINDING_MISMATCH) that a bound Vault item may go here.
    const rebindSecrets = isObj && body.rebindSecrets === true;
    // secretNames: the headers (or the variables of a program) that the owner says are secrets. They go to the Vault.
    const secretNames = isObj && Array.isArray(body.secretNames) ? body.secretNames : [];
    // allowDuplicate: the owner wants a second connection at an address that already has one waiting for sign-in.
    const allowDuplicate = isObj && body.allowDuplicate === true;
    let input = body;
    if (isObj && ['skipSync', 'rebindSecrets', 'secretNames', 'allowDuplicate', 'password'].some((field) => Object.hasOwn(body, field))) {
      const { skipSync: _skipSync, rebindSecrets: _rebind, secretNames: _names, allowDuplicate: _dup, password: _password, ...rest } = body;
      input = rest;
    }
    // A repeated add of an address whose connection never signed in (an OAuth server without dynamic client
    // registration, for example) reuses that connection instead of making postiz_3, postiz_4. A ready
    // connection, another accountLabel or distinct credentials still make a second account.
    if (isObj && !allowDuplicate) {
      const shell = findDuplicateEndpointConnection(await store.list(), input, {
        accept: (c) => c.enabled !== false && isUnauthenticatedShell(c) && !hasExplicitCredentials(c, { includeUrl: true }),
        includeUrlCredentials: true,
        requireSameAccountLabel: true,
      });
      if (shell) {
        const current = skipSync
          ? shell
          : ((await pool.sync(shell.id).catch(() => null)) || (await store.get(shell.id)) || shell);
        sendJson(res, 200, { mcp: sanitizeMcp(current), deduplicated: true });
        return true;
      }
    }
    const policy = getOutboundPolicy(activePort);
    if (rebindSecrets) {
      const refusal = await rebindGuardRefusal({ writes: [{ input }], policy, store, vault, password: body.password, vaultGuardRefusal });
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return true;
      }
    }
    const { entry: created } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      policy,
      existing: null,
      input,
      allowVaultRefs: true,
      rebindSecrets,
      secretNames,
      store,
      vault,
    });

    const beforeSeq = getToolsBroadcastSeq();
    if (created.transport === 'stdio') {
      const portability = analyzeStdioPortability({
        name: created.name,
        command: created.command,
        args: created.args,
        env: created.env,
        cwd: created.cwd,
        installSpec: created.installSpec || null,
      });
      await toolSetupStore.upsert({
        id: slugifySetupId(created.toolSetupId || created.id),
        name: created.name,
        description: created.description || '',
        profiles: created.profiles || ['all'],
        home: 'local',
        enabled: created.enabled !== false,
        remoteAccess: defaultRemoteAccessFor(created),
        portable: portability.portable,
        nonPortableReason: portability.reason,
        installSpec: portability.installSpec,
      }).catch(() => {});
    }
    if (skipSync || created.enabled === false) {
      if (created.enabled !== false) broadcastMcpNotification('notifications/tools/list_changed');
      posthog?.capture('connection_created', {
        workspaceId: wsKey,
        props: {
          source: 'dashboard',
          transport: String(created.transport || 'http'),
          ...(created.hubProvider ? { hub_provider: String(created.hubProvider) } : {}),
        },
      });
      sendJson(res, 201, { mcp: sanitizeMcp(created) });
      return true;
    }

    const synced = (await pool.sync(created.id)) || (await store.get(created.id)) || created;
    if (getToolsBroadcastSeq() === beforeSeq) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
    posthog?.capture('connection_created', {
      workspaceId: wsKey,
      props: {
        source: 'dashboard',
        transport: String(synced.transport || 'http'),
        ...(synced.hubProvider ? { hub_provider: String(synced.hubProvider) } : {}),
        tool_count: Array.isArray(synced.tools) ? synced.tools.length : 0,
      },
    });
    sendJson(res, 201, { mcp: sanitizeMcp(synced) });
    return true;
  }

  if (pathname === '/api/mcps/import' && method === 'POST') {
    const body = await readJsonBody(req);
    const policy = getOutboundPolicy(activePort);
    let candidates;
    try {
      candidates = candidatesFromMcpJson(body.json, { personal, outboundPolicy: policy });
    } catch (err) {
      rethrowServerFault(err);
      if (isRawInternalError(err)) throw err;
      sendJson(res, err?.status || 400, { error: err?.message || 'Invalid MCP JSON.' });
      return true;
    }
    // The connection the new accounts join (optional): it must be a connection of this workspace.
    const importServiceKey = typeof body?.serviceKey === 'string' && body.serviceKey.trim() ? body.serviceKey.trim() : '';
    if (importServiceKey && !(await store.isKnownServiceKey(importServiceKey))) {
      sendJson(res, 400, { error: `Unknown connection "${importServiceKey.slice(0, 80)}": choose a connection of this workspace.` });
      return true;
    }
    const beforeSeq = getToolsBroadcastSeq();
    const result = await importCandidates(store, vault, candidates, {
      profile: body.profile || 'all',
      personal,
      policy,
      updateExisting: true,
      ...(importServiceKey ? { serviceKey: importServiceKey } : {}),
    });
    const updatedList = Array.isArray(result.updated) ? result.updated : [];

    const syncedAdded = await Promise.all(
      result.added.map(async ({ entry }) => {
        if (entry.enabled === false) return entry;
        try {
          return (await pool.sync(entry.id)) || entry;
        } catch {
          return (await store.get(entry.id)) || entry;
        }
      }),
    );
    const syncedUpdated = await Promise.all(
      updatedList.map(async ({ entry }) => {
        if (entry.enabled === false) {
          await pool.invalidate(entry.id);
          return entry;
        }
        try {
          await pool.retire(entry.id);
          return (await pool.sync(entry.id)) || entry;
        } catch {
          return (await store.get(entry.id)) || entry;
        }
      }),
    );

    if ((result.added.length > 0 || updatedList.length > 0) && getToolsBroadcastSeq() === beforeSeq) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }

    sendJson(res, 200, {
      added: syncedAdded.map((entry, idx) => ({
        ...sanitizeMcp(entry),
        secretsMoved: result.added[idx]?.secretsMoved || 0,
        warnings: result.added[idx]?.warnings || [],
        droppedSettings: result.added[idx]?.droppedSettings || [],
      })),
      updated: syncedUpdated.map((entry, idx) => ({
        ...sanitizeMcp(entry),
        secretsMoved: updatedList[idx]?.secretsMoved || 0,
        warnings: updatedList[idx]?.warnings || [],
        droppedSettings: updatedList[idx]?.droppedSettings || [],
      })),
      skipped: result.skipped,
      secretsMoved: [...result.added, ...updatedList].reduce((n, a) => n + a.secretsMoved, 0),
    });
    return true;
  }

  const syncMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/sync$/);
  if (syncMatch && method === 'POST') {
    const connId = syncMatch[1];
    const mcp = await store.get(connId);
    if (!mcp) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    await pool.retire(connId);
    const synced = await pool.sync(connId);
    // The other accounts of the same server have the same tools, so they are synced again too. "The same
    // server" is the address (derivedServiceKeyOf), not the connection: the owner can put accounts of one
    // server in different connections, and accounts of different servers in one connection.
    const addressKey = derivedServiceKeyOf(mcp);
    const siblings = (await store.list()).filter(
      (s) => s?.id && s.id !== connId && derivedServiceKeyOf(s) === addressKey && s.enabled !== false && s.authRequired !== true,
    );
    if (siblings.length > 0) {
      track(
        Promise.allSettled(
          siblings.map(async (s) => {
            await pool.retire(s.id);
            await pool.sync(s.id);
          }),
        ),
      );
    }
    sendJson(res, 200, { mcp: sanitizeMcp(synced), syncedSiblings: siblings.length });
    return true;
  }

  const addAccountMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/accounts$/);
  if (addAccountMatch && method === 'POST') {
    const source = await store.get(addAccountMatch[1]);
    if (!source) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const transport = source.transport || (source.command ? 'stdio' : 'http');
    if (transport === 'stdio' || (transport !== 'hub' && !source.url)) {
      sendJson(res, 400, { error: 'Only a remote or hub connection can have another account. Add a local server again from Add connection.' });
      return true;
    }
    const body = await readJsonBody(req);
    const accountLabel = typeof body?.accountLabel === 'string'
      ? body.accountLabel.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60)
      : '';
    if (!accountLabel) {
      sendJson(res, 400, { error: 'Give the account a name, for example Work.' });
      return true;
    }
    const firstAccountLabel = typeof body?.firstAccountLabel === 'string'
      ? body.firstAccountLabel.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60)
      : '';
    const agentIds = Array.isArray(body?.agentIds) ? body.agentIds.filter((aid) => typeof aid === 'string').slice(0, 200) : [];
    // The accounts of the connection: an account label is unique among them.
    const svcKey = serviceKeyOf(source);
    const siblings = accountsOfService(await store.list(), svcKey);
    if (firstAccountLabel && siblings[0] && !siblings[0].accountLabel) {
      await store.update(siblings[0].id, { accountLabel: firstAccountLabel }).catch(() => {});
    }
    const sameLabel = siblings.find(
      (m) => String(m.accountLabel || '').trim().toLowerCase() === accountLabel.toLowerCase(),
    );
    if (sameLabel) {
      // An account that was started and never finished is used again only when it is an account of the same
      // server (the address, derivedServiceKeyOf): a connection can hold accounts of more than one server.
      const sameServer = derivedServiceKeyOf(sameLabel) === derivedServiceKeyOf(source);
      const isUnfinished = sameServer && Boolean(
        (sameLabel.authRequired || !sameLabel.lastSyncAt) &&
        !sameLabel.oauth?.accessTokenVaultKey &&
        !sameLabel.oauth?.accessToken &&
        Object.keys(sameLabel.headers || {}).length === 0 &&
        !sameLabel.agentLogin &&
        (!Array.isArray(sameLabel.tools) || sameLabel.tools.length === 0),
      );
      if (isUnfinished) {
        if (agentIds.length) await store.adoptAccount(sameLabel.id, agentIds);
        scheduleConnectionsBroadcast();
        sendJson(res, 200, { mcp: sanitizeMcp((await store.get(sameLabel.id)) || sameLabel), reused: true });
        return true;
      }
      sendJson(res, 409, {
        error: `An account named "${accountLabel}" already exists on ${source.name}.`,
        existingId: sameLabel.id,
      });
      return true;
    }
    let targetUrl = source.url;
    if (typeof body?.url === 'string' && body.url.trim()) {
      const candidateUrl = body.url.trim();
      // Another address of the same server (the owner may have put the account in a named connection).
      if (serviceKeyOf({ transport, url: candidateUrl }) === derivedServiceKeyOf(source)) {
        targetUrl = candidateUrl;
      }
    }
    const oldLabel = source.accountLabel ? ` (${source.accountLabel})` : '';
    const baseName = oldLabel && source.name.endsWith(oldLabel) ? source.name.slice(0, -oldLabel.length) : source.name;
    const isHubTransport = transport === 'hub';
    const isApiConnection = isApiTransport(transport);
    const inlineToken = typeof body?.token === 'string' && body.token.trim() ? body.token.trim() : '';
    const inlineHeaders = body?.headers && typeof body.headers === 'object' && !Array.isArray(body.headers)
      ? body.headers
      : null;
    const hasInlineCreds = Boolean(inlineToken || (inlineHeaders && Object.keys(inlineHeaders).length > 0));
    const sourceHadHeaders = Object.keys(source.headers || {}).length > 0;
    const targetProfiles = Array.isArray(body?.profiles) && body.profiles.length > 0
      ? body.profiles
      : Array.isArray(source.profiles) ? source.profiles : ['all'];
    const requestedHubAccountId = typeof body?.hubAccountId === 'string' ? body.hubAccountId.trim().slice(0, 120) : '';
    const { entry: created } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      policy: getOutboundPolicy(activePort),
      existing: null,
      input: {
        name: baseName,
        description: source.description || '',
        transport,
        ...(isHubTransport
          ? {
              parentConnectionId: source.parentConnectionId,
              hubProvider: source.hubProvider,
              hubApp: source.hubApp,
              ...(requestedHubAccountId ? { hubAccountId: requestedHubAccountId } : {}),
              ...(source.hubMaxCostUsd !== undefined ? { hubMaxCostUsd: source.hubMaxCostUsd } : {}),
              ...(source.hubToolMap ? { hubToolMap: structuredClone(source.hubToolMap) } : {}),
            }
          : {
              url: targetUrl,
              ...(inlineToken ? { token: inlineToken } : {}),
              ...(inlineHeaders ? { headers: inlineHeaders } : {}),
              ...(isApiConnection && source.specUrl ? { specUrl: source.specUrl } : {}),
              ...(isApiConnection && source.apiOperations ? { apiOperations: structuredClone(source.apiOperations) } : {}),
            }),
        profiles: targetProfiles,
        accountLabel,
        // The new account joins the connection of the account it was made from.
        ...(source.serviceKey ? { serviceKey: source.serviceKey } : {}),
      },
      allowVaultRefs: false,
      store,
      vault,
    });
    let hubSignIn = null;
    if (isHubTransport) {
      await store.update(created.id, {
        tools: Array.isArray(source.tools) ? structuredClone(source.tools) : [],
        authRequired: source.hubProvider === 'composio' && !requestedHubAccountId,
        lastSyncAt: source.lastSyncAt || new Date().toISOString(),
      });
      if (source.hubProvider === 'composio' && !requestedHubAccountId && body?.authorize === true) {
        const parentConn = source.parentConnectionId ? await store.get(source.parentConnectionId) : null;
        if (parentConn) {
          try {
            hubSignIn = await authorizeHubApp(parentConn, {
              pool,
              vault,
              app: source.hubApp,
              accountLabel,
              fetchImpl: await pool.hubFetchFor(parentConn),
            });
            if (hubSignIn?.accountId) {
              await store.update(created.id, { hubAccountId: hubSignIn.accountId });
            }
          } catch {
            // Leave created sibling account ready for manual sign-in retry.
          }
        }
      }
    } else if (isApiConnection) {
      await store.update(created.id, {
        tools: Array.isArray(source.tools) ? structuredClone(source.tools) : [],
        authRequired: sourceHadHeaders && !hasInlineCreds,
      });
      // Ready only on evidence: the sync asks the API once with this account's key (or none).
      await pool.sync(created.id).catch(() => {});
    } else if (hasInlineCreds) {
      await store.update(created.id, { authRequired: false });
      await pool.sync(created.id).catch(() => {});
    } else {
      await store.update(created.id, { authRequired: true });
    }
    await store.adoptAccount(created.id, agentIds);
    scheduleConnectionsBroadcast();
    sendJson(res, 201, {
      mcp: sanitizeMcp((await store.get(created.id)) || created),
      ...(hubSignIn?.signInUrl ? { signIn: hubSignIn } : {}),
    });
    return true;
  }

  // ---- Hub Provider Key Setup & Dynamic App Extraction (Composio, treg) ----
  if (pathname === '/api/mcps/hub-key' && method === 'POST') {
    const body = await readJsonBody(req);
    const provider = normalizeHubProvider(body?.provider);
    if (!provider) {
      sendJson(res, 400, { error: 'Hub provider must be "composio" or "treg".' });
      return true;
    }
    const defaults = HUB_PROVIDER_DEFAULTS[provider];
    const apiKey = typeof body?.apiKey === 'string' ? body.apiKey.trim() : '';
    const check = await validateHubApiKey(provider, apiKey, {
      fetchImpl: await pool.hubFetchFor({ provider, apiBase: defaults.apiBase }),
      apiBase: defaults.apiBase,
    });
    if (!check.ok) {
      sendJson(res, check.status === 401 || check.status === 403 ? 401 : 400, {
        error: check.error || 'Could not validate API key.',
        ...(check.code ? { code: check.code } : {}),
      });
      return true;
    }
    const accountLabel = typeof body?.accountLabel === 'string'
      ? body.accountLabel.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60)
      : '';
    const cleanName = typeof body?.name === 'string' && body.name.trim()
      ? body.name.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80)
      : defaults.name;
    const maxCostUsd = provider === 'treg' ? normalizeHubMaxCostUsd(body?.maxCostUsd) : null;
    const profiles = Array.isArray(body?.profiles) && body.profiles.length > 0 ? body.profiles : ['all'];

    const { entry } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      policy: getOutboundPolicy(activePort),
      existing: null,
      input: {
        name: cleanName,
        description: defaults.description,
        transport: 'http',
        url: defaults.apiBase,
        hubProvider: provider,
        ...(accountLabel ? { accountLabel } : {}),
        ...(maxCostUsd !== null ? { hubMaxCostUsd: maxCostUsd } : {}),
        headers: { [defaults.keyHeader]: apiKey },
        profiles,
        // The connection this hub account joins (lib/store.mjs checks it).
        ...(typeof body?.serviceKey === 'string' && body.serviceKey.trim() ? { serviceKey: body.serviceKey } : {}),
      },
      allowVaultRefs: false,
      store,
      vault,
    });
    const synced = await pool.sync(entry.id).catch(() => entry);
    scheduleConnectionsBroadcast();
    sendJson(res, 201, {
      mcp: sanitizeMcp(synced || entry),
      ...(check.account ? { account: check.account } : {}),
    });
    return true;
  }

  const hubAlternativesMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/hub-alternatives$/);
  if (hubAlternativesMatch && method === 'GET') {
    const targetConn = await store.get(hubAlternativesMatch[1]);
    if (!targetConn) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const allConns = await store.list({ clone: false });
    const alternatives = await findHubAlternativesForConnection(targetConn, {
      connections: allConns,
      pool,
      vault,
      fetchImplFor: (parentConn) => pool.hubFetchFor(parentConn),
    });
    sendJson(res, 200, { alternatives });
    return true;
  }

  const hubAppsMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/hub\/apps$/);
  if (hubAppsMatch && method === 'GET') {
    const parentConn = await store.get(hubAppsMatch[1]);
    if (!parentConn) {
      sendJson(res, 404, { error: 'Hub connection not found.' });
      return true;
    }
    const detected = detectHubParent(parentConn);
    if (!detected) {
      sendJson(res, 400, { error: `"${parentConn.name || parentConn.id}" is not a supported hub connection.` });
      return true;
    }
    const query = url.searchParams.get('q') || '';
    const limit = Number(url.searchParams.get('limit') || 40);
    const all = url.searchParams.get('all') === '1';
    const listed = await listHubApps(parentConn, {
      pool,
      vault,
      query,
      limit,
      all,
      fetchImpl: await pool.hubFetchFor(parentConn),
    });
    const allConns = await store.list({ clone: false });
    const children = allConns.filter((c) => c.transport === 'hub' && c.parentConnectionId === parentConn.id);
    const byApp = new Map();
    for (const ch of children) {
      const key = String(ch.hubApp || '').toLowerCase();
      if (!byApp.has(key)) byApp.set(key, []);
      byApp.get(key).push({
        id: ch.id,
        name: ch.name,
        accountLabel: ch.accountLabel || '',
        hubAccountId: ch.hubAccountId || '',
        enabled: Boolean(ch.enabled),
        toolsCount: Array.isArray(ch.toolNames) ? ch.toolNames.length : (Array.isArray(ch.tools) ? ch.tools.length : 0),
      });
    }
    const apps = (listed.apps || []).map((item) => ({
      ...item,
      extracted: byApp.get(String(item.app || '').toLowerCase()) || [],
    }));
    sendJson(res, 200, {
      provider: detected.provider,
      mode: detected.mode,
      apps,
      extractedChildren: children.map((ch) => ({
        id: ch.id,
        name: ch.name,
        hubApp: ch.hubApp,
        accountLabel: ch.accountLabel || '',
        hubAccountId: ch.hubAccountId || '',
        enabled: Boolean(ch.enabled),
      })),
      ...(listed.error ? { error: listed.error } : {}),
    });
    return true;
  }

  const hubAppToolsMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/hub\/apps\/([^/]+)\/tools$/);
  if (hubAppToolsMatch && method === 'GET') {
    const parentConn = await store.get(hubAppToolsMatch[1]);
    if (!parentConn) {
      sendJson(res, 404, { error: 'Hub connection not found.' });
      return true;
    }
    const appSlug = decodeURIComponent(hubAppToolsMatch[2]);
    const discovered = await listHubAppTools(parentConn, {
      pool,
      vault,
      app: appSlug,
      fetchImpl: await pool.hubFetchFor(parentConn),
    });
    sendJson(res, 200, discovered);
    return true;
  }

  const hubAuthorizeMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/hub\/apps\/([^/]+)\/authorize$/);
  if (hubAuthorizeMatch && method === 'POST') {
    const parentConn = await store.get(hubAuthorizeMatch[1]);
    if (!parentConn) {
      sendJson(res, 404, { error: 'Hub connection not found.' });
      return true;
    }
    const body = await readJsonBody(req);
    const appSlug = decodeURIComponent(hubAuthorizeMatch[2]);
    const authRes = await authorizeHubApp(parentConn, {
      pool,
      vault,
      app: appSlug,
      accountLabel: typeof body?.accountLabel === 'string' ? body.accountLabel : '',
      callbackUrl: typeof body?.callbackUrl === 'string' ? body.callbackUrl : '',
      fetchImpl: await pool.hubFetchFor(parentConn),
    });
    sendJson(res, 200, authRes);
    return true;
  }

  const hubExtractMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/hub\/extract$/);
  if (hubExtractMatch && method === 'POST') {
    const parentConn = await store.get(hubExtractMatch[1]);
    if (!parentConn) {
      sendJson(res, 404, { error: 'Hub connection not found.' });
      return true;
    }
    const detected = detectHubParent(parentConn);
    if (!detected) {
      sendJson(res, 400, { error: `"${parentConn.name || parentConn.id}" is not a supported hub connection.` });
      return true;
    }
    const body = await readJsonBody(req);
    const appSlug = normalizeHubApp(body?.app, detected.provider);
    if (!appSlug) {
      sendJson(res, 400, { error: 'Specify the app or capability to extract.' });
      return true;
    }
    const accountId = typeof body?.accountId === 'string' ? body.accountId.trim().slice(0, 120) : '';
    const accountLabel = typeof body?.accountLabel === 'string'
      ? body.accountLabel.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60)
      : '';
    const maxCostUsd = detected.provider === 'treg' ? normalizeHubMaxCostUsd(body?.maxCostUsd) : null;
    const explicitEndpoints = Array.isArray(body?.endpoints) ? body.endpoints.filter((e) => typeof e === 'string') : null;
    const selectedToolNames = Array.isArray(body?.toolNames) && body.toolNames.length > 0
      ? new Set(body.toolNames.filter((t) => typeof t === 'string'))
      : null;

    const replaceConnectionId = typeof body?.replaceConnectionId === 'string' ? body.replaceConnectionId.trim() : '';
    const wantAuthorize = body?.authorize === true;
    const hubCallbackUrl = typeof body?.callbackUrl === 'string' ? body.callbackUrl.trim() : '';
    const maybeReplaceBrokenDirect = async (keepId) => {
      if (!replaceConnectionId || replaceConnectionId === keepId) return null;
      const oldConn = await store.get(replaceConnectionId);
      if (
        !oldConn ||
        oldConn.transport === 'hub' ||
        isSharedConnection(oldConn) ||
        oldConn.lastSyncAt ||
        oldConn.oauth?.accessTokenVaultKey ||
        oldConn.oauth?.accessToken ||
        Object.keys(oldConn.headers || {}).length > 0 ||
        oldConn.agentLogin
      ) {
        return null;
      }
      await pool.close?.(oldConn.id).catch(() => {});
      await store.remove(oldConn.id).catch(() => false);
      return oldConn.id;
    };

    const existingList = await store.list({ clone: false });
    const dup = existingList.find(
      (c) =>
        c.transport === 'hub' &&
        c.parentConnectionId === parentConn.id &&
        c.hubProvider === detected.provider &&
        c.hubApp === appSlug &&
        String(c.hubAccountId || '') === accountId &&
        (accountId || String(c.accountLabel || '').toLowerCase() === accountLabel.toLowerCase()),
    );
    if (dup) {
      let dupMcp = (await store.get(dup.id)) || dup;
      let signInUrl = null;
      if (wantAuthorize && detected.provider === 'composio' && dupMcp.authRequired) {
        const authRes = await authorizeHubApp(parentConn, {
          pool,
          vault,
          app: appSlug,
          accountLabel: dupMcp.accountLabel || accountLabel,
          callbackUrl: hubCallbackUrl,
          fetchImpl: await pool.hubFetchFor(parentConn),
        });
        if (authRes?.signInUrl && isSafeAuthorizeUrl(authRes.signInUrl)) {
          signInUrl = authRes.signInUrl;
        }
        if (authRes?.accountId && !dupMcp.hubAccountId) {
          dupMcp = (await store.update(dupMcp.id, { hubAccountId: authRes.accountId }).catch(() => null)) || dupMcp;
        }
      }
      const replacedConnectionId = await maybeReplaceBrokenDirect(dupMcp.id);
      if (replacedConnectionId) {
        scheduleConnectionsBroadcast();
      }
      sendJson(res, 200, {
        mcp: sanitizeMcp(dupMcp),
        alreadyExists: true,
        ...(signInUrl ? { signInUrl } : {}),
        ...(replacedConnectionId ? { replacedConnectionId } : {}),
      });
      return true;
    }

    const discovered = await listHubAppTools(parentConn, {
      pool,
      vault,
      app: appSlug,
      ...(explicitEndpoints && explicitEndpoints.length > 0 ? { endpoints: explicitEndpoints } : {}),
      fetchImpl: await pool.hubFetchFor(parentConn),
    });
    const filteredTools = selectedToolNames
      ? discovered.tools.filter((t) => selectedToolNames.has(t.name))
      : discovered.tools;
    const filteredToolMap = {};
    for (const t of filteredTools) {
      if (discovered.hubToolMap[t.name]) filteredToolMap[t.name] = discovered.hubToolMap[t.name];
    }

    const cleanName = typeof body?.name === 'string' && body.name.trim()
      ? body.name.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80)
      : discovered.name;
    const cleanDesc = typeof body?.description === 'string' && body.description.trim()
      ? body.description.trim().slice(0, 500)
      : discovered.description;
    const profiles = Array.isArray(body?.profiles) && body.profiles.length > 0
      ? body.profiles
      : Array.isArray(parentConn.profiles) ? parentConn.profiles : ['all'];

    const activeAccounts = (Array.isArray(discovered.accounts) ? discovered.accounts : [])
      .filter((a) => String(a?.status || '').toUpperCase() === 'ACTIVE');
    const resolvedAccountId = accountId || (activeAccounts.length === 1 && activeAccounts[0]?.id ? String(activeAccounts[0].id) : '');
    const isConnected = detected.provider !== 'composio'
      ? true
      : Boolean(resolvedAccountId) || discovered.connected === true || activeAccounts.length > 0;

    const { entry: created } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      policy: getOutboundPolicy(activePort),
      existing: null,
      input: {
        name: cleanName,
        description: cleanDesc,
        transport: 'hub',
        parentConnectionId: parentConn.id,
        hubProvider: detected.provider,
        hubApp: appSlug,
        ...(resolvedAccountId ? { hubAccountId: resolvedAccountId } : {}),
        ...(accountLabel ? { accountLabel } : {}),
        ...(maxCostUsd !== null ? { hubMaxCostUsd: maxCostUsd } : {}),
        hubToolMap: filteredToolMap,
        profiles,
        // The connection this app account joins (lib/store.mjs checks it).
        ...(typeof body?.serviceKey === 'string' && body.serviceKey.trim() ? { serviceKey: body.serviceKey } : {}),
      },
      allowVaultRefs: true,
      store,
      vault,
    });
    const nowIso = new Date().toISOString();
    let signInUrl = null;
    let boundAccountId = resolvedAccountId;
    if (wantAuthorize && detected.provider === 'composio' && !isConnected) {
      const authRes = await authorizeHubApp(parentConn, {
        pool,
        vault,
        app: appSlug,
        accountLabel,
        callbackUrl: hubCallbackUrl || `${origin}/#connections?connected=${encodeURIComponent(created.id)}`,
        fetchImpl: await pool.hubFetchFor(parentConn),
      });
      if (authRes?.signInUrl && isSafeAuthorizeUrl(authRes.signInUrl)) {
        signInUrl = authRes.signInUrl;
      }
      if (authRes?.accountId && !boundAccountId) {
        boundAccountId = authRes.accountId;
      }
    }
    const updated = await store.update(created.id, {
      tools: filteredTools,
      hubToolMap: filteredToolMap,
      ...(boundAccountId ? { hubAccountId: boundAccountId } : {}),
      authRequired: detected.provider === 'composio' ? !isConnected : false,
      lastSyncAt: nowIso,
      lastSyncAttemptAt: nowIso,
      lastError: null,
    });
    const replacedConnectionId = await maybeReplaceBrokenDirect(created.id);
    scheduleConnectionsBroadcast();
    sendJson(res, 201, {
      mcp: sanitizeMcp(updated || created),
      accounts: discovered.accounts || [],
      ...(signInUrl ? { signInUrl } : {}),
      ...(replacedConnectionId ? { replacedConnectionId } : {}),
    });
    return true;
  }

  const defaultAccountMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/default-account$/);
  if (defaultAccountMatch && method === 'POST') {
    const result = await store.setDefaultAccount(defaultAccountMatch[1]);
    if (!result) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    scheduleConnectionsBroadcast();
    broadcastMcpNotification('notifications/tools/list_changed');
    sendJson(res, 200, { ok: true, ...result });
    return true;
  }

  // "Turn on and allow <agent>" (the forAgent link of an agent): the owner turns the connection on and, for an
  // agent with a list of allowed connections, adds it to that list. One owner click, one call. It never widens
  // anything else of the agent (project, access set, account choice, shared actions): those stay the owner's
  // own choices on the agent's page, and the answer says which one still keeps the agent out.
  const enableForAgentMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/enable-for-agent$/);
  if (enableForAgentMatch && method === 'POST') {
    const connId = enableForAgentMatch[1];
    const body = await readJsonBody(req);
    const agentId = typeof body?.agentId === 'string' ? body.agentId.trim() : '';
    if (!agentId || agentId.length > 120) {
      sendJson(res, 400, { error: 'agentId is required.' });
      return true;
    }
    const conn = await store.get(connId);
    if (!conn) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const agent = await store.getAgent(agentId);
    if (!agent) {
      sendJson(res, 404, { error: 'Agent not found.' });
      return true;
    }
    const before = Array.isArray(agent.allowedConnections) ? agent.allowedConnections : null;
    const addToList = Boolean(before) && !agent.toolGrants && !before.includes(connId);
    let updatedAgent = agent;
    if (addToList) {
      updatedAgent = await store.updateAgent(agentId, { allowedConnections: [...before, connId] });
      if (!updatedAgent) {
        sendJson(res, 404, { error: 'Agent not found.' });
        return true;
      }
    }
    let updated = conn;
    if (conn.enabled === false) {
      updated = await store.toggle(connId, true);
      if (!updated) {
        // The connection went away meanwhile: put the agent back as it was.
        if (addToList) await store.updateAgent(agentId, { allowedConnections: before }).catch(() => {});
        sendJson(res, 404, { error: 'MCP not found.' });
        return true;
      }
      if (needsAutoSync(updated) || updated.lastError || !updated.tools?.length) {
        track(pool.sync(connId).catch(() => {}));
      }
    }
    const settings = await store.getSettings().catch(() => ({}));
    const accessSet = updatedAgent.accessSet && updatedAgent.accessSet !== 'everything'
      ? resolveAccessSetRecord(updatedAgent.accessSet, settings?.accessSets)
      : null;
    let blockedBy = null;
    if (updatedAgent.toolGrants) blockedBy = 'shared_actions';
    else if (updatedAgent.enabled === false) blockedBy = 'agent_off';
    else if (updatedAgent.modules?.connections === false) blockedBy = 'connections_module_off';
    else if (!connectionMatchesProfile(updated, updatedAgent.profile || 'all', { requireEnabled: false })) blockedBy = 'other_project';
    else if (accessSet && !connectionAllowedByAccessSet(accessSet, updated)) blockedBy = 'access_set';
    else if (updatedAgent.accountChoice && !connectionAllowedByAccountChoice(updatedAgent.accountChoice, updated)) blockedBy = 'account_choice';
    if (conn.enabled === false || addToList) {
      broadcastMcpNotification('notifications/tools/list_changed');
      if (updated.resources?.length) broadcastMcpNotification('notifications/resources/list_changed');
      if (updated.prompts?.length) broadcastMcpNotification('notifications/prompts/list_changed');
    }
    if (addToList) broadcastSse('agents', { at: Date.now() });
    scheduleConnectionsBroadcast();
    activity.record({
      agentId: null,
      agentName: 'Owner',
      method: 'connection/enable-for-agent',
      target: `${connId} → ${agentId}`,
      ok: true,
    });
    sendJson(res, 200, {
      mcp: sanitizeMcp(updated),
      turnedOn: conn.enabled === false,
      addedToAgent: addToList,
      agentCanUse: !blockedBy,
      ...(blockedBy ? { blockedBy } : {}),
    });
    return true;
  }

  const toggleMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/toggle$/);
  if (toggleMatch && method === 'POST') {
    const connId = toggleMatch[1];
    const body = await readJsonBody(req);
    const updated = await store.toggle(connId, body.enabled);
    if (!updated) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (!updated.enabled) {
      await pool.invalidate(connId);
    } else if (needsAutoSync(updated) || updated.lastError || !updated.tools?.length) {
      track(pool.sync(connId).catch(() => {}));
    }
    broadcastMcpNotification('notifications/tools/list_changed');
    if (updated.resources?.length) broadcastMcpNotification('notifications/resources/list_changed');
    if (updated.prompts?.length) broadcastMcpNotification('notifications/prompts/list_changed');
    localConnect?.scheduleCatalog?.();
    sendJson(res, 200, { mcp: sanitizeMcp(updated) });
    return true;
  }

  const appSignInMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/app-sign-ins\/([0-9a-f]{16})(\/open)?$/);
  if (appSignInMatch && (appSignInMatch[3] ? method === 'POST' : method === 'DELETE')) {
    const conn = await store.get(appSignInMatch[1]);
    if (!conn) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (!appSignInMatch[3]) {
      if (pool.signIns.remove(conn, appSignInMatch[2])) sendJson(res, 200, { ok: true });
      else sendJson(res, 404, { error: 'This sign-in is no longer in Loop.' });
      return true;
    }
    const asked = pool.signIns.list(conn).find((r) => r.id === appSignInMatch[2]);
    if (asked?.state === 'open' && !asked.url && asked.app && detectHubParent(conn)?.provider === 'composio') { // the link ended
      const again = await authorizeHubApp(conn, { pool, vault, app: asked.app, accountLabel: asked.accountLabel || '', fetchImpl: await pool.hubFetchFor(conn) });
      pool.signIns.renew(conn, asked.id, again.signInUrl);
    }
    const opened = pool.signIns.opened(conn, appSignInMatch[2]);
    if (!opened) {
      sendJson(res, 410, { error: 'This link has ended. Ask your agent to try again.' });
      return true;
    }
    sendJson(res, 200, opened);
    return true;
  }

  const approveNameMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/approve-name$/);
  if (approveNameMatch && method === 'POST') {
    const connId = approveNameMatch[1];
    const current = await store.get(connId);
    if (!current) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const wasPending = isNamePending(current);
    const updated = wasPending
      ? await store.update(connId, { addedBy: approvedAddedBy(current.addedBy) })
      : current;
    if (!updated) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (wasPending) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
    // The owner's approval of the app covers each open question that asked only because its name waited for the
    // owner (rule `name_pending:<id>`, lib/mcp/access-control.mjs: namePendingGate): an agent that waits on one goes
    // on. Questions for other reasons stay. (server.mjs passes `approvalQueue` in the context of this route.)
    const approvedIds = [];
    for (const card of approvalQueue ? approvalQueue.listPending() : []) {
      if (card.guard || card.detail?.rule !== `name_pending:${connId}`) continue;
      const outcome = approvalQueue.approve(card.id);
      if (!outcome.ok) continue;
      approvedIds.push(card.id);
      activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'approval/approve', target: `${outcome.approval.target} (${card.id})`, ok: true });
    }
    sendJson(res, 200, { mcp: sanitizeMcp(updated), approvedIds });
    return true;
  }

  const toolToggleMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/tools\/toggle$/);
  if (toolToggleMatch && method === 'POST') {
    const connId = toolToggleMatch[1];
    const body = await readJsonBody(req);
    const updated = await store.toggleTool(connId, body.toolName, Boolean(body.enabled));
    if (!updated) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    broadcastMcpNotification('notifications/tools/list_changed');
    localConnect?.scheduleCatalog?.();
    sendJson(res, 200, { mcp: sanitizeMcp(updated) });
    return true;
  }

  const toolPinMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/tools\/pin$/);
  if (toolPinMatch && method === 'POST') {
    const connId = toolPinMatch[1];
    const body = await readJsonBody(req);
    const updated = await store.pinTool(connId, body.toolName, Boolean(body.pinned));
    if (!updated) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    broadcastMcpNotification('notifications/tools/list_changed');
    localConnect?.scheduleCatalog?.();
    sendJson(res, 200, { mcp: sanitizeMcp(updated) });
    return true;
  }

  const toolTestMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/tools\/test$/);
  if (toolTestMatch && method === 'POST') {
    const connId = toolTestMatch[1];
    const mcp = await store.get(connId);
    if (!mcp) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const body = await readJsonBody(req);
    const toolName = String(body.toolName || '').trim();
    if (!toolName) {
      sendJson(res, 400, { error: 'toolName is required.' });
      return true;
    }
    let toolArgs = body.arguments ?? {};
    if (typeof toolArgs === 'string') {
      try {
        toolArgs = toolArgs.trim() ? JSON.parse(toolArgs) : {};
      } catch {
        sendJson(res, 400, { error: 'Invalid arguments JSON.' });
        return true;
      }
    }
    // A click of the owner may use each credential except the credential of one agent (lib/credential-modes.mjs).
    const credentialUse = checkCredentialUse({ kind: 'owner_click', agentId: null }, await credentialsOfConnectionCall(vault, mcp));
    if (!credentialUse.ok) {
      sendJson(res, 403, { error: credentialUse.message, code: 'CREDENTIAL_NOT_YOURS' });
      return true;
    }
    try {
      // For an account on a computer: that computer checks whose key it is, and gets "a click of the owner".
      const result = await pool.callTool(connId, toolName, toolArgs, { caller: { kind: 'owner_click' } });
      sendJson(res, 200, { result });
      return true;
    } catch (err) {
      if (isRawInternalError(err)) throw err;
      sendJson(res, err?.status || 502, { error: err?.message || 'Tool call failed.' });
      return true;
    }
  }

  const oauthStartMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/oauth\/start$/);
  if (oauthStartMatch && method === 'POST') {
    const connId = oauthStartMatch[1];
    const mcp = await store.get(connId);
    if (!mcp) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (isSharedConnection(mcp)) {
      sendJson(res, 400, { error: 'This connection uses the account of somebody else. It needs no sign-in.' });
      return true;
    }
    if (mcp.transport === 'hub' && mcp.hubProvider === 'composio' && mcp.parentConnectionId && mcp.hubApp) {
      try {
        const parentConn = await store.get(mcp.parentConnectionId);
        if (!parentConn) {
          sendJson(res, 404, { error: 'Parent Composio hub connection not found.' });
          return true;
        }
        const authRes = await authorizeHubApp(parentConn, {
          pool,
          vault,
          app: mcp.hubApp,
          accountLabel: mcp.accountLabel || '',
          callbackUrl: `${origin}/#connections?connected=${encodeURIComponent(mcp.id)}`,
          fetchImpl: await pool.hubFetchFor(parentConn),
        });
        if (!isSafeAuthorizeUrl(authRes?.signInUrl)) {
          sendJson(res, 502, { error: 'Composio did not return a valid sign-in page.' });
          return true;
        }
        // Signed out: the account that this sign-in makes takes the place of the old one.
        if (authRes.accountId && (!mcp.hubAccountId || mcp.authRequired)) {
          await store.update(connId, { hubAccountId: authRes.accountId }).catch(() => null);
        }
        sendJson(res, 200, {
          authorizeUrl: authRes.signInUrl,
          name: mcp.name,
          connectionHost: new URL(authRes.signInUrl).host,
          sameOrigin: false,
          authHost: new URL(authRes.signInUrl).host,
          issuer: new URL(authRes.signInUrl).origin,
        });
        return true;
      } catch (err) {
        sendJson(res, err?.status || 502, {
          error: String(err?.message || `Could not start ${mcp.name} sign-in through Composio.`).slice(0, 300),
        });
        return true;
      }
    }
    const body = await readJsonBody(req);
    const rawClientId = typeof body?.clientId === 'string' ? body.clientId.trim() : '';
    const rawClientSecret = typeof body?.clientSecret === 'string' ? body.clientSecret.trim() : '';
    if (rawClientId && (rawClientId.length > 512 || /[\u0000-\u001f\u007f]/.test(rawClientId))) {
      sendJson(res, 400, { error: 'Enter a valid Client ID.' });
      return true;
    }
    if (rawClientSecret && (rawClientSecret.length > 4096 || /[\u0000-\u001f\u007f]/.test(rawClientSecret))) {
      sendJson(res, 400, { error: 'Enter a valid Client Secret.' });
      return true;
    }
    try {
      if (personal) assertPersonalStoredConnection(mcp, { selfIdentity: getSelfIdentity(activePort) });
      const callbackUrl = `${origin}/oauth/callback`;
      const { authorizeUrl, sameOrigin, authHost, issuer } = await startOAuthFlow(
        mcp,
        callbackUrl,
        {
          ...signInOptions(mcp.url, activePort),
          ...(rawClientId ? { clientId: rawClientId, clientSecret: rawClientSecret || null } : {}),
        },
      );
      if (!isSafeAuthorizeUrl(authorizeUrl)) {
        const err = new Error('Its sign-in page is not a secure (https) address.');
        err.status = 400;
        throw err;
      }
      if (mcp.signInBroken) await store.update(connId, { signInBroken: null }).catch(() => null);
      let connectionHost = '';
      try {
        connectionHost = new URL(mcp.url).host;
      } catch {
        /* shown as unknown */
      }
      posthog?.capture('oauth_upstream_started', {
        workspaceId: wsKey,
        props: {
          ok: true,
          ...(mcp.oauth?.provider ? { provider: String(mcp.oauth.provider) } : {}),
        },
      });
      sendJson(res, 200, {
        authorizeUrl,
        name: mcp.name,
        connectionHost,
        sameOrigin,
        authHost,
        issuer,
      });
      return true;
    } catch (err) {
      if (isRawInternalError(err)) throw err;
      const reason = String(err?.message || 'Could not start sign-in.').slice(0, 300);
      if (/timed? ?out|abort|ECONN|ENOTFOUND|EAI_AGAIN|fetch failed|network|socket|unreachable/i.test(reason)) {
        posthog?.capture('oauth_upstream_start_failed', {
          workspaceId: wsKey,
          props: { ok: false, http_status: 503, error_code: 'NETWORK_UNREACHABLE' },
        });
        sendJson(res, 503, { error: `Couldn't reach ${mcp.name} to start sign-in. Try again in a minute.`, detail: reason });
        return true;
      }
      const authModeHint = err?.code === 'OAUTH_CLIENT_REQUIRED'
        || err?.code === 'OAUTH_REGISTRATION_UNSUPPORTED'
        || /Dynamic Client Registration|Client ID Metadata/i.test(reason)
        ? 'oauth_client'
        : err?.code === 'OAUTH_NOT_SUPPORTED' || /Could not discover OAuth/i.test(reason)
          ? 'api_key'
          : 'credentials';
      posthog?.capture('oauth_upstream_start_failed', {
        workspaceId: wsKey,
        props: {
          ok: false,
          http_status: Number(err?.status || 400),
          reason: authModeHint,
          error_code: classifyErrorCode(err, 'OAUTH_START_FAILED'),
        },
      });
      if (!rawClientId) {
        await store.update(connId, { signInBroken: reason }).catch(() => null);
      }
      sendJson(res, err?.status || 400, {
        error: rawClientId
          ? `Could not start sign-in for ${mcp.name} with those app credentials.`
          : `${mcp.name} can't be signed in to directly. Enter its credentials or a login in Loop instead.`,
        signInBroken: true,
        authModeHint,
        detail: reason,
      });
      return true;
    }
  }

  // Disconnect: end the OAuth grant at the provider (RFC 7009, best effort) and remove its tokens here.
  // The connection stays and asks for a new sign-in. A provider that is down never stops the local part.
  const oauthDisconnectMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/oauth\/disconnect$/);
  if (oauthDisconnectMatch && method === 'POST') {
    const connId = oauthDisconnectMatch[1];
    const mcp = await store.get(connId);
    if (!mcp) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (isSharedConnection(mcp)) {
      sendJson(res, 400, { error: 'This connection uses the account of somebody else. It has no sign-in of yours to end.' });
      return true;
    }
    if (!mcp.oauth) {
      sendJson(res, 409, { error: `${mcp.name} has no sign-in to end.`, code: 'NO_OAUTH_GRANT' });
      return true;
    }
    const done = await disconnectOAuthGrant({ id: connId, store, vault, pool, policy: getOutboundPolicy(activePort) });
    if (!done) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    recordRevocation(activity, mcp, done.revocation, 'connection/disconnect');
    scheduleConnectionsBroadcast?.();
    broadcastMcpNotification('notifications/tools/list_changed');
    posthog?.capture('oauth_upstream_disconnected', {
      workspaceId: wsKey,
      props: { ...(mcp.oauth?.provider ? { provider: String(mcp.oauth.provider) } : {}) },
    });
    sendJson(res, 200, { disconnected: true, revocation: publicRevocation(done.revocation), mcp: sanitizeMcp(done.entry) });
    return true;
  }

  const connLoginMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/login$/);
  if (connLoginMatch && method === 'POST') {
    const connId = connLoginMatch[1];
    const mcp = await store.get(connId);
    if (!mcp) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (!cloud?.smsBridge?.saveOwnerLogin) {
      sendJson(res, 501, { error: 'Hosted login capture is available in Loop Cloud.' });
      return true;
    }
    const body = await readJsonBody(req);
    try {
      const saved = await cloud.smsBridge.saveOwnerLogin({
        vault,
        store,
        policyStore,
        origin: body?.origin,
        origins: body?.origins,
        username: body?.username,
        password: body?.password,
        label: body?.label || `Login for ${mcp.name}`,
        profiles: mcp.profiles,
        agentIds: Array.isArray(body?.agentIds) ? body.agentIds : undefined,
      });
      const updated = await store.update(connId, {
        agentLogin: {
          vaultKey: saved.key,
          origin: saved.origin,
          username: saved.username || '',
          savedAt: new Date().toISOString(),
        },
      });
      activity.record({
        agentId: null,
        agentName: 'Owner',
        method: 'secret/save',
        target: `${saved.key} → ${saved.origins.join(', ')}`,
        ok: true,
      });
      broadcastSse('agents', { at: Date.now() });
      scheduleConnectionsBroadcast();
      sendJson(res, 200, {
        ok: true,
        login: saved,
        mcp: updated ? sanitizeMcp(updated) : sanitizeMcp(mcp),
      });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      if (isRawInternalError(err)) throw err;
      sendJson(res, err?.status || 400, { error: err?.message || 'Could not save login.' });
      return true;
    }
  }

  if (legacy && pathname === '/oauth/callback' && method === 'GET') {
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const iss = url.searchParams.has('iss') ? url.searchParams.get('iss') : undefined;
    const errorParam = url.searchParams.get('error') || '';
    const errorDescription = url.searchParams.get('error_description') || '';
    // `conn`: the connection of this sign-in, so the page shows the problem in the right place.
    const sendBack = (errCode, connId) => {
      const params = new URLSearchParams({ oauth_error: errCode, ...(connId ? { conn: connId } : {}) });
      res.writeHead(302, { Location: `/#connections?${params}` });
      res.end();
    };
    if (errorParam || errorDescription || !code || !state) {
      const errCode = mapOAuthCallbackErrorCode({
        errorParam,
        errorDescription,
        missingParams: !code || !state,
      });
      sendBack(errCode, state ? peekSignInConnId?.(state, activePort) : '');
      return true;
    }
    try {
      const result = await finishSignIn(code, state, { iss, activePort });
      const params = new URLSearchParams({ connected: result.connId });
      if (result.readiness?.state) params.set('oauth_state_result', result.readiness.state);
      res.writeHead(302, { Location: `/#connections?${params}` });
      res.end();
      return true;
    } catch (err) {
      sendBack(mapOAuthCallbackErrorCode({ err }), err?.connId);
      return true;
    }
  }

  if (pathname === '/api/mcps/oauth/finish' && method === 'POST') {
    const body = await readJsonBody(req);
    const code = typeof body.code === 'string' ? body.code : '';
    const state = typeof body.state === 'string' ? body.state : '';
    const iss = body.iss === undefined || body.iss === null ? undefined : String(body.iss);
    if (!code || !state) {
      sendJson(res, 400, { error: 'Missing OAuth code or state.' });
      return true;
    }
    try {
      const result = await finishSignIn(code, state, { iss, activePort });
      sendJson(res, 200, {
        connected: result.connId,
        ready: result.ready,
        readiness: result.readiness,
        readEvidence: result.readEvidence,
        discoveryError: result.discoveryError,
        mcp: result.mcp,
      });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      if (isRawInternalError(err)) throw err;
      sendJson(res, err?.status || 400, {
        error: err?.message || 'OAuth authentication failed.',
        ...(typeof err?.connId === 'string' && err.connId ? { connId: err.connId } : {}),
      });
      return true;
    }
  }

  const logoMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/logo$/);
  if (logoMatch && (method === 'GET' || method === 'HEAD')) {
    const logo = await logos.read(logoMatch[1]);
    if (!logo) {
      sendJson(res, 404, { error: 'No logo.' });
      return true;
    }
    res.writeHead(200, {
      'Content-Type': logo.mime,
      'Content-Length': logo.buf.length,
      ETag: `"${logo.hash}"`,
      ...LOGO_RESPONSE_HEADERS,
    });
    res.end(method === 'HEAD' ? undefined : logo.buf);
    return true;
  }
  if (logoMatch && method === 'POST') {
    const connId = logoMatch[1];
    if (!(await store.get(connId))) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const body = await readJsonBody(req);
    try {
      await logos.setCustom(connId, { image: body?.image, url: body?.url });
    } catch (err) {
      const reason = /not a PNG|Choose an image|Logo address/.test(String(err?.message))
        ? err.message
        : 'Loop could not get an image from that address.';
      sendJson(res, 400, { error: reason });
      return true;
    }
    scheduleConnectionsBroadcast();
    sendJson(res, 200, { logo: await logos.publicInfo(connId) });
    return true;
  }
  if (logoMatch && method === 'DELETE') {
    const connId = logoMatch[1];
    const conn = await store.get(connId);
    if (!conn) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    await logos.clearCustom(connId);
    await logos.resolve(conn, { force: true }).catch(() => false);
    scheduleConnectionsBroadcast();
    sendJson(res, 200, { logo: await logos.publicInfo(connId) });
    return true;
  }

  const evidenceMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)\/read-status$/);
  if (evidenceMatch && method === 'GET') {
    const conn = await store.get(evidenceMatch[1]);
    if (!conn) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    const readiness = connectionReadiness(conn, { tokenRejected: isTokenRejected(conn) });
    sendJson(res, 200, {
      name: conn.name,
      readEvidence: pool.readEvidence(conn),
      readiness,
      lastError: conn.lastError ?? null,
    });
    return true;
  }

  const itemMatch = pathname.match(/^\/api\/mcps\/([a-z0-9_]+)$/);
  if (itemMatch && method === 'PATCH') {
    const connId = itemMatch[1];
    const existing = await store.get(connId);
    if (!existing) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }

    const body = await readJsonBody(req);
    const isObj = body !== null && typeof body === 'object' && !Array.isArray(body);
    const applyToService = isObj && body.applyToService === true;
    // rebindSecrets: the owner confirmed (after a 409 VAULT_BINDING_MISMATCH) that the connection's saved key
    // may go to its new address.
    const rebindSecrets = isObj && body.rebindSecrets === true;
    // The password only confirms a change that takes a Step-up off the sign-in of the Connection.
    let patchInput = isObj && (Object.hasOwn(body, 'applyToService') || Object.hasOwn(body, 'password') || Object.hasOwn(body, 'rebindSecrets'))
      ? (({ applyToService: _ignored, password: _password, rebindSecrets: _rebind, ...rest }) => rest)(body)
      : body;
    // headersPatch changes single headers ({ "X-Api-Key": "{{vault:KEY}}", "Old-Header": null }) and keeps the
    // rest, whose saved values the dashboard never sees.
    if (isObj && Object.hasOwn(patchInput, 'headersPatch')) {
      const { headersPatch, ...rest } = patchInput;
      if (!headersPatch || typeof headersPatch !== 'object' || Array.isArray(headersPatch) || rest.headers !== undefined) {
        sendJson(res, 400, { error: 'headersPatch must be an object of header names to values (or null to remove), without headers.' });
        return true;
      }
      const merged = { ...(existing.headers || {}) };
      for (const [name, value] of Object.entries(headersPatch)) {
        const clean = String(name).trim();
        if (!clean) continue;
        for (const k of Object.keys(merged)) if (k.toLowerCase() === clean.toLowerCase()) delete merged[k];
        if (value !== null && value !== undefined) merged[clean] = value;
      }
      patchInput = { ...rest, headers: merged };
    }
    const credentialRefusal = isObj && typeof credentialGuardRefusal === 'function'
      ? await credentialGuardRefusal(existing.credential, body)
      : undefined;
    if (credentialRefusal) {
      sendJson(res, credentialRefusal.status, credentialRefusal.body);
      return true;
    }
    const policy = getOutboundPolicy(activePort);
    // "Apply to the other accounts" moves them too: a saved key of one of them that is bound to its old address
    // needs the same confirm as the key of this one, before anything is saved.
    const siblingsToMove = applyToService && existing.url && (patchInput?.url !== undefined || patchInput?.transport !== undefined)
      ? (await store.list()).filter(
          (s) => s.id !== connId && s.transport !== 'stdio' && s.url === existing.url,
        )
      : [];
    const siblingInput = (sib) => ({
      ...(patchInput.url !== undefined ? { url: patchInput.url } : {}),
      ...(patchInput.transport !== undefined && patchInput.transport !== sib.transport ? { transport: patchInput.transport } : {}),
    });
    if (siblingsToMove.length > 0 && !rebindSecrets) {
      const mismatchKeys = new Set();
      let mismatch = null;
      for (const sib of siblingsToMove) {
        try {
          await checkConnectionWrite({
            actor: { kind: 'owner' },
            policy,
            existing: sib,
            input: siblingInput(sib),
            allowVaultRefs: true,
            store,
            vault,
          });
        } catch (err) {
          if (err?.code !== 'VAULT_BINDING_MISMATCH') continue;
          mismatch = mismatch || err;
          for (const k of err.keys || []) mismatchKeys.add(k);
        }
      }
      if (mismatch) {
        // One confirm names the keys of this connection and of the others.
        try {
          await checkConnectionWrite({ actor: { kind: 'owner' }, policy, existing, input: patchInput, allowVaultRefs: true, store, vault });
        } catch (err) {
          if (err?.code !== 'VAULT_BINDING_MISMATCH') throw err;
          for (const k of err.keys || []) mismatchKeys.add(k);
        }
        throw Object.assign(new Error(mismatch.message), {
          status: 409, code: 'VAULT_BINDING_MISMATCH', keys: [...mismatchKeys], destination: mismatch.destination, website: mismatch.website,
        });
      }
    }
    if (rebindSecrets) {
      const refusal = await rebindGuardRefusal({
        writes: [
          { existing, input: patchInput },
          // Each sibling write validates again, on its own, when it runs.
          ...siblingsToMove.map((sib) => ({ existing: sib, input: siblingInput(sib), optional: true })),
        ],
        policy, store, vault, password: body.password, vaultGuardRefusal,
      });
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return true;
      }
    }
    const { entry: updated, oauthCleared } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      policy,
      existing,
      input: patchInput,
      allowVaultRefs: true,
      rebindSecrets,
      store,
      vault,
    });

    const hasToken = typeof patchInput?.token === 'string' && Boolean(patchInput.token.trim());
    const needsInvalidate =
      hasToken ||
      oauthCleared ||
      ['transport', 'type', 'url', 'headers', 'command', 'args', 'env', 'cwd', 'enabled'].some(
        (f) => patchInput?.[f] !== undefined,
      );
    if (needsInvalidate) {
      if (updated.enabled === false) {
        await pool.invalidate(connId);
      } else {
        await pool.retire(connId);
        track(pool.sync(connId).catch(() => {}));
      }
    }
    const addressChanged = Boolean(
      applyToService &&
      existing.url &&
      updated.url &&
      (existing.url !== updated.url || existing.transport !== updated.transport),
    );
    if (addressChanged) {
      const allConns = await store.list();
      const matchingSiblings = allConns.filter(
        (s) => s.id !== connId && s.transport !== 'stdio' && s.url === existing.url,
      );
      for (const sib of matchingSiblings) {
        try {
          const sibRes = await admitConnectionWrite({
            actor: { kind: 'owner' },
            policy,
            existing: sib,
            input: {
              url: updated.url,
              ...(updated.transport !== sib.transport ? { transport: updated.transport } : {}),
            },
            allowVaultRefs: true,
            rebindSecrets,
            store,
            vault,
          });
          if (sibRes.entry.enabled === false) {
            await pool.invalidate(sib.id);
          } else {
            await pool.retire(sib.id);
            track(pool.sync(sib.id).catch(() => {}));
          }
        } catch {
          // Keep primary update intact even if one sibling fails admission.
        }
      }
    }
    const scopeChanged =
      existing.enabled !== updated.enabled ||
      existing.partnerSkillsEnabled !== updated.partnerSkillsEnabled ||
      JSON.stringify(existing.profiles || []) !== JSON.stringify(updated.profiles || []);
    broadcastMcpNotification('notifications/tools/list_changed');
    if (existing.partnerSkillsEnabled !== updated.partnerSkillsEnabled) {
      broadcastSse('skills', { at: Date.now() });
      broadcastMcpNotification('notifications/resources/list_changed');
    }
    if (scopeChanged) {
      if (existing.resources?.length || updated.resources?.length) {
        broadcastMcpNotification('notifications/resources/list_changed');
      }
      if (existing.prompts?.length || updated.prompts?.length) {
        broadcastMcpNotification('notifications/prompts/list_changed');
      }
    }
    localConnect?.scheduleCatalog?.();
    sendJson(res, 200, { mcp: sanitizeMcp(updated) });
    return true;
  }

  if (itemMatch && method === 'DELETE') {
    const connId = itemMatch[1];
    const existing = await store.get(connId);
    // A connection with an OAuth grant: the provider is told to end the grant before the tokens go.
    let revocation = null;
    const remove = () => deleteConnection({
      id: connId,
      store,
      vault,
      pool,
      policyStore,
      policy: getOutboundPolicy(activePort),
      onRevocation: (outcome) => { revocation = outcome; },
    });
    // forget: the person canceled the sign-in of a new app. It was not in use, and nothing has to come back.
    const { done: removed, undo } = url.searchParams.get('forget') === '1' ? { done: await remove() } : await removeWithUndo(store, 'app', connId, remove);
    if (!removed) {
      sendJson(res, 404, { error: 'MCP not found.' });
      return true;
    }
    if (revocation) recordRevocation(activity, existing, revocation, 'connection/delete');
    // An account of a computer: Loop notes that the owner removed it, so the next catalog of the computer does
    // not add it again (lib/loop-connect.mjs). It stays on the computer.
    await relayAccountRemoved?.(existing).catch(() => {});
    // A program account: the tool setup that Loop saved when the account was added (POST /api/mcps) goes with
    // it when nothing can use it any more: no install recipe, on no computer, in no other account. Else it
    // would stay on Home under "Saved local tools" as a row with no action. A setup with an install recipe
    // stays, as after "Uninstall from this computer" (lib/tool-setups.mjs).
    await removeSetupOfRemovedProgram({
      toolSetupStore,
      store,
      conn: existing,
      relayOf: (c) => parseRelayUrl(c?.url),
    }).catch(() => false);
    await searchIndex.removeConnectionImmediate(connId).catch(() => {});
    await logos.remove(connId).catch(() => {});
    broadcastMcpNotification('notifications/tools/list_changed');
    if (existing?.resources?.length) {
      broadcastMcpNotification('notifications/resources/list_changed');
    }
    if (existing?.prompts?.length) {
      broadcastMcpNotification('notifications/prompts/list_changed');
    }
    localConnect?.scheduleCatalog?.();
    posthog?.capture('connection_deleted', {
      workspaceId: wsKey,
      props: {
        transport: String(existing?.transport || 'http'),
        ...(existing?.hubProvider ? { hub_provider: String(existing.hubProvider) } : {}),
      },
    });
    sendJson(res, 200, { removed: true, ...(undo ? { undo } : {}), ...(revocation ? { revocation: publicRevocation(revocation) } : {}) });
    return true;
  }

  return false;
}
