// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { connectionReadiness } from '../connection-readiness.mjs';
import { accountPlaceDescriber } from '../connection-place.mjs';
import { memoryScopeOfProfile, moveWaitingNotes, problemsOfMemory, scopesOfMemoryService, setMemoryProvider } from '../memory-provider.mjs';
import { extractBearerToken } from '../agents.mjs';
import { checkCredentialUse, credentialsOfConnectionCall } from '../credential-modes.mjs';
import { isRawInternalError, readJsonBody, sendJson } from '../http/transport.mjs';
import { isTokenRejected } from '../mcp-server.mjs';
import {
  MEMORY_KINDS,
  MEMORY_MODES,
  buildMemoryIndex,
  detectExternalMemoryConnections,
  pickExternalMemoryTools,
  resolveExternalMemoryConnectionId,
} from '../memory.mjs';
import { jobDefaultText } from '../mcp/capability-digest.mjs';
import { CAPABILITY_MAP_MAX_CHARS, capabilityMapForAgent } from '../mcp/handlers/jsonrpc.mjs';
import { INSTRUCTIONS_MAX_CHARS } from '../mcp/surface-compiler.mjs';
import { vaultFormUrl } from '../mcp/access-control.mjs';
import { vaultCover } from '../mcp/handlers/shared.mjs';
import { BUNDLE_LIMITS, buildProfileBundle, buildProfileExport, localNames } from '../profile-export.mjs';
import {
  applyProfileInstall,
  encodeInstallLink,
  olderCopyOf,
  openProfileKeyForm,
  parseBundle,
  planProfileInstall,
  publicPlan,
} from '../profile-import.mjs';
import { historyOf, undoChange } from '../profile-undo.mjs';
import { normalizeProfileTag } from '../profiles.mjs';
import { effectiveJobDefaults } from '../store.mjs';
import { removeWithUndo } from '../undo.mjs';
import { rethrowServerFault } from '../server-faults.mjs';

// The setup of a Project that only the Owner reads and writes in the dashboard: its instructions and its lead
// (lib/store.mjs). The lists of Projects for other callers (buildProfileRecords) do not carry it.
function withProfileSetup(records, stored) {
  const setup = new Map((Array.isArray(stored) ? stored : []).filter((r) => r?.id).map((r) => [r.id, r]));
  return records.map((p) => {
    const s = setup.get(p.id);
    return {
      ...p,
      ...(s?.instructions ? { instructions: s.instructions } : {}),
      ...(s?.lead ? { lead: s.lead } : {}),
      // Where the Profile came from, when Loop installed it from a bundle. Not the map of Connections.
      ...(s?.install ? { install: { bundleHash: s.install.bundleHash, importedAt: s.install.importedAt, complete: s.install.complete } } : {}),
      sharePreferences: Boolean(s?.sharePreferences),
    };
  });
}

// An agent key or a text key is not the owner on the web page: install is for the owner on the web page only.
// (The owner session is checked for every /api route before this file. A browser of the hosted Loop sends a
// Clerk session as a Bearer token; that token is not a Loop key.)
function agentCredentialOf(req) {
  const bearer = extractBearerToken(req) || '';
  return /^loop_[\w-]+$/.test(bearer) || Boolean(req.headers['x-loop-token']);
}

const installBody = (req) => readJsonBody(req, { maxBytes: BUNDLE_LIMITS.inflatedBytes });

export async function handleMemoryAndProfilesRoute(req, res, ctx) {
  const {
    pathname,
    url,
    method,
    id,
    origin,
    sharedSearch,
    store,
    vault,
    skillStore,
    memoryStore,
    buildProfileRecords,
    parseProfileQueryParam,
    projectGone,
    broadcastSse,
    broadcastMcpNotification,
    pool = null,
    personal = false,
    localPrograms = false,
    listPlaces = null,
    accessView = null,
    outboundPolicy = null,
    policyStore = null,
    selfIdentity = null,
    scheduleSearchReindex = null,
    syncInBackground = null,
    track = null,
  } = ctx;

  // What the install plan reads: the live state of this workspace, and the policy of this Loop for addresses.
  const installDeps = async () => ({
    store,
    vault,
    skillStore,
    policy: outboundPolicy,
    policies: policyStore ? await policyStore.get().catch(() => null) : null,
    personal,
    localPrograms: localPrograms === true,
    readinessOf: (c) => connectionReadiness(c, { tokenRejected: isTokenRejected(c), personal, localPrograms: localPrograms === true }),
  });
  const installError = (err) => {
    const status = err?.code === 'BODY_TOO_LARGE' ? 413 : err?.status || 400;
    sendJson(res, status, {
      error: err?.message || 'Could not read this bundle.',
      ...(err?.code ? { code: err.code } : {}),
      ...(Array.isArray(err?.refs) ? { refs: err.refs } : {}),
      ...(err?.failedAt ? { failedAt: err.failedAt, created: err.created } : {}),
    });
  };

  // Job Defaults (lib/store.mjs): GET the list, PUT a whole new list, POST one entry (added, or replacing the entry
  // for the same job and profile), DELETE /api/defaults/:id. `?profile=` adds the entries that hold there.
  if (pathname === '/api/defaults' || pathname.startsWith('/api/defaults/')) {
    // Every answer is `{ defaults: [{ id, job, target, note?, profile? }] }`.
    const changed = (defaults, extra = {}) => {
      broadcastSse('reload', { at: Date.now() });
      // The description of `loop__search` names the Job Defaults.
      broadcastMcpNotification('notifications/tools/list_changed');
      sendJson(res, 200, { defaults, ...extra });
    };
    if (pathname === '/api/defaults' && method === 'GET') {
      const defaults = await store.listJobDefaults();
      const profile = normalizeProfileTag(url.searchParams.get('profile') || '');
      sendJson(res, 200, {
        defaults,
        ...(profile && profile !== 'all' ? { profile, effective: effectiveJobDefaults(defaults, profile) } : {}),
      });
      return true;
    }
    if (pathname === '/api/defaults' && method === 'PUT') {
      const body = await readJsonBody(req);
      const list = Array.isArray(body) ? body : body?.defaults;
      // A body with no list is a mistake of the caller, not a request to delete every Job Default.
      if (!Array.isArray(list)) {
        sendJson(res, 400, { error: 'Send { "defaults": [{ "job": "...", "target": "..." }] }. An empty list removes every job default.' });
        return true;
      }
      changed(await store.setJobDefaults(list));
      return true;
    }
    if (pathname === '/api/defaults' && method === 'POST') {
      changed(await store.upsertJobDefault(await readJsonBody(req)));
      return true;
    }
    const one = pathname.match(/^\/api\/defaults\/([a-z0-9][a-z0-9_-]{0,63})$/);
    if (one && method === 'DELETE') {
      if (!(await store.removeJobDefault(one[1]))) {
        sendJson(res, 404, { error: 'No job default has this id.' });
        return true;
      }
      changed(await store.listJobDefaults(), { removed: one[1] });
      return true;
    }
    sendJson(res, 405, { error: 'Use GET, PUT or POST on /api/defaults, or DELETE /api/defaults/:id.' });
    return true;
  }

  // The Capability Map as an agent of the owner gets it at startup: the Startup Preview of the dashboard.
  // `?profile=` shows the startup of an app in that Profile; `?agent=` the startup of one agent (its Profile and
  // Mounts). Both run the function of `initialize` (lib/mcp/handlers/jsonrpc.mjs: startupInstructions), with its
  // packing and its budget, so the preview is what the agent gets.
  if (pathname === '/api/capability-map' && method === 'GET') {
    const profile = normalizeProfileTag(url.searchParams.get('profile') || '') || 'all';
    const agentId = url.searchParams.get('agent');
    let agent = null;
    let accessOptions = { profile };
    if (agentId) {
      const stored = await store.getAgent(agentId).catch(() => null);
      if (!stored) {
        sendJson(res, 404, { error: 'Agent not found.' });
        return true;
      }
      // The agent of a Guest keeps the limit of its Share (lib/access-view.mjs).
      const caller = typeof accessView?.callerOf === 'function' ? await accessView.callerOf(stored).catch(() => null) : null;
      agent = caller?.agent || stored;
      accessOptions = caller?.accessOptions || {};
    }
    const view = await capabilityMapForAgent({
      store,
      skillStore,
      memoryStore,
      agent,
      accessOptions: { ...accessOptions, personal, localPrograms: localPrograms === true },
      listPlaces,
      appSignInsLookup: pool?.signIns ? (c) => pool.signIns.list(c) : null,
      dashboardUrl: origin ? `${origin}/` : null,
    });
    const text = view.startupText;
    sendJson(res, 200, {
      // What the agent gets: `instructions` is its whole startup text; `text` (and `lines`) the Capability Map in it.
      // All of it is text that Loop wrote, or the owner's own notes and Profile instructions.
      lines: text ? text.split('\n') : [],
      text,
      charCount: text.length,
      // The most that the map gets; the whole text before the Memory index gets INSTRUCTIONS_MAX_CHARS.
      maxChars: CAPABILITY_MAP_MAX_CHARS,
      instructions: view.instructions,
      instructionsMaxChars: INSTRUCTIONS_MAX_CHARS,
      // The Job Defaults that hold in this view, and the rows that the map names. `defaultsNamed`: how many of
      // them the text has room for. An agent learns a default only from this text.
      defaults: view.defaults,
      defaultsNamed: view.defaults.filter((d) => {
        const row = jobDefaultText(d, { notes: false });
        return Boolean(row) && text.includes(row);
      }).length,
      connections: view.map.connections,
      hubs: view.map.hubs,
      profile: view.profile,
      ...(agentId ? { agent: agentId } : {}),
      // Each line whole, before the limit cuts it.
      sections: view.map.sections,
      yielded: view.yielded,
    });
    return true;
  }

  // One Profile as JSON and a Markdown prompt (lib/profile-export.mjs): names only, never values or paths. `bundle`
  // is the portable `loop.profile.v1` with the full text of each Skill, and `receipt` says what the last scan found
  // and what Loop took out. If that scan still finds a secret, the answer is an error and nothing else.
  const exportMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/export$/);
  if (exportMatch && method === 'GET') {
    let rawId;
    try {
      rawId = decodeURIComponent(exportMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid profile id.' });
      return true;
    }
    const profileId = normalizeProfileTag(rawId);
    const [stored, profileData, connections, skills, secrets, jobDefaults, policies, places] = await Promise.all([
      store.getProfile(profileId),
      buildProfileRecords({ store, skillStore, memoryStore, vault }),
      store.list(),
      skillStore.list({ includeContent: true }).catch(() => []),
      vault.list().catch(() => []),
      store.listJobDefaults().catch(() => []),
      policyStore ? policyStore.get().catch(() => null) : null,
      typeof listPlaces === 'function' ? Promise.resolve().then(() => listPlaces()).catch(() => null) : null,
    ]);
    const known = stored || profileData.profileRecords.find((p) => p.id === profileId);
    // The export says "No secrets": a value of the Vault that someone typed into the instructions, or into a
    // description, does not leave with it.
    const redact = known ? await vaultCover(vault).catch(() => undefined) : undefined;
    const profile = known ? { ...known, ...(stored || {}) } : null;
    const exported = profile ? buildProfileExport({ profile, connections, skills, secrets, redact }) : null;
    if (!exported) {
      sendJson(res, 404, { error: 'Profile not found.' });
      return true;
    }
    let built;
    try {
      built = await buildProfileBundle({ profile, connections, skills, secrets, jobDefaults, policies, redact, names: localNames(places), policy: outboundPolicy });
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err?.status || 500, { error: err?.message || 'Export stopped.', code: err?.code || 'PROFILE_EXPORT_FAILED' });
      return true;
    }
    if (!built) {
      sendJson(res, 404, { error: 'Profile not found.' });
      return true;
    }
    // The link of the bundle goes in the Markdown prompt when it is short enough for a chat.
    const link = encodeInstallLink(built.bundle);
    const installUrl = Buffer.byteLength(link, 'utf8') <= BUNDLE_LIMITS.linkBytes ? `${origin}/#install=${link}` : null;
    sendJson(res, 200, {
      ...exported,
      prompt: installUrl ? `${exported.prompt}\n\nInstall this Profile in Loop: ${installUrl}` : exported.prompt,
      bundle: built.bundle,
      receipt: built.receipt,
      installUrl,
      linkBytes: Buffer.byteLength(link, 'utf8'),
    });
    return true;
  }

  // One-click install (lib/profile-import.mjs). The preview writes nothing. The install and the key form are for
  // the owner on the web page only: a call with an agent key gets 403.
  if (pathname.startsWith('/api/profiles/import') && method === 'POST') {
    if (agentCredentialOf(req)) {
      sendJson(res, 403, { error: 'Only the owner on the Loop web page can install a Profile. An agent can send the owner an install link.', code: 'PROFILE_INSTALL_OWNER_ONLY' });
      return true;
    }
    let body;
    try {
      body = await installBody(req);
    } catch (err) {
      installError(err);
      return true;
    }
    try {
      if (pathname === '/api/profiles/import/preview') {
        const deps = await installDeps();
        const given = body.bundle ?? body.link ?? body.text;
        const bundle = given !== undefined ? parseBundle(given) : null;
        const plan = await planProfileInstall(bundle
          ? { bundle, into: olderCopyOf(bundle, await store.listProfileRecords()), ...deps }
          : { profileId: String(body.profileId || ''), ...deps });
        sendJson(res, 200, publicPlan(plan));
        return true;
      }
      if (pathname === '/api/profiles/import') {
        const bundle = parseBundle(body.bundle ?? body.link ?? body.text);
        if (body.operationId !== undefined && body.operationId !== bundle.bundleHash) {
          sendJson(res, 409, { error: 'This request names another bundle than the one that it sends.', code: 'PROFILE_INSTALL_MISMATCH' });
          return true;
        }
        const into = String(body.update || ''); // "Update mine": the profile that the plan named
        if (into && into !== olderCopyOf(bundle, await store.listProfileRecords())) {
          sendJson(res, 409, { error: 'That profile is not the same any more. Open the link again.', code: 'PROFILE_INSTALL_MISMATCH' });
          return true;
        }
        const deps = await installDeps();
        const install = () => applyProfileInstall({
          bundle,
          into,
          choices: body.choices && typeof body.choices === 'object' ? body.choices : {},
          confirm: body.confirm && typeof body.confirm === 'object' ? body.confirm : {},
          ...deps,
          policyStore,
          selfIdentity,
        });
        const { result, id: undo } = into ? await store.history.asOne(into, 'took the new version', install) : { result: await install() };
        if (!result.resumed) {
          if (bundle.share) sharedSearch?.shareLinks?.links.countAdd(bundle.share, id || 'local');
          scheduleSearchReindex?.();
          const newConnIds = Object.values(result.profile?.install?.refs || {}).filter(Boolean);
          if (newConnIds.length) track(syncInBackground(pool, newConnIds));
          broadcastSse('reload', { at: Date.now() });
          broadcastMcpNotification('notifications/tools/list_changed');
          broadcastMcpNotification('notifications/prompts/list_changed');
          broadcastMcpNotification('notifications/resources/list_changed');
        }
        const { profileRecords } = await buildProfileRecords({ store, skillStore, memoryStore, vault });
        const rec = result.profile;
        const profile = profileRecords.find((p) => p.id === rec?.id) || { ...rec, persisted: true, counts: { connections: 0, skills: 0, memories: 0, secrets: 0, agents: 0 } };
        sendJson(res, result.resumed ? 200 : 201, {
          ok: true,
          resumed: result.resumed,
          profile: rec ? withProfileSetup([profile], [rec])[0] : null,
          created: result.created,
          checklist: publicPlan(result.checklist),
          ...(undo ? { undo } : {}),
          ...(result.errors ? { errors: result.errors } : {}),
        });
        return true;
      }
      if (pathname === '/api/profiles/import/key-form') {
        const rec = await store.getProfile(String(body.profileId || ''));
        const item = rec?.install?.items?.find((i) => i.keyRef && i.keyRef === body.keyRef);
        const conn = item ? await store.get(rec.install.refs[item.ref] || '') : null;
        const form = openProfileKeyForm({ rec, keyRef: body.keyRef, conn, vault });
        sendJson(res, 200, { formUrl: vaultFormUrl(origin, form.formId), key: form.key, destination: form.destination, expiresInHours: 24 });
        return true;
      }
    } catch (err) {
      installError(err);
      return true;
    }
  }

  // Profiles API (first-class strict profile scoping)
  if (pathname === '/api/profiles' && method === 'GET') {
    const [settings, profileData, stored] = await Promise.all([
      store.getSettings(),
      buildProfileRecords({ store, skillStore, memoryStore, vault }),
      Promise.resolve().then(() => store.listProfileRecords()).catch(() => []),
    ]);
    sendJson(res, 200, {
      profiles: withProfileSetup(profileData.profileRecords, stored),
      defaultProfile: settings.defaultProfile,
      totals: profileData.totals,
    });
    return true;
  }

  if (pathname === '/api/profiles' && method === 'POST') {
    const body = await readJsonBody(req);
    const created = await store.createProfile({
      icon: body.icon,
      color: body.color,
      name: body.name,
      ...(body.id !== undefined ? { id: body.id } : {}),
      ...(body.description !== undefined ? { description: body.description } : {}),
      ...(body.instructions !== undefined ? { instructions: body.instructions } : {}),
      ...(body.lead !== undefined ? { lead: body.lead } : {}),
      ...(body.repositoryUrl !== undefined ? { repositoryUrl: body.repositoryUrl } : {}),
      ...(body.repositoryUrls !== undefined ? { repositoryUrls: body.repositoryUrls } : {}),
      ...(body.sharePreferences !== undefined ? { sharePreferences: body.sharePreferences } : {}),
    });
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    const { profileRecords } = await buildProfileRecords({ store, skillStore, memoryStore, vault });
    const profile = profileRecords.find((p) => p.id === created.id) || {
      ...created,
      persisted: true,
      counts: { connections: 0, skills: 0, memories: 0, secrets: 0, agents: 0 },
    };
    sendJson(res, 201, { profile: withProfileSetup([profile], [created])[0] });
    return true;
  }

  const profileGetMatch = pathname.match(/^\/api\/profiles\/([^/]+)$/);
  if (profileGetMatch && method === 'GET') {
    let rawId;
    try { rawId = decodeURIComponent(profileGetMatch[1]); } catch { sendJson(res, 400, { error: 'Invalid profile id.' }); return true; }
    const cleanId = normalizeProfileTag(rawId);
    if (!cleanId) { sendJson(res, 400, { error: 'Invalid profile id.' }); return true; }
    const [profileData, stored] = await Promise.all([
      buildProfileRecords({ store, skillStore, memoryStore, vault }),
      Promise.resolve().then(() => store.listProfileRecords()).catch(() => []),
    ]);
    const list = withProfileSetup(profileData.profileRecords, stored);
    const found = list.find((p) => p.id === cleanId);
    if (!found) { sendJson(res, 404, { error: 'Profile not found.' }); return true; }
    sendJson(res, 200, { profile: found });
    return true;
  }

  // The history of a profile, and Undo for one change of it (lib/profile-undo.mjs).
  const profileHistoryMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/history(?:\/(chg_[0-9a-f]{16})\/undo)?$/);
  if (profileHistoryMatch && method === (profileHistoryMatch[2] ? 'POST' : 'GET')) {
    let rawId;
    try { rawId = decodeURIComponent(profileHistoryMatch[1]); } catch { sendJson(res, 400, { error: 'Invalid profile id.' }); return true; }
    const cleanId = normalizeProfileTag(rawId);
    if (!cleanId) { sendJson(res, 400, { error: 'Invalid profile id.' }); return true; }
    if (profileHistoryMatch[2]) {
      await undoChange({ store, skillStore }, cleanId, profileHistoryMatch[2]);
      scheduleSearchReindex?.();
      broadcastSse('reload', { at: Date.now() });
      for (const kind of ['tools', 'resources', 'prompts']) broadcastMcpNotification(`notifications/${kind}/list_changed`);
    }
    sendJson(res, 200, { history: await historyOf({ store, skillStore }, cleanId) });
    return true;
  }

  const profileInviteMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/invite$/);
  if (profileInviteMatch && method === 'GET') {
    let rawId;
    try {
      rawId = decodeURIComponent(profileInviteMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid profile id.' });
      return true;
    }
    const cleanId = normalizeProfileTag(rawId);
    if (!cleanId || cleanId === 'all') {
      sendJson(res, 400, { error: 'A named profile is required. Default cannot be shared.' });
      return true;
    }
    let profileRec = await store.getProfile(cleanId);
    if (!profileRec) {
      const { profileRecords } = await buildProfileRecords({ store, skillStore, memoryStore, vault });
      profileRec = profileRecords.find((p) => p.id === cleanId) || null;
    }
    if (!profileRec) {
      sendJson(res, 404, { error: 'Profile not found.' });
      return true;
    }
    const mcpUrl = `${origin}/mcp?project=${encodeURIComponent(profileRec.id)}`;
    const dashboardUrl = `${origin}/?project=${encodeURIComponent(profileRec.id)}`;
    let inviteUrl = mcpUrl;
    let mode = 'local-connect';
    let shareCode = null;
    if (sharedSearch?.shares && id) {
      if (typeof sharedSearch?.hasPlan === 'function' && !(await sharedSearch.hasPlan(id))) {
        sendJson(res, 402, {
          error: 'An active Loop Connect subscription is required to share profiles or connect additional devices.',
          upgradeRequired: true,
          billingUrl: '/#settings?tab=billing',
        });
        return true;
      }
      const kind = url.searchParams.get('kind') === 'me' ? 'me' : 'other';
      try {
        const link = await sharedSearch.shares.linkFor({ workspaceId: id, profile: profileRec.id, kind, ownerName: '' });
        inviteUrl = `${origin}/j/${link.code}`;
        shareCode = link.code;
        mode = 'cloud-share';
      } catch {
        // Local workspace fallback
      }
    }
    sendJson(res, 200, {
      profile: profileRec,
      mode,
      inviteUrl,
      ...(shareCode ? { shareCode } : {}),
      mcpUrl,
      dashboardUrl,
    });
    return true;
  }

  const profileItemMatch = pathname.match(/^\/api\/profiles\/([^/]+)$/);
  if (profileItemMatch && method === 'PATCH') {
    let rawId;
    try {
      rawId = decodeURIComponent(profileItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid profile id.' });
      return true;
    }
    const body = await readJsonBody(req);
    const patch = {};
    if (body.name !== undefined) patch.name = body.name;
    if (body.description !== undefined) patch.description = body.description;
    if (body.repositoryUrl !== undefined) patch.repositoryUrl = body.repositoryUrl;
    if (body.repositoryUrls !== undefined) patch.repositoryUrls = body.repositoryUrls;
    if (body.icon !== undefined) patch.icon = body.icon;
    if (body.color !== undefined) patch.color = body.color;
    // The setup that only the owner writes: the instructions for the agents of the profile, its lead,
    // and whether owner-only profile agents can read global preference memories.
    const setup = {
      ...(body.instructions !== undefined ? { instructions: body.instructions } : {}),
      ...(body.lead !== undefined ? { lead: body.lead } : {}),
      ...(body.sharePreferences !== undefined ? { sharePreferences: body.sharePreferences } : {}),
    };
    Object.assign(patch, setup);
    let updated = await store.updateProfile(rawId, patch);
    if (!updated) {
      const cleanId = normalizeProfileTag(rawId);
      const { profileRecords } = await buildProfileRecords({ store, skillStore, memoryStore, vault });
      if (cleanId && profileRecords.some((p) => p.id === cleanId)) {
        updated = await store.createProfile({
          icon: patch.icon,
          color: patch.color,
          id: cleanId,
          name: patch.name !== undefined ? patch.name : cleanId,
          ...(patch.description !== undefined ? { description: patch.description } : {}),
          ...(patch.repositoryUrl !== undefined ? { repositoryUrl: patch.repositoryUrl } : {}),
          ...(patch.repositoryUrls !== undefined ? { repositoryUrls: patch.repositoryUrls } : {}),
        });
        if (updated && Object.keys(setup).length) updated = (await store.updateProfile(updated.id, setup)) || updated;
      }
    }
    if (!updated) {
      sendJson(res, 404, { error: 'Profile not found.' });
      return true;
    }
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    const { profileRecords } = await buildProfileRecords({ store, skillStore, memoryStore, vault });
    const profile = profileRecords.find((p) => p.id === updated.id) || {
      ...updated,
      persisted: true,
      counts: { connections: 0, skills: 0, memories: 0, secrets: 0, agents: 0 },
    };
    sendJson(res, 200, { profile: withProfileSetup([profile], [updated])[0] });
    return true;
  }

  if (profileItemMatch && method === 'DELETE') {
    let rawId;
    try {
      rawId = decodeURIComponent(profileItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid profile id.' });
      return true;
    }
    const { done, undo } = await removeWithUndo(store, 'profile', rawId, async () => {
      const storeRes = await store.deleteProfile(rawId);
      const id = storeRes?.id || normalizeProfileTag(rawId);
      const [vaultRes, memRes, skillRes] = await Promise.all([
        vault.stripProfile(id),
        memoryStore.stripProfile(id),
        skillStore.stripProfile(id),
      ]);
      await projectGone(id);
      const answer = {
        deleted: true,
        id,
        disabledAgents: Array.isArray(storeRes?.disabledAgents) ? storeRes.disabledAgents : [],
        updatedConnections: storeRes?.updatedConnections || 0,
        updatedSkills: skillRes?.updated || 0,
        updatedMemories: memRes?.updated || 0,
        updatedSecrets: vaultRes?.updated || 0,
      };
      return storeRes || answer.updatedSecrets || answer.updatedMemories || answer.updatedSkills ? answer : null;
    });
    if (!done) {
      sendJson(res, 404, { error: 'Profile not found.' });
      return true;
    }
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    broadcastMcpNotification('notifications/resources/list_changed');
    broadcastMcpNotification('notifications/prompts/list_changed');
    sendJson(res, 200, { ...done, ...(undo ? { undo } : {}) });
    return true;
  }

  // Memory API: Markdown notes with an index (lib/memory.mjs). Only the owner's dashboard reaches /api/*, so a pin
  // that it sets is the owner's pin.
  if (pathname === '/api/memory' && method === 'GET') {
    const query = url.searchParams.get('query') || '';
    const kind = url.searchParams.get('kind') || '';
    const tag = url.searchParams.get('tag') || '';
    const pinnedOnly = url.searchParams.get('pinned') === 'true';
    const profileFilter = parseProfileQueryParam(url);
    const [memories, all, config, conns, settings] = await Promise.all([
      memoryStore.list({ query, kind, tag, pinnedOnly, profile: profileFilter }),
      memoryStore.list(),
      memoryStore.getConfig(),
      store.list(),
      store.getSettings(),
    ]);
    const scoped = query || kind || tag || pinnedOnly ? await memoryStore.list({ profile: profileFilter }) : memories;
    const profileData = await buildProfileRecords({ store, skillStore, memoryStore, vault, mcps: conns, memories: all });
    const externalCandidates = detectExternalMemoryConnections(conns);
    // The place of each app, with the rule of the overview (lib/app/helpers.mjs sanitizeMcp): an app on one
    // computer is out of reach for agents in the cloud and on other computers.
    const places = typeof listPlaces === 'function' ? await Promise.resolve().then(() => listPlaces()).catch(() => null) : null;
    const placeOf = accountPlaceDescriber({
      serverComputer: !personal || localPrograms === true,
      hubOnComputer: !personal,
      devices: Array.isArray(places?.devices) ? places.devices : null,
    });
    const selectableConnections = conns
      .filter((c) => c.enabled !== false)
      .map((c) => {
        const picked = pickExternalMemoryTools(c);
        const { place, placeName } = placeOf(c);
        return {
          id: c.id,
          name: c.name || c.id,
          description: c.description || '',
          ready: connectionReadiness(c, { tokenRejected: isTokenRejected(c) }).ready,
          detected: externalCandidates.some((m) => m.id === c.id),
          searchTool: picked.searchTool?.name || '',
          saveTool: picked.saveTool?.name || '',
          place,
          placeName,
        };
      });
    let externalStatus = null;
    if (config.mode === 'external' && config.externalConnectionId) {
      const rawExt = conns.find((c) => c.id === config.externalConnectionId) || null;
      if (!rawExt) {
        externalStatus = { state: 'missing', id: config.externalConnectionId, name: config.externalConnectionId };
      } else if (rawExt.enabled === false) {
        externalStatus = { state: 'disabled', id: rawExt.id, name: rawExt.name || rawExt.id };
      } else if (rawExt.authRequired) {
        externalStatus = { state: 'needs_auth', id: rawExt.id, name: rawExt.name || rawExt.id };
      } else {
        const readiness = connectionReadiness(rawExt, { tokenRejected: isTokenRejected(rawExt) });
        externalStatus = { state: readiness.state, id: rawExt.id, name: rawExt.name || rawExt.id };
      }
    }
    sendJson(res, 200, {
      // `notes` is the name in docs/REVAMP_ARCHITECTURE.md, Section 4; `memories` is the name that the page reads.
      notes: memories,
      memories,
      total: scoped.length,
      // The notes that agents get in full: a pin that an agent asked for is not one until the owner pins it.
      pinnedCount: scoped.filter((m) => m.pinned && m.pinnedBy === 'owner').length,
      // The index that agents get at connect (lib/mcp/handlers/jsonrpc.mjs: memoryIndexText).
      index: buildMemoryIndex(scoped, { profile: 'all' }),
      modes: MEMORY_MODES,
      kinds: MEMORY_KINDS,
      config,
      // What agents wrote after this is new to the owner (PATCH /api/settings notesSeenAt).
      seenAt: settings.notesSeenAt || '',
      externalStatus,
      externalCandidates,
      selectableConnections,
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
    });
    return true;
  }

  if (pathname === '/api/memory/config' && method === 'GET') {
    const config = await memoryStore.getConfig();
    const problems = await problemsOfMemory(memoryStore);
    // The notes that wait for a memory service (saved while it was signed out or did not answer).
    const waitingCounts = new Map();
    for (const note of await memoryStore.list({ includeArchived: false }).catch(() => [])) {
      if (note.waitingFor) waitingCounts.set(note.waitingFor, (waitingCounts.get(note.waitingFor) || 0) + 1);
    }
    const waiting = [...waitingCounts.entries()]
      .map(([connectionId, count]) => ({ connectionId, count, scopes: scopesOfMemoryService(config, connectionId) }))
      .filter((w) => w.scopes.length > 0);
    sendJson(res, 200, { config, modes: MEMORY_MODES, problems, waiting });
    return true;
  }

  // POST /api/memory/move-waiting { connectionId }: the owner moves the notes that wait for a memory service to it,
  // one save each (lib/memory-provider.mjs). `limit` and `skip` (ids of notes) are for a page that moves a few at a
  // time. With `keep: true` they stay in Loop, and wait no more.
  if (pathname === '/api/memory/move-waiting' && method === 'POST') {
    const body = await readJsonBody(req);
    const connectionId = typeof body?.connectionId === 'string' ? body.connectionId.trim() : '';
    if (body?.keep === true) {
      await memoryStore.setWaiting((note) => (connectionId && note.waitingFor === connectionId ? '' : undefined));
      sendJson(res, 200, { ok: true });
      return true;
    }
    const conn = connectionId ? await store.get(connectionId) : null;
    if (!conn) {
      sendJson(res, 404, { error: `Connection "${connectionId}" was not found in Loop.` });
      return true;
    }
    const picked = pickExternalMemoryTools(conn);
    if (!picked.saveTool) {
      sendJson(res, 409, { error: `Loop found no save tool in ${conn.name || conn.id}.`, code: 'NO_MEMORY_TOOLS', missing: ['save'] });
      return true;
    }
    if (!picked.saveTool.simpleContent) {
      sendJson(res, 409, { error: `The save tool of ${conn.name || conn.id} needs more than the text of a note, so Loop cannot move the notes by itself.`, code: 'SAVE_TOOL_NEEDS_MORE' });
      return true;
    }
    if (!pool || typeof pool.callTool !== 'function') {
      sendJson(res, 503, { error: 'Loop cannot call apps right now.' });
      return true;
    }
    const credentialUse = checkCredentialUse({ kind: 'owner_click', agentId: null }, await credentialsOfConnectionCall(vault, conn));
    if (!credentialUse.ok) {
      sendJson(res, 403, { error: credentialUse.message, code: 'CREDENTIAL_NOT_YOURS' });
      return true;
    }
    const result = await moveWaitingNotes({
      memoryStore,
      conn,
      call: (tool, args) => pool.callTool(conn.id, tool, args, { caller: { kind: 'owner_click' } }),
      limit: Math.min(200, Math.max(1, Number(body.limit) || 200)),
      skip: Array.isArray(body.skip) ? body.skip : [],
    });
    broadcastSse('memory', { at: Date.now() });
    sendJson(res, result.status, result.body);
    return true;
  }

  if (pathname === '/api/memory/config' && method === 'PATCH') {
    const body = await readJsonBody(req);
    try {
      if (body?.externalConnectionId || (body?.externalProfileConnections && typeof body.externalProfileConnections === 'object' && !Array.isArray(body.externalProfileConnections))) {
        const conns = await store.list();
        const connIds = new Set(conns.map((c) => c.id));
        if (body?.externalConnectionId && !connIds.has(String(body.externalConnectionId).trim())) {
          sendJson(res, 400, { error: `Connection "${body.externalConnectionId}" was not found in Loop.` });
          return true;
        }
        if (body?.externalProfileConnections && typeof body.externalProfileConnections === 'object' && !Array.isArray(body.externalProfileConnections)) {
          for (const rawConn of Object.values(body.externalProfileConnections)) {
            const cid = String(rawConn || '').trim();
            if (cid && !connIds.has(cid)) {
              sendJson(res, 400, { error: `Connection "${cid}" was not found in Loop.` });
              return true;
            }
          }
        }
      }
      const config = await memoryStore.updateConfig(body);
      broadcastSse('reload', { at: Date.now() });
      broadcastMcpNotification('notifications/tools/list_changed');
      sendJson(res, 200, { config });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err.status || 400, { error: err.message, code: err.code || undefined });
      return true;
    }
  }

  // The scope of a memory provider: "all" (General) or the id of a Profile of this workspace.
  const memoryScopeOf = (raw) => memoryScopeOfProfile(store, raw);

  // POST /api/memory/provider { scope, connectionId }: the notes of one scope go to a memory service, or back to
  // Loop Memory (connectionId ""). The service must have a search and a save tool (after its sign-in).
  if (pathname === '/api/memory/provider' && method === 'POST') {
    const body = await readJsonBody(req);
    const scope = await memoryScopeOf(body?.scope);
    if (!scope) {
      sendJson(res, 400, { error: `There is no Profile "${String(body?.scope || '')}".` });
      return true;
    }
    const result = await setMemoryProvider({
      store,
      memoryStore,
      scope,
      connectionId: typeof body?.connectionId === 'string' ? body.connectionId : '',
      broadcastSse,
      broadcastMcpNotification,
    });
    sendJson(res, result.status, result.body);
    return true;
  }

  // POST /api/memory/test { scope }: one search in the memory service of a scope, as its agents use it. Loop
  // writes no test note: some services have no delete tool.
  if (pathname === '/api/memory/test' && method === 'POST') {
    const body = await readJsonBody(req);
    const scope = await memoryScopeOf(body?.scope);
    if (!scope) {
      sendJson(res, 400, { error: `There is no Profile "${String(body?.scope || '')}".` });
      return true;
    }
    const config = await memoryStore.getConfig();
    // An agent of a Profile does not use the General service (lib/mcp/handlers/search.mjs), so the test does not.
    const target = resolveExternalMemoryConnectionId(config, scope, { allowGlobalFallback: scope === 'all' });
    if (!target.connectionId) {
      sendJson(res, 200, { ok: true, provider: 'loop', scope });
      return true;
    }
    const conn = await store.get(target.connectionId);
    const picked = conn ? pickExternalMemoryTools(conn) : null;
    if (!conn || !picked?.searchTool) {
      sendJson(res, 200, { ok: false, scope, connectionId: target.connectionId, error: conn ? 'Loop found no search tool in this service.' : 'This connection is not in Loop any more.' });
      return true;
    }
    const credentialUse = checkCredentialUse({ kind: 'owner_click', agentId: null }, await credentialsOfConnectionCall(vault, conn));
    if (!credentialUse.ok) {
      sendJson(res, 403, { error: credentialUse.message, code: 'CREDENTIAL_NOT_YOURS' });
      return true;
    }
    if (!pool || typeof pool.callTool !== 'function') {
      sendJson(res, 503, { error: 'Loop cannot call apps right now.' });
      return true;
    }
    const started = Date.now();
    try {
      const result = await pool.callTool(conn.id, picked.searchTool.name, { [picked.searchTool.queryParam]: 'Loop connection test' }, { caller: { kind: 'owner_click' } });
      const ms = Date.now() - started;
      if (result?.isError) {
        const text = (Array.isArray(result.content) ? result.content : []).map((c) => (c?.type === 'text' ? c.text : '')).join(' ').replace(/\s+/g, ' ').trim();
        sendJson(res, 200, { ok: false, scope, connectionId: conn.id, tool: picked.searchTool.name, ms, error: text.slice(0, 200) || 'The search failed.' });
        return true;
      }
      memoryStore.noteProblem?.(conn.id, null);
      sendJson(res, 200, { ok: true, provider: 'external', scope, connectionId: conn.id, name: conn.name || conn.id, tool: picked.searchTool.name, ms });
    } catch (err) {
      const error = isRawInternalError(err) ? 'It did not answer.' : String(err?.message || 'The search failed.').slice(0, 200);
      sendJson(res, 200, { ok: false, scope, connectionId: conn.id, tool: picked.searchTool.name, ms: Date.now() - started, error });
    }
    return true;
  }

  if (pathname === '/api/memory/index' && method === 'GET') {
    const profileFilter = parseProfileQueryParam(url);
    const notes = await memoryStore.list({ profile: profileFilter });
    const index = buildMemoryIndex(notes, { profile: 'all' });
    sendJson(res, 200, { index, lines: index ? index.split('\n').length : 0, total: notes.length });
    return true;
  }

  const memoryGetMatch = pathname.match(/^\/api\/memory\/([^/]+)$/);
  if (memoryGetMatch && method === 'GET' && memoryGetMatch[1] !== 'config' && memoryGetMatch[1] !== 'index') {
    let memId;
    try { memId = decodeURIComponent(memoryGetMatch[1]); } catch { sendJson(res, 400, { error: 'Invalid memory id.' }); return true; }
    const memory = await memoryStore.get(memId);
    if (!memory) { sendJson(res, 404, { error: 'Memory note not found.' }); return true; }
    sendJson(res, 200, { memory });
    return true;
  }

  if (pathname === '/api/memory' && method === 'POST') {
    const body = await readJsonBody(req);
    try {
      const { memory, created } = await memoryStore.save({
        ...(typeof body?.id === 'string' ? { id: body.id } : {}),
        key: body?.key,
        title: body?.title,
        content: body?.content,
        ...(body?.kind !== undefined ? { kind: body.kind } : {}),
        ...(body?.tags !== undefined ? { tags: body.tags } : {}),
        ...(body?.append === true ? { append: true } : {}),
        ...(body?.profile !== undefined
          ? { profile: body.profile }
          : body?.project !== undefined
            ? { profile: body.project }
            : Array.isArray(body?.profiles)
              ? { profiles: body.profiles }
              : Array.isArray(body?.projects)
                ? { projects: body.projects }
                : {}),
        ...(body?.pinned !== undefined ? { pinned: body.pinned, pinnedBy: 'owner' } : {}),
        source: body?.source || 'Manual',
        writtenBy: 'Owner',
      });
      sendJson(res, created ? 201 : 200, { memory, created });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err.status || 400, { error: err.message, code: err.code || undefined });
      return true;
    }
  }

  const memoryPinMatch = pathname.match(/^\/api\/memory\/([^/]+)\/pin$/);
  const memoryItemMatch = pathname.match(/^\/api\/memory\/([^/]+)$/);
  const memoryMatch = memoryPinMatch || memoryItemMatch;
  let memId = '';
  if (memoryMatch) {
    try {
      memId = decodeURIComponent(memoryMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid memory id.' });
      return true;
    }
  }

  // The pin toggle: a pinned note goes in full into the startup context of agents.
  if (memoryPinMatch && (method === 'POST' || method === 'PUT')) {
    const body = await readJsonBody(req);
    try {
      // A pin puts the text of the note into the startup context of each agent. The page sends the time of the
      // text that the owner saw: an agent can change its own note while the page is open, and the owner would
      // then pin a text that they never read. An unpin needs no such check.
      const pinOn = body?.pinned !== false;
      const expectedUpdatedAt = pinOn && typeof body?.expectedUpdatedAt === 'string' ? body.expectedUpdatedAt : undefined;
      const updated = await memoryStore.setPinned(memId, pinOn, { pinnedBy: 'owner', expectedUpdatedAt });
      if (!updated) {
        sendJson(res, 404, { error: 'Memory not found.' });
        return true;
      }
      sendJson(res, 200, { memory: updated });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err.status || 400, { error: err.message, code: err.code || undefined });
      return true;
    }
  }

  if (memoryItemMatch && method === 'PATCH') {
    const body = await readJsonBody(req);
    try {
      const expectedUpdatedAt = typeof body?.expectedUpdatedAt === 'string' ? body.expectedUpdatedAt : undefined;
      // The owner is the writer now: the id of an agent does not stay on the note (and the body cannot set one).
      const patch = { ...(body && typeof body === 'object' ? body : {}), writtenBy: 'Owner', writerId: '' };
      if (patch.pinned !== undefined) patch.pinnedBy = 'owner';
      const updated = await memoryStore.update(memId, patch, { expectedUpdatedAt });
      if (!updated) {
        sendJson(res, 404, { error: 'Memory not found.' });
        return true;
      }
      sendJson(res, 200, { memory: updated });
      return true;
    } catch (err) {
      rethrowServerFault(err);
      sendJson(res, err.status || 400, { error: err.message, code: err.code || undefined });
      return true;
    }
  }

  if (memoryItemMatch && method === 'DELETE') {
    const { done, undo } = await removeWithUndo(store, 'note', memId, () => memoryStore.remove(memId));
    if (!done) {
      sendJson(res, 404, { error: 'Memory not found.' });
      return true;
    }
    sendJson(res, 200, { removed: true, ...(undo ? { undo } : {}) });
    return true;
  }

  return false;
}
