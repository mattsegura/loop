// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The memory service of one scope (General or one Profile). The owner sets it with POST /api/memory/provider
// (lib/routes/memory-and-profiles.mjs), and a Connect Link made with useAsMemory sets it when the sign-in of the
// link is done (lib/routes/connect-links.mjs). Both use the same checks here.
import { pickExternalMemoryTools } from './memory.mjs';

// "all" (General) or the id of a Profile of this workspace; null when there is no such Profile.
export async function memoryScopeOfProfile(store, raw) {
  const clean = String(raw || '').trim().toLowerCase();
  if (!clean || clean === 'all' || clean === 'general') return 'all';
  const records = typeof store?.listProfileRecords === 'function' ? await store.listProfileRecords().catch(() => []) : [];
  const found = records.find((p) => String(p?.id || '').toLowerCase() === clean);
  return found ? found.id : null;
}

// The connection id that a scope uses now ('' for Loop Memory).
export function memoryConnectionOfScope(config, scope) {
  if (scope === 'all') return String(config?.externalConnectionId || '');
  return String(config?.externalProfileConnections?.[scope] || '');
}

// Sets the memory service of a scope; connectionId '' sets Loop Memory again. Returns { status, body }: the body
// of the route answer. The service must be signed in and have a search and a save tool.
export async function setMemoryProvider({
  store,
  memoryStore,
  scope,
  connectionId,
  broadcastSse = () => {},
  broadcastMcpNotification = () => {},
}) {
  const id = typeof connectionId === 'string' ? connectionId.trim() : '';
  const current = await memoryStore.getConfig();
  if (current.mode === 'off') {
    return { status: 409, body: { error: 'Memory is off. Turn Memory on first.', code: 'MEMORY_OFF' } };
  }
  let provider = null;
  if (id) {
    const conn = await store.get(id);
    if (!conn) return { status: 404, body: { error: `Connection "${id}" was not found in Loop.` } };
    if (conn.enabled === false || conn.authRequired) {
      return { status: 409, body: { error: `${conn.name || conn.id} is not signed in yet.`, code: 'NOT_READY', missing: ['sign-in'] } };
    }
    const picked = pickExternalMemoryTools(conn);
    const missing = [...(picked.searchTool ? [] : ['search']), ...(picked.saveTool ? [] : ['save'])];
    if (missing.length) {
      return {
        status: 409,
        body: { error: `Loop found no ${missing.join(' or ')} tool in ${conn.name || conn.id}, so it cannot keep notes there.`, code: 'NO_MEMORY_TOOLS', missing },
      };
    }
    provider = { connectionId: conn.id, name: conn.name || conn.id, searchTool: picked.searchTool.name, saveTool: picked.saveTool.name };
    // The agents of a Profile reach only the connections of that Profile: the memory service joins it.
    if (scope !== 'all' && !(Array.isArray(conn.profiles) && conn.profiles.includes(scope))) {
      const profiles = [...new Set([...(Array.isArray(conn.profiles) ? conn.profiles : []).filter((p) => p !== 'all'), scope])];
      await store.update(conn.id, { profiles });
      provider.joinedProfile = scope;
      broadcastSse('connections', { id: conn.id, at: Date.now() });
    }
  }
  const nextGeneral = scope === 'all' ? id : current.externalConnectionId || '';
  const nextProfiles = { ...(current.externalProfileConnections || {}) };
  if (scope !== 'all') {
    if (id) nextProfiles[scope] = id;
    else delete nextProfiles[scope];
  }
  const anyExternal = Boolean(nextGeneral) || Object.keys(nextProfiles).length > 0;
  try {
    const config = await memoryStore.updateConfig({
      mode: anyExternal ? 'external' : 'local',
      externalConnectionId: nextGeneral,
      ...(scope !== 'all' ? { externalProfileConnections: { [scope]: id } } : {}),
    });
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    return { status: 200, body: { config, scope, provider } };
  } catch (err) {
    return { status: err.status || 400, body: { error: err.message, code: err.code || undefined } };
  }
}
