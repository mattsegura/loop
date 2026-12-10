// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The memory service of one scope (General or one Profile). The owner sets it with POST /api/memory/provider
// (lib/routes/memory-and-profiles.mjs), and a Connect Link made with useAsMemory sets it when the sign-in of the
// link is done (lib/routes/connect-links.mjs). Both use the same checks here.
import { isRawInternalError } from './http/transport.mjs';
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

// The scopes whose notes go to one memory service.
export function scopesOfMemoryService(config, connectionId) {
  if (config?.mode !== 'external') return [];
  const profiles = Object.entries(config.externalProfileConnections || {}).filter(([, id]) => id === connectionId).map(([profile]) => profile);
  return [...(config.externalConnectionId === connectionId ? ['all'] : []), ...profiles];
}

// The memory services in use that did not answer (frame M7), with the scopes that use them.
export async function problemsOfMemory(memoryStore) {
  if (typeof memoryStore?.problems !== 'function') return [];
  const config = await memoryStore.getConfig();
  return memoryStore.problems()
    .map((p) => ({ ...p, scopes: scopesOfMemoryService(config, p.connectionId) }))
    .filter((p) => p.scopes.length > 0);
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
  let canMove = false; // Loop can write the notes there by itself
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
    canMove = picked.saveTool.simpleContent;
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
    // The place of the notes is another one: those in Loop wait until the owner says if they go with it
    // (POST /api/memory/move-waiting). What is always in mind, and a note of more Profiles, stays in Loop.
    const waiting = current.mode === 'external' && memoryConnectionOfScope(current, scope) === id ? 0
      : await memoryStore.setWaiting((note) => ((note.profile || 'all') !== scope || note.alsoIn ? undefined : canMove && !note.pinned ? id : ''));
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    return { status: 200, body: { config, scope, provider, waiting } };
  } catch (err) {
    return { status: err.status || 400, body: { error: err.message, code: err.code || undefined } };
  }
}

const textOfResult = (result) => (Array.isArray(result?.content) ? result.content : []).map((c) => (c?.type === 'text' ? c.text : '')).join(' ');
// The letters and digits of a text: JSON, quotes and line breaks make no difference.
const letters = (text) => String(text).replace(/\\[nrt]/g, ' ').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const onTheMove = new Set(); // the services that Loop writes notes to now: "<folder of the workspace> <connection id>"

/**
 * Moves the notes that wait for a memory service to it, one save each: at most `limit`, and not those in `skip`.
 * A moved note leaves Loop. A note that the service does not take stays; when the service does not answer, so do all
 * that come after it. Loop marks a note before it sends it: a note whose answer never came is looked for in the
 * service before it is sent again, so that it is not there twice.
 * Returns { status, body: { ok, moved, failed: [{ id, error }], left } }.
 */
export async function moveWaitingNotes({ memoryStore, conn, call, limit = 200, skip = [] }) {
  const key = `${memoryStore.dir} ${conn.id}`;
  if (onTheMove.has(key)) return { status: 409, body: { error: 'Loop moves these notes now.', code: 'NOTES_MOVE_NOW' } };
  onTheMove.add(key);
  try {
    const { searchTool, saveTool: { name: save, contentParam, titleParam } } = pickExternalMemoryTools(conn);
    const waiting = async () => (await memoryStore.list({ includeArchived: false })).filter((n) => n.waitingFor === conn.id);
    // The search asks with the start of the note, and the answer must have all of it: an answer that only says the
    // question again does not count. A note that is too short for that is sent again.
    const isThere = async (note) => {
      const start = note.content.slice(0, 60);
      const whole = letters(note.content);
      if (!searchTool?.simpleQuery || whole.length < letters(start).length + 10) return false;
      const result = await call(searchTool.name, { [searchTool.queryParam]: start });
      return !result?.isError && letters(textOfResult(result)).includes(whole);
    };
    let moved = 0;
    const failed = [];
    for (const note of (await waiting()).filter((n) => !skip.includes(n.id)).slice(0, limit)) {
      const title = String(note.title || '').trim() || note.content.split('\n')[0].slice(0, 80);
      // With a title argument the title goes there; without one it starts the text.
      const text = !titleParam && note.title && note.title !== note.content && !note.content.startsWith(note.title)
        ? `${note.title}\n\n${note.content}`
        : note.content;
      try {
        if (!note.moving) await memoryStore.setMoving(note.id, true);
        if (!note.moving || !(await isThere(note))) {
          const result = await call(save, { [contentParam]: text, ...(titleParam ? { [titleParam]: title } : {}) });
          if (result?.isError) {
            await memoryStore.setMoving(note.id, false);
            failed.push({ id: note.id, error: textOfResult(result).replace(/\s+/g, ' ').trim().slice(0, 160) || 'The save failed.' });
            continue;
          }
        }
        // A note that changed in the meantime stays, and waits with its new text.
        if (await memoryStore.remove(note.id, { updatedAt: note.updatedAt })) moved += 1;
      } catch (err) {
        if (isRawInternalError(err)) throw err;
        failed.push({ id: note.id, error: String(err?.message || 'The save failed.').slice(0, 160) });
        break;
      }
    }
    if (typeof memoryStore.noteProblem === 'function') {
      if (moved > 0) memoryStore.noteProblem(conn.id, null);
      else if (failed.length > 0) memoryStore.noteProblem(conn.id, `${conn.name || conn.id} did not take the notes: ${failed[0].error}`);
    }
    return { status: 200, body: { ok: failed.length === 0, moved, failed, left: (await waiting()).length } };
  } finally {
    onTheMove.delete(key);
  }
}
