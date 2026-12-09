// Where each scope remembers (Doop page yV8KnCGTrS, flow M): General ("all") and each profile use Loop Memory or
// one memory app. The Catalog, the Memory page and the profile page use these helpers, so the three act the same.
// Server rules (lib/memory.mjs, lib/routes/memory-and-profiles.mjs):
//   - A profile with no app of its own uses Loop Memory, never the app of General.
//   - POST /api/memory/provider { scope, connectionId } sets one scope; "" is Loop Memory again.
//   - POST /api/memory/test { scope } runs one search and saves nothing.
//   - A scope that uses an app gives its agents only the pinned Loop notes; the other notes stay in Loop.

import { esc } from '../core/utils.js';

// The bank of a scope in an address (lib/catalog-routes.mjs memoryBankOf).
export function bankOf(scope) {
  const clean = String(scope || 'all').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'all';
  return clean === 'all' ? 'loop-general' : `loop-${clean}`;
}

// The profiles that can have a memory of their own: not "all", and not a profile named General.
export const memoryProfiles = (records) => (Array.isArray(records) ? records : [])
  .filter((r) => r && r.id && r.id !== 'all' && String(r.id).toLowerCase() !== 'general');

export const scopesOf = (records) => ['all', ...memoryProfiles(records).map((r) => r.id)];

export function scopeName(scope, records) {
  if (!scope || scope === 'all') return 'General';
  return memoryProfiles(records).find((r) => r.id === scope)?.name || scope;
}

// The connection that a scope uses; '' is Loop Memory.
export function scopeConnId(config, scope) {
  if (!config || config.mode !== 'external') return '';
  if (!scope || scope === 'all') return config.externalConnectionId || '';
  return config.externalProfileConnections?.[scope] || '';
}

// The scopes that use one connection, or Loop Memory for ''.
export const scopesUsing = (config, records, connId) => scopesOf(records).filter((s) => scopeConnId(config, s) === connId);

// "General, Lead texting" or "all profiles"; at most two names, then "+N".
export function scopesText(scopes, records) {
  if (!scopes.length) return '';
  const every = scopesOf(records);
  if (scopes.length > 1 && scopes.length === every.length) return 'all profiles';
  const names = scopes.map((s) => scopeName(s, records));
  return names.length > 2 ? `${names.slice(0, 2).join(', ')} +${names.length - 2}` : names.join(', ');
}

// Mem0 and Supermemory keep one memory for each account (frame M6). A name test is enough for this note.
export const sharedMemoryApp = (name) => /\b(mem0|supermemory)\b/i.test(String(name || ''));
export const sharedMemoryNote = (name) => `${name} keeps one memory for your account. Another profile that also uses it sees these notes.`;

// The words of a refused provider call (409 NOT_READY, NO_MEMORY_TOOLS, MEMORY_OFF; 404).
export function providerErrorText(err, name = 'This app') {
  const data = err?.data || {};
  if (data.code === 'NOT_READY') return `${name} is not signed in yet. Finish the sign-in, then choose it again.`;
  if (data.code === 'NO_MEMORY_TOOLS') {
    const missing = Array.isArray(data.missing) ? data.missing : [];
    const what = missing.length === 2 ? 'a search tool or a save tool' : missing[0] === 'search' ? 'a search tool' : 'a save tool';
    return `Loop cannot use ${name} as memory: it has no ${what}. It stays a connection.`;
  }
  if (data.code === 'MEMORY_OFF') return 'Memory is off. Turn it on first.';
  if (err?.status === 404) return `${name} is not in Loop any more.`;
  return err?.message || `Loop could not use ${name} as memory.`;
}

// One scope uses a connection, or Loop Memory again (connectionId ''). The server also puts the connection in the
// profile that it serves (provider.joinedProfile), so that the agents locked to that profile find it.
// The answer: { ok, provider, config } or { ok: false, text, code }.
export async function useForScope(api, scope, connectionId, name = 'This app') {
  try {
    const res = await api('/api/memory/provider', { method: 'POST', body: JSON.stringify({ scope: scope || 'all', connectionId: connectionId || '' }) });
    return { ok: true, provider: res?.provider || null, config: res?.config || null };
  } catch (err) {
    return { ok: false, text: providerErrorText(err, name), code: err?.data?.code || '' };
  }
}

// One search in the memory of a scope; nothing is saved. The answer is one line for the page.
export async function testScope(api, scope) {
  try {
    const res = await api('/api/memory/test', { method: 'POST', body: JSON.stringify({ scope: scope || 'all' }) });
    if (res?.ok && res.provider === 'loop') return { ok: true, text: 'This profile uses Loop Memory. It works.' };
    if (res?.ok) return { ok: true, text: `${res.name || 'The app'} answered: one search in ${Math.max(0, Math.round(Number(res.ms) || 0))} ms. Nothing was saved.` };
    return { ok: false, text: `The search failed${res?.error ? `: ${res.error}` : '.'}` };
  } catch (err) {
    return { ok: false, text: err?.message || 'Loop could not run the test.' };
  }
}

// The Loop notes of a scope, from the profile records of GET /api/memory or /api/profiles.
export const notesOf = (records, scope) => {
  const n = (Array.isArray(records) ? records : []).find((r) => r && r.id === (scope || 'all'))?.counts?.memories;
  return Number.isFinite(n) ? n : null;
};

// What happens to the Loop notes of a scope that uses an app.
export function notesLine(records, scope, appName = 'the app') {
  const n = notesOf(records, scope);
  const name = scopeName(scope, records);
  return n
    ? `The ${n} Loop note${n === 1 ? '' : 's'} of ${name} stay in Loop. Its agents still get the pinned ones.`
    : `Its agents save new notes in ${appName}. Pinned Loop notes still reach them.`;
}

// A memory app that runs on one computer (place "computer" in GET /api/memory selectableConnections): agents
// in the cloud cannot reach it. A Loop that is not hosted gives every app that place, so the mark shows only
// when some app has another place.
const onOneComputer = (c, all) => c?.place === 'computer' && all.some((x) => x?.place && x.place !== 'computer');

// The choices of one scope (frames M5 and M6): Loop Memory, each connection with a search and a save tool, and the
// way to the Catalog. Each choice is a radio button with data-ms-use; Test has data-ms-test. status is the last
// result line ({ ok, text }) of a choice or a test.
export function choicesHtml({ scope, config, conns, records, status = null, busy = false, inCatalog = false, extraActs = '' }) {
  const cur = scopeConnId(config, scope);
  const allConns = Array.isArray(conns) ? conns : [];
  const usable = allConns.filter((c) => c && c.searchTool && c.saveTool);
  const half = (Array.isArray(conns) ? conns : []).filter((c) => c && c.detected && !(c.searchTool && c.saveTool));
  const others = (id) => scopesUsing(config, records, id).filter((s) => s !== scope);
  const line = (id, name, sub, on) => `<button type="button" class="ms-choice" role="radio" aria-checked="${on}" data-ms-use="${esc(id)}" data-ms-name="${esc(name)}" ${busy ? 'disabled' : ''}>
      <span class="ms-radio" aria-hidden="true"></span><span class="ms-ct"><b>${esc(name)}</b><span>${esc(sub)}</span></span></button>`;
  const rows = [
    line('', 'Loop Memory', 'Notes in Loop, with kinds and tags', !cur),
    ...usable.map((c) => {
      const used = others(c.id);
      const parts = [
        c.ready ? `finds with ${c.searchTool}, saves with ${c.saveTool}` : 'needs a sign-in',
        onOneComputer(c, allConns) ? `only on ${c.placeName || 'one computer'}` : '',
        used.length ? `also for ${scopesText(used, records)}` : '',
        sharedMemoryApp(c.name) ? 'one memory for the account' : '',
      ].filter(Boolean);
      return line(c.id, c.name, parts.join(' · '), cur === c.id);
    }),
  ];
  const chosen = usable.find((c) => c.id === cur);
  return `<div class="ms-choices" role="radiogroup" aria-label="Remember in for ${esc(scopeName(scope, records))}">${rows.join('')}</div>
    ${half.length ? `<p class="ms-note">Not usable as memory: ${half.map((c) => `${esc(c.name)} (no ${c.searchTool ? 'save' : 'search'} tool)`).join(', ')}.</p>` : ''}
    ${chosen && sharedMemoryApp(chosen.name) ? `<p class="ms-note">${esc(sharedMemoryNote(chosen.name))}</p>` : ''}
    ${chosen && onOneComputer(chosen, allConns) ? `<p class="ms-note is-warn">${esc(`${chosen.name} runs only on ${chosen.placeName || 'one computer'}. Agents in the cloud and on other computers cannot reach it, so they save nothing there.`)}</p>` : ''}
    ${cur ? `<p class="ms-note">${esc(notesLine(records, scope, chosen?.name))}</p>` : ''}
    ${inCatalog ? '' : `<p class="ms-note">Another app? <a href="#catalog?show=memory${scope && scope !== 'all' ? `&amp;scope=${encodeURIComponent(scope)}` : ''}">Find a memory app in the Catalog ›</a></p>`}
    <div class="ms-acts">
      <button type="button" class="btn sm" data-ms-test="${esc(scope)}" ${busy ? 'disabled' : ''}>Test</button>${extraActs}
      ${status ? `<span class="ms-test ${status.ok ? 'is-ok' : 'is-no'}" role="status">${esc(status.text)}</span>` : ''}
    </div>`;
}
