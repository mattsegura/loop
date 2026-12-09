// Memory (#memory): Markdown notes that agents get at startup (lib/memory.mjs).
// Doop page yV8KnCGTrS frame M5: "Where agents remember" has one line for General and one for each profile; a line
// opens in place with Loop Memory or one memory app, and Test. The switch turns Memory off for all agents. Under it:
// the profile pills, the kind pills, the tag filter and the search; then the pinned notes and the other notes.
// Pinned notes go in full into an agent's startup context; the other notes are lines in the index. The footer
// shows the size of that index ("N / 200 lines").
//   #memory?scope=<id>   opens the line of one scope ("all" = General)
//   #memory?focus=<id>   shows one note

import { confirmDialog as sharedConfirmDialog } from './components/confirm-dialog.js';
import { choicesHtml, scopeConnId, scopeName, scopesOf, testScope, useForScope } from './views/memory-scopes.js';

const INDEX_MAX_LINES = 200;
const CHEV = '<svg class="ms-c" width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 5l5 5-5 5"/></svg>';
const KIND_LABELS = { fact: 'Fact', preference: 'Preference', decision: 'Decision', project: 'Project', note: 'Note' };
const PIN_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12.5 3.5l4 4-3.2 3.2.5 2.8-2.3 2.3-2.9-2.9-4.1 4.1 4.1-4.1-2.9-2.9 2.3-2.3 2.8.5z"/></svg>';

// The page's own styles (memory-list.css), linked once. A <link> keeps the strict style-src 'self' policy.
function linkStyles() {
  if (typeof document === 'undefined' || document.getElementById('memory-list-css')) return;
  const link = document.createElement('link');
  link.id = 'memory-list-css';
  link.rel = 'stylesheet';
  try { link.href = new URL('./memory-list.css', import.meta.url).href; } catch { link.href = './memory-list.css'; }
  document.head.appendChild(link);
}

let alive = false;

export function destroyMemoryView() {
  alive = false;
}

const firstLines = (text, max = 180) => {
  const t = String(text || '').replace(/^#+\s*/gm, '').replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
};

const titleOf = (m) => String(m?.title || m?.key || firstLines(m?.content, 60) || 'Untitled note');

function ageOf(iso) {
  if (!iso) return '';
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return '';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  const days = Math.floor(diffSec / 86400);
  if (days < 30) return `${days}d ago`;
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export async function renderMemory(root, ui) {
  const { api, esc, toast, renderLoading, renderErrorState, isCurrent, params, uiState, syncTopChrome } = ui;
  const confirmDialog = ui.confirmDialog || sharedConfirmDialog;
  linkStyles();
  alive = true;
  renderLoading(root, 'Loading Memory…');

  let data;
  // The notes and, from /api/memory/config, the memory apps that do not answer and the notes that wait for one.
  const load = async () => {
    const [mem, cfg] = await Promise.all([api('/api/memory'), api('/api/memory/config').catch(() => null)]);
    data = mem || {};
    data.problems = Array.isArray(cfg?.problems) ? cfg.problems : [];
    data.waiting = Array.isArray(cfg?.waiting) ? cfg.waiting : [];
    if (Array.isArray(data?.profileRecords)) syncTopChrome?.(data.profileRecords.filter((r) => r && r.id && r.id !== 'all'));
  };
  try {
    await load();
  } catch (err) {
    if (!isCurrent()) return;
    renderErrorState(root, err, () => ui.onRetry?.());
    return;
  }
  if (!isCurrent()) return;

  const focusId = params?.get('focus') || '';
  if (focusId) uiState.memoryEditId = null;
  if (!uiState.memoryFilter) uiState.memoryFilter = 'all';
  if (params?.get('scope')) uiState.memoryOpenScope = params.get('scope');
  let busy = false;
  // The last result line of each scope: a choice or a test ({ ok, text }).
  const scopeStatus = new Map();

  const profiles = () => (Array.isArray(data.profileRecords) ? data.profileRecords : [])
    .filter((r) => r && r.id && r.id !== 'all' && String(r.id).toLowerCase() !== 'general');
  const profileName = (id) => profiles().find((r) => r.id === id)?.name || id;
  const inFilter = (m) => {
    const f = uiState.memoryFilter;
    if (f === 'all') return true;
    if (f === 'global') return !m.profile;
    return m.profile === f;
  };

  // An old global note that profiles did not read before the update (lib/memory.mjs: unsharedFrom). It keeps
  // that limit until the owner saves it as Global here.
  const isPrivate = (m) => Boolean(m && m.unshared === true && !m.profile);
  const PRIVATE_HELP = 'From before the update: agents that are limited to a profile do not get this note. To share it with profiles, edit it and choose General.';

  function profileSelect(value, name = 'profile', keepPrivate = false) {
    return `<select name="${name}" class="mem-in" aria-label="Profile">
      ${keepPrivate ? '<option value="" data-private="1" selected>Private (not for profiles)</option>' : ''}
      <option value="" ${!value && !keepPrivate ? 'selected' : ''}>General</option>
      ${profiles().map((r) => `<option value="${esc(r.id)}" ${value === r.id ? 'selected' : ''}>${esc(r.name || r.id)}</option>`).join('')}
    </select>`;
  }

  function kindSelect(value, name = 'kind') {
    const kinds = Array.isArray(data.kinds) && data.kinds.length ? data.kinds : ['fact', 'preference', 'decision', 'project', 'note'];
    return `<select name="${name}" class="mem-in mem-kind-sel" aria-label="Kind">
      <option value="" ${!value ? 'selected' : ''}>No kind</option>
      ${kinds.map((k) => `<option value="${esc(k)}" ${value === k ? 'selected' : ''}>${esc(KIND_LABELS[k] || k)}</option>`).join('')}
    </select>`;
  }

  function editForm(m) {
    const isNew = !m;
    const tagsVal = Array.isArray(m?.tags) ? m.tags.join(', ') : '';
    const hist = Array.isArray(m?.history) ? m.history : [];
    return `
      <form class="mem-form" data-mem-edit-form="${esc(m?.id || 'new')}">
        <input type="text" name="title" class="mem-in" maxlength="120" placeholder="Title" aria-label="Title" value="${esc(m?.title || m?.key || '')}" required>
        <textarea name="content" class="mem-in mem-ta" rows="5" placeholder="Write the note in Markdown." aria-label="Note" required>${esc(m?.content || '')}</textarea>
        <div class="mem-form-meta">
          ${kindSelect(m?.kind || '')}
          <input type="text" name="tags" class="mem-in mem-tags-in" maxlength="200" placeholder="Tags (comma-separated, e.g. deploy, infra)" aria-label="Tags" value="${esc(tagsVal)}">
        </div>
        <div class="mem-form-foot">
          ${profileSelect(isNew ? (['all', 'global'].includes(uiState.memoryFilter) ? '' : uiState.memoryFilter) : m.profile || '', 'profile', isPrivate(m))}
          <span class="mem-form-acts">
            <button type="button" class="btn sm ghost" data-mem-cancel>Cancel</button>
            <button type="submit" class="btn sm fill">${isNew ? 'Save note' : 'Save'}</button>
          </span>
        </div>
        ${hist.length ? `
          <details class="mem-hist">
            <summary>Previous versions (${esc(hist.length)})</summary>
            <ul class="mem-hist-list">
              ${[...hist].reverse().map((h) => `
                <li class="mem-hist-item">
                  <span class="mem-hist-meta">${esc(ageOf(h.updatedAt) || h.updatedAt || 'earlier')}${h.writtenBy ? ` · ${esc(h.writtenBy)}` : ''}</span>
                  <p class="mem-hist-body">${esc(firstLines(h.content, 240))}</p>
                </li>`).join('')}
            </ul>
          </details>` : ''}
      </form>`;
  }

  // Agents get a note in full only when the owner pinned it (lib/memory.mjs: buildMemoryIndex). A pin that an
  // agent asked for is a request: the note stays one line in the index until the owner pins it here.
  const ownerPin = (m) => Boolean(m.pinned) && (m.pinnedBy ? m.pinnedBy === 'owner' : /^Owner\b/.test(m.writtenBy || 'Owner'));
  const pinAsked = (m) => Boolean(m.pinned) && !ownerPin(m);

  function pinBtn(m) {
    const on = ownerPin(m);
    const title = on
      ? 'Unpin: the note becomes one line in the index'
      : pinAsked(m) ? 'An agent asked to pin this note. Pin: agents get the whole note at startup' : 'Pin: agents get the whole note at startup';
    return `<button type="button" class="mem-pin ${on ? 'is-on' : ''}" data-mem-pin="${esc(m.id)}" aria-pressed="${on}" title="${title}" aria-label="${on ? 'Unpin' : 'Pin'} ${esc(titleOf(m))}">${PIN_ICON}</button>`;
  }

  function profilePill(m) {
    if (isPrivate(m)) return `<span class="rv-place" title="${esc(PRIVATE_HELP)}">Private</span>`;
    return `<span class="rv-place ${m.profile ? 'is-profile' : ''}">${esc(m.profile ? profileName(m.profile) : 'General')}</span>`;
  }

  function metaChips(m) {
    const out = [];
    if (m.kind) out.push(`<span class="mem-chip is-kind">${esc(KIND_LABELS[m.kind] || m.kind)}</span>`);
    if (Array.isArray(m.tags)) {
      for (const t of m.tags.slice(0, 4)) out.push(`<span class="mem-chip">#${esc(t)}</span>`);
    }
    if (Array.isArray(m.history) && m.history.length) {
      out.push(`<span class="mem-chip is-hist" title="${esc(m.history.length)} previous revision(s)">${esc(m.history.length)} rev</span>`);
    }
    return out.length ? `<span class="mem-chips">${out.join('')}</span>` : '';
  }

  function noteRow(m) {
    if (uiState.memoryEditId === m.id) return `<li class="mem-row is-editing" data-mem-id="${esc(m.id)}">${editForm(m)}</li>`;
    const age = ageOf(m.updatedAt || m.createdAt);
    const by = `${age ? ` · ${age}` : ''}${m.writtenBy && m.writtenBy !== 'Owner' ? ` · ${m.writtenBy}` : ''}${pinAsked(m) ? ' · asked for a pin' : ''}`;
    return `
      <li class="mem-row ${focusId === m.id ? 'is-focus' : ''}" data-mem-id="${esc(m.id)}">
        <div class="mem-line">
          <span class="mem-tx">
            <span class="mem-t-row"><span class="mem-t">${esc(titleOf(m))}</span>${metaChips(m)}</span>
            <span class="mem-sub">${esc(firstLines(m.content, 110))}${esc(by)}</span>
          </span>
          ${profilePill(m)}
          ${pinBtn(m)}
          <span class="mem-acts">
            <button type="button" class="cp-il-a" data-mem-edit="${esc(m.id)}">Edit</button>
            <button type="button" class="cp-il-a is-no" data-mem-del="${esc(m.id)}">Delete</button>
          </span>
        </div>
      </li>`;
  }

  function pinnedCard(m) {
    if (uiState.memoryEditId === m.id) return `<li class="mem-card is-editing" data-mem-id="${esc(m.id)}">${editForm(m)}</li>`;
    const age = ageOf(m.updatedAt || m.createdAt);
    return `
      <li class="mem-card ${focusId === m.id ? 'is-focus' : ''}" data-mem-id="${esc(m.id)}">
        <div class="mem-card-h">
          <span class="mem-t">${esc(titleOf(m))}</span>
          ${pinBtn(m)}
        </div>
        ${metaChips(m)}
        <p class="mem-card-p">${esc(firstLines(m.content, 220))}</p>
        <div class="mem-card-f">
          ${profilePill(m)}${age ? `<span class="mem-age">${esc(age)}</span>` : ''}
          <span class="mem-acts">
            <button type="button" class="cp-il-a" data-mem-edit="${esc(m.id)}">Edit</button>
            <button type="button" class="cp-il-a is-no" data-mem-del="${esc(m.id)}">Delete</button>
          </span>
        </div>
      </li>`;
  }

  // Frame M5: one line for each scope. It says what the scope uses, and opens in place with the choices.
  function whereHtml() {
    const cfg = data.config || { mode: 'local' };
    const records = Array.isArray(data.profileRecords) ? data.profileRecords : [];
    const conns = Array.isArray(data.selectableConnections) ? data.selectableConnections : [];
    const byId = new Map(conns.map((c) => [c.id, c]));
    const off = cfg.mode === 'off';
    const rows = scopesOf(records).map((scope) => {
      const connId = scopeConnId(cfg, scope);
      const conn = connId ? byId.get(connId) : null;
      const problem = connId ? data.problems.find((x) => x.connectionId === connId) : null;
      // The Loop notes of the scope on this page: General has the notes of no profile.
      const n = (Array.isArray(data.memories) ? data.memories : []).filter((m) => !m.archived && (scope === 'all' ? !m.profile : m.profile === scope)).length;
      const value = off ? 'Off' : connId ? conn?.name || 'A memory app' : 'Loop Memory';
      const sub = off ? ''
        : problem ? `Does not answer${problem.error ? `: ${problem.error}` : ''}`
          : conn && !conn.ready ? 'Needs a sign-in. Its agents get only the pinned Loop notes.'
            : connId ? 'Pinned Loop notes still reach its agents'
              : n ? `${n} note${n === 1 ? '' : 's'}` : 'No notes yet';
      const tone = off ? 'off' : problem || (conn && !conn.ready) ? 'warn' : connId ? 'ok' : '';
      const open = !off && uiState.memoryOpenScope === scope;
      const status = scopeStatus.get(scope) || null;
      return `<li class="ms-row${open ? ' is-open' : ''}">
        <button type="button" class="ms-line" data-mem-scope="${esc(scope)}" aria-expanded="${open}" ${off ? 'disabled' : ''}>
          <span class="ms-n">${esc(scopeName(scope, records))}</span>
          <span class="ms-s${problem || (conn && !conn.ready) ? ' is-warn' : ''}">${esc(sub)}</span>
          <span class="ms-v">${tone ? `<span class="rv-dot is-${tone}" aria-hidden="true"></span>` : ''}${esc(value)}</span>${CHEV}
        </button>
        ${open ? `<div class="ms-open">
          ${problem ? `<p class="ms-note is-warn">${esc(value)} does not answer. Its agents get only the pinned Loop notes until it works again, or until you choose Loop Memory.</p>` : ''}
          ${conn && !conn.ready ? `<p class="ms-note is-warn">${esc(value)} needs a sign-in. <a href="#connections?conn=${encodeURIComponent(conn.id)}">Sign in ›</a></p>` : ''}
          ${choicesHtml({ scope, config: cfg, conns, records, status, busy, extraActs: '<button type="button" class="btn sm ghost" data-mem-scope-x>Close</button>' })}
        </div>` : ''}
      </li>`;
    });
    // New notes that Loop kept while a memory app did not answer (one line for each app).
    const waiting = data.waiting.filter((w) => w && w.count > 0).map((w) => {
      const conn = byId.get(w.connectionId);
      const name = conn?.name || 'the memory app';
      return `<li class="ms-row is-wait"><div class="ms-line is-static">
        <span class="rv-dot is-warn" aria-hidden="true"></span>
        <span class="ms-n">${esc(w.count)} note${w.count === 1 ? '' : 's'} wait for ${esc(name)}</span>
        <span class="ms-s">Loop kept them while ${esc(name)} did not answer.</span>
        ${conn?.ready === false
          ? `<a class="btn sm" href="#connections?conn=${encodeURIComponent(w.connectionId)}">Sign in first</a>`
          : `<button type="button" class="btn sm" data-mem-move="${esc(w.connectionId)}" ${busy ? 'disabled' : ''}>Move ${esc(w.count)} note${w.count === 1 ? '' : 's'}</button>`}
      </div></li>`;
    });
    return `<section class="rv-sec ms-where" aria-labelledby="mem-where-t">
      <div class="rv-sec-h"><h2 id="mem-where-t">Where agents remember</h2><span class="rv-sec-note">Each profile uses Loop Memory or one memory app.</span></div>
      <ul class="ms-rows">${rows.join('')}${waiting.join('')}</ul>
    </section>`;
  }

  function paint() {
    if (!isCurrent() || !alive) return;
    const mode = data.config?.mode || 'local';
    const off = mode === 'off';
    const all = (Array.isArray(data.memories) ? data.memories : []).filter((m) => !m.archived);
    const q = String(uiState.memoryQuery || '').trim().toLowerCase();
    const kindFilter = String(uiState.memoryKindFilter || '');
    const tagFilter = String(uiState.memoryTagFilter || '');
    const inProfile = all.filter(inFilter);
    const scoped = inProfile
      .filter((m) => !kindFilter || m.kind === kindFilter)
      .filter((m) => !tagFilter || (Array.isArray(m.tags) && m.tags.includes(tagFilter)))
      .filter((m) => !q || `${titleOf(m)} ${m.content || ''} ${m.kind || ''} ${Array.isArray(m.tags) ? m.tags.join(' ') : ''}`.toLowerCase().includes(q));
    const pinned = scoped.filter(ownerPin);
    const notes = scoped.filter((m) => !ownerPin(m))
      .sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    const indexLines = String(data.index || '').split('\n').filter((l) => l.trim()).length;
    const meterPct = Math.min(100, Math.round((indexLines / INDEX_MAX_LINES) * 100));
    const filters = [['all', 'All'], ['global', 'General'], ...profiles().map((r) => [r.id, r.name || r.id])];
    const kinds = Array.isArray(data.kinds) && data.kinds.length ? data.kinds : ['fact', 'preference', 'decision', 'project', 'note'];
    // Only the kinds and tags that notes of this profile have.
    const kindCount = (k) => inProfile.filter((m) => m.kind === k).length;
    const kindsHere = kinds.filter((k) => kindCount(k) > 0);
    const tagsHere = [...new Set(inProfile.flatMap((m) => (Array.isArray(m.tags) ? m.tags : [])))].sort((a, b) => a.localeCompare(b));
    const pill = (attr, value, label, on, n = '') => `<button type="button" class="rv-pill" ${attr}="${esc(value)}" aria-pressed="${on}">${esc(label)}${n === '' ? '' : `<span class="rv-pill-n">${esc(n)}</span>`}</button>`;
    const filtered = Boolean(q || kindFilter || tagFilter);
    root.innerHTML = `
      <section class="rv-page mem-page" aria-label="Memory">
        <div class="rv-head">
          <h1 class="rv-t">Memory</h1>
          <div class="rv-head-r">
            <label class="rv-sw-l"><span>${off ? 'Off for all agents' : 'On for all agents'}</span><button type="button" class="sw ${off ? '' : 'on'}" role="switch" aria-checked="${!off}" data-mem-on aria-label="Memory for all agents" ${busy ? 'disabled' : ''}><span class="sw-knob"></span></button></label>
            <button type="button" class="btn sm fill" data-mem-new>+ New note</button>
          </div>
        </div>
        ${off ? '<p class="mem-off">Memory is off. Agents get no notes at startup, and Loop saves no new notes. Your notes stay here.</p>' : ''}
        ${whereHtml()}
        <div class="rv-filters mem-filters" role="group" aria-label="Filter the notes">
          <div class="rv-pills" role="group" aria-label="Profile">${filters.map(([id, label]) => pill('data-mem-filter', id, label, uiState.memoryFilter === id)).join('')}</div>
          ${all.length ? `<input type="search" class="rv-search" id="mem-q" value="${esc(uiState.memoryQuery || '')}" placeholder="Find a note" aria-label="Find a note">` : ''}
        </div>
        ${kindsHere.length > 1 || tagsHere.length ? `<div class="rv-filters mem-filters" role="group" aria-label="Kind and tag">
          ${kindsHere.length > 1 ? `<div class="rv-pills" role="group" aria-label="Kind">${pill('data-mem-kind', '', 'All kinds', !kindFilter)}${kindsHere.map((k) => pill('data-mem-kind', k, KIND_LABELS[k] || k, kindFilter === k, kindCount(k))).join('')}</div>` : ''}
          ${tagsHere.length ? `<select class="rv-fsel" data-mem-tag-filter aria-label="Tag"><option value="">All tags</option>${tagsHere.map((t) => `<option value="${esc(t)}" ${tagFilter === t ? 'selected' : ''}>#${esc(t)}</option>`).join('')}</select>` : ''}
          ${filtered ? '<button type="button" class="btn sm ghost" data-mem-clear>Clear</button>' : ''}
        </div>` : ''}
        ${uiState.memoryAdding ? `<div class="mem-new">${editForm(null)}</div>` : ''}
        ${pinned.length ? `
          <section class="rv-sec" aria-labelledby="mem-pin-t">
            <div class="rv-sec-h"><h2 id="mem-pin-t">Pinned <span class="rv-n">${esc(pinned.length)}</span></h2><span class="rv-sec-note" title="Agents get your pins at startup. All pins share about 2,600 characters, because an agent app keeps only the start of what Loop sends: up to 4 pins come in full (600 characters each), and with more pins each one is cut shorter. An agent reads the rest of a note when it needs it.">Agents get these at startup. Keep each one short.</span></div>
            <ul class="mem-cards">${pinned.map(pinnedCard).join('')}</ul>
          </section>` : ''}
        <section class="rv-sec" aria-labelledby="mem-notes-t">
          <div class="rv-sec-h"><h2 id="mem-notes-t">Notes <span class="rv-n">${esc(notes.length)}</span></h2></div>
          ${notes.length ? `<ul class="list mem-list">${notes.map(noteRow).join('')}</ul>` : `
            <div class="rv-empty"><p>${filtered ? 'No note matches.' : all.length ? 'No notes in this profile.' : 'No notes yet. Agents save notes here, or you can write one.'}</p></div>`}
        </section>
        <footer class="mem-meter" aria-label="Index size">
          <span class="mem-meter-bar" aria-hidden="true"><span class="${indexLines > INDEX_MAX_LINES * 0.9 ? 'is-warn' : ''}"></span></span>
          <span class="mem-meter-t">${esc(indexLines)} / ${INDEX_MAX_LINES} lines in the index</span>
        </footer>
      </section>`;
    // CSP style-src 'self' blocks a style attribute in HTML, so the bar gets its width here.
    const bar = root.querySelector('.mem-meter-bar > span');
    if (bar) bar.style.width = `${meterPct}%`;
    wire();
    if (focusId) root.querySelector(`[data-mem-id="${CSS.escape(focusId)}"]`)?.scrollIntoView?.({ block: 'center' });
  }

  async function reload() {
    try {
      await load();
    } catch (err) {
      toast(err.message || 'Could not load Memory.', 'err');
    }
    paint();
  }

  function wire() {
    const focusAfter = (sel) => { if (sel) root.querySelector(sel)?.focus(); };
    root.querySelector('[data-mem-on]')?.addEventListener('click', async () => {
      if (busy) return;
      const cfg = data.config || {};
      const turnOff = cfg.mode !== 'off';
      if (turnOff) {
        const ok = await confirmDialog({
          title: 'Turn off Memory for all agents?',
          message: 'Agents get no notes at startup, and Loop saves no new notes. Your notes stay, and you can turn it on again.',
          confirmLabel: 'Turn off',
        });
        if (!ok || !isCurrent()) return;
      }
      // On again: the scopes that use an app keep it (Loop refuses "external" with no app).
      const anyApp = Boolean(cfg.externalConnectionId) || Object.values(cfg.externalProfileConnections || {}).some(Boolean);
      busy = true;
      paint();
      try {
        const res = await api('/api/memory/config', { method: 'PATCH', body: JSON.stringify({ mode: turnOff ? 'off' : anyApp ? 'external' : 'local' }) });
        data.config = res?.config || data.config;
        toast(turnOff ? 'Memory is off for all agents.' : 'Memory is on.', 'ok');
      } catch (err) {
        toast(err.message || 'Could not change Memory.', 'err');
      }
      busy = false;
      await reload();
      focusAfter('[data-mem-on]');
    });
    root.querySelectorAll('[data-mem-scope]').forEach((btn) => btn.addEventListener('click', () => {
      const scope = btn.dataset.memScope;
      uiState.memoryOpenScope = uiState.memoryOpenScope === scope ? '' : scope;
      paint();
      focusAfter(uiState.memoryOpenScope ? '.ms-open [aria-checked="true"]' : `[data-mem-scope="${CSS.escape(scope)}"]`);
    }));
    root.querySelector('[data-mem-scope-x]')?.addEventListener('click', () => {
      const scope = uiState.memoryOpenScope;
      uiState.memoryOpenScope = '';
      paint();
      if (scope) focusAfter(`[data-mem-scope="${CSS.escape(scope)}"]`);
    });
    // A choice sets the scope at once (POST /api/memory/provider); the server also adds the app to the profile.
    root.querySelectorAll('.ms-open [data-ms-use]').forEach((btn) => btn.addEventListener('click', async () => {
      const scope = uiState.memoryOpenScope;
      if (busy || !scope || btn.getAttribute('aria-checked') === 'true') return;
      const id = btn.dataset.msUse;
      const name = btn.dataset.msName || 'This app';
      busy = true;
      scopeStatus.delete(scope);
      paint();
      const res = await useForScope(api, scope, id, name);
      const sname = scopeName(scope, data.profileRecords);
      scopeStatus.set(scope, res.ok
        ? { ok: true, text: id ? `${sname} now remembers with ${name}.${res.provider?.joinedProfile ? ` Loop added it to the connections of ${sname}.` : ''}` : `${sname} uses Loop Memory again. ${name === 'Loop Memory' ? '' : `${name} stays a connection.`}`.trim() }
        : { ok: false, text: res.text });
      busy = false;
      await reload();
      focusAfter(`.ms-open [data-ms-use="${CSS.escape(id)}"]`);
    }));
    root.querySelector('.ms-open [data-ms-test]')?.addEventListener('click', async () => {
      const scope = uiState.memoryOpenScope;
      if (busy || !scope) return;
      busy = true;
      scopeStatus.set(scope, { ok: true, text: 'One search…' });
      paint();
      const result = await testScope(api, scope);
      scopeStatus.set(scope, result);
      busy = false;
      await reload();
      focusAfter('.ms-open [data-ms-test]');
    });
    root.querySelectorAll('[data-mem-move]').forEach((btn) => btn.addEventListener('click', async () => {
      if (busy) return;
      busy = true;
      btn.disabled = true;
      try {
        const res = await api('/api/memory/move-waiting', { method: 'POST', body: JSON.stringify({ connectionId: btn.dataset.memMove }) });
        const moved = Number(res?.moved) || 0;
        const failed = Array.isArray(res?.failed) ? res.failed.length : 0;
        toast(`${moved} note${moved === 1 ? '' : 's'} moved.${failed ? ` ${failed} did not move and stay here.` : ''}`, failed ? 'err' : 'ok');
      } catch (err) {
        toast(err?.data?.code === 'SAVE_TOOL_NEEDS_MORE'
          ? 'The save tool of this app needs more than the text of a note. The notes stay in Loop Memory.'
          : err.message || 'Could not move the notes.', 'err');
      }
      busy = false;
      await reload();
    }));
    root.querySelectorAll('[data-mem-kind]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.memoryKindFilter = btn.dataset.memKind || '';
      paint();
      focusAfter(`[data-mem-kind="${CSS.escape(uiState.memoryKindFilter)}"]`);
    }));
    root.querySelector('[data-mem-tag-filter]')?.addEventListener('change', (e) => {
      uiState.memoryTagFilter = e.currentTarget.value || '';
      paint();
      focusAfter('[data-mem-tag-filter]');
    });
    root.querySelector('[data-mem-clear]')?.addEventListener('click', () => {
      uiState.memoryKindFilter = '';
      uiState.memoryTagFilter = '';
      uiState.memoryQuery = '';
      paint();
    });
    root.querySelectorAll('[data-mem-filter]').forEach((btn) => btn.addEventListener('click', () => {
      // Another profile can have other kinds and tags: those filters start again.
      if (uiState.memoryFilter !== btn.dataset.memFilter) {
        uiState.memoryKindFilter = '';
        uiState.memoryTagFilter = '';
      }
      uiState.memoryFilter = btn.dataset.memFilter;
      paint();
      focusAfter(`[data-mem-filter="${CSS.escape(uiState.memoryFilter)}"]`);
    }));
    root.querySelector('[data-mem-new]')?.addEventListener('click', () => {
      uiState.memoryAdding = true;
      uiState.memoryEditId = null;
      paint();
      root.querySelector('.mem-new input[name="title"]')?.focus();
    });
    const q = root.querySelector('#mem-q');
    q?.addEventListener('input', () => {
      uiState.memoryQuery = q.value;
      paint();
      const again = root.querySelector('#mem-q');
      again?.focus();
      again?.setSelectionRange(again.value.length, again.value.length);
    });
    root.querySelectorAll('[data-mem-edit]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.memoryEditId = btn.dataset.memEdit;
      uiState.memoryAdding = false;
      paint();
      root.querySelector(`[data-mem-edit-form="${CSS.escape(btn.dataset.memEdit)}"] textarea`)?.focus();
    }));
    root.querySelectorAll('[data-mem-cancel]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.memoryEditId = null;
      uiState.memoryAdding = false;
      paint();
    }));
    root.querySelectorAll('[data-mem-edit-form]').forEach((form) => form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = form.dataset.memEditForm;
      const before = id === 'new' ? null : data.memories.find((m) => m.id === id);
      const rawTags = form.elements.tags ? form.elements.tags.value : '';
      const tags = rawTags.split(',').map((t) => t.trim()).filter(Boolean);
      const body = {
        title: form.elements.title.value.trim(),
        content: form.elements.content.value,
        kind: form.elements.kind ? form.elements.kind.value : '',
        tags,
        profile: form.elements.profile.value || '',
        // A private old note stays private unless the owner chose Global or a profile for it.
        ...(isPrivate(before) ? { unshared: form.elements.profile.selectedOptions[0]?.dataset.private === '1' } : {}),
      };
      const submit = form.querySelector('[type="submit"]');
      if (submit) submit.disabled = true;
      try {
        if (id === 'new') {
          await api('/api/memory', { method: 'POST', body: JSON.stringify(body) });
          toast('Note saved.', 'ok');
        } else {
          await api(`/api/memory/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: JSON.stringify({ ...body, ...(before?.updatedAt ? { expectedUpdatedAt: before.updatedAt } : {}) }),
          });
          toast('Note updated.', 'ok');
        }
        uiState.memoryEditId = null;
        uiState.memoryAdding = false;
        await reload();
      } catch (err) {
        if (submit) submit.disabled = false;
        toast(err.message || 'Could not save the note.', 'err');
      }
    }));
    root.querySelectorAll('[data-mem-pin]').forEach((btn) => btn.addEventListener('click', async () => {
      const id = btn.dataset.memPin;
      const pinned = btn.getAttribute('aria-pressed') !== 'true';
      btn.disabled = true;
      try {
        // The pin is for the text on this page: Loop refuses it when the note changed after the page loaded it.
        const seen = data.memories.find((m) => m.id === id)?.updatedAt;
        await api(`/api/memory/${encodeURIComponent(id)}/pin`, { method: 'POST', body: JSON.stringify({ pinned, ...(pinned && seen ? { expectedUpdatedAt: seen } : {}) }) });
        await reload();
      } catch (err) {
        btn.disabled = false;
        toast(err.message || 'Could not change the pin.', 'err');
        // A note that changed: show its new text, so that the owner reads it before the next click.
        if (err?.code === 'STALE_MEMORY' || /changed since you opened/.test(err?.message || '')) await reload().catch(() => {});
      }
    }));
    root.querySelectorAll('[data-mem-del]').forEach((btn) => btn.addEventListener('click', async () => {
      const id = btn.dataset.memDel;
      const m = data.memories.find((x) => x.id === id);
      const ok = await confirmDialog({
        title: 'Delete this note?',
        message: `"${titleOf(m)}" goes away for every agent.`,
        confirmLabel: 'Delete',
        danger: true,
      });
      if (!ok || !isCurrent()) return;
      try {
        await api(`/api/memory/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('Note deleted.', 'ok');
        await reload();
      } catch (err) {
        toast(err.message || 'Could not delete the note.', 'err');
      }
    }));
  }

  paint();
}
