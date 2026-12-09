// The page of one skill (#skills/<id>): what it does, its SKILL.md and its other files, the profiles
// that hold it, and Copy or Remove. skills-view.js draws it in place of the list.

import { renderSkillMarkdown } from '../skill-markdown.js';
import { isSystemSkill } from '../system-skills.js';

const MAIN_FILE = 'SKILL.md';
const BACK_ICON = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.5 6l-6 6 6 6"/></svg>';

export const skillNameOf = (sk) => String(sk?.name || sk?.id || '');
export const skillIdOf = (sk) => String((isSystemSkill(sk) && sk.systemId) || sk?.id || '');

// "Dubs video. Use when…" is what the skill does, then when to use it.
export function splitDescription(text) {
  const all = String(text || '').replace(/\s+/g, ' ').trim();
  const cut = /^(.+?[.!?])\s+(.*)$/.exec(all);
  return cut ? [cut[1], cut[2]] : [all, ''];
}

const namedProfiles = (list) => (Array.isArray(list) ? list : []).filter((p) => p && p !== 'all');

/**
 * Draws the page of one skill into root.
 * ctx: { api, esc, toast, copyText, isCurrent, profileRecords }.
 */
export async function renderSkillPage(root, ctx, skillId, listed = null) {
  const { api, esc, toast, copyText, isCurrent } = ctx;
  const profileRecords = Array.isArray(ctx.profileRecords) ? ctx.profileRecords.filter((r) => r && r.id && r.id !== 'all' && String(r.id).toLowerCase() !== 'general') : [];
  const state = { detail: null, error: '', tab: MAIN_FILE, files: new Map(), asking: false, editing: false, busy: false };
  const base = listed || { id: skillId, name: skillId };

  async function load() {
    try {
      const res = await api(`/api/skills/${encodeURIComponent(skillId)}`);
      state.detail = res?.skill && typeof res.skill === 'object' ? res.skill : res;
      state.error = '';
    } catch (err) {
      state.error = err?.status === 404 ? 'Loop has no skill with this name.' : (err?.message || 'Could not load the skill.');
    }
  }

  async function loadFile(file) {
    try {
      const res = await api(`/api/skills/${encodeURIComponent(skillId)}/file?path=${encodeURIComponent(file)}`);
      state.files.set(file, { text: typeof res?.text === 'string' ? res.text : null });
    } catch (err) {
      state.files.set(file, { error: err?.message || 'Could not load the file.' });
    }
    if (isCurrent() && state.tab === file) paint();
  }

  const filesOf = () => (Array.isArray(state.detail?.files) ? state.detail.files : []).filter((f) => f !== MAIN_FILE);

  function bodyHtml() {
    if (state.error) return `<p class="sk-none" role="alert">${esc(state.error)}</p>`;
    if (!state.detail) return '<p class="sk-none" role="status">Loading…</p>';
    if (state.tab === MAIN_FILE) {
      const when = splitDescription(state.detail.description || base.description)[1];
      return `${when ? `<h2>When to use it</h2><p>${esc(when)}</p>` : ''}${renderSkillMarkdown(String(state.detail.content || '(Empty SKILL.md)'))}`;
    }
    const file = state.files.get(state.tab);
    if (!file) return '<p class="sk-none" role="status">Loading…</p>';
    if (file.error) return `<p class="sk-none" role="alert">${esc(file.error)}</p>`;
    if (file.text === null) return '<p class="sk-none">Loop cannot show this file here, because it is not text.</p>';
    return /\.(md|markdown)$/i.test(state.tab) ? renderSkillMarkdown(file.text) : `<pre><code>${esc(file.text)}</code></pre>`;
  }

  function profilesHtml(sk, core) {
    if (core) return '<p class="sk-meta">Every agent gets the core skills.</p>';
    if (!profileRecords.length) return '';
    const on = new Set(namedProfiles(sk.profiles));
    return `
      <div class="sk-profiles" role="group" aria-label="Profiles that hold this skill">
        <span class="sk-profiles-k">Profiles</span>
        ${profileRecords.map((r) => `<button type="button" class="rv-pill" data-sk-profile="${esc(r.id)}" aria-pressed="${on.has(r.id)}" ${state.busy ? 'disabled' : ''}>${esc(r.name || r.id)}</button>`).join('')}
        <span class="sk-meta">${on.size ? '' : 'General only: agents with no profile get it.'}</span>
      </div>`;
  }

  function paint(focus = null) {
    if (!isCurrent()) return;
    const sk = { ...base, ...(state.detail || {}) };
    const core = isSystemSkill(sk) || Boolean(sk.bundled);
    const files = filesOf();
    const meta = [core ? 'Core skill' : sk.source ? `From ${sk.source}` : '', state.detail ? `${files.length + 1} ${files.length ? 'files' : 'file'}` : ''].filter(Boolean).join(' · ');
    const remove = core ? '' : state.asking
      ? `<span class="sk-ask"><span>Remove this skill?</span><button type="button" class="btn sm sk-yes" data-sk-remove-yes>Remove</button><button type="button" class="sk-a" data-sk-remove-no>Cancel</button></span>`
      : '<button type="button" class="sk-a is-no sk-end" data-sk-remove>Remove</button>';
    root.innerHTML = `
      <section class="rv-page sk-inline" aria-label="${esc(skillNameOf(sk))}">
        <a class="rv-back" href="#skills">${BACK_ICON}<span>Skills</span></a>
        <div class="sk-col">
          <h1>${esc(skillNameOf(sk))}</h1>
          <p class="sk-sub">${esc(splitDescription(sk.description)[0])}</p>
          ${meta ? `<p class="sk-meta">${esc(meta)}</p>` : ''}
          ${sk.notReady ? `<p class="sk-warn">${esc(sk.notReady)}</p>` : ''}
          <div class="sk-acts">
            <button type="button" class="btn sm fill" data-sk-for-agent>Copy for agent</button>
            <button type="button" class="sk-a" data-sk-copy ${state.detail ? '' : 'disabled'}>Copy text</button>
            ${!core && state.detail ? `<button type="button" class="sk-a" data-sk-edit ${state.busy ? 'disabled' : ''}>${state.editing ? 'Cancel edit' : 'Edit'}</button>` : ''}
            ${remove}
          </div>
          ${profilesHtml(sk, core)}
          ${state.editing && !core && state.detail ? `
            <form class="mem-form sk-edit-form" data-sk-edit-form>
              <input type="text" name="name" class="mem-in" maxlength="80" value="${esc(sk.name || sk.id || '')}" placeholder="Skill name" aria-label="Skill name" required>
              <input type="text" name="description" class="mem-in" maxlength="300" value="${esc(sk.description || '')}" placeholder="Description" aria-label="Description">
              <textarea name="content" class="mem-in mem-ta" rows="12" aria-label="Skill Markdown" required>${esc(state.detail.content || '')}</textarea>
              <div class="mem-form-foot">
                <span></span>
                <span class="mem-form-acts">
                  <button type="button" class="btn sm ghost" data-sk-edit-cancel>Cancel</button>
                  <button type="submit" class="btn sm fill" ${state.busy ? 'disabled' : ''}>${state.busy ? 'Saving…' : 'Save changes'}</button>
                </span>
              </div>
            </form>` : `
          ${files.length ? `
            <div class="sk-tabs" role="tablist">${[MAIN_FILE, ...files].map((f) => `
              <button type="button" role="tab" class="sk-tab" data-sk-tab="${esc(f)}" aria-selected="${f === state.tab}" title="${esc(f)}">${esc(f.split('/').pop())}</button>`).join('')}
            </div>` : ''}
          <div class="sk-md">${bodyHtml()}</div>`}
        </div>
      </section>`;
    wire(sk);
    if (focus) root.querySelector(focus)?.focus({ preventScroll: true });
  }

  function showTab(tab) {
    state.tab = tab;
    paint(`[data-sk-tab="${CSS.escape(tab)}"]`);
    if (tab !== MAIN_FILE && !state.files.has(tab)) loadFile(tab);
  }

  function wire(sk) {
    const on = (selector, handler) => root.querySelector(selector)?.addEventListener('click', handler);
    on('[data-sk-for-agent]', () => copyText(`Use the Loop skill "${skillId}". `, 'Copied. Paste it into your agent.'));
    on('[data-sk-copy]', () => {
      const text = state.tab === MAIN_FILE ? state.detail?.content : state.files.get(state.tab)?.text;
      copyText(String(text || ''), `Copied ${state.tab.split('/').pop()}.`);
    });
    on('[data-sk-edit]', () => {
      state.editing = !state.editing;
      paint(state.editing ? '[data-sk-edit-form] [name="name"]' : '[data-sk-edit]');
    });
    on('[data-sk-edit-cancel]', () => {
      state.editing = false;
      paint('[data-sk-edit]');
    });
    root.querySelector('[data-sk-edit-form]')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (state.busy) return;
      const fd = new FormData(e.currentTarget);
      const name = String(fd.get('name') || '').trim();
      const description = String(fd.get('description') || '').trim();
      const content = String(fd.get('content') || '');
      if (!name || !content.trim()) return;
      state.busy = true;
      paint();
      try {
        const res = await api(`/api/skills/${encodeURIComponent(skillId)}`, {
          method: 'PATCH',
          body: JSON.stringify({ name, description, content }),
        });
        state.detail = { ...(state.detail || {}), ...(res?.skill || {}), name, description, content };
        state.editing = false;
        toast('Skill saved.', 'ok');
      } catch (err) {
        toast(err?.message || 'Could not save the skill.', 'err');
      }
      state.busy = false;
      paint();
    });
    on('[data-sk-remove]', () => { state.asking = true; paint('[data-sk-remove-no]'); });
    on('[data-sk-remove-no]', () => { state.asking = false; paint('[data-sk-remove]'); });
    on('[data-sk-remove-yes]', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await api(`/api/skills/${encodeURIComponent(skillId)}`, { method: 'DELETE' });
        toast(`Removed skill "${skillNameOf(sk)}".`, 'ok');
        location.hash = '#skills';
      } catch (err) {
        btn.disabled = false;
        toast(err?.message || 'Could not remove the skill.', 'err');
      }
    });
    root.querySelectorAll('[data-sk-profile]').forEach((btn) => btn.addEventListener('click', async () => {
      const id = btn.dataset.skProfile;
      const current = namedProfiles(sk.profiles);
      const next = current.includes(id) ? current.filter((p) => p !== id) : [...current, id];
      state.busy = true;
      paint();
      try {
        const res = await api(`/api/skills/${encodeURIComponent(skillId)}`, { method: 'PATCH', body: JSON.stringify({ profiles: next.length ? next : ['all'] }) });
        state.detail = { ...(state.detail || {}), ...(res?.skill || {}), profiles: res?.skill?.profiles || (next.length ? next : ['all']) };
      } catch (err) {
        toast(err?.message || 'Could not change the profiles of the skill.', 'err');
      }
      state.busy = false;
      paint(`[data-sk-profile="${CSS.escape(id)}"]`);
    }));
    root.querySelectorAll('[data-sk-tab]').forEach((btn) => btn.addEventListener('click', () => showTab(btn.dataset.skTab)));
    const body = root.querySelector('.sk-md');
    // A link to a file of the skill opens its tab; a web address opens in a new tab; nothing else moves.
    body?.addEventListener('click', (e) => {
      const link = e.target.closest('a[href]');
      if (!link) return;
      const href = link.getAttribute('href');
      if (/^https?:\/\//i.test(href)) {
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        return;
      }
      e.preventDefault();
      const wanted = href.replace(/^\.\//, '').split('#')[0];
      const file = filesOf().find((f) => f === wanted);
      if (file) showTab(file);
    });
    body?.querySelectorAll('pre').forEach((pre) => {
      const text = pre.textContent;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sk-code-copy';
      btn.textContent = 'Copy';
      btn.addEventListener('click', () => copyText(text, 'Copied.'));
      pre.appendChild(btn);
    });
  }

  paint();
  await load();
  paint();
}
