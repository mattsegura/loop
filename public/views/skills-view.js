// Skills (#skills): the core skills that come with Loop, then your own skills. A click opens the page of
// a skill (#skills/<id>, skill-pages.js). No categories: a skill belongs to Profiles, not to a group.

import { isSystemSkill } from '../system-skills.js';
import { extractProfileRecords } from './profile-manager.js';
import { renderSkillPage, skillIdOf, skillNameOf, splitDescription } from './skill-pages.js';

// Doop frame F1: "Your skills" shows its first rows; the rest folds behind "Show all" when no search or filter is on.
const OWN_FOLD_AT = 12;
let ownAll = false;
const LN_CHEV = '<svg class="ln-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>';

export async function renderSkills(root, seq, routeParams = null, deps) {
  const { api, esc, toast, copyText, renderLoading, renderErrorState, getRenderSeq, uiState, syncTopChrome, render, skillId = '' } = deps;
  const isCurrent = () => seq === getRenderSeq();
  renderLoading(root, 'Loading Skills…');
  let data;
  try {
    data = await api('/api/skills');
  } catch (err) {
    if (!isCurrent()) return;
    renderErrorState(root, err, () => render());
    return;
  }
  if (!isCurrent()) return;
  const profileRecords = extractProfileRecords(data);
  syncTopChrome?.(profileRecords, { loaded: true });
  const skills = Array.isArray(data?.skills) ? data.skills : [];

  if (skillId) {
    const listed = skills.find((sk) => skillIdOf(sk) === skillId || sk.id === skillId) || null;
    return renderSkillPage(root, { api, esc, toast, copyText, isCurrent, profileRecords }, skillId, listed);
  }

  const profileName = (id) => profileRecords.find((r) => r.id === id)?.name || id;
  const namedProfiles = profileRecords.filter((r) => r && r.id && r.id !== 'all' && String(r.id).toLowerCase() !== 'general');
  const core = skills.filter(isSystemSkill);
  const own = skills.filter((sk) => !isSystemSkill(sk)).sort((a, b) => skillNameOf(a).localeCompare(skillNameOf(b)));
  if (routeParams?.get?.('q')) uiState.skillSearch = routeParams.get('q');
  let addingSkill = false;
  let savingSkill = false;

  const row = (sk) => {
    const profiles = (Array.isArray(sk.profiles) ? sk.profiles : []).filter((p) => p && p !== 'all');
    return `
      <li>
        <a class="sk-row rv-skill" href="#skills/${encodeURIComponent(skillIdOf(sk))}">
          <span class="sk-row-n">${esc(skillNameOf(sk))}</span>
          <span class="sk-row-d">${esc(splitDescription(sk.description)[0])}</span>
          ${sk.notReady ? '<span class="rv-dot is-warn" title="A connection of this skill needs a look" aria-hidden="true"></span>' : ''}
          ${!profiles.length && namedProfiles.length && !core.includes(sk) ? '<span class="rv-place">General</span>' : ''}
          ${profiles.slice(0, 2).map((p) => `<span class="rv-place is-profile">${esc(profileName(p))}</span>`).join('')}
          ${profiles.length > 2 ? `<span class="rv-place">+${esc(profiles.length - 2)}</span>` : ''}
          ${LN_CHEV}
        </a>
      </li>`;
  };

  function paint() {
    if (!isCurrent()) return;
    const words = String(uiState.skillSearch || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
    const found = (sk) => words.every((w) => `${skillNameOf(sk)} ${sk.description || ''}`.toLowerCase().includes(w));
    // The filters: a profile (the skills given to it), or the skills whose connection needs a look.
    const inProfile = (sk, id) => (Array.isArray(sk.profiles) ? sk.profiles : []).includes(id);
    const searched = skills.filter(found);
    const pills = [
      ['all', 'All', searched.length],
      ...namedProfiles.map((r) => [`p:${r.id}`, r.name || r.id, searched.filter((sk) => inProfile(sk, r.id)).length]),
      ['look', 'Needs a look', searched.filter((sk) => sk.notReady).length],
    ].filter(([key, , n]) => key === 'all' || n > 0);
    const pick = pills.some(([key]) => key === uiState.skillFilter) ? uiState.skillFilter : 'all';
    const match = (sk) => found(sk) && (pick === 'all' || (pick === 'look' ? Boolean(sk.notReady) : inProfile(sk, pick.slice(2))));
    const coreShown = core.filter(match);
    const ownShown = own.filter(match);
    const filtered = words.length > 0 || pick !== 'all';
    const fold = !filtered && !ownAll && ownShown.length > OWN_FOLD_AT;
    root.innerHTML = `
      <section class="rv-page skills-page" aria-label="Skills">
        <div class="rv-head">
          <div><h1 class="rv-t">Skills</h1><p class="rv-sub">How your agents do a job. A click opens the skill as a page.</p></div>
          <div class="rv-head-r">
            <input type="search" class="rv-search" id="skills-q" value="${esc(uiState.skillSearch || '')}" placeholder="Find a skill" aria-label="Find a skill" autocomplete="off">
            <button type="button" class="btn sm fill" data-sk-new ${addingSkill ? 'disabled' : ''}>+ New skill</button>
          </div>
        </div>
        ${skills.length > 8 && pills.length > 1 ? `
          <div class="rv-filters rv-pills" role="group" aria-label="Filter the skills">
            ${pills.map(([key, label, n]) => `<button type="button" class="rv-pill" data-sk-filter="${esc(key)}" aria-pressed="${pick === key}">${esc(label)}<span class="rv-pill-n">${esc(n)}</span></button>`).join('')}
          </div>` : ''}
        ${addingSkill ? `
          <form class="mem-form sk-new-form" data-sk-new-form>
            <input type="text" name="name" class="mem-in" maxlength="80" placeholder="Skill name (e.g. weekly-report)" aria-label="Skill name" required>
            <input type="text" name="description" class="mem-in" maxlength="300" placeholder="What it does and when an agent should use it" aria-label="Description">
            <textarea name="content" class="mem-in mem-ta" rows="7" placeholder="Write the skill instructions in Markdown." aria-label="Skill Markdown" required></textarea>
            <div class="mem-form-foot">
              ${namedProfiles.length ? `<select name="profile" class="mem-in" aria-label="Profile (General: agents with no profile)"><option value="">General</option>${namedProfiles.map((r) => `<option value="${esc(r.id)}">${esc(r.name || r.id)}</option>`).join('')}</select>` : '<span></span>'}
              <span class="mem-form-acts">
                <button type="button" class="btn sm ghost" data-sk-new-cancel>Cancel</button>
                <button type="submit" class="btn sm fill" ${savingSkill ? 'disabled' : ''}>${savingSkill ? 'Saving…' : 'Save skill'}</button>
              </span>
            </div>
          </form>` : ''}
        <section class="rv-sec" aria-labelledby="sk-core-t">
          <div class="rv-sec-h"><h2 id="sk-core-t">Core skills <span class="rv-n">${esc(coreShown.length)}</span></h2><span class="rv-sec-note">Come with Loop. Every agent gets them.</span></div>
          ${coreShown.length ? `<ul class="sk-list">${coreShown.map(row).join('')}</ul>` : `<p class="sk-none">${filtered ? 'No core skill matches.' : 'Loop has no core skills on this server.'}</p>`}
        </section>
        <section class="rv-sec" aria-labelledby="sk-own-t">
          <div class="rv-sec-h"><h2 id="sk-own-t">Your skills <span class="rv-n">${esc(ownShown.length)}</span></h2></div>
          ${ownShown.length ? `<ul class="sk-list">${(fold ? ownShown.slice(0, OWN_FOLD_AT) : ownShown).map(row).join('')}</ul>` : `<p class="sk-none">${filtered ? 'No skill matches.' : 'No skills yet. Ask any agent to save a workflow as a skill: it uses loop__save.'}</p>`}
          ${!filtered && ownShown.length > OWN_FOLD_AT ? `<button type="button" class="pf-fold" data-sk-all aria-expanded="${!fold}">${fold ? `Show all ${esc(ownShown.length)}` : 'Show fewer'}</button>` : ''}
        </section>
      </section>`;
    root.querySelectorAll('[data-sk-filter]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.skillFilter = btn.dataset.skFilter;
      paint();
    }));
    root.querySelector('[data-sk-all]')?.addEventListener('click', () => {
      ownAll = !ownAll;
      paint();
      root.querySelector('[data-sk-all]')?.focus({ preventScroll: true });
    });
    const q = root.querySelector('#skills-q');
    q?.addEventListener('input', () => {
      uiState.skillSearch = q.value;
      paint();
      const again = root.querySelector('#skills-q');
      again?.focus();
      again?.setSelectionRange(again.value.length, again.value.length);
    });
    root.querySelector('[data-sk-new]')?.addEventListener('click', () => {
      addingSkill = true;
      paint();
      root.querySelector('[data-sk-new-form] [name="name"]')?.focus();
    });
    root.querySelector('[data-sk-new-cancel]')?.addEventListener('click', () => {
      addingSkill = false;
      paint();
    });
    root.querySelector('[data-sk-new-form]')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (savingSkill) return;
      const fd = new FormData(e.currentTarget);
      const name = String(fd.get('name') || '').trim();
      const description = String(fd.get('description') || '').trim();
      const content = String(fd.get('content') || '');
      const profile = String(fd.get('profile') || '').trim();
      if (!name || !content.trim()) return;
      savingSkill = true;
      paint();
      try {
        const res = await api('/api/skills', {
          method: 'POST',
          body: JSON.stringify({
            name,
            description,
            content,
            ...(profile ? { profiles: [profile] } : {}),
          }),
        });
        const created = res?.skill;
        toast(`Saved skill "${created?.name || name}".`, 'ok');
        addingSkill = false;
        savingSkill = false;
        if (created?.id) {
          location.hash = `#skills/${encodeURIComponent(created.id)}`;
        } else {
          render();
        }
      } catch (err) {
        savingSkill = false;
        toast(err?.message || 'Could not save the skill.', 'err');
        paint();
      }
    });
  }
  paint();
}
