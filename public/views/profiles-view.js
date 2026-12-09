// Profiles (#profiles, old address #knowledge): one card for General and one for each named profile.
// A profile is a setup that an agent mounts: Connections & tools, Skills, Instructions and Memory.
// An agent with no profile is in General: it reaches everything in Loop.
// #profiles/<id> opens one profile with only those 4 sections, plus Share
// (GET /api/profiles/:id/export: the bundle, its security receipt and the install link, never a secret).
// A profile that Loop installed from a bundle also shows what is left to connect (views/install-profile-view.js).

import { agentMark, agentRows } from '../agents-view.js';
import { confirmDialog, promptDialog } from '../components/confirm-dialog.js';
import { getToolCounts, renderConnLogo } from './connection-helpers.js';
import { extractProfileRecords } from './profile-manager.js';
import { isSystemSkill } from '../system-skills.js';
import { limitOf, memoryOn } from './agent-hosts.js';
import { connPlace, isGeneralRecord, shortConnName } from './home-view.js';
import { skillIdOf, skillNameOf, splitDescription } from './skill-pages.js';
import { bindChecklist, checklistHtml } from './install-profile-view.js';
import { choicesHtml, scopeConnId, testScope, useForScope } from './memory-scopes.js';

const GENERAL = 'general';
const INSTRUCTIONS_MAX = 4000; // lib/store.mjs: PROFILE_INSTRUCTIONS_MAX
const INSTRUCTIONS_SENT = 600; // what an agent gets when it connects
const BACK_ICON = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.5 6l-6 6 6 6"/></svg>';
const JOB_SUGGESTIONS = ['Browser (signed-in)', 'SaaS apps', 'Web search', 'Email', 'Calendar', 'Code', 'Files', 'Payments', 'Images', 'SEO data'];

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const named = (list) => (Array.isArray(list) ? list : []).filter((p) => p && p !== 'all');
const inProfile = (item, id) => named(item?.profiles).includes(id);

// The drafts of instructions and Prefer rows that the owner did not save yet, by profile.
const drafts = new Map();
const preferDrafts = new Map();
let exportOpen = '';
// "Remember in" (Doop frame M6): the profile whose line is open, and the last result line of a choice or a test.
let rememberOpen = '';
let rememberStatus = null;
// Doop frame E2: a profile shows its members first. The other rows fold behind one button: `<profile>:conns`, `<profile>:skills`.
const unfolded = new Set();
const FOLD_AT = 8;
const CHEV = '<svg class="ms-c" width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 5l5 5-5 5"/></svg>';

export async function renderProfiles(root, ui) {
  const { api, esc, toast, copyText, renderLoading, renderErrorState, isCurrent, uiState, profileId = '' } = ui;
  renderLoading(root, 'Loading Profiles…');
  let overview;
  let agentsRes;
  let profilesRes;
  let skillsRes;
  let memRes;
  let defaultsRes;
  let memCfg;
  try {
    [overview, agentsRes, profilesRes, skillsRes, memRes, defaultsRes, memCfg] = await Promise.all([
      api('/api/overview'),
      api('/api/agents').catch(() => null),
      api('/api/profiles').catch(() => null),
      api('/api/skills').catch(() => null),
      api('/api/memory').catch(() => null),
      api('/api/defaults').catch((err) => ({ __error: err })),
      api('/api/memory/config').catch(() => null),
    ]);
  } catch (err) {
    if (!isCurrent()) return;
    renderErrorState(root, err, () => ui.onChanged?.());
    return;
  }
  if (!isCurrent()) return;

  const defaultsAvailable = !(defaultsRes?.__error && (defaultsRes.__error?.status === 404 || defaultsRes.__error?.status === 405));
  let allDefaults = Array.isArray(defaultsRes?.defaults) ? defaultsRes.defaults : [];
  let savingDefaults = false;

  // "Set Default" in an agent's Activity opens this profile with a pre-filled Prefer row.
  try {
    const rawDraft = sessionStorage.getItem('loop.routingDraft');
    if (rawDraft && defaultsAvailable) {
      const parsed = JSON.parse(rawDraft);
      const targetProfile = parsed?.profile && parsed.profile !== 'all' ? String(parsed.profile) : GENERAL;
      if (!profileId || profileId === targetProfile) {
        sessionStorage.removeItem('loop.routingDraft');
        if (parsed?.target) {
          const list = preferDrafts.get(targetProfile) || [];
          list.push({ job: '', target: String(parsed.target).slice(0, 80), note: '' });
          preferDrafts.set(targetProfile, list);
        }
      }
    }
  } catch { /* private mode */ }

  const records = extractProfileRecords(profilesRes?.profiles ? { profileRecords: profilesRes.profiles } : overview);
  const setupById = new Map((Array.isArray(profilesRes?.profiles) ? profilesRes.profiles : []).filter((p) => p?.id).map((p) => [p.id, p]));
  const generalRec = records.find(isGeneralRecord) || null;
  const namedRecs = records.filter((r) => !isGeneralRecord(r));
  const mcps = (Array.isArray(overview?.mcps) ? overview.mcps : []).filter((m) => m.readiness?.state !== 'unsupported_workspace');
  const devices = Array.isArray(overview?.connectDevices) ? overview.connectDevices : [];
  const rows = agentRows(
    Array.isArray(agentsRes?.agents) ? agentsRes.agents : Array.isArray(overview?.agentKeys) ? overview.agentKeys : [],
    Array.isArray(agentsRes?.connected) ? agentsRes.connected : [],
  ).filter((r) => r.agent);
  const skills = Array.isArray(skillsRes?.skills) ? skillsRes.skills : [];
  const ownSkills = skills.filter((sk) => !isSystemSkill(sk));
  const notes = (Array.isArray(memRes?.memories) ? memRes.memories : []).filter((m) => !m.archived);

  // One profile, as the page shows it. General has no record unless the owner made one.
  function profileOf(id) {
    const isGeneral = id === GENERAL || (generalRec && id === generalRec.id);
    const rec = isGeneral ? generalRec : namedRecs.find((r) => r.id === id);
    if (!isGeneral && !rec) return null;
    const setup = (rec && setupById.get(rec.id)) || {};
    const agents = rows.filter((r) => (isGeneral ? !limitOf(r.agent) || limitOf(r.agent) === generalRec?.id : limitOf(r.agent) === rec.id));
    return {
      id: isGeneral ? GENERAL : rec.id,
      recId: rec?.id || '',
      isGeneral,
      name: isGeneral ? (generalRec?.name || 'General') : rec.name,
      description: rec?.description || '',
      instructions: String(setup.instructions || ''),
      sharePreferences: Boolean(setup.sharePreferences),
      install: setup.install && setup.install.bundleHash ? setup.install : null,
      agents,
      conns: isGeneral ? mcps : mcps.filter((m) => inProfile(m, rec.id)),
      skills: isGeneral ? ownSkills : ownSkills.filter((sk) => inProfile(sk, rec.id)),
      notes: isGeneral ? notes.filter((n) => !n.profile) : notes.filter((n) => n.profile === rec.id),
    };
  }

  const memoryState = (p) => {
    if (!p.agents.length) return null;
    const on = p.agents.filter((r) => memoryOn(r.agent)).length;
    return on === p.agents.length ? 'on' : on === 0 ? 'off' : 'mixed';
  };

  function memorySwitch(p, where) {
    const st = memoryState(p);
    const on = st === 'on' || st === 'mixed';
    const title = !st ? 'No agent uses this profile yet.' : st === 'mixed' ? 'Some agents of this profile have Memory off.' : on ? 'Agents of this profile get Memory.' : 'Agents of this profile get no Memory.';
    return `<label class="rv-sw-l" title="${esc(title)}"><span>Memory</span><button type="button" class="sw ${on ? 'on' : ''}" role="switch" aria-checked="${st === 'mixed' ? 'mixed' : on}" data-pf-mem="${esc(p.id)}" data-where="${esc(where)}" aria-label="Memory for ${esc(p.name)}" ${st ? '' : 'disabled'}><span class="sw-knob"></span></button></label>`;
  }

  function agentMarks(p, max = 4) {
    if (!p.agents.length) return '<span class="pf-none">No agents</span>';
    return `<span class="pf-marks">${p.agents.slice(0, max).map((r) => agentMark(r, esc, 'pf-mark')).join('')}${p.agents.length > max ? `<span class="pf-more">+${esc(p.agents.length - max)}</span>` : ''}</span><span class="pf-agents-n">${esc(plural(p.agents.length, 'agent'))}</span>`;
  }

  function card(p) {
    return `
      <li class="pf-card">
        <a class="pf-card-main" href="#profiles/${encodeURIComponent(p.id)}">
          <span class="pf-card-h"><span class="pf-name">${esc(p.name)}</span>${p.isGeneral ? '<span class="rv-place">Default</span>' : ''}</span>
          <span class="pf-card-agents">${agentMarks(p)}</span>
          <span class="pf-facts">
            <span>${esc(p.isGeneral ? 'All connections' : plural(p.conns.length, 'connection'))}</span>
            <span>${esc(p.isGeneral ? 'All skills' : plural(p.skills.length, 'skill'))}</span>
            <span class="${p.instructions ? 'is-on' : 'is-off'}">${p.instructions ? 'Instructions' : 'No instructions'}</span>
          </span>
        </a>
        <div class="pf-card-f">${memorySwitch(p, 'card')}</div>
      </li>`;
  }

  function listPage() {
    const all = [profileOf(GENERAL), ...namedRecs.map((r) => profileOf(r.id))].filter(Boolean);
    root.innerHTML = `
      <section class="rv-page pf-page" aria-label="Profiles">
        <div class="rv-head">
          <h1 class="rv-t">Profiles</h1>
          <div class="rv-head-r"><a class="btn sm" href="#install">Install Profile</a><button type="button" class="btn sm fill" data-pf-new>+ New profile</button></div>
        </div>
        <p class="rv-lead">A profile is a setup that an agent mounts: its connections and tools, skills, instructions and memory. An agent with no profile is in General and reaches everything.</p>
        <ul class="pf-cards">${all.map(card).join('')}</ul>
      </section>`;
    root.querySelector('[data-pf-new]')?.addEventListener('click', () => ui.newProfile?.());
    wireMemory();
  }

  function connRowHtml(p, m) {
    const on = inProfile(m, p.recId);
    const counts = getToolCounts(m);
    const place = connPlace(m, devices);
    return `
      <li class="pf-row">
        ${renderConnLogo(m, { badge: false })}
        <span class="pf-row-tx"><span class="pf-row-t">${esc(shortConnName(m))}</span><span class="pf-row-s">${esc(plural(counts.enabled, 'tool'))}</span></span>
        <span class="rv-place is-${esc(place.kind)}">${esc(place.label)}</span>
        ${p.isGeneral ? '' : `<button type="button" class="sw ${on ? 'on' : ''}" role="switch" aria-checked="${on}" data-pf-conn="${esc(m.id)}" aria-label="${esc(shortConnName(m))} in ${esc(p.name)}"><span class="sw-knob"></span></button>`}
      </li>`;
  }

  function skillRowHtml(p, sk) {
    const on = inProfile(sk, p.recId);
    return `
      <li class="pf-row">
        <a class="pf-row-tx" href="#skills/${encodeURIComponent(skillIdOf(sk))}"><span class="pf-row-t">${esc(skillNameOf(sk))}</span><span class="pf-row-s">${esc(splitDescription(sk.description)[0])}</span></a>
        ${p.isGeneral ? '' : `<button type="button" class="sw ${on ? 'on' : ''}" role="switch" aria-checked="${on}" data-pf-skill="${esc(skillIdOf(sk))}" aria-label="${esc(skillNameOf(sk))} in ${esc(p.name)}"><span class="sw-knob"></span></button>`}
      </li>`;
  }

  // Members first, the rest behind one button (frame E2). General has no members to show first: its first rows show.
  function foldedRows(p, kind, members, others, rowOf) {
    const key = `${p.id}:${kind}`;
    const open = unfolded.has(key);
    const head = p.isGeneral ? others.slice(0, FOLD_AT) : members;
    const tail = p.isGeneral ? others.slice(FOLD_AT) : others;
    const what = kind === 'conns' ? 'connection' : 'skill';
    const closedText = p.isGeneral ? `Show all ${others.length}` : `+ Add a ${what} · ${tail.length} more`;
    return `
      ${head.length ? `<ul class="pf-rows">${head.map(rowOf).join('')}</ul>` : `<p class="pf-none">No ${what} in ${esc(p.name)} yet.</p>`}
      ${tail.length && open ? `<ul class="pf-rows pf-rows-more">${tail.map(rowOf).join('')}</ul>` : ''}
      ${tail.length ? `<button type="button" class="pf-fold" data-pf-fold="${esc(key)}" aria-expanded="${open}">${open ? 'Show fewer' : esc(closedText)}</button>` : ''}`;
  }

  const kb = (n) => `${(Math.max(0, Number(n) || 0) / 1024).toFixed(1)} KB`;
  const num = (n) => (Number.isFinite(Number(n)) ? Number(n) : 0);

  function exportHtml(p, res) {
    if (exportOpen !== p.id || !res) return '';
    // GET /api/profiles/:id/export: `{ bundle, receipt, installUrl, linkBytes, prompt, … }`. If the last scan of
    // Loop found a secret, the answer is an error and this panel shows only that.
    const b = res.bundle || {};
    const r = res.receipt || {};
    const sc = r.scrubbed || {};
    const counts = [
      plural((b.skills || []).length, 'Skill'),
      plural((b.connections || []).length, 'Connection'),
      plural((b.vaultKeys || []).length, 'key name'),
      plural((b.jobDefaults || []).length, 'Job Default'),
    ].join(' · ');
    const scrubbed = [
      sc.secretLines ? plural(num(sc.secretLines), 'secret line') : '',
      sc.paths ? plural(num(sc.paths), 'local path') : '',
      sc.commandsDropped ? plural(num(sc.commandsDropped), 'CLI command') : '',
      sc.urlsDropped ? plural(num(sc.urlsDropped), 'web address', 'web addresses') : '',
      sc.filesOmitted ? plural(num(sc.filesOmitted), 'extra file') : '',
    ].filter(Boolean).join(' · ') || 'Nothing needed removal';
    const link = typeof res.installUrl === 'string' ? res.installUrl : '';
    return `
      <section class="pf-export ip-share" aria-label="Share ${esc(p.name)}">
        <div class="rv-sec-h"><h2>Share “${esc(p.name)}”</h2><span class="rv-sec-note">${esc(counts)}</span>
          <span class="rv-sec-acts"><button type="button" class="btn sm ghost" data-pf-export-close>Close</button></span></div>
        <div class="ip-receipt" role="group" aria-label="Security receipt">
          <span class="ip-receipt-h">Security receipt <span class="rv-sec-note">Scanned on the final output</span></span>
          <span class="ip-receipt-n"><strong>${num(r.secrets)}</strong> secrets</span>
          <span class="ip-receipt-n"><strong>${num(r.tokens)}</strong> tokens</span>
          <span class="ip-receipt-n"><strong>${num(r.localPaths)}</strong> local paths</span>
        </div>
        <p class="ip-lines"><span><strong>Scrubbed</strong> ${esc(scrubbed)}</span><span><strong>Never exported</strong> Memory notes, Vault values, OAuth sign-ins</span></p>
        ${link
    ? `<p class="ip-link"><span class="mono ip-link-t">${esc(link.length > 64 ? `${link.slice(0, 56)}…` : link)}</span><span class="rv-sec-note">${esc(kb(res.linkBytes))} · stateless</span></p>`
    : `<p class="ip-link"><span class="rv-sec-note">This bundle is ${esc(kb(res.linkBytes))}: too large for a link. Copy the JSON or the Markdown.</span></p>`}
        <div class="rv-sec-acts">
          <button type="button" class="btn sm fill" data-pf-export-link${link ? '' : ' disabled'}>Copy install link</button>
          <button type="button" class="btn sm" data-pf-export-json>Copy JSON</button>
          <button type="button" class="btn sm" data-pf-export-md>Copy Markdown</button>
          <button type="button" class="btn sm" data-pf-export-dl>Download .loop-profile.json</button>
        </div>
        <p class="rv-sec-note">Anyone with Loop can open this link to preview the Profile and install it in their own workspace. They read it first.</p>
      </section>`;
  }

  const importedHash = (h) => {
    const hex = String(h || '').replace(/^sha256:/, '');
    return hex.length > 8 ? `sha256 ${hex.slice(0, 4)}…${hex.slice(-2)}` : `sha256 ${hex}`;
  };

  function preferDefaultsOf(p) {
    return allDefaults.filter((d) => (p.isGeneral ? !d.profile : d.profile === p.recId));
  }

  function preferSectionHtml(p) {
    if (!defaultsAvailable) return '';
    const saved = preferDefaultsOf(p);
    const localDrafts = preferDrafts.get(p.id) || [];
    const rows = [...saved.map((d) => ({ ...d, saved: true })), ...localDrafts];
    const targets = [...new Set((p.isGeneral ? mcps : p.conns.length ? p.conns : mcps).map((m) => String(m.name || m.id)))];
    return `
      <section class="rv-sec" aria-labelledby="pf-prefer-t">
        <div class="rv-sec-h">
          <h2 id="pf-prefer-t">Prefer <span class="rv-n">${esc(saved.length)}</span></h2>
          <span class="rv-sec-note">For job X, use Y. Agents follow these defaults first.</span>
        </div>
        <datalist id="pf-prefer-jobs">${JOB_SUGGESTIONS.map((j) => `<option value="${esc(j)}"></option>`).join('')}</datalist>
        <datalist id="pf-prefer-targets">${targets.map((t) => `<option value="${esc(t)}"></option>`).join('')}</datalist>
        ${rows.length ? `<ul class="rt-list">${rows.map((d, i) => `
          <li class="rt-row" data-pf-prefer-row="${esc(d.saved ? d.id : `draft:${i - saved.length}`)}">
            <input type="text" class="rt-in" name="job" list="pf-prefer-jobs" maxlength="80" value="${esc(d.job || '')}" placeholder="Job" aria-label="Job">
            <span class="rt-arrow" aria-hidden="true">→</span>
            <input type="text" class="rt-in" name="target" list="pf-prefer-targets" maxlength="80" value="${esc(d.target || '')}" placeholder="Connection or tool" aria-label="Target">
            <input type="text" class="rt-in rt-note" name="note" maxlength="160" value="${esc(d.note || '')}" placeholder="Note (optional)" aria-label="Note">
            <button type="button" class="cp-il-a is-no" data-pf-prefer-del aria-label="Delete preference for ${esc(d.job || 'this job')}">Delete</button>
          </li>`).join('')}</ul>` : '<p class="pf-none">No preferences yet. Agents pick a connection for each job by themselves.</p>'}
        <button type="button" class="cp-il-a" data-pf-prefer-add ${savingDefaults ? 'disabled' : ''}>+ Add preference</button>
      </section>`;
  }

  let exportRes = null;
  let checklistRes = null; // the checklist of an imported profile, by profile id: { id, data }

  function profilePage(p) {
    const draft = drafts.has(p.id) ? drafts.get(p.id) : p.instructions;
    const canEdit = Boolean(p.recId);
    const coreCount = skills.filter(isSystemSkill).length;
    // Frame E2: the instructions of a profile come first. General has none, so its note goes to the end.
    const instructionsHtml = `
        <section class="rv-sec" aria-labelledby="pf-ins-t">
          <div class="rv-sec-h"><h2 id="pf-ins-t">Instructions</h2><span class="rv-sec-note">Agents get the first ${INSTRUCTIONS_SENT} characters when they connect.</span></div>
          ${canEdit ? `
            <form class="pf-ins" data-pf-ins>
              <textarea class="mem-in pf-ta" name="instructions" rows="5" maxlength="${INSTRUCTIONS_MAX}" placeholder="How agents of this profile must work: tone, rules, what to ask first." aria-label="Instructions">${esc(draft)}</textarea>
              <div class="pf-ins-f"><span class="pf-count" data-pf-count>${esc(draft.length)} / ${INSTRUCTIONS_MAX}</span><button type="submit" class="btn sm fill" ${draft === p.instructions ? 'disabled' : ''}>Save</button></div>
            </form>` : '<p class="pf-none">General has no instructions. Make a profile to give agents instructions.</p>'}
        </section>`;
    root.innerHTML = `
      <section class="rv-page pf-open" aria-label="${esc(p.name)}">
        <a class="rv-back" href="#profiles">${BACK_ICON}<span>Profiles</span></a>
        <div class="rv-head">
          <div>
            <h1 class="rv-t">${esc(p.name)}</h1>
            <p class="rv-sub">${p.isGeneral ? 'Agents with no profile. They reach everything in Loop.' : esc(p.description || `${plural(p.conns.length, 'connection')} · ${plural(p.skills.length, 'skill')}`)}</p>
          </div>
          <div class="rv-head-r">
            ${canEdit && !p.isGeneral ? '<button type="button" class="btn sm" data-pf-export>Share</button>' : ''}
            <button type="button" class="btn sm fill" data-pf-add-agent>Add agent</button>
          </div>
        </div>
        <div class="pf-agents-line">
          ${p.agents.length ? p.agents.map((r) => `<button type="button" class="pf-agent" data-pf-agent="${esc(r.id)}">${agentMark(r, esc, 'pf-mark')}<span>${esc(r.name)}</span></button>`).join('') : '<span class="pf-none">No agent uses this profile yet. Add an agent, or pick this profile in an agent’s settings.</span>'}
        </div>
        ${exportHtml(p, exportRes)}
        ${p.install ? `<p class="ip-imported"><span class="rv-place is-profile">Imported · ${esc(importedHash(p.install.bundleHash))}</span>${p.install.complete ? '' : ' <span class="rv-sec-note">The install did not finish. Open Install Profile and read the bundle again to add what is missing.</span>'}</p><div data-pf-checklist></div>` : ''}

        ${p.isGeneral ? '' : instructionsHtml}

        <section class="rv-sec" aria-labelledby="pf-conn-t">
          <div class="rv-sec-h"><h2 id="pf-conn-t">Connections &amp; tools <span class="rv-n">${esc(p.isGeneral ? mcps.length : p.conns.length)}</span></h2>
            <span class="rv-sec-note">${p.isGeneral ? 'General agents reach every connection.' : 'Turn a connection on to mount it with this profile.'}</span></div>
          ${mcps.length ? foldedRows(p, 'conns', p.conns, p.isGeneral ? mcps : mcps.filter((m) => !inProfile(m, p.recId)), (m) => connRowHtml(p, m)) : '<p class="pf-none">No connections yet. <a href="#home">Add one on Home.</a></p>'}
        </section>

        <section class="rv-sec" aria-labelledby="pf-skill-t">
          <div class="rv-sec-h"><h2 id="pf-skill-t">Skills <span class="rv-n">${esc(p.isGeneral ? ownSkills.length : p.skills.length)}</span></h2>
            <span class="rv-sec-note">${esc(plural(coreCount, 'core skill'))} always on.</span></div>
          ${ownSkills.length ? foldedRows(p, 'skills', p.skills, p.isGeneral ? ownSkills : ownSkills.filter((sk) => !inProfile(sk, p.recId)), (sk) => skillRowHtml(p, sk)) : '<p class="pf-none">No skills of your own yet. <a href="#skills">Open Skills.</a></p>'}
        </section>

        ${preferSectionHtml(p)}

        <section class="rv-sec" aria-labelledby="pf-mem-t">
          <div class="rv-sec-h"><h2 id="pf-mem-t">Memory <span class="rv-n">${esc(p.notes.length)}</span></h2>${memorySwitch(p, 'page')}</div>
          ${rememberHtml(p)}
          ${canEdit && !p.isGeneral ? `
            <label class="pf-line"><span>Also read General notes</span><button type="button" class="sw ${p.sharePreferences ? 'on' : ''}" role="switch" aria-checked="${p.sharePreferences}" data-pf-share aria-label="Agents of ${esc(p.name)} also read General notes"><span class="sw-knob"></span></button></label>` : ''}
          ${p.notes.length ? `<ul class="pf-rows">${p.notes.slice(0, 5).map((n) => `<li class="pf-row"><a class="pf-row-tx" href="#memory?focus=${encodeURIComponent(n.id)}"><span class="pf-row-t">${esc(n.title || n.key || 'Note')}</span><span class="pf-row-s">${esc(String(n.content || '').replace(/\s+/g, ' ').slice(0, 110))}</span></a>${n.pinned ? '<span class="rv-place">Pinned</span>' : ''}</li>`).join('')}</ul>` : `<p class="pf-none">${p.isGeneral ? 'No General notes yet.' : 'No notes in this profile yet.'}</p>`}
          <button type="button" class="cp-il-a" data-pf-mem-open>Open in Memory</button>
        </section>

        ${p.isGeneral ? instructionsHtml : ''}

        ${canEdit && !p.isGeneral ? `
          <div class="pf-danger">
            <button type="button" class="cp-il-a" data-pf-rename>Rename</button>
            <button type="button" class="cp-il-a is-no" data-pf-delete>Delete profile</button>
          </div>` : ''}
      </section>`;
    wireProfile(p);
    wireRemember(p);
    wireMemory();
  }

  async function patchMcpProfiles(m, id, on) {
    const current = named(m.profiles);
    const next = on ? [...new Set([...current, id])] : current.filter((x) => x !== id);
    const res = await api(`/api/mcps/${encodeURIComponent(m.id)}`, { method: 'PATCH', body: JSON.stringify({ profiles: next.length ? next : ['all'] }) });
    m.profiles = res?.mcp?.profiles || (next.length ? next : ['all']);
  }

  async function patchSkillProfiles(sk, id, on) {
    const current = named(sk.profiles);
    const next = on ? [...new Set([...current, id])] : current.filter((x) => x !== id);
    const res = await api(`/api/skills/${encodeURIComponent(skillIdOf(sk))}`, { method: 'PATCH', body: JSON.stringify({ profiles: next.length ? next : ['all'] }) });
    sk.profiles = res?.skill?.profiles || (next.length ? next : ['all']);
  }

  function repaint() {
    if (!isCurrent()) return;
    if (!profileId) return listPage();
    const p = profileOf(profileId);
    if (!p) {
      root.innerHTML = `<section class="rv-page"><a class="rv-back" href="#profiles">${BACK_ICON}<span>Profiles</span></a><div class="rv-empty"><p>Loop has no profile with this name.</p></div></section>`;
      return undefined;
    }
    return profilePage(p);
  }

  // Frame M6: where the agents of this profile remember. The same choices as on the Memory page.
  const scopeOfProfile = (p) => (p.isGeneral ? 'all' : p.recId);
  function rememberHtml(p) {
    const scope = scopeOfProfile(p);
    if (!scope || !memRes?.config) return '';
    const cfg = memRes.config;
    const conns = Array.isArray(memRes.selectableConnections) ? memRes.selectableConnections : [];
    const connId = scopeConnId(cfg, scope);
    const conn = conns.find((c) => c.id === connId) || null;
    const problem = connId ? (Array.isArray(memCfg?.problems) ? memCfg.problems : []).find((x) => x.connectionId === connId) : null;
    const off = cfg.mode === 'off';
    const value = off ? 'Off for all agents' : connId ? conn?.name || 'A memory app' : 'Loop Memory';
    const sub = off ? 'Turn it on in Memory'
      : problem ? 'Does not answer. Its agents get only the pinned Loop notes.'
        : conn && !conn.ready ? 'Needs a sign-in. Its agents get only the pinned Loop notes.'
          : connId ? `${p.notes.length ? `Its ${p.notes.length} Loop notes stay in Loop. ` : ''}Its agents get the pinned ones.` : 'Notes in Loop, with kinds and tags';
    const tone = off ? 'off' : problem || (conn && !conn.ready) ? 'warn' : connId ? 'ok' : '';
    const open = !off && rememberOpen === p.id;
    return `<div class="pf-remember${open ? ' is-open' : ''}">
      <button type="button" class="ms-line" data-pf-remember aria-expanded="${open}" ${off ? 'disabled' : ''}>
        <span class="ms-n">Remember in</span>
        <span class="ms-s${tone === 'warn' ? ' is-warn' : ''}">${esc(sub)}</span>
        <span class="ms-v">${tone ? `<span class="rv-dot is-${tone}" aria-hidden="true"></span>` : ''}${esc(value)}</span>${CHEV}
      </button>
      ${open ? `<div class="ms-open">${choicesHtml({
        scope, config: cfg, conns, records: memRes.profileRecords, status: rememberStatus,
        extraActs: '<button type="button" class="btn sm ghost" data-pf-remember-x>Close</button>',
      })}</div>` : ''}
    </div>`;
  }

  function wireRemember(p) {
    const scope = scopeOfProfile(p);
    root.querySelector('[data-pf-remember]')?.addEventListener('click', () => {
      rememberOpen = rememberOpen === p.id ? '' : p.id;
      rememberStatus = null;
      repaint();
      root.querySelector(rememberOpen ? '.pf-remember [aria-checked="true"]' : '[data-pf-remember]')?.focus();
    });
    root.querySelector('[data-pf-remember-x]')?.addEventListener('click', () => {
      rememberOpen = '';
      repaint();
      root.querySelector('[data-pf-remember]')?.focus();
    });
    root.querySelectorAll('.pf-remember [data-ms-use]').forEach((btn) => btn.addEventListener('click', async () => {
      if (btn.getAttribute('aria-checked') === 'true') return;
      root.querySelectorAll('.pf-remember button').forEach((b) => { b.disabled = true; });
      const id = btn.dataset.msUse;
      const name = btn.dataset.msName || 'This app';
      const res = await useForScope(api, scope, id, name);
      rememberStatus = res.ok
        ? { ok: true, text: id ? `${p.name} now remembers with ${name}.${res.provider?.joinedProfile ? ` Loop added it to the connections of ${p.name}.` : ''}` : `${p.name} uses Loop Memory again.` }
        : { ok: false, text: res.text };
      // A choice can add the app to the connections of the profile: the page loads again.
      if (res.ok) ui.onChanged?.();
      else repaint();
    }));
    root.querySelector('.pf-remember [data-ms-test]')?.addEventListener('click', async (e) => {
      e.currentTarget.disabled = true;
      rememberStatus = { ok: true, text: 'One search…' };
      repaint();
      rememberStatus = await testScope(api, scope);
      repaint();
    });
  }

  function wireMemory() {
    root.querySelectorAll('[data-pf-mem]').forEach((btn) => btn.addEventListener('click', async () => {
      const p = profileOf(btn.dataset.pfMem);
      if (!p || !p.agents.length || btn.disabled) return;
      const turnOn = memoryState(p) !== 'on';
      btn.disabled = true;
      try {
        for (const r of p.agents) {
          if (memoryOn(r.agent) === turnOn) continue;
          // "On" must be true on the server: an agent with Memory access "none", or with the Memory module off,
          // gets no notes while only `memoryOff` changes (public/views/agent-hosts.js: memoryOn).
          const patch = turnOn
            ? {
                memoryOff: false,
                ...(r.agent.memoryAccess === 'none' ? { memoryAccess: 'read_write' } : {}),
                ...(r.agent.modules?.memory === false ? { modules: { ...r.agent.modules, memory: true } } : {}),
              }
            : { memoryOff: true };
          const res = await api(`/api/agents/${encodeURIComponent(r.agent.id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
          Object.assign(r.agent, patch, res?.agent && typeof res.agent === 'object' ? res.agent : {});
        }
        toast(`Memory is ${turnOn ? 'on' : 'off'} for ${p.name}.`, 'ok');
      } catch (err) {
        toast(err.message || 'Could not change Memory for this profile.', 'err');
      }
      repaint();
    }));
  }

  function wireProfile(p) {
    const on = (sel, fn) => root.querySelector(sel)?.addEventListener('click', fn);
    on('[data-pf-add-agent]', () => ui.addAgent?.(p.isGeneral ? {} : { project: p.recId }));
    root.querySelectorAll('[data-pf-agent]').forEach((btn) => btn.addEventListener('click', () => ui.openAgent?.(btn.dataset.pfAgent)));
    on('[data-pf-mem-open]', () => {
      uiState.memoryFilter = p.isGeneral ? 'global' : p.recId;
      location.hash = '#memory';
    });
    on('[data-pf-export]', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        exportRes = await api(`/api/profiles/${encodeURIComponent(p.recId)}/export`);
        exportOpen = p.id;
      } catch (err) {
        exportRes = null;
        // The export stops when the last scan finds a secret. The page shows that reason and nothing of the bundle.
        toast(err?.status === 404 ? 'This Loop cannot share profiles yet.' : (err.message || 'Could not prepare the profile for sharing.'), 'err');
      }
      repaint();
    });
    on('[data-pf-export-close]', () => { exportOpen = ''; exportRes = null; repaint(); });
    root.querySelectorAll('[data-pf-fold]').forEach((btn) => btn.addEventListener('click', () => {
      const key = btn.dataset.pfFold;
      if (unfolded.has(key)) unfolded.delete(key);
      else unfolded.add(key);
      repaint();
      root.querySelector(`[data-pf-fold="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
    }));
    on('[data-pf-export-link]', () => copyText(exportRes?.installUrl || '', 'Install link copied.'));
    on('[data-pf-export-json]', () => copyText(JSON.stringify(exportRes?.bundle || {}, null, 2), 'JSON copied.'));
    on('[data-pf-export-md]', () => copyText(exportRes?.prompt || '', 'Markdown copied.'));
    on('[data-pf-export-dl]', () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(exportRes?.bundle || {}, null, 2)], { type: 'application/json' }));
      a.download = `${p.recId}.loop-profile.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    const slot = root.querySelector('[data-pf-checklist]');
    if (slot && p.install) {
      const paintChecklist = (data) => {
        if (!isCurrent() || !slot.isConnected) return;
        checklistRes = { id: p.recId, data };
        slot.innerHTML = checklistHtml(esc, data);
        bindChecklist(slot, ui, { checklist: data, profileId: p.recId, reload: paintChecklist });
      };
      if (checklistRes?.id === p.recId) paintChecklist(checklistRes.data);
      api('/api/profiles/import/preview', { method: 'POST', body: JSON.stringify({ profileId: p.recId }) })
        .then(paintChecklist)
        .catch(() => { /* the page works without the checklist */ });
    }
    root.querySelectorAll('[data-pf-conn]').forEach((btn) => btn.addEventListener('click', async () => {
      const m = mcps.find((x) => x.id === btn.dataset.pfConn);
      if (!m || btn.disabled) return;
      btn.disabled = true;
      try {
        await patchMcpProfiles(m, p.recId, btn.getAttribute('aria-checked') !== 'true');
      } catch (err) {
        toast(err.message || 'Could not change the connections of this profile.', 'err');
      }
      repaint();
    }));
    root.querySelectorAll('[data-pf-skill]').forEach((btn) => btn.addEventListener('click', async () => {
      const sk = ownSkills.find((x) => skillIdOf(x) === btn.dataset.pfSkill);
      if (!sk || btn.disabled) return;
      btn.disabled = true;
      try {
        await patchSkillProfiles(sk, p.recId, btn.getAttribute('aria-checked') !== 'true');
      } catch (err) {
        toast(err.message || 'Could not change the skills of this profile.', 'err');
      }
      repaint();
    }));
    const form = root.querySelector('[data-pf-ins]');
    if (form) {
      const ta = form.elements.instructions;
      const save = form.querySelector('[type="submit"]');
      ta.addEventListener('input', () => {
        drafts.set(p.id, ta.value);
        const count = form.querySelector('[data-pf-count]');
        if (count) count.textContent = `${ta.value.length} / ${INSTRUCTIONS_MAX}`;
        save.disabled = ta.value === p.instructions;
      });
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        save.disabled = true;
        try {
          const res = await api(`/api/profiles/${encodeURIComponent(p.recId)}`, { method: 'PATCH', body: JSON.stringify({ instructions: ta.value }) });
          setupById.set(p.recId, { ...(setupById.get(p.recId) || {}), ...(res?.profile || {}), instructions: res?.profile?.instructions ?? ta.value });
          drafts.delete(p.id);
          toast('Instructions saved.', 'ok');
        } catch (err) {
          save.disabled = false;
          toast(err.message || 'Could not save the instructions.', 'err');
          return;
        }
        repaint();
      });
    }
    on('[data-pf-share]', async (e) => {
      const btn = e.currentTarget;
      const next = btn.getAttribute('aria-checked') !== 'true';
      btn.disabled = true;
      try {
        const res = await api(`/api/profiles/${encodeURIComponent(p.recId)}`, { method: 'PATCH', body: JSON.stringify({ sharePreferences: next }) });
        setupById.set(p.recId, { ...(setupById.get(p.recId) || {}), ...(res?.profile || {}), sharePreferences: next });
      } catch (err) {
        toast(err.message || 'Could not change this setting.', 'err');
      }
      repaint();
    });
    on('[data-pf-rename]', async () => {
      const name = await promptDialog({ title: 'Rename profile', label: 'Name', defaultValue: p.name, confirmLabel: 'Rename' });
      if (!name || name.trim() === p.name || !isCurrent()) return;
      try {
        await api(`/api/profiles/${encodeURIComponent(p.recId)}`, { method: 'PATCH', body: JSON.stringify({ name: name.trim() }) });
        toast('Profile renamed.', 'ok');
        ui.onChanged?.();
      } catch (err) {
        toast(err.message || 'Could not rename the profile.', 'err');
      }
    });
    on('[data-pf-delete]', async () => {
      const ok = await confirmDialog({
        title: `Delete ${p.name}?`,
        message: `Its ${plural(p.agents.length, 'agent')} stop working until you give them another profile. Connections, skills and notes stay in Loop.`,
        confirmLabel: 'Delete profile',
        danger: true,
      });
      if (!ok || !isCurrent()) return;
      try {
        await api(`/api/profiles/${encodeURIComponent(p.recId)}`, { method: 'DELETE' });
        toast(`Deleted ${p.name}.`, 'ok');
        location.hash = '#profiles';
      } catch (err) {
        toast(err.message || 'Could not delete the profile.', 'err');
      }
    });

    // Prefer (Job Defaults) rows scoped to General or this Profile.
    const savePreferDefaults = async (next, okText) => {
      savingDefaults = true;
      try {
        const res = await api('/api/defaults', { method: 'PUT', body: JSON.stringify({ defaults: next }) });
        allDefaults = Array.isArray(res?.defaults) ? res.defaults : next;
        if (okText) toast(okText, 'ok');
        savingDefaults = false;
        return true;
      } catch (err) {
        toast(err.message || 'Could not save the preference.', 'err');
      }
      savingDefaults = false;
      return false;
    };
    const scopeField = p.isGeneral ? {} : { profile: p.recId };
    on('[data-pf-prefer-add]', () => {
      const list = preferDrafts.get(p.id) || [];
      list.push({ job: '', target: '', note: '' });
      preferDrafts.set(p.id, list);
      repaint();
      const rows = root.querySelectorAll('[data-pf-prefer-row] [name="job"]');
      rows[rows.length - 1]?.focus();
    });
    root.querySelectorAll('[data-pf-prefer-row]').forEach((li) => {
      const key = li.dataset.pfPreferRow;
      const isDraft = key.startsWith('draft:');
      const readVals = () => ({
        job: li.querySelector('[name="job"]')?.value.trim() || '',
        target: li.querySelector('[name="target"]')?.value.trim() || '',
        note: li.querySelector('[name="note"]')?.value.trim() || '',
      });
      const commit = async () => {
        const v = readVals();
        const localDrafts = preferDrafts.get(p.id) || [];
        if (!v.job || !v.target) {
          if (isDraft) {
            localDrafts[Number(key.slice(6))] = v;
            preferDrafts.set(p.id, localDrafts);
          }
          return;
        }
        if (isDraft) {
          const at = Number(key.slice(6));
          localDrafts[at] = v;
          const entry = { job: v.job, target: v.target, ...(v.note ? { note: v.note } : {}), ...scopeField };
          const ok = await savePreferDefaults([...allDefaults, entry], 'Preference saved.');
          if (ok) {
            localDrafts.splice(at, 1);
            preferDrafts.set(p.id, localDrafts);
          }
        } else {
          const before = allDefaults.find((d) => d.id === key);
          if (before && before.job === v.job && before.target === v.target && (before.note || '') === v.note) return;
          const next = allDefaults.map((d) => (d.id === key
            ? { id: d.id, job: v.job, target: v.target, ...(v.note ? { note: v.note } : {}), ...scopeField }
            : d));
          await savePreferDefaults(next, 'Preference saved.');
        }
        repaint();
      };
      li.querySelectorAll('input').forEach((input) => input.addEventListener('change', commit));
      li.querySelector('[data-pf-prefer-del]')?.addEventListener('click', async () => {
        if (isDraft) {
          const localDrafts = preferDrafts.get(p.id) || [];
          localDrafts.splice(Number(key.slice(6)), 1);
          preferDrafts.set(p.id, localDrafts);
          repaint();
          return;
        }
        await savePreferDefaults(allDefaults.filter((d) => d.id !== key), 'Preference deleted.');
        repaint();
      });
    });
    if ((preferDrafts.get(p.id) || []).length) {
      root.querySelector('[data-pf-prefer-row^="draft:"] [name="job"]')?.focus();
    }
  }

  if (ui.freshVisit) {
    exportOpen = '';
    rememberOpen = '';
    rememberStatus = null;
  }
  repaint();
}
