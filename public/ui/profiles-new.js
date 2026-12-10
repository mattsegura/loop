// A new profile (#profiles/new): name it and it exists. What it can use and who works with it can come now or later.
import { acts, btn, busy, empty, face, h, icon, logo, names, paint, plural, sheet } from './kit.js';
import { agentsOf, appsOf, isGeneral, profileName, profilesOf, useOf } from './facts.js';
import { closeWithX, parseRepoLines, withProfile } from './profiles-parts.js';

const MOST = 50; // how many profiles Loop can have (lib/limits.mjs)
const blank = () => ({ name: '', know: '', repos: '', apps: new Set(), agents: new Set() });
let draft = blank(); // what the person chose: it stays while this window is open ("Add one" opens another page)

export async function makeOne(root, ui) {
  let overview = null;
  let all = false;
  let problem = '';

  const apps = () => appsOf(overview).filter((a) => a.on).map((a) => ({ ...a, at: useOf(a, overview).at })).sort((a, b) => b.at - a.at);
  const agents = () => agentsOf(overview).filter((a) => a.enabled !== false);

  const check = (what, id, label, lead) => h`<button type="button" class="pf-t" role="checkbox" aria-checked="${String(draft[what].has(id))}" data-key="${what}:${id}" data-act="check" data-what="${what}" data-id="${id}">${lead}<span>${label}</span><i class="CK" aria-hidden="true"></i></button>`;

  function draw() {
    if (!ui.isCurrent()) return;
    if (profilesOf(overview).length >= MOST) { paint(root, sheet({ size: 'card', title: '', body: empty({ icon: 'layers', title: `You have ${MOST} profiles`, text: 'That is the most that Loop can have now.', action: btn('Show them', { href: '#agents' }) }) })); return; }
    const every = apps();
    const shown = all || every.length <= 8 ? every : every.slice(0, 7);
    const people = agents();
    const leave = people.filter((a) => draft.agents.has(a.id) && !isGeneral(a.profile));
    paint(root, sheet({
      title: 'New profile',
      body: h`<form class="X pf-new">
        <div class="XH"><input name="name" value="${draft.name}" maxlength="60" placeholder="Name it" aria-label="The name of the profile" autocomplete="off" spellcheck="false" data-focus></div>
        ${problem ? h`<p class="er pf-err" role="alert" data-key="problem">${problem}</p>` : ''}
        <div class="pf-in">
          ${every.length ? h`<p class="pf-k" data-key="apps-k">Apps it can use</p><div class="GR c4 m2 pf-k4" role="group" aria-label="Apps it can use" data-key="apps">${shown.map((a) => check('apps', a.key, a.name, logo(a, 'ti')))}${every.length > shown.length ? h`<button type="button" class="pf-t" data-key="more" data-act="all">${icon('more', 'pf-22')}<span>${every.length - shown.length} more</span></button>` : ''}</div>` : ''}
          <p class="pf-k" data-key="agents-k">Agents in it</p><div class="GR c4 m2 pf-k4" role="group" aria-label="Agents in it" data-key="agents">${people.map((a) => check('agents', a.id, a.name, face(a)))}<a class="pf-t" data-key="add" href="#agents/add">${icon('plus', 'pf-22')}<span>Add one</span></a></div>
          ${leave.length ? h`<p class="Q mt" role="status" data-key="leave">${names(leave.map((a) => `${a.name} leaves ${profileName(a.profile, overview)}`), 3)}. An agent has one profile.</p>` : ''}
          <p class="pf-k" data-key="know-k" id="pf-know">What should they know?</p><div class="IN ta" data-key="know"><textarea name="know" maxlength="4000" aria-labelledby="pf-know" placeholder="For example: check each claim against two sources.">${draft.know}</textarea></div>
          <p class="pf-k" data-key="repos-k" id="pf-repos">Git repos</p><div class="IN ta" data-key="repos"><textarea name="repos" rows="2" maxlength="4000" aria-labelledby="pf-repos" spellcheck="false" placeholder="Optional. One Git address per line, for example https://github.com/org/repo">${draft.repos}</textarea></div>
        </div>
        <div class="PF"><span>Skills and notes come later, as your agents work.</span><span class="z">Or <a class="lk" href="#install">paste a link</a> to add a profile from another person</span>${btn('Make it', { type: 'submit' })}</div>
      </form>`,
    }));
  }

  /** Makes the profile, then puts the apps and the agents in it. */
  async function make() {
    const name = draft.name.trim();
    if (!name) { problem = 'Give it a name first.'; draw(); root.querySelector('[name=name]').focus(); return; }
    const repos = parseRepoLines(draft.repos);
    let id;
    try {
      id = (await ui.send('POST', '/api/profiles', { name, ...(repos.length ? { repositoryUrls: repos } : {}) })).profile.id;
    } catch (err) {
      problem = err.status === 409 ? 'You have a profile with this name.' : err.message;
      draw();
      root.querySelector(err.status === 409 ? '[name=name]' : repos.length ? '[name=repos]' : '[name=name]').focus();
      return;
    }
    const jobs = [
      ...(draft.know.trim() ? [['what they should know', () => ui.send('PATCH', `/api/profiles/${encodeURIComponent(id)}`, { instructions: draft.know.trim() })]] : []),
      ...apps().filter((a) => draft.apps.has(a.key)).flatMap((app) => app.accounts.map((a) => [app.name, () => ui.send('PATCH', `/api/mcps/${encodeURIComponent(a.id)}`, { profiles: withProfile(a.profiles, id, true) })])),
      ...agents().filter((a) => draft.agents.has(a.id)).map((a) => [a.name, () => ui.send('PATCH', `/api/agents/${encodeURIComponent(a.id)}`, { profile: id })]),
    ];
    const lost = new Set();
    for (const [what, job] of jobs) await job().catch(() => lost.add(what));
    draft = blank();
    if (!ui.isCurrent()) return;
    ui.go(`#profiles/${encodeURIComponent(id)}`);
    if (lost.size) setTimeout(() => ui.toast(`${name} is here, but ${plural(lost.size, 'thing is', 'things are')} missing: ${names([...lost], 3)}.`, { kind: 'err' }), 600);
  }

  await ui.load('/api/overview', (answer) => { overview = answer; draw(); });
  acts(root, {
    all: () => { all = true; draw(); },
    check: (hit) => {
      const set = draft[hit.dataset.what];
      if (!set.delete(hit.dataset.id)) set.add(hit.dataset.id);
      draw();
    },
  });
  root.addEventListener('input', (e) => {
    if (!Object.hasOwn(draft, e.target.name)) return;
    draft[e.target.name] = e.target.value;
    if (problem) { problem = ''; draw(); }
  });
  root.addEventListener('submit', (e) => { e.preventDefault(); busy(e.target.querySelector('[type=submit]'), make); });
  return {
    shown: () => closeWithX(ui),
    refresh: (kinds) => (['agents', 'apps', 'profiles', 'all'].some((k) => kinds.has(k)) ? ui.fresh('/api/overview').then((answer) => { overview = answer; draw(); }) : undefined),
    busy: () => Boolean(draft.name || draft.know || draft.repos),
  };
}
