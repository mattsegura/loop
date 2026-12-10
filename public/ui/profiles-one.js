// One profile (#profiles/<id>): its agents, its apps and its skills, what the agents should know and what they
// remember, and the rest. Each thing changes where it is. General (#profiles/all) has every app and every skill,
// so there is nothing to choose.
import { acts, btn, busy, choices, closeOpen, confirmIn, day, empty, face, faces, h, icon, lk, logo, names, need, openRow, openTile, paint, plural, row, sec, secAct, sheet, tile, toggle, when } from './kit.js';
import { accountState, agentsOf, appsOf, GENERAL, isDeleted, isGeneral, memoryOn, needsFix, profileName, shortName, useOf } from './facts.js';
import { appPanel } from './app-panel.js';
import { hrefOf, titleOf } from './skills-text.js';
import { remove } from './undo.js';
import { accountTag, count, parseRepoLines, picker, profileRepos, repoSummary, waitsFor, withProfile } from './profiles-parts.js';
import { makeRules } from './profiles-rules.js';
import { makeShare } from './profiles-share.js';

const FEW = { apps: 12, skills: 6, notes: 4 }; // a longer list shows this many at first
const LIVE = ['agents', 'apps', 'skills', 'memory', 'profiles', 'settings', 'all']; // what this page shows of Loop
const NOT_YET = new Set(); // routes that this Loop does not have

export async function one(root, ui, route) {
  const id = isGeneral(route.sub) ? GENERAL : route.sub;
  const general = id === GENERAL;
  const path = `/api/profiles/${encodeURIComponent(id)}`;
  const addAgent = general ? '#agents/add' : `#agents/add?profile=${encodeURIComponent(id)}`;
  const urls = {
    overview: '/api/overview',
    skills: '/api/skills',
    notes: '/api/memory',
    rules: '/api/defaults',
    ...(general ? {} : { profile: path, history: `${path}/history` }),
  };
  const got = {}; // the answers: got.overview, got.skills, …
  let lenders = null; // who lends an app to the person
  const hope = new Map(); // what the person changed a moment ago, until Loop has it: 'app:gmail' → { value }
  const all = {}; // the long lists that show each thing: all.apps
  let view = null; // what is open in place: { name, host, html }
  let pick = null; // the list to choose from that is open: { was, q, all, account }
  let edit = null; // the text of "What they should know" while the person writes it
  let reposDraft = null; // the text of "Git repos" while the person edits it
  let ready = false;

  /* ---------- the facts ---------- */

  const hoped = (key, real) => (hope.has(key) ? hope.get(key).value : real);
  const profile = () => got.profile?.profile || {};
  const name = () => (general ? 'General' : profile().name);
  const inIt = (kind, thing) => general || hoped(`${kind}:${thing.id}`, (thing.profiles || []).includes(id));
  const profileOfAgent = (agent) => hoped(`agent:${agent.id}`, isGeneral(agent.profile) ? GENERAL : agent.profile);
  const myAgents = () => agentsOf(got.overview).filter((a) => profileOfAgent(a) === id);
  const allApps = () => appsOf(got.overview).map((app) => ({ ...app, mine: app.accounts.filter((a) => inIt('app', a)) }));
  const myApps = () => allApps().filter((app) => app.mine.length);
  const ownSkills = () => (got.skills?.skills || []).filter((s) => s.namespace !== 'system').sort((a, b) => titleOf(a).localeCompare(titleOf(b)));
  const mySkills = () => ownSkills().filter((s) => inIt('skill', s));
  const myNotes = () => (got.notes?.notes || []).filter((n) => !n.archived && (general ? isGeneral(n.profile) : n.profile === id)).sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  const lead = () => myAgents().find((a) => a.id === hoped('lead', profile().lead)) || null;

  /* ---------- to save ---------- */

  let line = Promise.resolve();
  let waiting = 0;
  /** Shows the change at once and saves it. When Loop says no, it goes back and says why. */
  function save(key, value, send) {
    const mine = { value };
    hope.set(key, mine);
    draw();
    waiting += 1;
    line = line.then(async () => {
      let ok = true;
      try { await send(); } catch (err) { ok = false; if (ui.isCurrent()) ui.toast(err.message, { kind: 'err' }); }
      waiting -= 1;
      if (!waiting) await look();
      if (hope.get(key) === mine) hope.delete(key);
      draw();
      return ok;
    });
    return line;
  }
  const saveApp = (account, on) => save(`app:${account.id}`, on, () => ui.send('PATCH', `/api/mcps/${encodeURIComponent(account.id)}`, { profiles: withProfile(account.profiles, id, on) }));
  const saveSkill = (skill, on) => save(`skill:${skill.id}`, on, () => ui.send('PATCH', `/api/skills/${encodeURIComponent(skill.systemId || skill.id)}`, { profiles: withProfile(skill.profiles, id, on) }));
  const saveAgent = (agent, to) => save(`agent:${agent.id}`, to, () => ui.send('PATCH', `/api/agents/${encodeURIComponent(agent.id)}`, { profile: to }));
  const saveProfile = (key, value) => save(key, value, () => ui.send('PATCH', path, { [key]: value }));

  /* ---------- the page ---------- */

  const rules = makeRules(ui, {
    id, name, draw: () => draw(), look: () => look(),
    rules: () => got.rules?.defaults || [],
    overview: () => got.overview,
    apps: allApps,
  });
  const share = general ? null : makeShare(ui, { id, name, draw: () => draw() });

  const page = () => sheet({
    title: name(),
    sub: general ? 'It has every app and every skill.' : '',
    body: h`${who()}${setup()}${apps()}${skills()}${general ? '' : know()}${remembers()}${more()}`,
  });

  const notHere = () => sheet({ size: 'card', title: '', body: empty({ icon: 'layers', title: 'This profile is not here', text: 'Somebody deleted it, or the link is old.', action: btn('Go to Agents', { href: '#agents' }) }) });

  function who() {
    const agents = myAgents();
    const choosy = !general && agentsOf(got.overview).length > 0; // else there is nothing to choose: the person adds one
    const add = choosy ? lk('Add an agent', 'agents') : h`<a class="lk" href="${addAgent}">Add an agent</a>`;
    if (agents.length) return h`<div class="ct pf-who" data-key="who">${faces(agents)}<span>${names(agents.map((a) => a.name))} ${agents.length === 1 ? 'works' : 'work'} with this</span>${add}</div><i hidden data-spot="agents" data-key="spot-agents"></i>`;
    const has = [myApps().length ? plural(myApps().length, 'app') : '', mySkills().length ? plural(mySkills().length, 'skill') : ''].filter(Boolean).join(' and ');
    const gives = general ? 'An agent here can use every app and every skill.' : has ? `Give it one, and it gets ${has}.` : 'Give it one, and choose what it can use.';
    return h`<div class="L pf-who" data-key="who">${row({ lead: tile('bot'), title: `No agent uses ${name()}`, sub: gives, end: btn('Add an agent', { ...(choosy ? { act: 'agents' } : { href: addAgent }), size: 'sm' }), wrap: true })}</div><i hidden data-spot="agents" data-key="spot-agents"></i>`;
  }

  /** A profile from a link: what it still needs. */
  function setup() {
    const waits = waitsFor(got.needs);
    const line = waits.length ? { title: `${name()} needs ${count(waits.length, 'thing')}`, sub: `${names(waits.map((r) => r.name))} ${waits.length === 1 ? 'waits' : 'wait'} for you.`, end: btn('Finish it', { href: `#profiles/${encodeURIComponent(id)}/setup`, size: 'sm' }) }
      : profile().install?.complete === false ? { title: `${name()} is not all here`, sub: 'Open its link again, and Loop adds what is missing.' } : null;
    return line ? h`<div class="pf-left" data-key="setup">${need({ lead: tile('alert', 'wb'), ...line })}</div>` : '';
  }

  function apps() {
    const mine = myApps();
    const choosy = !general && got.overview.mcps.length > 0;
    const long = mine.length > FEW.apps && !all.apps;
    const shown = long ? mine.slice(0, FEW.apps - 1) : mine;
    return h`${sec('Apps', { note: mine.length || '', action: choosy ? change('apps', mine.length ? 'Change' : 'Choose') : '' })}
      <div class="GR c4 m2 pf-k4" data-key="apps">${shown.map(appTile)}${long ? h`<button type="button" class="TL hz pf-rest" data-key="rest" data-act="all" data-id="apps">${icon('down')}<span class="T li"><b>Show ${mine.length - shown.length} more</b></span></button>` : ''}${mine.length ? '' : choosy
        ? h`<button type="button" class="TL hz ds" data-key="none" data-act="apps">${tile('plus', 'ad')}<span class="T li"><b>Choose its apps</b></span></button>`
        : h`<a class="TL hz ds" data-key="none" href="#add">${tile('plus', 'ad')}<span class="T li"><b>Add an app</b></span></a>`}</div>
      <i hidden data-spot="apps" data-key="spot-apps"></i>`;
  }
  function appTile(app) {
    const main = app.mine.find((a) => a.id === app.id) || app.mine[0];
    const states = app.mine.map((account) => accountState(account));
    const bad = states.find((s) => needsFix(s.state)) || (states.every((s) => s.state !== 'works') ? states[0] : null);
    const sub = bad ? bad.text : app.mine.map((a) => accountTag(a, got.overview)).filter(Boolean).join(', ');
    return h`<button type="button" class="TL hz" data-key="app:${app.key}" data-act="app" data-id="${main.id}" aria-expanded="false">${logo(app)}<span class="T"><b>${shortName(app.name)}</b>${sub ? h`<s class="${bad && needsFix(bad.state) ? 'w' : ''}">${sub}</s>` : ''}</span></button>`;
  }
  const change = (what, label) => secAct(label, what, { 'aria-expanded': String(view?.name === what) });

  function skills() {
    const mine = mySkills();
    const choosy = !general && ownSkills().length > 0;
    const shown = mine.length > FEW.skills && !all.skills ? mine.slice(0, FEW.skills - 1) : mine;
    return h`${sec('Skills', { note: mine.length || '', action: choosy ? change('skills', mine.length ? 'Change' : 'Choose') : '' })}
      <div class="L" data-key="skills">${shown.map((s) => h`<div class="R" data-key="skill:${s.id}"><a class="hit" href="${hrefOf(s)}" aria-label="${titleOf(s)}"></a>${tile('file')}<div class="T"><b>${titleOf(s)}</b>${s.description ? h`<s>${s.description}</s>` : ''}</div>${icon('chev')}</div>`)}${moreRow('skills', mine.length - shown.length)}${mine.length ? '' : row({ lead: tile('plus', 'ad'), strong: false, ...(choosy ? { title: 'Choose its skills', act: 'skills' } : { title: 'Add a skill', href: '#skills/add' }) })}</div>
      <i hidden data-spot="skills" data-key="spot-skills"></i>`;
  }
  const moreRow = (what, n) => (n > 0 ? h`<button type="button" class="R sm pf-rest" data-key="rest" data-act="all" data-id="${what}">${icon('down', 'pf-in')}<span class="T li"><b>Show ${n} more</b></span></button>` : '');

  function know() {
    const text = profile().instructions || '';
    return h`${sec('What they should know', { action: edit === null ? secAct(text ? 'Edit' : 'Write it', 'know') : '' })}${edit !== null
      ? h`<form class="pf-write" data-key="write" data-form="know"><div class="IN ta"><textarea name="know" rows="5" maxlength="4000" aria-label="What they should know" placeholder="For example: check each claim against two sources.">${text}</textarea></div><div class="fx mt">${btn('Save', { type: 'submit' })}${btn('Cancel', { act: 'know-no', kind: 'g' })}<span class="Q pf-fit" aria-live="polite">${edit.length > 600 ? 'An agent reads the first 600 letters when it starts.' : ''}</span></div></form>`
      : text ? h`<div class="L pf-know" data-key="know">${text}</div>` : h`<div class="L pf-know is-none" data-key="know">Nothing yet. Write what each agent here must know, and how it should work.</div>`}`;
  }

  function remembers() {
    const agents = myAgents();
    const notes = myNotes();
    const shown = notes.length > FEW.notes && !all.notes ? notes.slice(0, FEW.notes - 1) : notes;
    const on = hoped('memory', agents.some(memoryOn));
    return h`${sec('What they remember', { note: notes.length ? plural(notes.length, 'note') : '', action: agents.length ? toggle(on, 'memory', { label: `Notes for the agents of ${name()}` }) : '' })}
      <div class="L" data-key="notes">${shown.map((n) => h`<div class="R" data-key="note:${n.id}"><a class="hit" href="#memory/${encodeURIComponent(n.id)}" aria-label="${noteLine(n)}"></a>${tile('note')}<div class="T li"><b>${noteLine(n)}</b><s>${[!n.writtenBy || n.writtenBy === 'Owner' ? 'You' : n.writtenBy, day(n.updatedAt)].filter(Boolean).join(', ')}</s></div></div>`)}${moreRow('notes', notes.length - shown.length)}${notes.length ? '' : h`<div class="R st" data-key="none">${tile('note')}<div class="T li wr"><b class="pf-mut">${on || !agents.length ? 'Nothing yet. Agents save notes as they work.' : 'These agents save no notes.'}</b></div></div>`}</div>`;
  }
  const noteLine = (n) => String(n.content || n.title || '').split('\n').find((l) => l.trim()) || n.title || '';

  function more() {
    const history = got.history?.history || [];
    const opens = (what, title, end) => h`<div class="R sm" data-key="${what}"><button type="button" class="hit" data-act="${what}" aria-label="${title}" aria-expanded="${String(view?.name === what)}"></button><div class="T li"><b>${title}</b></div>${end}</div>`;
    const quiet = (text) => h`<span class="E q pf-end">${text}</span>`;
    const n = rules.count();
    return h`${sec('More')}<div class="L in" data-key="more">
      ${general ? '' : h`<button type="button" class="R sm" role="switch" data-key="general" data-act="general" aria-checked="${String(Boolean(hoped('sharePreferences', profile().sharePreferences)))}"><span class="T li"><b>Also use the notes in General</b></span><i class="TG ${hoped('sharePreferences', profile().sharePreferences) ? '' : 'no'}" aria-hidden="true"></i></button>`}
      ${opens('rules', 'Which app for which job', h`${quiet(n ? plural(n, 'rule') : 'No rules')}${icon('chev')}`)}
      ${general ? '' : h`${opens('repos', 'Git repos', h`${quiet(repoSummary(profileRepos(profile())))}${icon('edit')}`)}
      ${opens('lead', 'The agent in charge', h`${quiet(lead()?.name || 'Nobody')}${icon('chev')}`)}
      ${opens('share', 'Share', h`${quiet(share.word())}${icon('chev')}`)}
      ${history.length ? opens('history', 'History', h`${quiet(saidWhen(history[0]))}${icon('chev')}`) : ''}
      ${opens('name', 'Name', h`${quiet(name())}${icon('edit')}`)}
      <div class="R sm no" data-key="delete"><button type="button" class="hit" data-act="delete" aria-label="Delete this profile"></button><div class="T li"><b>Delete this profile</b></div></div>`}
    </div>`;
  }
  const saidWhen = (e) => { const w = when(e.at); return `${e.say}, ${/^(Now|Yesterday)$/.test(w) ? w.toLowerCase() : w}`; };

  /* ---------- what opens in place ---------- */

  /** Opens html() under the row (or under the spot) `at`. A second call for the same one closes it. */
  function open(name, at, html, { closed = null } = {}) {
    const from = document.activeElement;
    const host = openRow(at, (box) => { paint(box, html()); }, {
      onClose: () => {
        if (host?.contains(document.activeElement)) from?.focus?.({ preventScroll: true });
        view = null;
        closed?.();
        draw();
      },
    });
    view = host ? { name, host, html } : null;
    draw();
    return host;
  }
  const shut = () => closeOpen(root.querySelector('.sh-b'));
  const spot = (what) => root.querySelector(`[data-spot="${what}"]`);

  /** Opens a list to choose from. */
  function choose(what, items, options) {
    const at = spot(what);
    if (view?.name !== what) pick = { was: items().filter((i) => i.on).map((i) => i.key), q: '', all: false, account: '' };
    const sorted = () => items().map((i) => ({ ...i, was: pick?.was.includes(i.key) })).sort((a, b) => b.was - a.was);
    const host = open(what, at, () => picker({ items: sorted(), q: pick?.q ?? '', all: pick?.all, ...options() }), { closed: () => { pick = null; } });
    if (host && matchMedia('(pointer: fine)').matches) host.querySelector('[data-find]')?.focus({ preventScroll: true });
  }
  const appItems = () => allApps().map((app) => ({ ...app, at: useOf(app, got.overview).at })).sort((a, b) => b.on - a.on || b.at - a.at).map((app) => {
    const several = app.accounts.length > 1;
    const text = app.mine.map((a) => accountTag(a, got.overview) || (several ? 'Main' : '')).filter(Boolean).join(', ');
    const isOpen = pick?.account === app.key;
    return {
      key: app.key,
      name: app.name,
      on: app.mine.length > 0,
      lead: logo(app, 'ti'),
      end: !app.mine.length ? (app.on ? '' : h`<span class="E q">Off</span>`)
        : several ? h`<button type="button" class="E" data-act="accounts" data-id="${app.key}" aria-expanded="${String(isOpen)}" aria-label="Choose the accounts of ${app.name}">${text}${icon('down')}</button>`
          : text ? h`<span class="E">${text}</span>` : '',
      under: isOpen && several ? h`<div class="pf-under" data-key="under:${app.key}">${app.accounts.map((a) => h`<button type="button" class="R sm" role="checkbox" aria-checked="${String(inIt('app', a))}" data-act="pick-account" data-id="${a.id}"><i class="CK" aria-hidden="true"></i><span class="T li"><b>${accountTag(a, got.overview) || 'Main'}</b></span></button>`)}</div>` : '',
    };
  });
  const skillItems = () => ownSkills().map((s) => ({ key: s.id, name: titleOf(s), sub: s.description, on: inIt('skill', s), lead: icon('file') }));
  const agentItems = () => agentsOf(got.overview).map((a) => ({ key: a.id, name: a.name, on: profileOfAgent(a) === id, lead: face(a), end: profileOfAgent(a) === id ? '' : h`<span class="E q">In ${profileName(profileOfAgent(a), got.overview)}</span>` }));

  const leadView = () => {
    const agents = myAgents();
    const boss = lead();
    const others = agents.filter((a) => a.id !== boss?.id);
    return h`<div class="OP pf-op">${agents.length ? h`<p class="pf-say">${boss ? (others.length ? `${boss.name} is in charge of ${name()}. ${names(others.map((a) => a.name))} ${others.length === 1 ? 'knows' : 'know'} that.` : `${boss.name} is in charge of ${name()}.`) : 'The agent in charge leads the others. Each of them knows who it is.'}</p>${choices([...agents.map((a) => [a.id, a.name, '', face(a)]), ['', 'Nobody']], boss?.id || '', 'set-lead')}` : h`<p class="pf-say">${name()} has no agent yet. Add one, then choose who is in charge.</p>`}</div>`;
  };
  const historyView = () => {
    const entries = got.history?.history || [];
    const shown = all.history ? entries : entries.slice(0, 5);
    return h`<div class="OP pf-op">${shown.map((e) => h`<div class="KV ${e === shown[0] ? 'nb' : ''}" data-key="${e.id}"><s>${e.say}</s><span class="Q">${when(e.at)}</span>${e.undo ? lk('Undo', 'turn-back', { data: { id: e.id } }) : ''}</div>`)}${entries.length > shown.length ? h`<div class="KV" data-key="rest">${lk('All changes', 'all', { data: { id: 'history' } })}</div>` : ''}</div>`;
  };
  const nameView = () => h`<form class="OP pf-op fx" data-form="name"><label class="IN pf-name"><input name="name" value="${name()}" maxlength="60" required aria-label="Name" autocomplete="off"></label>${btn('Save', { type: 'submit' })}</form>`;
  const reposView = () => h`<form class="OP pf-op" data-form="repos"><p class="pf-say">Agents switch to ${name()} when they work in these Git repos. Put one address on each line.</p><div class="IN ta pf-repos"><textarea name="repos" rows="3" maxlength="4000" aria-label="Git repos" spellcheck="false" placeholder="https://github.com/org/repo&#10;git@github.com:org/other-repo.git">${reposDraft ?? profileRepos(profile()).join('\n')}</textarea></div><div class="fx mt">${btn('Save', { type: 'submit' })}${btn('Cancel', { act: 'repos-no', kind: 'g' })}</div></form>`;

  /* ---------- drawing ---------- */

  function draw() {
    if (!ready || leaving || !ui.isCurrent()) return;
    if (missing || isDeleted(profile(), got.overview?.agentKeys)) { paint(root, notHere()); return; }
    ui.title(name());
    paint(root, page());
    if (view) paint(view.host, view.html());
  }
  let missing = false; // Loop has no such profile
  let leaving = false;
  const take = (what, answer) => {
    got[what] = what === 'overview' && lenders ? { ...answer, from: lenders } : answer;
  };
  const ask = (what, get) => get(urls[what]).then((answer) => take(what, answer), (err) => {
    if (err.status === 404 && what === 'history') NOT_YET.add(what);
    else if (err.status === 404 && what === 'profile') missing = true;
    else if (what === 'overview' || what === 'profile') throw err;
  });
  const wanted = () => Object.keys(urls).filter((what) => !NOT_YET.has(what));
  /** What a profile from a link still needs. */
  const askNeeds = async () => { if (profile().install) got.needs = await ui.send('POST', '/api/profiles/import/preview', { profileId: id }).catch(() => null); };
  /** Asks Loop again. */
  const look = () => Promise.all([...wanted().map((what) => ask(what, ui.fresh)), askNeeds()]).then(draw, () => {});

  await Promise.all(wanted().map((what) => ask(what, (url) => ui.load(url, (answer) => { take(what, answer); draw(); }))));
  ready = true;
  draw();
  if (!general) ask('profile', ui.fresh).then(askNeeds).then(draw, () => {}); // the kept answer can be of a profile that is gone
  share?.look();
  if (got.overview.mcps.some((m) => m.lent)) ui.api('/api/people/from').then(({ from }) => { lenders = from; take('overview', got.overview); draw(); }, () => {});

  /* ---------- clicks ---------- */

  // The panel of an app asks Loop again after each change in it. This page shows that answer, too.
  const panelUi = {
    ...ui,
    async fresh(url) {
      const answer = await ui.fresh(url);
      if (url === urls.overview) { take('overview', answer); draw(); }
      return answer;
    },
  };

  acts(root, {
    app: (hit) => openTile(hit, () => appPanel(panelUi, hit.dataset.id, { profile: general ? '' : id })),
    all: (hit) => { all[hit.dataset.id] = true; draw(); },
    agents: () => choose('agents', agentItems, () => ({ q: agentsOf(got.overview).length > 8 ? pick?.q ?? '' : null, word: ['agent', 'agents'], none: 'No agent has this name.', cls: 'is-agents', foot: 'An agent has one profile. A change saves at once.', last: h`<a class="R sm" data-key="new" href="${addAgent}">${icon('plus', 'pf-more')}<span class="T li"><b class="pf-mut">Another agent</b></span></a>` })),
    apps: () => choose('apps', appItems, () => ({ word: ['app', 'apps'], none: h`No app has this name. <a class="lk" href="#add?q=${encodeURIComponent(pick?.q || '')}">Add it to Loop</a>` })),
    skills: () => choose('skills', skillItems, () => ({ word: ['skill', 'skills'], none: 'No skill has this name.' })),
    pick(hit) {
      const key = hit.dataset.id;
      if (view?.name === 'agents') {
        const agent = agentsOf(got.overview).find((a) => a.id === key);
        if (agent) saveAgent(agent, profileOfAgent(agent) === id ? GENERAL : id);
      } else if (view?.name === 'skills') {
        const skill = ownSkills().find((s) => s.id === key);
        if (skill) saveSkill(skill, !inIt('skill', skill));
      } else {
        const app = allApps().find((a) => a.key === key);
        const on = !app?.mine.length;
        for (const account of app?.accounts || []) if (inIt('app', account) !== on) saveApp(account, on);
      }
    },
    'pick-account'(hit) {
      const account = got.overview.mcps.find((m) => m.id === hit.dataset.id);
      if (account) saveApp(account, !inIt('app', account));
    },
    accounts: (hit) => { pick.account = pick.account === hit.dataset.id ? '' : hit.dataset.id; draw(); },
    'pick-all': () => { pick.all = true; draw(); },
    'pick-done': shut,
    know() {
      edit = profile().instructions || '';
      shut();
      draw();
      const field = root.querySelector('[name=know]');
      field.focus({ preventScroll: true });
      field.setSelectionRange(field.value.length, field.value.length);
      field.form.scrollIntoView({ block: 'nearest' });
    },
    'know-no': knowDone,
    memory() {
      const agents = myAgents();
      const on = !hoped('memory', agents.some(memoryOn));
      save('memory', on, () => Promise.all(agents.filter((a) => memoryOn(a) !== on).map((a) => ui.send('PATCH', `/api/agents/${encodeURIComponent(a.id)}`, on
        ? { memoryOff: false, ...(a.memoryAccess === 'none' ? { memoryAccess: 'read_write' } : {}), ...(a.modules?.memory === false ? { modules: { ...a.modules, memory: true } } : {}) }
        : { memoryOff: true }))));
    },
    general: () => saveProfile('sharePreferences', !hoped('sharePreferences', profile().sharePreferences)),
    rules: (hit) => open('rules', hit, rules.html, { closed: rules.closed }),
    lead: (hit) => open('lead', hit, leadView),
    'set-lead': (hit) => saveProfile('lead', hit.dataset.value),
    share: (hit) => { if (open('share', hit, share.html)) share.load(); },
    history: (hit) => open('history', hit, historyView),
    'turn-back': (hit) => busy(hit, async () => {
      try {
        await ui.send('POST', `${urls.history}/${encodeURIComponent(hit.dataset.id)}/undo`);
        ui.toast('Undone');
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      await look();
    }),
    repos(hit) {
      reposDraft = profileRepos(profile()).join('\n');
      const field = open('repos', hit, reposView, { closed: () => { reposDraft = null; } })?.querySelector('textarea');
      field?.focus();
      if (field) field.setSelectionRange(field.value.length, field.value.length);
    },
    'repos-no': shut,
    name(hit) {
      const field = open('name', hit, nameView)?.querySelector('input');
      field?.focus();
      field?.select();
    },
    async delete(hit) {
      const agents = myAgents();
      const sure = await confirmIn(hit.closest('.L'), { text: `Delete ${name()}? ${agents.length ? `${names(agents.map((a) => a.name))} ${agents.length === 1 ? 'moves' : 'move'} to General. ` : ''}You can undo this for 30 days.`, yes: 'Delete', no: 'Cancel' });
      if (sure) await busy(hit, () => gone(agents));
    },
    ...rules.acts,
    ...(share?.acts || {}),
  });

  root.addEventListener('input', (e) => {
    if (e.target.matches('[data-find]') && pick) { pick.q = e.target.value; draw(); }
    if (e.target.matches('[name=know]')) { edit = e.target.value; draw(); }
    if (e.target.matches('[name=repos]')) { reposDraft = e.target.value; }
  });
  root.addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.target;
    const value = (what) => form.elements[what].value.trim();
    if (form.dataset.form === 'know') keep(form, { instructions: value('know') }, knowDone);
    if (form.dataset.form === 'name') keep(form, { name: value('name') }, shut);
    if (form.dataset.form === 'repos') keep(form, { repositoryUrls: parseRepoLines(form.elements.repos.value) }, shut);
    if (form.dataset.form === 'rule') rules.submit(form);
  });

  function knowDone() {
    edit = null;
    draw();
    root.querySelector('[data-act=know]')?.focus({ preventScroll: true });
  }
  /** Saves what the person wrote. The field stays until Loop has it, so nothing that was typed is lost. */
  const keep = (form, patch, done) => busy(form.querySelector('[type=submit]'), async () => {
    try {
      await ui.send('PATCH', path, patch);
      await look();
      done();
      draw();
    } catch (err) { ui.toast(err.message, { kind: 'err' }); }
  });

  /** Its agents go to General first: Loop turns the agents of a deleted profile off. */
  async function gone(agents) {
    const was = { name: name(), lead: lead()?.id || '' };
    const move = (to) => Promise.all(agents.map((a) => ui.send('PATCH', `/api/agents/${encodeURIComponent(a.id)}`, { profile: to })));
    leaving = true;
    try {
      await move(GENERAL);
      await remove(ui, path, {
        text: `${was.name} is gone`,
        after: async ({ undone }) => {
          if (!undone) return;
          await move(id);
          if (was.lead) await ui.send('PATCH', path, { lead: was.lead });
        },
      });
    } catch (err) {
      leaving = false;
      await move(id).catch(() => {});
      ui.toast(err.message, { kind: 'err' });
      return;
    }
    ui.go('#agents');
  }

  return {
    refresh: (kinds) => (LIVE.some((k) => kinds.has(k)) && !waiting ? look() : undefined),
    busy: () => edit !== null || reposDraft !== null,
  };
}
