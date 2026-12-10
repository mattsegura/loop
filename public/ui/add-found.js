// The apps that the agents of this computer have already (#add/found, C8): add them here one time, and all agents can
// use them. #add/added shows what came in, and what each app needs now.
// #add/found?device=dev_… is the same page for another computer of this Loop: that computer looks in the settings of
// its agents and adds the apps to its own Loop (/api/connect/devices/<id>/import). They stay on that computer.
import { nameOfHost, nameOfPackage } from './add-paste.js';
import { OVERVIEW, accountOf, addQuietly, pathOf, signInAgain } from './add-works.js';
import { accountState, appName, appsOf, computersOf, knownLogo } from './facts.js';
import { idOf, lineOf } from './find.js';
import { PRIVATE, acts, btn, busy, empty, h, icon, list, logo, names, note, paint, plural, row, sec, sheet, tile } from './kit.js';

export const SOURCES = '/api/import/sources';
export const THIS_MAC = /Mac/i.test(globalThis.navigator?.platform || 'Mac') ? 'This Mac' : 'This computer';
const DEVICE = /^dev_[0-9a-f]{16}$/;
/** The computer of `#add/found?device=dev_…`, or '' for the computer of this page. */
export const deviceOf = (route) => {
  const id = route?.params?.get?.('device') || '';
  return DEVICE.test(id) ? id : '';
};
/** Where Loop reads the apps of the agents, and adds them: on this computer, or on another computer of this Loop. */
export const sourcesOf = (device) => (DEVICE.test(String(device || '')) ? `/api/connect/devices/${device}/import` : SOURCES);

const arr = (v) => (Array.isArray(v) ? v : []);
const NUMBER = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten'];
const inWords = (n) => NUMBER[n] || String(n);

// What an agent does with no app: it starts without a check. [its icon]
const OWN = { files: 'folder', webpages: 'globe', git: 'code', memory: 'note', sequentialthinking: 'ul', time: 'clock', everything: 'spark' };
// Programs that people add often, in words.
const LINES = { playwright: 'A browser for your agents', puppeteer: 'A browser for your agents', chromedevtools: 'A browser for your agents', browserbase: 'A browser for your agents', context7: 'The newest manuals of code', postgres: 'A database', sqlite: 'A database', mongodb: 'A database', bravesearch: 'Search the web', tavily: 'Search the web', exa: 'Search the web', firecrawl: 'Read websites', docker: 'Containers', obsidian: 'Your notes' };

/**
 * The apps in an answer of /api/import/sources, one for each name: { id, name, agents, state, keys, runs, secrets, host, why }.
 * state: 'new' (Loop can add it), 'have' (it is in this Loop), 'no' (Loop cannot add it: why).
 */
export function foundIn(answer) {
  const apps = new Map();
  for (const source of arr(answer?.sources)) {
    for (const one of arr(source.servers)) {
      if (one.status === 'self' || /^https:\/\/useloop\.sh\//.test(one.preview || '')) continue; // a Loop is not an app of a Loop
      const name = nameOfPackage(one.name) || one.name;
      const id = idOf(name) || one.key;
      const app = apps.get(id) || { id, name, agents: [], state: 'no', keys: [], runs: false, secrets: 0, host: '', why: '' };
      apps.set(id, app);
      const agent = one.agent || source.label;
      if (agent && !app.agents.includes(agent)) app.agents.push(agent);
      if (one.status === 'exists' || one.status === 'update') app.state = 'have';
      else if (one.status === 'new' && !app.keys.length) {
        if (app.state === 'no') app.state = 'new';
        app.keys.push(one.key);
        app.runs = one.transport === 'stdio' || one.kind === 'program'; // another computer says `kind`, and no command
        app.secrets = Number(one.secretCount) || 0;
        if (!app.runs) { try { app.host = new URL(one.preview).hostname; } catch { /* not a link */ } }
      } else if (one.status === 'unsupported') app.why ||= one.reason || '';
    }
  }
  return [...apps.values()].sort((a, b) => Boolean(OWN[a.id]) - Boolean(OWN[b.id]));
}
/** The ones that are worth a look on the first page: an agent can read files with no app. */
export const worthALook = (answer) => {
  const apps = foundIn(answer).filter((app) => app.state === 'new');
  return apps.every((app) => OWN[app.id]) ? [] : apps;
};
/** "Codex and Cursor have them. Add them here, and all your agents can use them." */
export function whoHas(apps) {
  const agents = [...new Set(apps.flatMap((a) => a.agents))];
  const them = apps.length > 1;
  return `${names(agents, 3)} ${agents.length > 1 ? 'have' : 'has'} ${them ? 'them' : 'it'}. Add ${them ? 'them' : 'it'} here, and all your agents can use ${them ? 'them' : 'it'}.`;
}
const sentence = (text) => (text ? `${text}. ` : '');
/** `place`: the name of the computer. `away`: it is another computer, and the app and its key stay there. */
const lineFor = (app, { place = THIS_MAC, away = false } = {}) => (OWN[app.id] ? 'Your agent can do this without Loop.'
  : `${sentence(LINES[app.id] || lineOf(app.id))}${app.runs ? `Runs on ${place}.` : away ? `Stays on ${place}.` : app.secrets ? `${app.secrets === 1 ? 'One key goes' : `${plural(app.secrets, 'key')} go`} to your Vault.` : app.host && !lineOf(app.id) ? `From ${nameOfHost(app.host)}. You sign in once.` : 'You sign in once.'}`);
const picture = (app, mine = null) => (OWN[app.id] && !mine ? tile(OWN[app.id]) : logo({ name: app.name, logo: mine?.logo || knownLogo(app.id) }));

/* ---------- what came in ---------- */

let came = null; // { ids, skipped } of the last import

const isNew = (account) => account?.readiness?.state === 'not_synced' && account.enabled !== false;
/** Waits until Loop knows what each of these apps needs (Loop asks them one time when they come in). */
async function settled(ui, ids, go) {
  for (let i = 0; i < 30; i += 1) {
    const overview = await ui.fresh(OVERVIEW).catch(() => null);
    if (!go() || (overview && !ids.some((id) => isNew(overview.mcps.find((m) => m.id === id))))) return;
    await new Promise((done) => { setTimeout(done, 2000); });
  }
}

/** The settings of an agent say "playwright": in Loop it is "Playwright". */
async function withNames(ui, send) {
  const got = await send();
  for (const { id, name } of arr(got.added)) {
    const good = nameOfPackage(name);
    if (good && good !== name) await ui.send('PATCH', pathOf(id), { name: good }).catch(() => {});
  }
  return got;
}

/** Adds apps with one call to the server (send() → { added, updated, skipped }), and shows what came in. In the click. */
export async function bringIn(ui, send, { app = null } = {}) {
  if (app) { // one app has a page of its own
    addQuietly(ui, app, async () => {
      const got = await withNames(ui, send);
      const id = [...arr(got.added), ...arr(got.updated)][0]?.id;
      if (!id) throw new Error(arr(got.skipped)[0]?.reason || 'Loop could not add it.');
      await settled(ui, [id], () => true);
      return { id };
    });
    return;
  }
  const got = await withNames(ui, send);
  came = { ids: [...arr(got.added), ...arr(got.updated)].map((m) => m.id), skipped: arr(got.skipped) };
  await ui.fresh(OVERVIEW).catch(() => null);
  ui.go('#add/added');
}

function added(root, ui) {
  let gone = false;
  ui.title('Added');
  const DO = { signin: ['Sign in', 'sign'], key: ['Add the key', 'open'], broken: ['Look', 'open'], tools: ['Look', 'open'] };
  function draw() {
    if (gone) return;
    const apps = came.ids.map((id) => accountOf(ui, id)).filter(Boolean);
    const states = apps.map((account) => (isNew(account) ? { state: 'asks', text: 'Loop looks at it' } : accountState(account)));
    const needs = states.filter((s) => DO[s.state]).length;
    const line = (account, i) => {
      const { state, text } = states[i];
      const [label, act] = DO[state] || [];
      return h`<div class="R st" data-key="${account.id}">${logo({ name: appName(account), logo: account.logo })}<div class="T"><b>${appName(account)}</b><s>${text}</s></div>${label ? btn(label, { act, kind: state === 'signin' ? '' : 'o', size: 'sm', data: { id: account.id } }) : state === 'works' ? icon('check', 'ad-ok') : ''}</div>`;
    };
    const out = came.skipped.filter((s) => !s.existing);
    const sub = needs ? `${needs === apps.length && needs > 1 ? 'All of them need' : needs === 1 ? 'One of them needs' : `${inWords(needs)} of them need`} you.` : apps.length ? 'All your agents can use them now.' : '';
    paint(root, sheet({
      title: apps.length ? `${inWords(apps.length)} ${apps.length === 1 ? 'app is' : 'apps are'} in your Loop` : 'Loop added nothing',
      sub: apps.length === 1 ? (needs ? 'It needs you.' : 'All your agents can use it now.') : sub,
      body: h`${apps.length ? list(apps.map(line)) : ''}
        ${out.length ? h`${sec('Loop left these out', { note: out.length })}${list(out.map((s) => row({ lead: logo({ name: s.name }), title: s.name, sub: s.reason, cls: 'st', wrap: true })), PRIVATE)}` : ''}
        <div class="ct ml">${btn('Done', { act: 'done', size: 'lg', data: { focus: '' } })}${btn('Add another app', { href: '#add', kind: 'g', size: 'lg' })}</div>`,
    }));
  }
  acts(root, {
    sign: (hit) => signInAgain(ui, accountOf(ui, hit.dataset.id)),
    open: (hit) => ui.go(`#add/${encodeURIComponent(hit.dataset.id)}`),
    done: () => ui.go('#home'),
  });
  draw();
  settled(ui, came.ids, () => { draw(); return !gone; }).then(draw);
  return {
    async refresh(kinds) { if (kinds.has('apps') || kinds.has('all')) { await ui.fresh(OVERVIEW).catch(() => null); draw(); } },
    destroy() { gone = true; },
  };
}

/* ---------- what there is ---------- */

export default async function found(root, ui, route) {
  if (route.sub === 'added') return came ? added(root, ui) : null;
  const device = deviceOf(route); // another computer of this Loop, or ''
  const sources = sourcesOf(device);
  const place = () => (device ? computersOf(ui.peek(OVERVIEW)).find((d) => d.id === device)?.name || 'your other computer' : THIS_MAC);
  let apps = null;
  let problem = '';
  let gone = false;
  const off = new Set(); // what the person does not want
  const isOn = (app) => (OWN[app.id] ? off.has(app.id) : !off.has(app.id)); // an app that agents have on their own starts without a check

  function view() {
    const on = place();
    const back = btn('Add an app', { href: '#add' });
    if (problem) return sheet({ title: `Apps on ${on}`, body: empty({ icon: 'mac', title: problem, action: back }) });
    if (!apps) return sheet({ title: `Apps on ${on}`, body: h`<div class="L" aria-busy="true">${[1, 2, 3].map(() => h`<div class="R st"><i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div><div class="SK sk-2"></div></div></div>`)}</div><span class="sr-only" role="status">Loop looks on ${on}</span>` });
    const fresh = apps.filter((a) => a.state === 'new');
    const have = apps.filter((a) => a.state === 'have');
    const no = apps.filter((a) => a.state === 'no' && a.why);
    const picked = fresh.filter(isOn);
    const mine = new Map(appsOf(ui.peek(OVERVIEW)).map((a) => [idOf(a.name), a]));
    return sheet({
      title: fresh.length ? `${inWords(fresh.length)} ${fresh.length === 1 ? 'app' : 'apps'} on ${on}` : `No new apps on ${on}`,
      sub: fresh.length ? whoHas(fresh) : have.length ? 'What your agents have here is in your Loop.' : 'Your agents here have no apps of their own.',
      body: h`
        ${fresh.length ? h`<div class="L ad-l" role="group" aria-label="Apps on ${on}">${fresh.map((app) => h`<button type="button" class="R" role="checkbox" aria-checked="${String(isOn(app))}" data-act="pick" data-id="${app.id}" data-key="${app.id}"><i class="CK" aria-hidden="true"></i>${picture(app)}<span class="T"><b>${app.name}</b><s>${lineFor(app, { place: on, away: Boolean(device) })}</s></span>${note(app.agents.length ? `In ${names(app.agents, 2)}` : '')}</button>`)}</div>` : ''}
        ${have.length ? h`${sec('Already in your Loop', { note: have.length })}<div class="L">${have.map((app) => h`<div class="R st off" data-key="have:${app.id}">${picture(app, mine.get(app.id))}<div class="T"><b>${app.name}</b></div>${icon('check')}</div>`)}</div>` : ''}
        ${no.length ? h`${sec('Loop cannot add these', { note: no.length })}<div class="L ${PRIVATE}">${no.map((app) => row({ lead: picture(app), title: app.name, sub: app.why, cls: 'st', wrap: true }))}</div>` : ''}
        <div class="ct ml">${fresh.length ? h`${btn(picked.length === 1 ? 'Add 1 app' : picked.length ? `Add ${picked.length} apps` : 'Add apps', { act: 'add', size: 'lg', disabled: !picked.length })}${btn('Not now', { act: 'no', kind: 'g', size: 'lg' })}` : back}</div>`,
    });
  }
  const draw = () => {
    if (gone) return;
    ui.title(`Apps on ${place()}`); // the name of another computer comes with the overview
    paint(root, view());
  };

  /** Another computer adds the apps to its own Loop. Their ids are of that Loop, so this page has no "what came in". */
  async function addThere(keys) {
    const got = await ui.send('POST', sources, { keys });
    const n = arr(got.added).length + arr(got.updated).length;
    if (!n) throw new Error(arr(got.skipped)[0]?.reason || 'Loop could not add it.');
    await Promise.all([ui.fresh(OVERVIEW), ui.fresh(sources)].map((read) => read.catch(() => null)));
    ui.toast(`${inWords(n)} ${n === 1 ? 'app is' : 'apps are'} in the Loop of ${place()} now`);
    ui.go(ui.lastPlace());
  }

  acts(root, {
    pick(hit) { const { id } = hit.dataset; if (!off.delete(id)) off.add(id); draw(); },
    no: () => ui.go(ui.lastPlace()),
    add(hit) {
      const on = apps.filter((a) => a.state === 'new' && isOn(a));
      const keys = on.flatMap((a) => a.keys);
      const send = () => ui.send('POST', SOURCES, { keys, profile: 'all' });
      const one = on.length === 1 ? { id: on[0].id, name: on[0].name, logo: knownLogo(on[0].id) } : null;
      busy(hit, () => (device ? addThere(keys) : bringIn(ui, send, { app: one }))).catch((err) => ui.toast(err.message, { kind: 'err' }));
    },
  });
  draw();
  ui.load(OVERVIEW, draw).catch(() => {});
  try { await ui.load(sources, (got) => { apps = foundIn(got); problem = ''; draw(); }); } catch (err) {
    problem = device ? `Loop could not look on ${place()}` : err.status === 403 || err.status === 404 ? 'Loop sees these only on your own computer' : 'Loop could not look on this computer';
    draw();
  }
  return { busy: () => off.size > 0, destroy() { gone = true; } };
}
