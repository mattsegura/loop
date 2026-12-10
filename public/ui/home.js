// Home: what needs the person now, the agents, and the apps. Its second page, Activity, is in home-activity.js.
import { addApp, signInAgain } from './add.js';
import { appPanel } from './app-panel.js';
import { needRows, needsTitle, wireNeeds } from './asks.js';
import { thingsToday, todayOf } from './did.js';
import { agentsOf, appName, appOf, appsOf, knownLogo, useOf } from './facts.js';
import { acts, appCard, appTile, askField, btn, busy, closeOpen, face, h, list, logo, need, openIn, openTile, paint, PRIVATE, row, sec, secAct, secLink, sheet, tile, when } from './kit.js';
import { infinity, setInfinity, startInfinity } from './loader.js';
import { needsOf } from './needs.js';

export { activity } from './home-activity.js';

const OVERVIEW = '/api/overview';
const APPROVALS = '/api/approvals';
const CARDS = 10; // apps in use, before "Show all"
const CHIPS = 8; // agents, before "N more"
const SLOW = '(prefers-reduced-motion: reduce)';

/* ---------- the sign-in to an app, on Home itself ---------- */

// It goes on while the person looks at another page of Loop, so it does not belong to one page.
let signing = null; // { account, state: opening | waiting | done | problem, title, text, job }
let home = null; // the Home that is on screen: { draw, read }

function endSignIn() {
  const job = signing?.job;
  const view = document.activeElement?.closest('.hm-in')?.closest('.sh');
  signing = null;
  job?.cancel();
  home?.draw();
  view?.querySelector('.sh-h').focus({ preventScroll: true }); // the panel that had the focus is gone
}

function signIn(ui, account) {
  const before = signing?.job;
  const name = appName(account);
  const mine = { account, state: 'opening', title: `Sign in to ${name}`, text: `Say yes in the ${name} window. Loop waits here.`, job: null };
  signing = mine;
  before?.cancel();
  ui.signIn({
    id: account.id,
    name,
    onState: (job) => {
      if (signing !== mine) return;
      mine.job = job;
      mine.state = job.state;
      if (job.state === 'done' || job.state === 'problem') signInEnds(ui, { ok: job.state === 'done', ready: job.ready, problem: job.problem });
      else if (job.state === 'key' || job.state === 'client') { // this app wants a key: its panel asks for it
        signing = null;
        if (home) ui.go(`#home?app=${encodeURIComponent(account.id)}&repair=1`);
        else ui.toast(job.problem, { kind: 'err' });
      }
      home?.draw();
    },
  });
}

/** The app said yes or no. */
function signInEnds(ui, { ok, ready = true, problem = '' }) {
  const mine = signing;
  const name = appName(mine.account);
  if (ok && ready) {
    Object.assign(mine, { state: 'done', title: `${name} is ready`, text: 'Your agents can use it again.' });
    if (home) {
      home.read().catch(() => {});
      setTimeout(() => { if (signing === mine) endSignIn(); }, 2600);
      return;
    }
    ui.toast(`${name} is signed in`, { app: { name, logo: mine.account.logo } });
  } else {
    Object.assign(mine, { state: 'problem', title: ok ? `${name} does not work yet` : `${name} is signed out`, text: ok ? `You are signed in, but ${name} did not show its tools. Try again.` : problem });
    if (home) return;
    if (problem) ui.toast(problem, { kind: 'err' });
  }
  signing = null;
}

const SIGN = { opening: 'loading', waiting: 'loading', done: 'done', problem: 'error' }; // what the infinity sign shows
function signInPanel() {
  const { account, state, text, job } = signing;
  const name = appName(account);
  const here = state === 'opening' && job && !job.win; // a phone: the page of the app opens in this tab
  return h`<div class="hm-in" data-key="sign-in:${account.id}"><div class="P" tabindex="-1"><div data-keep data-key="sign">${infinity({ state: SIGN[state], logo: account.logo, name, size: 'md' })}</div><p role="status">${here ? `Loop opens ${name}.` : text}</p><span class="ct">${
    state === 'done' ? btn('Done', { act: 'sign-end', kind: 'o' })
      : state === 'problem' ? h`${btn('Try again', { act: 'sign-again' })}${btn('Cancel', { act: 'sign-end', kind: 'g' })}`
        : h`${here ? '' : btn('Open it again', { act: 'sign-open', kind: 'o', disabled: state === 'opening' })}${btn('Cancel', { act: 'sign-end', kind: 'g' })}`
  }</span></div></div>`;
}

/* ---------- parts of the page ---------- */

/** "Codex used it 2 days ago and cannot use it now." */
function usedBy(use, overview) {
  const at = when(use.at);
  const time = at === 'Now' ? 'just now' : at === 'Yesterday' ? 'yesterday' : /ago$/.test(at) ? at : `on ${at}`;
  const agent = overview.agentKeys.find((a) => a.id === use.agentId)?.name || use.agentName || 'An agent';
  return `${agent} used it ${time} and cannot use it now.`;
}

/** One app that does not work, and that an agent used: the amber line. */
function brokenApp({ account, state, do: does, use }, app, overview) {
  const name = app.count > 1 && account.accountLabel ? `${account.accountLabel} ${app.name}` : app.name;
  const title = state === 'key' ? `The key of ${name} does not work` : `${name} is signed out`;
  return h`<div class="N" data-key="app:${account.id}">${logo({ name: app.name, logo: account.logo })}<div class="T"><b>${title}</b><s>${usedBy(use, overview)}</s></div>${btn(does, { act: 'need-app', data: { id: account.id } })}</div>`;
}

const chip = (agent, text) => h`<a class="A hm-ag ${agent.now ? 'now' : ''} ${agent.enabled === false ? 'off' : ''}" href="#agents/${encodeURIComponent(agent.id)}" data-key="agent:${agent.id}">${face(agent, 'mb')}<div class="T"><b>${agent.name}</b><s>${agent.now ? h`<span class="k">${text}</span>` : text}</s></div></a>`;

/** The agents, side by side. With more than five, in lines of four. */
function crewView(crew, noApps) {
  if (!crew.length) return list([row({ lead: tile('plus', 'ad'), title: 'Add an agent', sub: 'Claude Code, Codex, Cursor and more', href: '#agents/add', chev: true })]);
  const shown = crew.length > CHIPS ? crew.slice(0, CHIPS - 1) : crew;
  const more = crew.length - shown.length;
  return h`<div class="hm-st" data-size="${crew.length > 5 ? 'many' : crew.length < 5 ? 'few' : ''}">${shown.map((a) => chip(a, noApps && a.now ? 'Connected, no apps yet' : a.doing))}${more ? h`<a class="A hm-ag" href="#agents" data-key="more">${tile('more', 'c')}<div class="T"><b>${more} more</b><s>See all agents</s></div></a>` : ''}</div>`;
}

/** What a person pastes can be a key, so it is never in the address: it is pasted into the field of Add when that is open. */
function pasteInAdd(text, from) {
  let tries = 0;
  const wait = setInterval(() => {
    const field = document.querySelector('[data-ask]');
    if (field && field !== from && document.activeElement === field) {
      const data = new DataTransfer();
      data.setData('text/plain', text);
      const taken = !field.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
      if (!taken) document.execCommand('insertText', false, text);
      tries = 100;
    }
    if ((tries += 1) > 60) clearInterval(wait);
  }, 50);
}

const POPULAR = [['gmail', 'Gmail'], ['googlecalendar', 'Google Calendar', 'Calendar'], ['googledrive', 'Google Drive', 'Drive'], ['slack', 'Slack'], ['notion', 'Notion'], ['github', 'GitHub'], ['linear', 'Linear'], ['hubspot', 'HubSpot']];

/* ---------- the page ---------- */

export default async function page(root, ui, route) {
  let overview = ui.peek(OVERVIEW);
  let asks = ui.peek(APPROVALS);
  let waits = []; // accounts that wait for the sign-in of another person
  let billing = null; // the plan
  let apps = [];
  let needs = [];
  // Nothing on the page moves while the person looks at it: an app stays where it was, and so does an agent.
  let used = []; // the apps in use: their keys
  let order = []; // the agents: their ids
  let all = false; // the cards of all the apps in use
  let returned = ui.lastSignIn(); // a sign-in that came back in this same tab

  /* ----- what the page shows ----- */

  const field = () => (apps.length
    ? h`<div class="${PRIVATE}" data-key="ask">${askField({ placeholder: 'Add an app, or find anything' })}</div>`
    : h`<div class="hm-first ${PRIVATE}" data-key="first">${askField({ placeholder: 'Type an app, or paste a link, a key or a command' })}<div class="hm-pop"><p>Popular</p><div class="GR c4">${POPULAR.map(([id, name, short]) => appTile({ id, name: short || name, logo: knownLogo(id) }, { act: 'popular', add: true }))}</div></div></div>`);

  /** The accounts that an agent added, that are on, and whose name waits for the person: no agent sees them at startup (G3b-08). */
  const unnamed = (app) => app.accounts.filter((a) => a.namePending && a.enabled !== false && !a.lent);
  const named = () => apps.filter((app) => unnamed(app).length);
  const namedView = () => {
    const pending = named();
    if (!pending.length) return '';
    return h`${sec('Added by your agents', { note: pending.length })}${list(pending.map((app) => row({
      lead: logo(app), wrap: true, data: { key: `named:${app.key}` },
      title: `${unnamed(app)[0].addedBy?.name || 'An agent'} added ${app.name}`,
      sub: 'Hidden from agents at startup until you approve its name.',
      end: btn('Approve', { act: 'name-ok', size: 'sm', data: { id: app.id } }),
    })))}`;
  };

  const top = () => {
    const broken = needs.length === 1 && needs[0].kind === 'app' ? needs[0] : null;
    const questions = needs.filter((n) => n.ask).length;
    const rows = needRows(needs, overview);
    const mine = needs.filter((n) => n.kind !== 'link').length; // the links that wait for another person come last
    return h`${overview.settings?.paused ? need({ lead: tile('power', 'wb'), title: 'They cannot use Loop', end: btn('Let them work', { act: 'go-on' }) }) : ''}${
      signing ? signInPanel() : ''}${
      broken ? brokenApp(broken, appOf(apps, broken.id), overview)
        : h`${mine ? h`${sec('Needs you', { note: mine, cls: 'w', action: questions > 1 ? secAct('Say no to all', 'need-no-all') : '' })}${list(rows.slice(0, mine))}` : ''}${rows.length > mine ? h`${sec('Waits for others', { note: rows.length - mine })}${list(rows.slice(mine))}` : ''}`}${namedView()}`;
  };

  /** A card is amber only when its app needs the person: not for one more account that is signed out and that no agent uses. */
  const calm = (app) => (app.state === 'fix' && app.works && !app.fix.some((f) => needs.some((n) => n.id === f.account.id)) ? { ...app, state: 'works' } : app);

  const appsView = (cards, uses) => {
    const tiles = apps.filter((app) => !cards.includes(app));
    const bad = tiles.filter((app) => app.state === 'fix');
    // A fact the person can check (no agent used it in 30 days), not a claim about access: a profile may still give it to agents.
    const why = bad.every((app) => app.fix.every((f) => f.state === 'signin')) ? 'Signed out, not used in 30 days' : 'Does not work, not used in 30 days';
    return h`<section class="hm-s hm-use" data-key="use"${cards.length ? '' : h` hidden`}>${sec('Apps in use', { note: 'Your agents used these in the last 30 days', action: cards.length > CARDS ? secAct(all ? 'Show less' : `Show all ${cards.length}`, 'all') : '' })}<div class="GR c5">${(all ? cards : cards.slice(0, CARDS)).map((app) => appCard(calm(app), uses.get(app.key)))}</div></section><section class="hm-s" data-key="other"${tiles.length ? '' : h` hidden`}>${sec(cards.length ? 'Other apps' : 'Apps', { note: tiles.length, action: bad.length ? h`<span class="hm-why"><i class="D w"></i>${why}</span>` : '' })}<div class="GR tt c5">${tiles.map((app) => appTile(app))}</div></section>`;
  };

  const agentsView = (crew) => {
    const today = todayOf(overview);
    return h`<section class="hm-s" data-key="agents">${sec('Agents', { note: crew.length || '', action: crew.length && apps.length ? secLink(today ? thingsToday(today) : 'Activity', '#activity') : '' })}${crewView(crew, !apps.length)}</section>`;
  };

  const title = (crew, cards) => {
    if (signing) return signing.title;
    if (overview.settings?.paused) return 'All agents are stopped';
    if (needs.length) return needsTitle(needs);
    if (!apps.length) return 'What should your agents use?';
    if (!crew.length) return 'Add your first agent';
    const waiting = named();
    if (waiting.length) return waiting.length === 1 ? `Approve ${waiting[0].name}` : `${waiting.length} apps wait for your approval`;
    const silent = cards.filter((app) => app.state === 'fix' && !app.works);
    if (silent.length) return silent.length === 1 ? `${silent[0].name} does not answer` : `${silent.length} apps do not answer`;
    // "Everything works" only when it is true: an app that is signed out but unused is not a need, yet it is not working either.
    if (apps.some((app) => app.state === 'fix')) return "Your agents' apps work";
    return 'Everything works';
  };

  function draw() {
    if (!overview || !asks) return;
    if (returned) takeReturned();
    apps = appsOf(overview, { waits });
    needs = needsOf(overview, asks, { waits, billing }).filter((n) => !(n.kind === 'app' && n.id === signing?.account.id));
    const agents = agentsOf(overview).filter((a) => a.pending !== true || a.now); // an unused link is not an agent yet (Agents lists it apart)
    order = [...order.filter((id) => agents.some((a) => a.id === id)), ...agents.map((a) => a.id).filter((id) => !order.includes(id))];
    const crew = order.map((id) => agents.find((a) => a.id === id));
    const uses = new Map(apps.map((app) => [app.key, useOf(app, overview)]));
    if (!used.length) used = apps.filter((app) => app.on && uses.get(app.key).at).sort((a, b) => uses.get(b.key).at - uses.get(a.key).at).map((app) => app.key);
    const cards = used.map((key) => apps.find((app) => app.key === key)).filter(Boolean);
    const was = root.querySelector('.hm-top')?.offsetHeight;
    paint(root, sheet({ title: title(crew, cards), body: h`${field()}<div class="hm-top" data-key="top">${top()}</div>${agentsView(crew)}${apps.length ? appsView(cards, uses) : ''}` }));
    grow(root.querySelector('.hm-top'), was);
    const sign = root.querySelector('.hm-in .il');
    if (sign && sign.dataset.state !== SIGN[signing.state]) setInfinity(sign, SIGN[signing.state]);
    else if (sign) startInfinity(sign);
  }

  /** What is under the field comes and goes: the page under it slides. */
  function grow(box, from) {
    const to = box.offsetHeight;
    if (from === undefined || from === to || matchMedia(SLOW).matches) return;
    box.animate([{ height: `${from}px`, overflow: 'clip' }, { height: `${to}px`, overflow: 'clip' }], { duration: 240, easing: 'cubic-bezier(.2, .8, .2, 1)' });
  }

  async function read(kinds) {
    const justAsks = kinds?.size === 1 && kinds.has('approvals');
    [overview, asks] = await Promise.all([
      justAsks ? overview : ui.fresh(OVERVIEW),
      ui.fresh(APPROVALS).catch(() => asks || {}),
    ]);
    if (ui.isCurrent()) draw();
  }

  function readHosted() { // only a Loop on the web has sign-in links and a plan
    if (!ui.inAccount()) return;
    ui.api('/api/connect-links/pending').then((got) => { waits = got?.pending || []; draw(); }, () => {});
    ui.fresh('/api/billing').then((got) => { billing = got; draw(); }, () => {});
  }

  /* ----- an app opens in place ----- */

  const scope = () => root.querySelector('.sh-b');
  const askedApp = () => (location.hash.startsWith('#home?') ? new URLSearchParams(location.hash.slice(6)).get('app') : '');
  const open = (hit, id = hit.dataset.id, opts = {}) => openTile(hit, () => appPanel(ui, id, opts), {
    onClose: () => { if (askedApp() === id) history.replaceState(null, '', '#home'); },
  });

  /** #home?app=<account id> */
  async function openAsked(params) {
    const id = params.get('app');
    if (!appOf(apps, id)) await read().catch(() => {}); // it can be new
    const app = appOf(apps, id);
    if (!app) {
      ui.toast('This app is not in your Loop now.', { kind: 'err' });
      history.replaceState(null, '', '#home');
      return;
    }
    const find = () => root.querySelector(`[data-act=app][data-id="${CSS.escape(app.id)}"]`);
    if (!find()) { all = true; draw(); }
    const hit = find();
    const repair = params.get('repair') === '1';
    if (openIn(scope())?.hit === hit) {
      if (!repair) return;
      closeOpen(scope());
    }
    hit.scrollIntoView({ block: 'center' });
    open(hit, id, { repair, forAgent: params.get('forAgent') || '' });
  }

  /* ----- a sign-in ----- */

  function repair(id) {
    const { account, state } = needs.find((n) => n.kind === 'app' && n.id === id) || {};
    if (state !== 'signin') ui.go(`#home?app=${encodeURIComponent(id)}&repair=1`);
    else if (account.parentConnectionId) signInAgain(ui, account); // a hub does not tell Loop when the sign-in ends: Add knows how to ask it
    else signInHere(account);
  }
  function signInHere(account) {
    signIn(ui, account);
    root.querySelector('.hm-in .P')?.focus({ preventScroll: true });
  }

  function takeReturned() {
    const account = overview.mcps.find((m) => m.id === returned.id);
    if (account) {
      signing = { account, state: 'done', title: '', text: '', job: null };
      signInEnds(ui, returned);
    }
    returned = null;
  }

  /* ----- the field is the door of Add ----- */

  let left = false;
  function toAdd(text = '') {
    const to = text ? `#add?q=${encodeURIComponent(text)}` : '#add';
    if (left) location.replace(to);
    else ui.go(to);
    left = true;
    setTimeout(() => { left = false; }, 2000); // Add did not open
  }
  const inField = (e) => e.target instanceof Element && e.target.closest('.af');
  function takeAlong(field) {
    if (field.value.length < 20) toAdd(field.value);
    else { toAdd(); pasteInAdd(field.value, field); } // so much at once can be a key
  }
  root.addEventListener('mousedown', (e) => { // a finger: the click, so the keyboard of the phone opens
    if (!e.button && inField(e) && !matchMedia('(hover: none)').matches) toAdd();
  });
  root.addEventListener('click', (e) => { if (inField(e) && !left) toAdd(); });
  root.addEventListener('input', (e) => { if (inField(e) && !e.isComposing) takeAlong(e.target); });
  root.addEventListener('compositionend', (e) => { if (inField(e)) takeAlong(e.target); });
  root.addEventListener('keydown', (e) => { if (inField(e) && e.key === 'Enter' && !e.isComposing) takeAlong(e.target); });
  for (const kind of ['paste', 'drop']) {
    root.addEventListener(kind, (e) => {
      const text = inField(e) ? (e.clipboardData || e.dataTransfer)?.getData('text/plain') : '';
      if (!text) return;
      e.preventDefault();
      toAdd();
      pasteInAdd(text, e.target);
    });
  }

  /* ----- clicks ----- */

  acts(root, {
    app: (hit) => open(hit),
    all: () => { all = !all; draw(); },
    popular: (hit) => {
      const [id, name] = POPULAR.find(([one]) => one === hit.dataset.id);
      addApp(ui, { id, name, logo: knownLogo(id) });
    },
    'need-app': (hit) => repair(hit.dataset.id),
    'name-ok': (hit) => busy(hit, async () => {
      const app = appOf(apps, hit.dataset.id);
      if (!app) return;
      for (const a of unnamed(app)) await ui.send('POST', `/api/mcps/${encodeURIComponent(a.id)}/approve-name`, {});
      ui.toast(`${app.name} is approved. Your agents see it now.`);
      await read();
    }).catch((err) => ui.toast(err.message, { kind: 'err' })),
    'sign-open': () => signing?.job?.again(),
    'sign-again': () => signInHere(signing.account),
    'sign-end': endSignIn,
    'go-on': (hit) => busy(hit, async () => { await ui.send('PATCH', '/api/settings', { paused: false }); await read(); }).catch((err) => ui.toast(err.message, { kind: 'err' })),
  });
  wireNeeds(root, ui, { needs: () => needs, overview: () => overview, changed: () => { readHosted(); return read().catch(() => {}); } });

  /* ----- life ----- */

  const mine = { draw, read };
  home = mine;
  const clock = setInterval(() => { if (!document.hidden) draw(); }, 30000); // "Now" and "5 minutes ago" go on
  ui.onLeave(() => {
    clearInterval(clock);
    if (home === mine) home = null;
  });
  draw();
  if (overview && asks) read().catch(() => {});
  else await read();
  readHosted();
  if (!apps.length) ui.load('/api/catalog', () => {}).catch(() => {}); // a click on a popular app knows at once what to do

  return {
    shown() {
      startInfinity(root);
      if (route.params.get('app')) openAsked(route.params);
    },
    route(next) {
      route = next;
      if (next.params.get('app')) openAsked(next.params);
      else if (!closeOpen(scope())) window.scrollTo({ top: 0, behavior: 'smooth' });
      return true;
    },
    refresh(kinds) {
      if (kinds.has('all') && !openIn(scope())) { // the person comes back to Loop: the newest first
        used = [];
        order = [];
      }
      if (kinds.has('apps') || kinds.has('all')) readHosted();
      return read(kinds).catch(() => {});
    },
    busy: () => signing?.state === 'opening' || signing?.state === 'waiting',
  };
}
