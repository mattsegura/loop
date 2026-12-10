// The page of the agents (#agents): who works for the person, the profiles, the newest notes and the computers.
// An agent (ui/agents-one.js) and a computer (ui/agents-computers.js) open in place. "Add an agent", "Text your
// agents" and "Add a computer" are pages of their own.
import { acts, askField, btn, busy, chip, closeOpen, day, face, h, list, need, newCard, openRow, openTile, paint, plural, profileCard, row, sec, secLink, sheet, tile, when } from './kit.js';
import { GENERAL, agentsOf, appsOf, computersOf, isGeneral, loosePrograms, profileName, profilesOf } from './facts.js';
import { agentPanel, endsIn, isOut, programPanel } from './agents-one.js';
import { HERE, addComputer, computerPanel, computerRow } from './agents-computers.js';
import { kindFace, kindsFor } from './agents-kinds.js';
import { frame } from './shell.js';

const OVERVIEW = '/api/overview';
const APPROVALS = '/api/approvals';
const NOTES = '/api/memory';
const MANY = 14; // more agents or profiles than this: the page shows the first ones, and a tile with the rest
const FEW = 10;
const OWN_PAGE = ['add', 'text', 'add-computer'];
const RESERVED = [...OWN_PAGE, 'computer', 'computers'];

export default async function agents(root, ui, route) {
  // The pages that add something light the + of the menu: it closes them.
  const asAdd = () => frame({ nav: 'add', back: ui.backLink || null, close: '#agents' });
  if (route.sub === 'add') return (await import('./agents-add.js')).default(root, ui, route, { asAdd });
  if (route.sub === 'text') return (await import('./agents-text.js')).default(root, ui, route);
  if (route.sub === 'add-computer') return addComputer(root, ui, route, { asAdd });
  return allAgents(root, ui, route);
}

/* ---------- words ---------- */

const NUMBER = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten'];
const some = (n, what) => `${NUMBER[n] || n} agents ${what}`;
const asking = (my) => [...(my.asks?.pending || []), ...(my.asks?.stoppedAgents || [])];
const waiting = (my) => [...new Map(asking(my).map((p) => [p.agentId || p.agentName, p.agentName || 'An agent'])).values()];

function headline(my) {
  if (my.overview.settings?.paused) return 'All agents are stopped';
  const waits = waiting(my);
  if (waits.length) return waits.length === 1 ? `${waits[0]} waits for you` : some(waits.length, 'wait for you');
  const work = my.agents.filter((a) => a.now);
  if (work.length) return work.length === 1 ? `${work[0].name} is at work` : some(work.length, 'are at work');
  if (!my.agents.length) return 'Add your first agent';
  const on = my.agents.filter((a) => a.enabled !== false);
  if (!on.length) return my.agents.length === 1 ? `${my.agents[0].name} is off` : 'Your agents are off';
  const connected = on.filter((a) => Boolean(a.lastSeenAt));
  if (!connected.length) return on.length === 1 ? `Waiting for ${on[0].name} to connect` : `${on.length} agents waiting to connect`;
  const pending = on.length - connected.length;
  if (pending) return `${connected.length === 1 ? connected[0].name : `${connected.length} agents`} connected · ${pending} waiting`;
  return connected.length === 1 ? `${connected[0].name} works for you` : some(connected.length, 'work for you');
}

const plain = (text) => String(text || '').replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[*_`>#]+/g, '').replace(/^\s*[-+]\s+/, '').trim();
const noteText = (n) => plain(String(n.content || '').split('\n').find((line) => plain(line))) || plain(n.title) || 'A note';
const newest = (notes) => [...notes].sort((a, b) => Date.parse(b.updatedAt || b.createdAt) - Date.parse(a.updatedAt || a.createdAt));
/** Short text is the start of a word, longer text can be anywhere. */
const matches = (q, ...texts) => texts.some((t) => ` ${String(t || '').toLowerCase()}`.includes(q.length < 3 ? ` ${q}` : q));

/* ---------- the parts of the page ---------- */

/** The profile of an agent or a note. General, and a profile that was deleted, have no chip. */
const profileChip = (my, id) => (profilesOf(my.overview).some((p) => p.id === id) ? chip(profileName(id, my.overview)) : '');

function agentTile(my, a) {
  const line = a.enabled === false ? a.doing
    : my.waits.has(a.id) ? h`<span class="w">Waits for you</span>`
      : a.now ? h`<span class="k">${a.doing}</span>`
        : a.ephemeral ? endsIn(a) : isOut(a) && a.lastSeenAt ? 'Signed out' : a.doing;
  return h`<button type="button" class="TL hz ${a.enabled === false ? 'ag-off' : ''}" data-act="agent" data-id="${a.id}" data-key="agent:${a.id}" aria-expanded="false">${face(a, 'mb', { now: a.now })}<span class="T"><b>${a.name}</b><s>${line}</s></span>${profileChip(my, a.profile)}</button>`;
}
/** The agent never called Loop, it is on, and nothing waits for it: its connect link is not used yet. */
const isPending = (my, a) => a.pending === true && a.enabled !== false && !a.now && !my.waits.has(a.id) && !a.ephemeral;
const linkTile = (my, a) => h`<button type="button" class="TL hz ds" data-act="agent" data-id="${a.id}" data-key="agent:${a.id}" aria-expanded="false">${face(a, 'mb')}<span class="T"><b>${a.name}</b><s>Link not used yet</s></span>${profileChip(my, a.profile)}</button>`;
function programTile(p) {
  const line = p.signIn ? h`<span class="w">Did not finish</span>` : p.lastSeenAt ? when(p.lastSeenAt) : 'Not connected yet';
  return h`<button type="button" class="TL hz" data-act="program" data-id="${p.key}" data-key="program:${p.key}" aria-expanded="false">${face(p, 'mb')}<span class="T"><b>${p.name || 'An agent'}</b><s>${line}</s></span></button>`;
}
const kindTile = (k) => h`<a class="TL hz" href="#agents/add/${k.id}" data-key="kind:${k.id}">${face(kindFace(k), 'mb')}<span class="T"><b>${k.name}</b><s>Add it</s></span></a>`;
const addTile = (text, href) => h`<a class="TL hz ds" href="${href}" data-key="add"><i class="I c ad plus" aria-hidden="true"></i><span class="T li"><b>${text}</b></span></a>`;
const restTile = (n, act) => h`<button type="button" class="TL hz" data-act="${act}" data-key="rest"><i class="I c more" aria-hidden="true"></i><span class="T li"><b>${n} more</b></span></button>`;

/** The profiles as cards: General first, then the ones with agents. Many of them are in the order of their names. */
function cardsOf(my) {
  const on = my.agents.filter((a) => a.enabled !== false);
  const card = (id, name, facts, its) => ({ id, name, facts, agents: its, now: its.some((a) => a.now), href: `#profiles/${encodeURIComponent(id)}` });
  const own = profilesOf(my.overview).map((p) => {
    const apps = my.apps.filter((app) => app.accounts.some((a) => (a.profiles || []).includes(p.id))).length;
    const skills = p.counts?.skills || 0;
    return card(p.id, p.name, [apps && plural(apps, 'app'), skills && plural(skills, 'skill')].filter(Boolean).join(', ') || 'Nothing in it yet', on.filter((a) => a.profile === p.id));
  });
  const place = (c) => (own.length > 8 ? 0 : on.findIndex((a) => a.profile === c.id) + 1 || 1e6); // the agents are in the order of their last work
  own.sort((a, b) => place(a) - place(b) || a.name.localeCompare(b.name, 'en', { sensitivity: 'base', numeric: true }));
  return [card(GENERAL, 'General', 'Every app, every skill', on.filter((a) => isGeneral(a.profile))), ...own];
}

const noteRow = (my, n) => row({
  lead: tile('note'),
  title: noteText(n),
  sub: [n.writtenBy === 'Owner' ? 'You' : n.writtenBy, day(n.updatedAt || n.createdAt)].filter(Boolean).join(', '),
  end: profileChip(my, n.profile),
  href: `#memory/${encodeURIComponent(n.id)}`,
  data: { key: `note:${n.id}` },
  strong: false,
});
const loadingRow = h`<div class="R"><i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div><div class="SK sk-2"></div></div></div>`;

const section = (key, head, body) => h`<section class="ag-sec" data-key="${key}">${head}${body}</section>`;

/* ---------- the page ---------- */

async function allAgents(root, ui, route) {
  // What the panels use too: what Loop has, and how to draw and load it again.
  const my = {
    ui, overview: null, asks: ui.peek(APPROVALS) || null, notes: ui.peek(NOTES)?.notes || null, sets: null,
    agents: [], programs: [], apps: [], waits: new Set(),
    saving: new Map(), // the id of an agent → its changes that are not saved yet
    panel: null, // what is open: { key, at, draw, refresh }
    draw, reload,
  };
  let q = ''; // the text in the field
  let every = false; // all agents and profiles, when there are many
  let order = []; // the order of the agents, which stays the same while one is open

  function take() {
    const o = my.overview;
    my.apps = appsOf(o);
    my.programs = loosePrograms(o);
    my.waits = new Set(asking(my).map((p) => p.agentId));
    my.agents = agentsOf({ ...o, agentKeys: (o.agentKeys || []).map((a) => (my.saving.has(a.id) ? { ...a, ...my.saving.get(a.id) } : a)) });
    if (o.settings?.paused) my.agents = my.agents.map((a) => (a.enabled === false ? a : { ...a, now: false, doing: 'Stopped' }));
    if (my.panel) my.agents.sort((a, b) => (order.indexOf(a.id) + 1 || 1e6) - (order.indexOf(b.id) + 1 || 1e6));
    order = my.agents.map((a) => a.id);
  }

  /* ----- drawing ----- */

  function agentsPart() {
    const kinds = kindsFor(my.overview.endpoint);
    if (q) {
      const its = [...my.agents.filter((a) => matches(q, a.name, isGeneral(a.profile) ? '' : profileName(a.profile, my.overview))).map((a) => agentTile(my, a)),
        ...my.programs.filter((p) => matches(q, p.name)).map(programTile)];
      const fit = kinds.filter((k) => matches(q, k.name)).slice(0, 5).map(kindTile);
      return [
        its.length ? section('agents', sec('Agents', { note: its.length }), h`<div class="GR c3 m1">${its}</div>`) : '',
        section('new', sec('Add an agent'), h`<div class="GR c3 m1">${fit}${fit.length ? '' : addTile(`Add “${q}”`, `#agents/add/other?name=${encodeURIComponent(input().value.trim())}`)}</div>`),
      ];
    }
    // An agent whose link was never used is not an agent yet: it waits apart, and the count leaves it out.
    const real = my.agents.filter((a) => !isPending(my, a));
    const links = my.agents.filter((a) => isPending(my, a));
    const all = [...real.map((a) => agentTile(my, a)), ...my.programs.map(programTile)];
    const shown = every || all.length <= MANY ? all : all.slice(0, FEW);
    return [
      section('agents', sec('Agents', { note: real.length || '', action: all.length ? secLink('Activity', '#activity') : '' }),
        h`<div class="GR c3 m1">${shown}${all.length ? '' : kinds.slice(0, 5).map(kindTile)}${shown.length < all.length ? restTile(all.length - shown.length, 'every') : ''}${addTile(all.length ? 'Add an agent' : 'Another agent', '#agents/add')}</div>`),
      links.length ? section('links', sec('Links not used yet', { note: links.length }), h`<div class="GR c3 m1">${links.map((a) => linkTile(my, a))}</div>`) : '',
    ];
  }

  function profilesPart() {
    const all = cardsOf(my).filter((c) => !q || matches(q, c.name));
    if (!all.length) return '';
    const shown = q || every || all.length <= MANY ? all : all.slice(0, FEW);
    return section('profiles', sec('Profiles', { note: q || all.length > 9 ? all.length : 'What each group of agents can use', action: q ? '' : secLink('New profile', '#profiles/new') }),
      h`<div class="GR c3">${shown.map(profileCard)}${shown.length < all.length ? newCard({ title: `${all.length - shown.length} more`, text: 'Show all profiles', act: 'every' }) : ''}${q ? '' : newCard({ title: 'New profile', text: 'Name it, or paste a link', href: '#profiles/new' })}</div>`);
  }

  function notesPart() {
    if (q) {
      const hits = newest((my.notes || []).filter((n) => matches(q, n.title, n.content)));
      return hits.length ? section('notes', sec('What they remember', { note: plural(hits.length, 'note'), action: hits.length > 5 ? secLink('All notes', '#memory') : '' }), list(hits.slice(0, 5).map((n) => noteRow(my, n)))) : '';
    }
    const n = my.notes?.length;
    return section('notes', sec('What they remember', { note: n ? plural(n, 'note') : '', action: n === 0 ? '' : secLink('All notes', '#memory') }),
      list(!my.notes ? [loadingRow, loadingRow, loadingRow] : n ? newest(my.notes).slice(0, 3).map((x) => noteRow(my, x))
        : row({ lead: tile('note'), title: 'No notes yet', sub: 'Your agents write them as they work.', href: '#memory', chev: true })));
  }

  function computersPart() {
    if (Array.isArray(my.overview.connectDevices)) {
      const all = computersOf(my.overview).filter((d) => !q || matches(q, d.name));
      if (q && !all.length) return '';
      return section('computers', sec('Computers', { note: all.length || '', action: q ? '' : secLink('Add a computer', '#agents/add-computer') }),
        list(all.length ? all.map((d) => computerRow(my, d)) : row({ lead: tile('mac'), title: 'No computers paired', sub: 'Agents still connect from any computer. Pair one so they can use the apps on it.', href: '#agents/add-computer', chev: true })));
    }
    if (q || !ui.onThisMac() || typeof my.overview.localConnectLinked !== 'boolean') return '';
    const cloud = String(my.overview.cloudWorkspaceUrl || ''); // this is a Loop on a computer
    return section('computers', sec('Computers'), list(my.overview.localConnectLinked
      ? row({ lead: tile('mac'), title: HERE, sub: 'It is in your Loop on the internet.', end: /^https:\/\//.test(cloud) ? btn('Open', { href: cloud, size: 'sm' }) : '' })
      : row({ lead: tile('mac'), title: `${HERE} is not in your Loop`, sub: 'Make a code in your Loop. Then type it here.', end: btn('Type the code', { href: '#agents/add-computer', size: 'sm' }) })));
  }

  function draw() {
    take();
    paint(root, sheet({
      title: headline(my),
      body: h`${askField({ placeholder: 'Add an agent, or find one' })}${my.overview.settings?.paused ? need({ lead: tile('power', 'wb'), title: 'They cannot use Loop', sub: 'You stopped them all.', end: btn('Let them work', { act: 'resume', size: 'sm' }) }) : ''}${agentsPart()}${profilesPart()}${notesPart()}${computersPart()}`,
    }));
    my.panel?.draw();
  }

  /* ----- loading ----- */

  async function reload() {
    my.overview = await ui.fresh(OVERVIEW);
    if (ui.isCurrent()) draw();
  }
  const loadAsks = () => ui.load(APPROVALS, (got) => { my.asks = got; draw(); }).catch(() => {});
  const loadNotes = () => ui.load(NOTES, (got) => { my.notes = got.notes || []; draw(); }).catch(() => { my.notes ||= []; draw(); });
  function loadSets() { // which accounts an agent with a set of its own can use
    if (!my.sets && my.agents.some((a) => a.accessSet)) ui.load('/api/access-sets', (got) => { my.sets = got.sets || []; draw(); }).catch(() => {});
  }

  /* ----- what is open ----- */

  const scope = () => root.querySelector('.sh-b');
  const hitOf = (key) => [...root.querySelectorAll('[data-act=agent], [data-act=computer]')].find((x) => `${x.dataset.act}:${x.dataset.id}` === key);
  function open(hit) {
    const { act, id } = hit.dataset;
    const make = () => {
      const panel = act === 'agent' ? agentPanel(my, id) : act === 'program' ? programPanel(my, id) : computerPanel(my, id);
      const at = act === 'computer' ? `/computer/${encodeURIComponent(id)}` : act === 'agent' && !RESERVED.includes(id) ? `/${encodeURIComponent(id)}` : '';
      my.panel = { ...panel, key: `${act}:${id}`, at };
      return panel.el;
    };
    (act === 'computer' ? openRow : openTile)(hit, make, { onClose: () => { my.panel = null; place(); } });
    place();
  }
  // The address says what is open. It changes one time for each click: an address that comes twice draws the whole page again.
  let placing = 0;
  function place() {
    clearTimeout(placing);
    placing = setTimeout(() => {
      const want = `#agents${my.panel?.at || ''}`;
      if (ui.isCurrent() && location.hash !== want) location.replace(want);
    });
  }
  /** Opens what the address says. */
  function show({ path: [sub = '', id = ''] }) {
    const key = sub === 'computer' ? `computer:${id}` : sub && sub !== 'computers' ? `agent:${sub}` : '';
    if (!key) {
      closeOpen(scope());
      if (sub === 'computers') root.querySelector('[data-key=computers]')?.scrollIntoView({ block: 'center' });
      return;
    }
    const more = () => { if (key === `agent:${sub}` && id === 'more') my.panel?.more?.(); };
    if (my.panel?.key === key) { more(); place(); return; }
    if (!hitOf(key)) { every = true; find(''); } // it is one of many, or the field hides it
    const hit = hitOf(key);
    if (hit) { open(hit); more(); return; }
    ui.toast(sub === 'computer' ? 'This computer is not in your Loop now.' : 'This agent is not in your Loop now.', { kind: 'err' });
    place();
  }

  /* ----- the field ----- */

  const input = () => root.querySelector('[data-ask]');
  function find(text) {
    q = text.trim().toLowerCase();
    if (!q) input().value = '';
    draw();
  }
  root.addEventListener('input', (e) => { if (e.target.matches('[data-ask]')) find(e.target.value); });
  root.addEventListener('keydown', (e) => {
    if (!e.target.matches('[data-ask]')) return;
    if (e.key === 'Enter' && q) scope().querySelector('.ag-sec :is(.TL, .pfc, .hit)')?.click();
    if (e.key === 'Escape' && input().value) { e.preventDefault(); find(''); }
  });

  acts(root, {
    agent: open,
    program: open,
    computer: open,
    every: () => { every = true; draw(); },
    'ask-clear': () => { find(''); input().focus(); },
    resume: (hit) => busy(hit, () => ui.send('PATCH', '/api/settings', { paused: false }).then(reload)).catch((err) => ui.toast(err.message, { kind: 'err' })),
  });

  /* ----- life ----- */

  await ui.load(OVERVIEW, (got) => { my.overview = got; draw(); });
  loadAsks();
  loadNotes();
  loadSets();
  // "Now" and "5 minutes ago" go on. Loop gives no sign when a computer goes on or off, so it is asked too.
  const clock = setInterval(() => {
    if (document.hidden) return;
    if (!computersOf(my.overview).length) { draw(); return; }
    ui.fresh('/api/connect/devices').then((got) => { my.overview = { ...my.overview, connectDevices: got.devices }; }, () => {}).then(() => ui.isCurrent() && draw());
  }, 30000);
  let soon = 0;

  return {
    shown: () => show(route),
    route(next) {
      if (OWN_PAGE.includes(next.sub)) return false;
      show(next);
      return true;
    },
    refresh(kinds) {
      if (kinds.has('all') || kinds.has('approvals')) loadAsks();
      if (kinds.has('all') || kinds.has('memory')) loadNotes();
      clearTimeout(soon);
      soon = setTimeout(() => {
        reload().then(loadSets, () => {});
        my.panel?.refresh();
      }, [...kinds].every((k) => k === 'activity') ? 2000 : 0);
    },
    destroy() {
      clearInterval(clock);
      clearTimeout(soon);
      clearTimeout(placing);
    },
  };
}
