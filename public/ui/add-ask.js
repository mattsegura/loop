// The one field of Loop (#add, C1, C2, B4, C6): it finds what is in this Loop, adds an app with one click, and
// understands what a person pastes. A secret lives in this module until it is saved: the field shows dots.
import { SOURCES, THIS_MAC, whoHas, worthALook } from './add-found.js';
import { understand } from './add-paste.js';
import { pasted } from './add-pasted.js';
import { CATALOG, OVERVIEW, addApp, anotherAccount, canHaveMore, sendLink, signInAgain } from './add-works.js';
import { knownLogo } from './facts.js';
import { find, inLoop, notInLoop } from './find.js';
import { PRIVATE, acts, appTile, btn, busy, face, h, icon, lk, logo, paint, personFace, plural, tile } from './kit.js';

const HINT = globalThis.matchMedia?.('(max-width: 600px)').matches ? 'Type an app, or paste a link' : 'Type an app, or paste a link, a key or a command';
const ELSE = [['bot', 'Agent', '#agents/add'], ['file', 'Skill', '#skills/add'], ['key', 'Secret', '#vault/add'], ['note', 'Note', '#memory/add'], ['user', 'Person', '#settings/people'], ['mac', 'Computer', '#agents/add-computer']];

let given = ''; // a text of another page, for the field
/** Opens the page with this text in its field. */
export function startAsk(ui, text) { given = text; ui.go('#add'); }

export default async function ask(root, ui, route) {
  const got = { overview: ui.peek(OVERVIEW), catalog: ui.peek(CATALOG) };
  const hubApps = new Map(); // what Composio and treg have
  const s = {
    text: '', // what the field says (never a secret)
    paste: null, // what Loop understands from it (add-paste.js), when it is more than words
    hidden: false, // the field shows the mask of a secret
    items: [],
    on: 0,
    at: '', // the key of the row that is on
    card: null, // a question in place of the rows
    waits: null, // the secrets that the question is about
    asking: false, // the name of the person who gets a link
    looking: false, // Composio has not answered yet
    gone: false,
  };
  const lead = { logo: (v) => logo(v), face: (v) => face(v), tile: (v) => tile(v), person: (v) => personFace(v) };

  /* ---------- what Loop finds ---------- */

  let made = null; // what can be found, made again when an answer is new
  const things = () => (made ||= { have: inLoop(got), add: notInLoop({ overview: got.overview, catalog: got.catalog, hubApps: [...hubApps.values()] }) });
  const set = (key, value) => { got[key] = value; made = null; draw(); };

  const rowOf = (hit) => ({
    key: hit.key,
    lead: lead[hit.lead?.[0] || 'logo'](hit.lead?.[1] || hit),
    name: hit.name,
    sub: hit.sub,
    act: hit.kind === 'add' ? (hit.from?.ready ? 'Add' : 'Connect') : hit.act || 'Open',
    quiet: hit.kind !== 'add' && !hit.account,
    add: hit.kind === 'add' ? hit : null,
    run: hit.kind === 'add' ? () => start(() => addApp(ui, hit)) : hit.account ? () => start(() => signInAgain(ui, hit.account)) : () => ui.go(hit.href),
  });
  /** A sign-in starts in the click. Back from it, the field has the same words. */
  function start(fn) {
    if (s.text && !s.paste) history.replaceState(null, '', `#add?q=${encodeURIComponent(s.text)}`);
    fn();
  }
  const moreOf = (hit) => ({
    key: `more:${hit.app.id}`, lead: logo(hit.app), name: `Another ${hit.app.name} account`, sub: hit.app.count > 1 ? `You have ${plural(hit.app.count, 'account')}` : 'For work, for home, or for a client', act: 'Connect', run: () => start(() => anotherAccount(ui, hit.app.main)),
  });
  const said = () => { const text = s.text.trim(); return text.length > 40 ? `${text.slice(0, 38)}…` : text; };
  const newSkill = () => ({ key: 'new:skill', lead: tile('plus', 'ad'), name: `New skill with the name “${said()}”`, sub: 'You write it, or an agent does', act: 'Open', quiet: true, run: () => ui.go(`#skills/add?q=${encodeURIComponent(s.text.trim())}`) });

  /** { groups: [{ label, items }], mode }: 'add' = the first thing is an app to add (C2), 'find' = it is in this Loop (B4). */
  function results() {
    const { have, add } = things();
    const mine = find(have, s.text, 6);
    const more = find(add, s.text, mine.length ? 4 : 6);
    const top = (list) => list[0]?.score || 0;
    if (!mine.length && !more.length) return { groups: [{ label: '', items: [] }], mode: 'none' };
    if (top(more) > top(mine)) return { mode: 'add', groups: [{ label: '', items: more.map(rowOf) }, { label: 'In your Loop', items: mine.map(rowOf) }] };
    const rows = mine.map(rowOf);
    if (mine[0].kind === 'app' && mine[0].score > 88 && canHaveMore(mine[0].app.main)) rows.splice(1, 0, moreOf(mine[0]));
    return { mode: 'find', groups: [{ label: '', items: rows }, { label: more.length ? 'Not in your Loop yet' : '', items: [...more.map(rowOf), newSkill()] }] };
  }
  const nothing = () => [
    newSkill(),
    { key: 'new:note', lead: tile('note', 'ad'), name: 'Save it as a note', sub: 'Your agents read it', act: 'Open', quiet: true, run: () => ui.go(`#memory/add?q=${encodeURIComponent(s.text.trim())}`) },
    { key: 'own', lead: tile('link', 'ad'), name: 'Add your own app', sub: 'With its link, an API description or a command', act: 'Open', quiet: true, run: () => ui.go('#add/own') },
  ];

  /* ---------- the page ---------- */

  const field = () => h`<label class="af ${PRIVATE}"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/></svg><input type="search" data-ask data-focus placeholder="${HINT}" aria-label="What do you need?" role="combobox" aria-autocomplete="list" aria-expanded="${String(s.items.length > 0)}" aria-controls="ad-list"${s.items[s.on] ? h` aria-activedescendant="ad-r${s.on}"` : ''} autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="go"><span class="af-k" aria-hidden="true">⌘ K</span><button type="button" class="J close af-x" data-act="clear" aria-label="Clear"></button></label>`;

  const label = (text, end = '') => h`<div class="ad-k" role="presentation" data-key="label:${text}"><span>${text}</span>${end}</div>`;
  function open() {
    const { add } = things();
    const ready = got.overview && got.catalog;
    const tiles = add.slice(0, 8);
    const found = got.sources ? worthALook(got.sources) : []; // what the agents of this computer have (C8)
    return h`<div class="XB" data-key="start">
      ${label('Popular apps', h`<a href="#apps">All apps</a>`)}
      <div class="GR c4 m2 ad-g">${ready ? tiles.map((t) => appTile({ id: t.id, key: t.id, name: t.tile, logo: t.logo }, { act: 'tile', add: true })) : Array.from({ length: 8 }, () => h`<span class="apt add"><i class="SK"></i></span>`)}</div>
      ${found.length ? h`${label(`Found on ${THIS_MAC}`)}<div class="R st ad-found">${logo({ name: found[0].name, logo: knownLogo(found[0].id) })}<div class="T wr"><b>${found.length > 1 ? `${found[0].name} and ${found.length - 1} more` : found[0].name}</b><s>${whoHas(found)}</s></div>${btn('Look', { href: '#add/found', kind: 'o', size: 'sm' })}</div>` : ''}
      ${label('Something else')}
      <div class="GR c6 m3 ad-g">${ELSE.map(([ic, name, href]) => h`<a class="ad-o" href="${href}">${icon(ic)}${name}</a>`)}</div>
    </div>`;
  }
  const button = (item, on, mode) => {
    if (!item.act) return '';
    const cls = mode === 'find' ? 'sm' : '';
    if (on) return h`<span class="B ${cls}">${item.act}${icon('enter')}</span>`;
    if (item.quiet) return mode === 'find' ? '' : h`<span class="B g">${item.act}</span>`;
    return h`<span class="B o ${cls}">${item.act}</span>`;
  };
  function rows(groups, mode) {
    let i = -1;
    return h`<div class="XB" id="ad-list" role="listbox" aria-label="What Loop found" data-key="list">${groups.map(({ label: text, items }) => (items.length ? h`${text ? label(text) : ''}${items.map((item) => {
      i += 1;
      return h`<div class="R ad-r ${i === s.on ? 'on' : ''}" id="ad-r${i}" role="option" aria-selected="${String(i === s.on)}" data-act="pick" data-i="${i}" data-key="${item.key}">${item.lead}<div class="T"><b>${item.name}</b>${item.sub ? h`<s>${item.sub}</s>` : ''}</div>${button(item, i === s.on, mode)}</div>`;
    })}` : ''))}</div>`;
  }
  const card = ({ lead: pic, title, text = '', code = '', buttons = '', form = '' }) => h`<div class="ad-q ${code ? PRIVATE : ''}" data-key="card" role="group" aria-label="${title}">${pic}<div class="T wr"><b>${title}</b>${text ? h`<s>${text}</s>` : ''}${code ? h`<code class="mo">${code}</code>` : ''}${form}${buttons ? h`<span class="BS">${buttons}</span>` : ''}</div></div>`;

  function foot(mode) {
    if (mode === 'paste') return '';
    const top = s.items[s.on]?.add;
    if (mode === 'add' && top) {
      if (s.asking) return h`<form class="ad-ft ad-who" data-form="send" data-key="foot"><label class="IN"><input name="who" placeholder="Their name" aria-label="The name of the person" autocomplete="off" maxlength="60"></label>${btn('Make the link', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'send-no', kind: 'g', size: 'sm' })}</form>`;
      const send = got.people && got.people.available !== false && top.id !== 'composio' && !top.from?.key && !top.from?.ready;
      return h`<div class="ad-ft" data-key="foot">${send ? h`Is it the account of another person?${lk('Send them a link', 'send')}` : ''}<span class="ad-e">Enter ${top.from?.ready ? 'adds' : 'connects'} ${top.name}</span></div>`;
    }
    return h`<div class="PF ad-keys" data-key="foot"><span class="fx"><span class="KB">↑</span><span class="KB">↓</span>to move</span><span class="fx"><span class="KB">Enter</span>to open</span><span class="fx z"><span class="KB">Esc</span>to close</span></div>`;
  }

  function draw() {
    if (s.gone) return;
    let body;
    let mode = '';
    s.items = [];
    const typed = s.text.trim() || s.paste;
    if (!typed) body = open();
    else {
      let res = { groups: [], mode: 'find', card: null };
      if (s.paste) res = paste.results(s.paste);
      else {
        res = results();
        if (res.mode === 'none') {
          res = s.looking ? { mode: 'find', groups: [], wait: true } : {
            mode: 'find',
            groups: [{ label: '', items: nothing() }],
            card: { lead: tile('search'), title: `Loop does not know “${said()}”`, text: 'Paste its link. Or ask an agent to connect it.', buttons: btn('Copy a prompt', { act: 'prompt', size: 'sm' }) },
          };
        }
      }
      mode = res.mode;
      const asked = s.card || res.card;
      s.items = s.card ? [] : res.groups.flatMap((g) => g.items);
      const kept = s.items.findIndex((item) => item.key === s.at);
      s.on = kept >= 0 ? kept : asked ? -1 : 0; // a question has no row that Enter takes
      body = h`${asked ? h`<div class="XB" data-key="ask">${card(asked)}</div>` : ''}${s.items.length ? rows(res.groups, mode) : ''}${res.wait ? h`<div class="XB" data-key="wait"><div class="R st"><i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div><div class="SK sk-2"></div></div></div><span class="sr-only" role="status">Loop looks for it</span></div>` : ''}${s.card ? '' : foot(mode)}`;
    }
    const line = s.items.length ? `${plural(s.items.length, 'result')}. ${s.items[s.on]?.name || ''}` : '';
    paint(root, h`<div class="sh"><h1 class="sh-h" tabindex="-1">What do you need?</h1><div class="sh-b"><div class="X ad-x" data-top="${mode}"><div class="XH">${field()}</div>${body}</div><span class="sr-only" role="status">${typed ? line : ''}</span></div></div>`);
  }

  /* ---------- the field ---------- */

  const input = () => root.querySelector('[data-ask]');
  let soon = 0;
  let turn = 0;
  const answers = new Map(); // words → true, when the hubs answered them

  /** Composio has 1,500 apps and gives them by search: one question for the words, when the person stops for a moment. */
  function askHubs() {
    clearTimeout(soon);
    const q = s.text.trim().toLowerCase();
    const hubs = (got.overview?.mcps || []).filter((m) => m.isHubParent && m.hubProvider === 'composio' && m.enabled !== false);
    s.looking = !s.paste && q.length > 1 && hubs.length > 0 && !answers.has(q);
    if (!s.looking) return;
    const mine = (turn += 1);
    soon = setTimeout(async () => {
      await Promise.all(hubs.map((hub) => hubList(hub, `?q=${encodeURIComponent(q)}&limit=12`)));
      answers.set(q, true);
      if (mine !== turn || s.gone) return;
      s.looking = false;
      draw();
    }, 120);
  }
  async function hubList(hub, query) {
    try {
      const { apps = [] } = await ui.api(`/api/mcps/${encodeURIComponent(hub.id)}/hub/apps${query}`);
      for (const a of apps) hubApps.set(`${hub.id}:${a.app}`, { ...a, hub: hub.id });
      made = null;
    } catch { /* the rest is found all the same */ }
  }

  function changed() {
    s.at = '';
    s.on = 0;
    s.card = null;
    s.waits = null;
    s.asking = false;
    askHubs();
    draw();
  }
  /** Puts something in the field. */
  function take(text, thing) {
    clearTimeout(dots);
    s.paste = thing;
    s.text = thing?.mask ? '' : text;
    s.hidden = Boolean(thing?.mask);
    input().value = thing?.mask || text.replace(/\s+/g, ' ').slice(0, 2000);
    if (thing?.mask && location.hash !== '#add') history.replaceState(null, '', '#add');
    paste.begin(thing);
    changed();
    root.querySelector('.ad-form input')?.focus(); // "What is this key for?"
  }
  let dots = 0;
  /** A secret that was typed letter by letter: the field shows its mask now. */
  function hide() {
    clearTimeout(dots);
    if (!s.paste?.mask) return;
    s.hidden = true;
    input().value = s.paste.mask;
  }
  function typed({ data, inputType = '' }) {
    if (s.hidden) { clear(); return; } // a change of the mask takes the secret away
    const { value } = input();
    const thing = understand(value);
    const byHand = data?.length === 1 || inputType.startsWith('delete');
    if (thing?.mask && !byHand) { take(value, thing); return; }
    s.text = thing?.mask ? '' : value;
    s.paste = thing;
    clearTimeout(dots);
    dots = setTimeout(hide, 2000);
    paste.begin(thing, { typed: true });
    changed();
  }
  function dropped(text) {
    const field_ = input();
    const whole = s.hidden ? text : field_.value.slice(0, field_.selectionStart ?? 0) + text + field_.value.slice(field_.selectionEnd ?? field_.value.length);
    const thing = understand(whole, { pasted: true });
    if (!thing) return false;
    take(whole, thing);
    return true;
  }
  async function file(data) {
    const one = [...(data?.files || [])].find((f) => f.size < 400000 && !/^(image|audio|video)\//.test(f.type));
    if (!one) return;
    const text = await one.text();
    if (text.includes('\0')) { ui.toast('Loop cannot read this file. Give it to an agent.', { kind: 'err' }); return; }
    if (!dropped(text)) take(text, { kind: 'note', text });
    input().focus();
  }

  function clear() {
    Object.assign(s, { text: '', paste: null, hidden: false });
    input().value = '';
    if (location.hash !== '#add') history.replaceState(null, '', '#add');
    changed();
    input().focus();
  }

  /** The secret (or what else it was) leaves this page. */
  function leave() {
    Object.assign(s, { text: '', paste: null, hidden: false, card: null });
    if (input()) input().value = '';
  }
  const paste = pasted({ ui, root, got, s, draw, things, rowOf, moreOf, take: (text) => take(text, understand(text, { pasted: true })), leave });

  const run = (item, hit) => Promise.resolve(item?.run?.(hit)).catch((err) => ui.toast(err.message || 'That did not work.', { kind: 'err' }));
  acts(root, {
    ...paste.acts,
    tile: (hit) => { const thing = things().add.find((t) => t.id === hit.dataset.id); if (thing) addApp(ui, thing); },
    pick: (hit) => { hide(); run(s.items[Number(hit.dataset.i)], hit); },
    clear,
    prompt: () => ui.copy(`Connect ${s.text.trim()} to my Loop. Find how it connects, set it up with Loop, and tell me when it works.`, 'Copied. Give it to an agent.'),
    send: () => { s.asking = true; draw(); root.querySelector('[name=who]')?.focus(); },
    'send-no': () => { s.asking = false; draw(); input().focus(); },
    'card-no': () => { s.card = null; s.waits = null; draw(); input().focus(); },
  });
  root.addEventListener('submit', (e) => {
    e.preventDefault();
    const { form } = e.target.dataset;
    const go = e.target.querySelector('[type=submit]');
    const work = form === 'send' ? () => sendLink(ui, { app: s.items[s.on].add, who: String(new FormData(e.target).get('who') || '') }) : () => paste.submit(form, e.target);
    busy(go, work).catch((err) => ui.toast(err.message || 'That did not work.', { kind: 'err' }));
  });
  root.addEventListener('input', (e) => { if (e.target === input()) typed(e); });
  root.addEventListener('paste', (e) => {
    if (e.target !== input()) return;
    if (e.clipboardData?.files?.length && !e.clipboardData.getData('text/plain')) { e.preventDefault(); file(e.clipboardData); return; }
    if (dropped(e.clipboardData?.getData('text/plain') || '')) e.preventDefault();
  });
  root.addEventListener('dragover', (e) => { if (e.target instanceof Element && e.target.closest('.ad-x')) e.preventDefault(); });
  root.addEventListener('drop', (e) => {
    if (!(e.target instanceof Element) || !e.target.closest('.ad-x')) return;
    if (e.dataTransfer?.files?.length) { e.preventDefault(); file(e.dataTransfer); return; }
    const text = e.dataTransfer?.getData('text/plain') || '';
    if (text) { e.preventDefault(); input().value = ''; if (!dropped(text)) take(text, null); input().focus(); }
  });
  /** Moves the row that is on. */
  function move(to) {
    if (!s.items.length) return;
    s.asking = false;
    s.on = (to + s.items.length) % s.items.length;
    s.at = s.items[s.on].key;
    draw();
    root.querySelector(`#ad-r${s.on}`)?.scrollIntoView({ block: 'nearest' });
  }
  root.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.repeat) { e.preventDefault(); return; } // a long press says yes to nothing
    if (e.key === 'Escape') {
      if (s.card) Object.assign(s, { card: null, waits: null });
      else if (s.asking) s.asking = false;
      else return;
      e.preventDefault();
      draw();
      input().focus();
      return;
    }
    if (e.target !== input() || e.isComposing || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === 'ArrowDown') { e.preventDefault(); move(s.on + 1); } else if (e.key === 'ArrowUp') { e.preventDefault(); move(s.on < 0 ? s.items.length - 1 : s.on - 1); } else if (e.key === 'Enter') {
      e.preventDefault();
      hide();
      if (s.items[s.on]) run(s.items[s.on], root.querySelector(`#ad-r${s.on}`));
    }
  });
  root.addEventListener('pointermove', (e) => { // only a mouse that moves: a list that changes under it moves nothing
    const row = !s.asking && e.pointerType === 'mouse' && (e.movementX || e.movementY) && e.target instanceof Element ? e.target.closest('.ad-r') : null;
    const i = row ? Number(row.dataset.i) : -1;
    if (i >= 0 && i !== s.on) { s.on = i; s.at = s.items[i]?.key || ''; draw(); }
  });

  draw();
  const q = given || route.params.get('q') || '';
  given = '';
  if (q) take(q, understand(q, { pasted: true }));

  const load = (url, key) => ui.load(url, (value) => { if (!s.gone) set(key, value); }).catch(() => {});
  load(CATALOG, 'catalog');
  load(OVERVIEW, 'overview').then(() => {
    if (s.gone) return;
    for (const hub of (got.overview?.mcps || []).filter((m) => m.isHubParent && m.enabled !== false)) hubList(hub, '?limit=200').then(() => draw());
    if (s.text) askHubs();
  });
  load('/api/skills', 'skills');
  load('/api/memory', 'notes');
  load('/api/vault', 'secrets');
  load('/api/people', 'people').then(() => { if (got.people && got.people.available !== false) ui.load('/api/connect-links/pending', ({ pending = [] }) => set('waits', pending)).catch(() => {}); });
  if (ui.onThisMac()) load(SOURCES, 'sources');

  return {
    refresh(kinds) {
      const has = (...list) => list.some((k) => kinds.has(k) || kinds.has('all'));
      const again = (url, key) => ui.fresh(url).then((value) => { if (!s.gone) set(key, value); }, () => {});
      if (has('apps', 'agents', 'profiles')) again(OVERVIEW, 'overview');
      if (has('skills')) again('/api/skills', 'skills');
      if (has('memory')) again('/api/memory', 'notes');
      if (has('vault')) again('/api/vault', 'secrets');
      if (has('people')) again('/api/people', 'people');
    },
    route(next) {
      if (next.sub) return false;
      const text = next.params.get('q') || '';
      if (text !== s.text) take(text, understand(text, { pasted: true }));
      input().focus();
      return true;
    },
    busy: () => Boolean(s.paste?.mask || s.card),
    destroy() { s.gone = true; clearTimeout(soon); clearTimeout(dots); paste.end(); },
  };
}
