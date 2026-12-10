// Where notes live (#memory/place): in Loop, or in a memory app. General at the top, and each profile under it.
import { addApp, signInAgain } from './add.js';
import { GENERAL, accountState, appName, profileName, profilesOf } from './facts.js';
import { acts, btn, busy, choices, h, icon, list, logo, names, note, openRow, paint, plural, row, sec, sheet, tile } from './kit.js';
import { notesState } from './memory-state.js';
import { keeperName, keeperOf, keepersOf } from './memory-text.js';
import { capital, inWords } from './skills-text.js';

const CATALOG = '/api/catalog';

export default async function page(root, ui) {
  ui.back('Notes', '#memory');
  ui.title('Where notes live');
  let catalog = []; // memory apps that Loop knows
  let inPlace = null; // draws again what is open under a row
  const at = notesState(ui, () => draw());

  const accountOf = (id) => (at.overview?.mcps || []).find((a) => a.id === id) || null;
  const uses = () => keepersOf(at.config, at.overview);

  /** The memory apps: { id (account), item (of the catalog, when it is not in Loop), name, account, state }. */
  function apps() {
    const used = uses();
    const rows = at.apps.filter((a) => (a.searchTool && a.saveTool) || used.has(a.id) || (a.detected && !a.ready))
      .map((a) => ({ id: a.id, account: accountOf(a.id) || { id: a.id, name: a.name }, place: a.place === 'computer' && at.apps.some((x) => x.place !== 'computer') ? a.placeName : '' }));
    for (const id of used.keys()) if (!rows.some((r) => r.id === id)) rows.push({ id, account: accountOf(id) || { id, name: id, enabled: false } });
    const all = rows.map((r) => ({ ...r, name: appName(r.account), state: accountState(r.account) }));
    return [...all, ...catalog.filter((c) => !all.some((r) => r.name.toLowerCase() === c.name.toLowerCase())).map((c) => ({ id: `new:${c.id}`, item: c, name: c.name }))];
  }
  const usable = () => apps().filter((a) => !a.item && (a.state.state === 'works' || uses().has(a.id)));

  function placeRow({ id, lead, name, sub, end = '', on = false, act = 'choose' }) {
    return h`<div class="R ${on ? 'on' : ''}" data-key="${id || 'loop'}"><button type="button" class="hit" role="radio" aria-checked="${String(on)}" data-act="${act}" data-id="${id}" aria-label="${name}"></button><i class="RD" aria-hidden="true"></i>${lead}<div class="T"><b>${name}</b><s>${sub}</s></div>${end}</div>`;
  }
  function appRow(app) {
    const data = { id: app.id };
    const signIn = app.item || app.state.state === 'signin';
    const works = !app.item && app.state.state === 'works';
    const used = uses().has(app.id);
    const known = catalog.some((c) => c.name.toLowerCase() === app.name.toLowerCase());
    return placeRow({
      id: app.id, name: app.name, lead: logo({ name: app.name, logo: app.account?.logo }), on: keeperOf(at.config, GENERAL) === app.id,
      sub: signIn ? 'You sign in first' : !works ? app.state.text : app.place ? `It is on ${app.place}` : known ? 'It finds notes by what they mean' : 'It can keep notes',
      act: signIn ? 'sign-in' : works || used ? 'choose' : 'fix',
      end: signIn ? btn('Sign in', { act: 'sign-in', kind: 'o', size: 'sm', data }) : used ? btn('Test it', { act: 'test', kind: 'o', size: 'sm', data }) : works ? '' : btn('Look', { act: 'fix', kind: 'o', size: 'sm', data }),
    });
  }
  function view() {
    const lines = at.lines();
    const profiles = profilesOf(at.overview);
    const total = at.notes.length;
    return sheet({
      title: 'Where should notes live?',
      sub: 'Loop keeps them for you. A memory app can do it too.',
      body: h`${lines.length ? h`<div class="me-top me-up" data-key="top">${lines}</div>` : ''}
        <div class="L" role="radiogroup" aria-label="Where notes live">${[
    placeRow({ id: '', lead: h`<i class="G me-l" aria-hidden="true">L</i>`, name: 'Loop', sub: 'Nothing to set up', on: !keeperOf(at.config, GENERAL), end: total ? note(total === 1 ? 'One note' : plural(total, 'note')) : '' }),
    ...apps().map(appRow),
    row({ lead: h`<i class="I ad c plus me-plus" aria-hidden="true"></i>`, title: 'Another memory app', href: '#apps?q=memory' }),
  ]}</div>
        ${profiles.length ? h`${sec('For one profile', { note: 'It can use another place' })}${list([{ id: GENERAL, name: 'General' }, ...profiles].map((p) => row({
    title: p.name, end: h`${note(placeName(p.id))}${icon('down')}`, act: 'profile', data: { id: p.id, key: `profile:${p.id}` }, expanded: false, cls: 'sm', strong: false,
  })), 'in')}` : ''}
        <p class="Q c me-say">When you change the place, Loop asks if your notes go with it.</p>`,
    });
  }
  const placeName = (profile) => { const id = keeperOf(at.config, profile); return id ? keeperName(id, at.overview) : 'Loop'; };
  function draw() {
    if (!at.notes) return;
    paint(root, view());
    inPlace?.();
  }

  /** The places that one profile can use. */
  function profileView(profile) {
    const option = (app) => {
      const others = (uses().get(app.id) || []).filter((p) => p !== profile).map((p) => profileName(p, at.overview));
      return [app.id, app.name, others.length ? `${names(others)} ${others.length === 1 ? 'uses' : 'use'} it too, so they share its notes` : '', logo({ name: app.name, logo: app.account?.logo }, 'ti')];
    };
    const now = keeperOf(at.config, profile);
    return h`<div class="OP skl-op">${choices([['', 'Loop', '', h`<i class="G ti me-l" aria-hidden="true">L</i>`], ...usable().map(option)], now, 'set', { data: { profile } })}</div>`;
  }
  async function setPlace(profile, id) {
    const was = keeperOf(at.config, profile);
    if (was === id) return;
    const waiting = await at.setPlace(profile, id);
    if (waiting === null) return;
    if (waiting) { // the question is at the top of the page
      root.querySelector('.me-top')?.scrollIntoView({ block: 'center', behavior: 'smooth' });
      return;
    }
    const who = profile === GENERAL ? 'Your agents in General' : `The agents in ${profileName(profile, at.overview)}`;
    const stay = was ? `. The old ones stay in ${keeperName(was, at.overview)}.` : '';
    ui.toast(`${who} keep new notes in ${id ? keeperName(id, at.overview) : 'Loop'} now${stay}`);
  }

  let tested = null; // what the last test gave: { id, ok, ms }
  function testView() {
    const app = keeperName(tested.id, at.overview);
    const wait = at.waiting.find((w) => w.connectionId === tested.id)?.count || 0;
    const ms = Math.round(Number(tested.ms) || 0);
    const data = { id: tested.id };
    return tested.ok
      ? h`<div class="OP me-res">${tile('check', 'kb')}<div class="T wr"><b>${app} works</b><s>It answered in ${ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} seconds`}.${wait ? ` ${wait === 1 ? 'One note waits' : `${capital(inWords(wait))} notes wait`} to move.` : ''}</s></div>${wait ? btn(wait === 1 ? 'Move it' : 'Move them', { act: 'memory-move', size: 'sm', data }) : ''}</div>`
      : h`<div class="OP me-res">${tile('alert', 'nb')}<div class="T wr"><b>${app} does not answer</b><s>New notes wait in Loop until it does.</s></div><span class="BS">${btn('Test it', { act: 'test-again', size: 'sm', data })}${btn('Use Loop', { act: 'memory-loop', kind: 'o', size: 'sm', data })}</span></div>`;
  }
  const openIt = (hit, makeView) => openRow(hit, (host) => { inPlace = () => paint(host, makeView()); inPlace(); }, { onClose: () => { inPlace = null; } });
  const test = (hit) => busy(hit, async () => { const got = await at.test(hit.dataset.id); tested = { id: hit.dataset.id, ok: got.ok, ms: got.ms }; draw(); });

  acts(root, {
    ...at.acts,
    choose: (hit) => setPlace(GENERAL, hit.dataset.id),
    'sign-in': (hit) => {
      const app = apps().find((a) => a.id === hit.dataset.id);
      if (app.item) addApp(ui, { id: app.item.id, name: app.name, logo: '' }, {});
      else signInAgain(ui, app.account);
    },
    fix: (hit) => ui.go(`#home?app=${encodeURIComponent(hit.dataset.id)}`),
    test: async (hit) => {
      const open = hit.getAttribute('aria-expanded') === 'true';
      await test(hit);
      if (!open && hit.isConnected) openIt(hit, testView);
    },
    'test-again': test,
    profile: (hit) => openIt(hit, () => profileView(hit.dataset.id)),
    set: (hit) => setPlace(hit.dataset.profile, hit.dataset.value),
  });

  ui.load(CATALOG, (got) => { catalog = (got.items || []).filter((i) => i.category === 'memory' && i.available !== false); draw(); }).catch(() => {});
  await at.start();
  return { refresh: at.refresh, route: () => false };
}
