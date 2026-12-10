// The apps of a hub (drawing C10): #apps/<account id of the hub>. A hub is one app with many apps inside.
import { addApp, signInAgain } from './add.js';
import { finder } from './app-find.js';
import { HUBS, childrenOf, spendOf } from './app-hub.js';
import { whoText } from './app-main.js';
import { appPanel } from './app-panel.js';
import { addTile, foundView, hubList } from './apps-parts.js';
import { accountState, appName, appOf, appsOf, knownLogo, needsFix } from './facts.js';
import { idOf, notInLoop } from './find.js';
import { acts, appTile, askField, btn, choices, closeOpen, h, list, need, note, openIn, openRow, openTile, paint, row, sec, secAct, sheet, tile } from './kit.js';

const OVERVIEW = '/api/overview';
const FIRST = 8; // the apps to add that show at first

export default async function hubPage(root, ui, id) {
  let ov = null;
  let hub = null; // the account
  let all = false; // every app that the hub told us shows
  const take = (got) => { ov = got; hub = got.mcps.find((m) => m.id === id && m.isHubParent) || null; };
  take(ui.peek(OVERVIEW) || await ui.fresh(OVERVIEW));
  if (!hub) take(await ui.fresh(OVERVIEW)); // it can be new
  if (!hub) {
    history.replaceState(null, '', ov.mcps.some((m) => m.id === id) ? `#home?app=${encodeURIComponent(id)}` : '#apps');
    ui.redraw();
    return null;
  }

  const name = appName(hub);
  const treg = hub.hubProvider === 'treg'; // it has tools with a price, and no sign-ins
  const what = treg ? 'tool' : 'app';
  const title = `${HUBS[hub.hubProvider]?.count || 'All'} ${what}s in ${name}`;
  ui.back('All apps', '#apps');
  ui.title(title);

  const works = () => accountState(hub).state === 'works';
  const told = hubList(ui, () => (works() ? hub : null), () => draw());
  const ask = finder(root, ui, { changed: () => { told.look(ask.q); draw(); }, first: '.apt' });

  /* ---------- how it looks ---------- */

  const draw = () => paint(root, sheet({ title, body: h`${askField({ placeholder: `Find ${treg ? 'a tool' : 'an app'} in ${name}` })}${brokenView()}${ask.q.trim() ? searchView() : h`${insideView()}${popularView()}${aboutView()}`}` }));

  function brokenView() {
    const { state } = accountState(hub);
    if (hub.enabled === false) return h`<div class="apn-line" data-key="bad">${need({ lead: tile('power', 'wb'), title: `${name} is off`, sub: `Your agents cannot use its ${what}s.`, end: btn('Turn it on', { act: 'power', size: 'sm' }) })}</div>`;
    if (!needsFix(state)) return '';
    const [title, end] = {
      signin: [`${name} is signed out`, btn('Sign in', { act: 'key', size: 'sm' })],
      key: [`The key of ${name} does not work`, btn('Change the key', { act: 'key', size: 'sm' })],
      broken: [`${name} does not answer`, btn('Look at it', { href: `#home?app=${encodeURIComponent(id)}`, size: 'sm' })],
    }[state];
    return h`<div class="apn-line" data-key="bad">${need({ lead: tile('cloud', 'wb'), title, sub: `Your agents cannot use its ${what}s now.`, end })}</div>`;
  }

  /** The apps of the hub that are not in this Loop: the ones that it is signed in to, and the others. */
  function outside() {
    const signedIn = new Set(told.apps.filter((a) => a.connected && !treg).map((a) => a.app));
    const all = notInLoop({ overview: ov, catalog: null, hubApps: told.apps }).filter((t) => t.from.hub || !treg).map((t) => (t.from.hub ? t : { ...t, from: { hub: id, app: t.from.app } }));
    return { signedIn: all.filter((t) => signedIn.has(t.from.app)), others: all.filter((t) => !signedIn.has(t.from.app)) };
  }

  function searchView() {
    const { signedIn, others } = outside();
    const here = new Set([...childrenOf(hub, ov).map((app) => app.id), ...appsOf(ov).filter((app) => told.apps.some((a) => idOf(a.app) === idOf(app.name) || idOf(a.name) === idOf(app.name))).map((app) => app.id)]);
    return foundView(appsOf(ov).filter((app) => here.has(app.id)), [...signedIn, ...others], ask.q, { what, waits: told.looks ? `Loop looks in ${name}.` : '' });
  }

  function insideView() {
    const inside = childrenOf(hub, ov);
    const { signedIn } = outside();
    return inside.length + signedIn.length ? h`<div class="apn-s" data-key="in">${sec(treg ? 'In your Loop' : 'Signed in', { note: inside.length + signedIn.length })}<div class="GR c4 m2">${inside.map((app) => appTile({ ...app, logo: app.logo || knownLogo(app.name) }))}${signedIn.map((t) => appTile({ id: t.id, key: t.key, name: t.tile, logo: t.logo }, { act: 'add' }))}</div></div>` : '';
  }

  function popularView() {
    const { others } = outside();
    return others.length ? h`<div class="apn-s" data-key="popular">${sec('Popular', { note: treg ? 'You pay for each call' : 'One click opens the sign-in', action: others.length > FIRST ? secAct(all ? 'Fewer' : `All ${others.length.toLocaleString('en-US')}`, 'all', { 'aria-expanded': String(all) }) : '' })}<div class="GR c4 m2">${(all ? others : others.slice(0, FIRST)).map(addTile)}</div></div>` : '';
  }

  function aboutView() {
    const { state, text } = accountState(hub);
    const spend = treg ? spendOf(hub) : null;
    const key = hub.hasAuth || hub.hubMode === 'api_key';
    return h`<div class="apn-s" data-key="about">${sec(`About ${name}`)}${list([
      row({ title: key ? 'Your key' : 'Your sign-in', cls: 'sm', strong: false, act: 'key', end: note(text, needsFix(state) ? 'w' : state === 'works' ? 'k' : 'q'), chev: true }),
      spend ? row({ title: 'Most it may spend on one call', cls: 'sm', strong: false, act: 'spend', expanded: false, end: note(spend.text, ' '), chev: true }) : '',
      row({ title: 'Who can use it', cls: 'sm', strong: false, act: 'who', expanded: false, end: note(whoText(appOf(appsOf(ov), id), ov), ' '), chev: true }),
    ], 'in apn-about')}</div>`;
  }

  /* ---------- clicks ---------- */

  const scope = () => root.querySelector('.sh-b');
  const load = () => ui.fresh(OVERVIEW).then((got) => { take(got); if (hub) draw(); else ui.go('#apps'); });
  const save = async (method, url, body) => {
    try { await ui.send(method, url, body); } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    await load().catch(() => {});
  };

  acts(root, {
    app: (hit) => openTile(hit, () => appPanel(ui, hit.dataset.id)),
    add: (hit) => { const { signedIn, others } = outside(); addApp(ui, [...signedIn, ...others].find((t) => t.id === hit.dataset.id)); },
    all: () => { all = !all; draw(); },
    key: () => signInAgain(ui, hub),
    power: () => save('POST', `/api/mcps/${encodeURIComponent(id)}/toggle`, { enabled: true }),
    who: (hit) => openRow(hit, () => appPanel(ui, id, { only: 'who' })),
    spend: (hit) => { const { options, value } = spendOf(hub); openRow(hit, () => h`<div class="OP">${choices(options, value, 'spend-set')}</div>`); },
    'spend-set': (hit) => { closeOpen(scope(), { focus: true }); save('PATCH', `/api/mcps/${encodeURIComponent(id)}`, { hubMaxCostUsd: Number(hit.dataset.value) || null }); },
  });

  draw();
  told.start();
  return {
    refresh: (kinds) => (['apps', 'profiles', 'policies', 'all'].some((kind) => kinds.has(kind)) ? load() : null),
    busy: () => Boolean(ask.q || openIn(scope())),
  };
}
