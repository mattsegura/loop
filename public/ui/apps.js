// All apps (drawing C9): the ones of this Loop, and the ones that a click adds. The address says which page it is:
//   #apps, #apps?q=<text>            this page
//   #apps/<account id of a hub>      the apps of a hub (C10, apps-hub.js)
//   #apps/<account id>/try/<tool>    one tool, run by hand (D10, app-try.js)
import { addApp } from './add.js';
import { finder } from './app-find.js';
import { HUBS } from './app-hub.js';
import { appPanel } from './app-panel.js';
import tryPage from './app-try.js';
import hubPage from './apps-hub.js';
import { KINDS, kindOf } from './apps-kinds.js';
import { addTile, foundView, hubList, okTile } from './apps-parts.js';
import { accountState, appsOf, knownLogo } from './facts.js';
import { idOf, notInLoop } from './find.js';
import { acts, askField, btn, h, icon, list, logo, openIn, openTile, paint, row, sec, secAct, sheet } from './kit.js';

const OVERVIEW = '/api/overview';
const CATALOG = '/api/catalog';
const FIRST = 4; // the apps of a group that show at first

export default async function page(root, ui, route) {
  const [id, what, tool] = route.path;
  if (id && what === 'try') return tryPage(root, ui, id, tool);
  if (id) return hubPage(root, ui, id);
  return allApps(root, ui, route);
}

async function allApps(root, ui, route) {
  let ov = null;
  let catalog = null;
  const open = new Set(); // the groups that show all their apps

  const works = (hub) => accountState(hub).state === 'works';
  /** The account of a hub: the one that works, and with a key, because only that one tells all of its apps. */
  const hubOf = (provider) => ov.mcps.filter((m) => m.isHubParent && m.hubProvider === provider).sort((a, b) => works(b) - works(a) || (b.hubMode === 'api_key') - (a.hubMode === 'api_key'))[0];
  const composio = () => { const hub = ov && hubOf('composio'); return hub && works(hub) ? hub : null; };
  const told = hubList(ui, composio, () => draw());
  const ask = finder(root, ui, { q: route.params.get('q') || '', changed: () => { told.look(ask.q); draw(); }, first: '.apt' });

  const draw = () => paint(root, sheet({
    title: hubOf('composio') || catalog.items.some((item) => item.id === 'composio') ? `${HUBS.composio.count} apps` : 'All apps',
    body: h`${askField({ placeholder: 'Find an app', value: ask.q })}${ask.q.trim() ? foundView(appsOf(ov), toAdd(), ask.q, { waits: told.looks ? 'Loop looks in Composio, too.' : '' }) : h`${kindViews()}${hubsView()}`}<p class="Q c apn-mine" data-key="own">Is your app not here? <a class="lk" href="#add/own">Add your own</a></p>`,
  }));

  const toAdd = () => notInLoop({ overview: ov, catalog, hubApps: told.apps });

  function kindViews() {
    const sorted = (apps, words) => apps.map((app) => ({ app, ...kindOf(idOf(app.name), words(app)) })).sort((a, b) => a.at - b.at);
    const toAddNow = sorted(toAdd().filter((t) => !HUBS[t.id]), (t) => `${t.name} ${t.words}`);
    const inLoop = sorted(appsOf(ov).filter((app) => !app.accounts.some((a) => a.isHubParent)), (app) => `${app.name} ${app.main.description || ''}`);
    const of = (kind, all) => all.filter((one) => one.kind === kind.id).map((one) => one.app);
    return KINDS.map((kind) => kindView(kind, of(kind, toAddNow), of(kind, inLoop)));
  }
  /** One group: the apps to add, and then the ones of this Loop. */
  function kindView({ id, name }, adds, have) {
    const count = adds.length + have.length;
    const some = Math.min(have.length, Math.max(FIRST / 2, FIRST - adds.length)); // the apps of this Loop that show at first
    const tiles = open.has(id) ? [...adds.map(addTile), ...have.map(okTile)] : [...adds.slice(0, FIRST - some).map(addTile), ...have.slice(0, some).map(okTile)];
    return count ? h`<div class="apn-s" data-key="kind:${id}">${sec(name, { action: count > FIRST ? secAct(open.has(id) ? 'Fewer' : `All ${count.toLocaleString('en-US')}`, 'kind', { 'data-id': id, 'aria-expanded': String(open.has(id)) }) : '' })}<div class="GR c4 m2">${tiles}</div></div>` : '';
  }

  function hubsView() {
    const rows = Object.entries(HUBS).map(([provider, { name, line }]) => {
      const hub = hubOf(provider);
      const lead = logo({ name, logo: hub?.logo || knownLogo(provider) });
      if (hub) return row({ lead, title: name, sub: line, wrap: true, href: `#apps/${encodeURIComponent(hub.id)}`, end: h`<span class="E k">${icon('check')}In your Loop</span>` });
      return catalog.items.some((item) => item.id === provider) ? row({ lead, title: name, sub: line, wrap: true, act: 'hub', data: { id: provider }, end: btn('Add', { act: 'hub', kind: 'o', size: 'sm', data: { id: provider } }) }) : '';
    }).filter(Boolean);
    return rows.length ? h`<div class="apn-s" data-key="hubs">${sec('Many apps with one sign-in')}${list(rows)}</div>` : '';
  }

  const read = (url, put) => ui.load(url, (got) => { put(got); if (ov && catalog) draw(); });
  await Promise.all([
    read(OVERVIEW, (got) => { ov = got; }),
    read(CATALOG, (got) => { catalog = got; }).catch(() => { catalog = { items: [] }; }),
  ]);
  draw();
  told.start();
  if (ask.q) told.look(ask.q);

  acts(root, {
    app: (hit) => openTile(hit, () => appPanel(ui, hit.dataset.id)),
    add: (hit) => {
      const thing = toAdd().find((t) => t.id === hit.dataset.id);
      // Composio has it, but did not tell us so yet.
      if (thing.from.app && !thing.from.hub && composio()) thing.from = { hub: composio().id, app: thing.from.app };
      addApp(ui, thing);
    },
    hub: (hit) => addApp(ui, { id: hit.dataset.id, name: HUBS[hit.dataset.id].name, logo: knownLogo(hit.dataset.id) }),
    kind: (hit) => { if (!open.delete(hit.dataset.id)) open.add(hit.dataset.id); draw(); },
  });
  return {
    refresh: (kinds) => (['apps', 'policies', 'all'].some((kind) => kinds.has(kind)) ? ui.fresh(OVERVIEW).then((got) => { ov = got; draw(); }) : null),
    route(next) {
      if (next.path.length) return false;
      ask.set(next.params.get('q') || '');
      return true;
    },
    busy: () => Boolean(ask.q || openIn(root.querySelector('.sh-b'))),
  };
}
