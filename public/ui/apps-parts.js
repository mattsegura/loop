// What the page with all apps (C9, apps.js) and the page of a hub (C10, apps-hub.js) share: the tiles, what a search
// finds, and the list of a hub.
import { hubUrl } from './app-hub.js';
import { shortName } from './facts.js';
import { find } from './find.js';
import { appTile, h, icon, logo, plural, sec } from './kit.js';

/** An app of this Loop among the apps to add: it has a check, and a click opens its panel. An app that an agent added
 * says "Approve": no agent sees it at startup until the person approves its name (G3b-08). */
export const okTile = (app) => {
  const named = app.accounts?.some((a) => a.namePending);
  const say = named ? ', hidden from agents until you approve it' : { fix: ', needs you', off: ', off' }[app.state] || '';
  const mark = named ? h`<span class="apt-m">Approve</span>` : app.state === 'fix' ? h`<i class="apt-d"></i>` : app.state === 'off' ? h`<span class="apt-m">Off</span>` : icon('check', 'k');
  return h`<button type="button" class="apt add apn-ok" data-act="app" data-id="${app.id}" data-key="app:${app.id}" data-state="${app.state === 'off' ? 'off' : named ? 'named' : ''}" aria-expanded="false" aria-label="${app.name}, in your Loop${say}">${logo(app)}<span class="apt-n">${shortName(app.name)}</span>${mark}</button>`;
};

/** An app that a click adds: one of notInLoop() (find.js). */
export const addTile = (thing) => appTile({ id: thing.id, key: thing.key, name: thing.tile, logo: thing.logo }, { act: 'add', add: true });

/** What fits a text: the apps of this Loop (`have`, of appsOf) and the ones to add (`adds`, of notInLoop). */
export function foundView(have, adds, text, { what = 'app', waits = '' } = {}) {
  const mine = have.map((app) => ({ key: `have:${app.id}`, kind: 'app', name: app.name, words: `${app.main.description || ''} ${app.accounts.map((a) => a.accountLabel || '').join(' ')}`, boost: 6, app }));
  const found = find([...mine, ...adds], text, 40);
  return h`<div class="apn-s" data-key="found">${found.length ? h`${sec(plural(found.length, what))}<div class="GR c4 m2">${found.map((hit) => (hit.app ? okTile(hit.app) : addTile(hit)))}</div>` : ''}<p class="Q c apn-say" role="status">${waits || (found.length ? '' : `No ${what} has this name.`)}</p></div>`;
}

/**
 * The list of a hub: it tells some apps at first, and more for each text that the person looks for.
 *   const told = hubList(ui, () => hub, draw)   told.start()   told.look(text)   told.apps   told.looks (it asks now)
 */
export function hubList(ui, hubNow, changed) {
  const all = new Map(); // the name of an app in the hub → the app
  let timer = null;
  let turn = 0;
  const take = (hub, got) => {
    for (const a of got.apps || []) if (a.app) all.set(a.app, { ...a, hub: hub.id });
    changed();
  };
  const list = {
    looks: false,
    get apps() { return [...all.values()]; },
    start() {
      const hub = hubNow();
      if (hub) ui.load(`${hubUrl(hub)}&all=1`, (got) => take(hub, got)).catch(() => {});
    },
    look(text) {
      const q = text.trim();
      const hub = q.length > 1 ? hubNow() : null;
      const mine = (turn += 1);
      clearTimeout(timer);
      list.looks = Boolean(hub);
      if (!hub) return;
      timer = setTimeout(async () => {
        const got = await ui.api(hubUrl(hub, q)).catch(() => ({}));
        if (mine === turn) list.looks = false;
        take(hub, got);
      }, 300);
    },
  };
  ui.onLeave(() => clearTimeout(timer));
  return list;
}
