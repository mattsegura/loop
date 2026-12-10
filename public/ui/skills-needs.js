// What a skill needs, in the editor (skills-edit.js): the apps that it works with, and the files that come with it.
// Nothing of it is saved before the person saves the skill.
import { appsOf } from './facts.js';
import { notInLoop } from './find.js';
import { PRIVATE, attrs, h, icon, logo, paint, plural, slideIn } from './kit.js';
import { picker } from './profiles-parts.js';
import { fileView, isScript } from './skills-file.js';
import { OVERVIEW, apiOf, appsNeeded } from './skills-text.js';

const CATALOG = '/api/catalog';
const MAX_APPS = 10; // lib/skill-needs.mjs
const MAX_FILE = 256 * 1024; // lib/skills.mjs

/**
 * const parts = makeParts(root, ui, { draw })
 *   parts.load(skill, { needs, files: [{ path, text }] })   a skill of Loop (null = a new one), and what it starts with
 *   parts.view(), then parts.drawn() after each draw()
 *   parts.changed()   the person changed something since
 *   parts.body()      { needs, files } for the save: what is not the same in Loop
 *   parts.keep()      what the person has now: parts.load() takes it back
 */
export function makeParts(root, ui, { draw }) {
  let overview = ui.peek(OVERVIEW);
  let catalog = ui.peek(CATALOG);
  let skill = null;
  let needs = []; // the id of an account, or the name of an app
  let files = new Map(); // path → its text, or null: as it is in Loop
  let first = '';
  let under = null; // what is open under the pills: { id, view, host, slide }
  let find = { q: '', all: false, was: new Set() };

  const state = () => JSON.stringify([needs, [...files]]);
  function load(one, start = null) {
    shut();
    skill = one;
    needs = [...(skill?.needs || start?.needs || [])];
    files = new Map([...(skill?.files || []).map((path) => [path, null]), ...(skill ? [] : start?.files || []).map(({ path, text }) => [path, text])]);
    first = state();
    if (start?.kept) ({ needs, files } = start.kept);
  }

  /* ---------- what is open under the pills ---------- */

  function shut() {
    under?.slide.close();
    under = null;
  }
  function open(id, view) {
    const same = under?.id === id;
    shut();
    if (!same) {
      const host = document.createElement('div');
      host.className = 'opn-c';
      paint(host, view());
      under = { id, view, host, slide: slideIn(root.querySelector('.skl-pl'), host) };
    }
    draw();
  }

  /* ---------- the apps ---------- */

  const isOf = (need, app) => app.accounts.some((a) => a.id === need.account?.id);
  /** A skill names an app by its account. One of more accounts with one name can do it: then by that name. */
  const refOf = (app) => (app.accounts.length > 1 && app.accounts.every((a) => a.name === app.main.name) ? app.main.name : app.main.id);
  function appsToPick() {
    const now = appsNeeded({ needs }, overview);
    const mine = appsOf(overview).map((app) => ({ key: refOf(app), name: app.name, sub: app.count > 1 ? plural(app.count, 'account') : app.main.accountLabel || '', lead: logo(app, 'ti'), need: now.find((need) => isOf(need, app)) }));
    const others = notInLoop({ overview, catalog }).filter((app) => app.at < 99 || find.q.trim())
      .map((app) => ({ key: app.name, name: app.name, sub: 'Not in Loop yet', lead: logo(app, 'ti'), need: now.find((need) => !need.account && need.ref.toLowerCase() === app.name.toLowerCase()) }));
    return [...mine, ...others].map((app) => ({ ...app, on: Boolean(app.need), was: find.was.has(app.key) })).sort((a, b) => b.was - a.was);
  }
  const appsView = () => picker({ items: appsToPick(), q: find.q, all: find.all, word: ['app', 'apps'], none: 'Loop has no app with this name.', foot: '', cls: 'skl-pick' });
  function pickApp(key) {
    const app = appsToPick().find((one) => one.key === key);
    if (app.need) needs = needs.filter((ref) => ref !== app.need.ref);
    else if (needs.length >= MAX_APPS) ui.toast('A skill can need 10 apps.', { kind: 'err' });
    else needs.push(key);
    draw();
  }

  /* ---------- the files ---------- */

  async function addFiles(list) {
    for (const file of list) {
      const text = file.size > MAX_FILE ? '' : await file.text();
      if (/^skill\.md$/i.test(file.name)) ui.toast('SKILL.md is the skill itself.', { kind: 'err' });
      else if (file.size > MAX_FILE) ui.toast(`${file.name} is larger than 256 KB.`, { kind: 'err' });
      else if (/[\0�]/.test(text)) ui.toast(`${file.name} is not a text.`, { kind: 'err' });
      else files.set(file.name, text);
    }
    if (ui.isCurrent()) draw();
  }
  async function seeFile(path) {
    let text = files.get(path);
    if (text === null) {
      try { ({ text } = await ui.api(`${apiOf(skill)}/file?path=${encodeURIComponent(path)}`)); } catch (err) { ui.toast(err.message, { kind: 'err' }); return; }
      if (text === null) { ui.toast(`${path} is not a text. Loop cannot show it.`); return; }
    }
    open(`file:${path}`, () => fileView(path, text));
  }

  /* ---------- the markup ---------- */

  const x = (act, key, name) => h`<button type="button" class="J close" data-act="${act}" data-ref="${key}" aria-label="Remove ${name}"></button>`;
  const add = (act, label, id) => h`<button type="button" class="skl-pi add" data-key="+${id}" data-act="${act}"${attrs({ 'aria-expanded': id === 'apps' ? String(under?.id === 'apps') : null })}>${icon('plus')}${label}</button>`;
  const view = () => h`<div class="FD ${PRIVATE}"><small id="skl-nd">It needs</small><div class="skl-pl" role="group" aria-labelledby="skl-nd">
    ${appsNeeded({ needs }, overview).map((app) => h`<span class="skl-pi" data-key="app:${app.ref}">${logo({ name: app.name, logo: app.account?.logo }, 'ti')}<b>${app.name}</b>${x('drop-app', app.ref, app.name)}</span>`)}
    ${[...files.keys()].map((path) => h`<span class="skl-pi" data-key="file:${path}">${icon(isScript(path) ? 'code' : 'file')}<button type="button" class="skl-pi-n" data-act="see-file" data-ref="${path}" aria-expanded="${String(under?.id === `file:${path}`)}">${path}</button>${x('drop-file', path, path)}</span>`)}
    ${add('need-app', 'App', 'apps')}${add('need-file', 'File', 'files')}
    <input type="file" multiple hidden data-key="pick">
  </div></div>`;
  const drawn = () => { if (under) paint(under.host, under.view()); };

  root.addEventListener('input', (e) => { if (e.target.matches('[data-find]')) { find.q = e.target.value; drawn(); } });
  root.addEventListener('change', (e) => {
    if (!e.target.matches('.skl-pl > input[type=file]') || !e.target.files.length) return;
    addFiles([...e.target.files]);
    e.target.value = '';
  });
  root.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.matches('[data-find]')) { // Enter here chooses an app, it does not save the skill
      e.preventDefault();
      if (find.q.trim()) under?.host.querySelector('[data-act=pick]')?.click();
    }
    if (e.key === 'Escape' && under) { e.preventDefault(); shut(); draw(); }
  });

  if (!overview) ui.load(OVERVIEW, (got) => { overview = got; draw(); }).catch(() => {});
  const texts = () => [...files].filter(([, text]) => text !== null).map(([path, text]) => ({ path, text }));
  return {
    load,
    view,
    drawn,
    changed: () => state() !== first,
    keep: () => ({ needs, files }),
    texts,
    /** The same files with other texts (a key in one went to the Vault). */
    put: (list) => { for (const { path, text } of list) files.set(path, text); },
    body() {
      const changed = [...texts(), ...(skill?.files || []).filter((path) => !files.has(path)).map((path) => ({ path, text: null }))];
      return { ...(needs.join('\n') !== (skill?.needs || []).join('\n') ? { needs } : {}), ...(changed.length ? { files: changed } : {}) };
    },
    acts: {
      'need-app': (hit) => {
        find = { q: '', all: false, was: new Set(needs.length ? appsNeeded({ needs }, overview).flatMap((need) => [need.ref, need.name, need.account?.id]) : []) };
        open('apps', appsView);
        if (under) under.host.querySelector('[data-find]')?.focus({ preventScroll: true }); else hit.focus();
        if (!catalog) ui.load(CATALOG, (got) => { catalog = got; drawn(); }).catch(() => {});
      },
      'need-file': () => root.querySelector('.skl-pl > input[type=file]').click(),
      pick: (hit) => pickApp(hit.dataset.id),
      'pick-all': () => { find.all = true; drawn(); },
      'pick-done': () => { shut(); draw(); root.querySelector('[data-act=need-app]').focus(); },
      'drop-app': (hit) => { needs = needs.filter((ref) => ref !== hit.dataset.ref); draw(); },
      'drop-file': (hit) => { const path = hit.dataset.ref; files.delete(path); if (under?.id === `file:${path}`) shut(); draw(); },
      'see-file': (hit) => seeFile(hit.dataset.ref),
    },
  };
}
