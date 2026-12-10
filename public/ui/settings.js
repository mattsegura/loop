// Settings: one page. Each row says what it is set to, and opens in place. #settings/<row> opens that row.
//   settings-you.js       you, the Look, the number to text
//   settings-security.js  the PIN, the passkeys, two-factor sign-in, the rules, where you are signed in, stop all agents
//   settings-plan.js      the plan, invites for friends, Enterprise
//   settings-more.js      your data, what was removed, for developers, help
//   people.js             the people who share apps with you, and the page that invites one
import { acts, busy, closeOpen, h, list, lk, note, openRow, paint, row, sec, sheet } from './kit.js';
import { invitePage, peopleRows } from './people.js';
import { keyed } from './settings-parts.js';
import { dataRow, developersRow, helpRow, removedRow } from './settings-more.js';
import { enterpriseRow, friendsRow, planRow } from './settings-plan.js';
import { passkeysRow, pinRow, placesRow, rulesRow, stopRow, twoFactorRow } from './settings-security.js';
import { lookRow, textRow, youRow } from './settings-you.js';

// What the rows need to know, and the live changes that make it old. A Loop does not have each of them (no plan on a
// computer of its own, no people without the cloud part): the row of an answer that is not there is left out.
const ANSWERS = {
  settings: { url: '/api/settings', kinds: ['settings', 'profiles'] },
  policies: { url: '/api/policies', kinds: ['policies'] },
  people: { url: '/api/people', kinds: ['people', 'apps', 'skills'] },
  billing: { url: '/api/billing', kinds: ['settings'] },
  invites: { url: '/api/invites/mine', kinds: ['settings'] },
  devices: { url: '/api/connect/devices', kinds: ['agents', 'apps'] },
  places: { url: '/api/auth/places', kinds: ['settings'] },
  removed: { url: '/api/removed', kinds: ['apps', 'agents', 'skills', 'memory', 'vault', 'profiles'] },
  overview: { url: '/api/overview', kinds: ['apps', 'profiles'] }, // the logos of the apps
  text: { url: '/api/sms-agent', kinds: ['settings'] },
};
const LATER = new Set(['overview', 'text']); // the page does not wait for these
const FIRST_WAIT_MS = 1500;
const CLOSES_MS = 260; // a row that closes is gone after this

/** What every row gets: the answers, the drawing, and the panel that is open. */
function createApp(root, ui, draw) {
  const answers = {};
  const problems = {};
  const app = {
    ui,
    root,
    busy,
    draw,
    open: null, // { name, host }: the row that is open
    get: (name) => answers[name] ?? null,
    problem: (name) => problems[name] || null,
    set: (name, value) => { answers[name] = value; problems[name] = null; },
    /** Asks Loop for these answers, and draws each one that is new. */
    read: (...names) => Promise.all(names.map((name) => {
      if (name === 'places' && ui.inAccount()) return null; // the account has the list (settings-security.js)
      const { url } = ANSWERS[name];
      const take = (value) => { if (ui.isCurrent()) { app.set(name, value); app.draw(); } };
      // The first time, what this window knows already is on the page at once.
      return (name in answers ? ui.fresh(url).then(take) : ui.load(url, take)).catch((err) => {
        if (!ui.isCurrent()) return;
        problems[name] = err;
        if (err.status >= 400 && err.status < 500) answers[name] = null; // else the last answer stays
        app.draw();
      });
    })),
    /** The opened row: where a question or the boxes of the PIN go. */
    panel: () => app.open?.host.querySelector('.OP') || null,
  };
  return app;
}

export default async function page(root, ui, route) {
  root.classList.add('set');
  if (isInvite(route)) return invitePage(root, ui, route);

  let render = () => {};
  const app = createApp(root, ui, () => render());
  const rows = {
    you: youRow(app), look: lookRow(app), text: textRow(app),
    pin: pinRow(app), passkeys: passkeysRow(app), twoFactor: twoFactorRow(app), rules: rulesRow(app), places: placesRow(app), stop: stopRow(app),
    plan: planRow(app), invite: friendsRow(app), enterprise: enterpriseRow(app),
    data: dataRow(app), removed: removedRow(app), developers: developersRow(app), help: helpRow(app),
  };
  const people = peopleRows(app);
  const rowOf = (name) => rows[name] || people.row(name);

  /* ---------- drawing ---------- */

  const draw = (part, name) => {
    if (part.html) return part.html();
    const it = part.row();
    if (!it) return null;
    return keyed(name, row({
      lead: it.lead,
      title: it.title,
      sub: it.sub || '',
      strong: Boolean(it.strong),
      cls: part.panel && !it.says ? 'set-hush' : '', // an opened row says its value inside
      end: it.end ?? note(it.value),
      href: it.href || '',
      act: part.panel ? 'row' : '',
      data: part.panel ? { row: name } : {},
      expanded: part.panel ? false : null,
      chev: Boolean(part.panel || it.href),
    }));
  };
  const group = (title, names, head = {}) => {
    const made = names.map((name) => draw(rows[name], name)).filter(Boolean);
    return made.length ? h`${title ? sec(title, head) : ''}${list(made)}` : '';
  };
  const peopleGroup = () => {
    const made = people.names().map((name) => draw(people.row(name), name));
    return made.length ? h`${sec('People', { ...people.head(), cls: 'set-people' })}${list(made)}` : '';
  };
  const site = ui.inAccount() ? '' : 'https://useloop.sh';
  const foot = () => h`<p class="Q c set-end"><a class="lk m" href="${site}/terms.html" target="_blank" rel="noopener">Terms</a><a class="lk m" href="${site}/privacy.html" target="_blank" rel="noopener">Privacy</a>${lk('Sign out', 'sign-out', { kind: 'm' })}</p>
    <p class="Q c set-law">© 2026 Matthew Segura · Loop · <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener license">AGPL-3.0-only</a> · No warranty · <a href="https://github.com/mattsegura/loop" target="_blank" rel="noopener">Source</a></p>`;

  const drawPage = () => {
    if (!ui.isCurrent()) return;
    paint(root, sheet({
      title: 'Settings',
      body: h`${group('', ['you', 'look', 'text'])}${peopleGroup()}${group('Security', ['pin', 'passkeys', 'twoFactor', 'rules', 'places', 'stop'])}${group('Plan', ['plan', 'invite', 'enterprise'])}${group('More', ['data', 'removed', 'developers', 'help'])}${foot()}`,
    }));
    if (!app.open) return;
    const part = rowOf(app.open.name);
    if (!part?.row()) { closeOpen(root.querySelector('.sh-b')); return; } // the thing is gone
    const { name, host } = app.open;
    const was = host.querySelector('[data-focus]');
    const here = host.contains(document.activeElement);
    paint(host, part.panel());
    const field = host.querySelector('[data-focus]');
    if (field && field !== was) { field.focus(); field.select(); } // a field that opened now
    else if (here && !host.contains(document.activeElement)) { // what had the focus is gone
      (host.querySelector(`[data-act="edit"][data-name="${was?.form?.dataset.form}"]`) || hitOf(name))?.focus({ preventScroll: true });
    }
    part.drawn?.(host);
  };

  /* ---------- rows open in place ---------- */

  const hitOf = (name) => root.querySelector(`.hit[data-row="${CSS.escape(name)}"]`);
  function toggle(hit) {
    const name = hit.dataset.row;
    const part = rowOf(name);
    const host = openRow(hit, () => part.panel(), {
      onClose: () => {
        if (app.open?.name === name) app.open = null;
        rowOf(name)?.closed?.();
        app.draw();
      },
    });
    if (!host) return;
    app.open = { name, host };
    host.querySelector('[data-focus]')?.focus({ preventScroll: true });
    part.drawn?.(host);
    part.opened?.();
  }
  /** Opens a row by its name, and brings it on screen. */
  function show(name, params = new URLSearchParams()) {
    const found = name === 'people' ? root.querySelector('.set-people') : hitOf(name)?.closest('.R') || root.querySelector(`[data-key="${CSS.escape(name)}"]`);
    if (!found) return;
    const hit = hitOf(name);
    const other = hit && app.open && app.open.name !== name;
    if (hit && app.open?.name !== name) toggle(hit);
    const spot = hit ? app.open.host.querySelector('[data-focus]') || hit : found.matches('a') ? found : found.querySelector('button, a');
    spot?.focus({ preventScroll: true, focusVisible: false });
    const place = () => { if (ui.isCurrent()) found.scrollIntoView({ block: 'start' }); };
    place();
    if (other) setTimeout(place, CLOSES_MS); // the row that closes now moves this one
    rowOf(name)?.arrive?.(params);
  }
  function arrive({ path, params }) {
    const name = path[0] === 'people' && path[1] ? `people/${path[1]}` : path[0];
    if (!name) return;
    // The way back from the payment page, read once.
    if (params.size) history.replaceState(null, '', `#settings/${name}`);
    show(name, params);
  }

  /* ---------- clicks, forms and choices ---------- */

  const every = [...Object.values(rows), people];
  acts(root, {
    row: toggle,
    'go-row': (hit) => show(hit.dataset.row),
    copy: (hit) => ui.copy(hit.dataset.text),
    'sign-out': (hit) => ui.signOut(hit),
    edit: (hit) => rowOf(app.open.name).edit(hit.dataset.name),
    'edit-close': () => rowOf(app.open.name).edit(''),
    ...Object.assign({}, ...every.map((part) => part.acts || {})),
  });
  const forms = Object.assign({}, ...every.map((part) => part.forms || {}));
  root.addEventListener('submit', (e) => {
    const form = e.target;
    if (!form.dataset.form) return;
    e.preventDefault();
    forms[form.dataset.form]?.(form);
  });
  const changes = Object.assign({}, ...every.map((part) => part.changes || {}));
  root.addEventListener('change', (e) => changes[e.target.dataset?.change]?.(e.target));
  root.addEventListener('input', (e) => changes[e.target.dataset?.input]?.(e.target));
  root.addEventListener('keydown', (e) => { // Escape closes a field before it closes the row
    if (e.key !== 'Escape' || !app.open || !e.target.closest?.('.set-ed, .set-fm') || !rowOf(app.open.name).edit) return;
    e.preventDefault();
    rowOf(app.open.name).edit('');
  });
  // A link to the address that this page has already ("I forgot it", at the PIN) changes no address.
  root.addEventListener('click', (e) => {
    const link = e.target.closest?.('a[href^="#settings/"]');
    if (!link || link.hash !== location.hash) return;
    e.preventDefault();
    show(link.hash.slice('#settings/'.length));
  });

  /* ---------- the page ---------- */

  const first = app.read(...Object.keys(ANSWERS).filter((name) => !LATER.has(name)));
  app.read(...LATER);
  await Promise.race([first, new Promise((resolve) => { setTimeout(resolve, FIRST_WAIT_MS); })]);
  const down = app.problem('settings');
  if (down && !app.get('settings')) throw down;
  if (!ui.isCurrent()) return null;
  render = drawPage;
  app.draw();

  return {
    refresh(kinds) {
      app.read(...Object.entries(ANSWERS).filter(([, a]) => kinds.has('all') || a.kinds.some((k) => kinds.has(k))).map(([name]) => name));
    },
    route(next) {
      if (isInvite(next)) return false;
      arrive(next);
      return true;
    },
    shown() { arrive(route); },
    busy: () => Boolean(root.querySelector('.set-ed, .set-fm, [data-busy], .PS')),
  };
}

const isInvite = ({ path }) => path[0] === 'people' && path[1] === 'invite';
