// Dashboard navigation, routes, copy, accessibility, live updates, and contrast polish.
// Real modules run on a linkedom page. app.js starts the whole dashboard when it is imported, so the
// functions of it that are tested here are cut out of its source and run alone.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { parseHTML } from 'linkedom';

import { initCommandPalette } from '../public/components/command-palette.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFile(path.join(ROOT, file), 'utf8');
const APP = await read('public/app.js');
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const settle = () => new Promise((resolve) => setImmediate(resolve));

// One top-level function or object of app.js, as source.
function declaration(name) {
  const fn = APP.indexOf(`\nfunction ${name}(`);
  if (fn >= 0) return APP.slice(fn + 1, APP.indexOf('\n}\n', fn) + 2);
  const obj = APP.indexOf(`\nconst ${name} = {`);
  assert.ok(obj >= 0, `public/app.js has a top-level ${name}`);
  const lineEnd = APP.indexOf('\n', obj + 1);
  if (APP.slice(obj + 1, lineEnd).trimEnd().endsWith('};')) {
    return APP.slice(obj + 1, lineEnd).replace(/^const/, 'var');
  }
  return APP.slice(obj + 1, APP.indexOf('\n};\n', obj) + 3).replace(/^const/, 'var');
}

function appContext(names, globals) {
  const context = vm.createContext({ ...globals });
  for (const name of names) vm.runInContext(declaration(name), context);
  return context;
}

async function withDom(html, fn) {
  const { window, document } = parseHTML(`<!doctype html><html><body>${html}</body></html>`);
  const names = ['window', 'document', 'location', 'history', 'Element', 'Node', 'HTMLElement', 'HTMLDialogElement', 'Event', 'CSS',
    'matchMedia', 'MutationObserver', 'requestAnimationFrame', 'localStorage', 'EventSource', 'setTimeout', 'getComputedStyle'];
  const saved = names.map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  const set = (name, value) => Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });

  let active = document.body;
  Object.defineProperty(document, 'activeElement', { configurable: true, get: () => (active.isConnected ? active : document.body) });
  const proto = window.HTMLElement.prototype;
  proto.focus = function focus() { active = this; };
  proto.showModal = function showModal() { this.setAttribute('open', ''); this.open = true; };
  proto.show = proto.showModal;
  proto.close = function close() {
    this.removeAttribute('open');
    this.open = false;
    this.dispatchEvent(new window.Event('close'));
  };
  proto.scrollIntoView = () => {};
  proto.getBoundingClientRect = () => ({ top: 0, bottom: 40, left: 0, right: 200, width: 200, height: 40 });

  const store = new Map();
  const timers = new Set();
  const realTimeout = globalThis.setTimeout;
  set('window', window);
  set('document', document);
  set('location', { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '', search: '' });
  set('history', { replaceState(_s, _t, next) { globalThis.location.hash = next; } });
  set('Element', window.Element);
  set('Node', window.Node);
  set('HTMLElement', window.HTMLElement);
  set('HTMLDialogElement', window.HTMLElement);
  set('Event', window.Event);
  set('CSS', { escape: (s) => String(s) });
  set('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  set('MutationObserver', class { observe() {} disconnect() {} });
  set('requestAnimationFrame', (cb) => { cb(); return 1; });
  set('getComputedStyle', () => ({ display: 'block' }));
  set('localStorage', { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) });
  set('setTimeout', (cb, ms, ...args) => {
    const id = realTimeout(cb, ms, ...args);
    timers.add(id);
    return id;
  });
  try {
    return await fn({ window, document, focused: () => document.activeElement });
  } finally {
    for (const id of timers) clearTimeout(id);
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
}

// ── Routes ────────────────────────────────────────────────────────────────────

function route(hash) {
  const context = appContext(['PAGES', 'LEGACY_ROUTES', 'LEGACY_PARTS', 'legacyHash', 'parseRoute'], {
    URLSearchParams,
    location: { hash, search: '', pathname: '/' },
  });
  return vm.runInContext('parseRoute()', context);
}

test('revamp pages and legacy bookmarks resolve to the 5 top-level sections', () => {
  for (const [hash, section] of [
    ['#home', 'home'],
    ['#profiles', 'profiles'],
    ['#profiles/work', 'profiles'],
    ['#skills', 'skills'],
    ['#memory', 'memory'],
    ['#vault', 'vault'],
    ['#settings?tab=security', 'settings'],
    ['#install=v1.abc_123', 'install'],
    // Legacy addresses route to their replacement page cleanly.
    ['#library', 'profiles'],
    ['#library/projects', 'profiles'],
    ['#library/memories', 'memory'],
    ['#library/skills?q=brief', 'skills'],
    ['#knowledge', 'profiles'],
    ['#knowledge?focus=mem_1', 'memory'],
    ['#brain', 'profiles'],
    ['#saved', 'home'],
    ['#files', 'home'],
    ['#tasks', 'home'],
    ['#schedules', 'home'],
  ]) {
    const got = route(hash);
    assert.equal(got.section, section, hash);
  }
  assert.equal(route('#library/skills?q=brief').params.get('q'), 'brief');
  assert.equal(route('#install=v1.AbC_123').installLink, 'v1.AbC_123');
});

test('an empty address is Home, and an unknown one is "Page not found" with a way Home', () => {
  assert.equal(route('').section, 'home');
  assert.equal(route('#').section, 'home');
  assert.equal(route('#main').section, 'home', 'the skip link is not a page');
  assert.equal(route('#does-not-exist').section, 'notfound');
  assert.equal(route('#loop').section, 'home');
  assert.equal(route('#approvals?id=a1').section, 'home');
  assert.equal(route('#settings?tab=security').section, 'settings');

  const root = {};
  vm.runInContext('renderNotFound(root)', appContext(['renderNotFound'], { root }));
  assert.match(root.innerHTML, /Page not found/);
  assert.match(root.innerHTML, /href="#home">Go to Home</);
});

test('#settings?tab=security, tab=computers, and tab=plan name vault, agents, and billing (routing removed)', async () => {
  await withDom('', async () => {
    const { settingsTabId, SETTINGS_TABS } = await import('../public/views/settings-view.js');
    assert.equal(SETTINGS_TABS.some((t) => t.id === 'routing'), false);
    assert.equal(settingsTabId('security'), 'vault');
    assert.equal(settingsTabId('vault'), 'vault');
    assert.equal(settingsTabId('computers'), 'agents');
    assert.equal(settingsTabId('agents'), 'agents');
    assert.equal(settingsTabId('defaults'), 'general');
    assert.equal(settingsTabId('routing'), 'general');
    assert.equal(settingsTabId('plan'), 'billing');
    assert.equal(settingsTabId('billing'), 'billing');
    assert.equal(settingsTabId('team'), 'people');
    assert.equal(settingsTabId('constructor'), 'general');
    assert.equal(settingsTabId('nope'), 'general');
  });
});

// ── Navigation ────────────────────────────────────────────────────────────────

test('the logo stays on Home and the top bar has no Ask Loop tab', async () => {
  const html = await read('public/index.html');
  await withDom(html.slice(html.indexOf('<header'), html.indexOf('<noscript>')), async ({ document }) => {
    assert.equal(document.getElementById('nav-loop'), null);
    assert.equal(document.getElementById('top-logo-link').getAttribute('href'), '#home');
  });
});

// ── Messages ──────────────────────────────────────────────────────────────────

test('an error message stays until it is closed; other messages go away by themselves', async () => {
  await withDom('<div id="toast" class="toast"></div>', async ({ document }) => {
    const delays = [];
    const context = appContext(['clearToast', 'toast'], {
      document,
      setTimeout: (fn, ms) => delays.push({ fn, ms }),
      clearTimeout() {},
    });
    const run = (code) => vm.runInContext(code, context);
    const el = document.getElementById('toast');

    run("toast('Saved.', 'ok')");
    assert.deepEqual(delays.map((d) => d.ms), [2800]);
    delays[0].fn();
    assert.ok(!el.classList.contains('show'));

    run("toast('It failed.', 'err')");
    assert.equal(delays.length, 1, 'no timer for an error');
    assert.ok(el.classList.contains('show'));
    assert.equal(el.getAttribute('aria-live'), 'assertive');
    run('clearToast({ keepErrors: true })'); // a change of page
    assert.ok(el.classList.contains('show'));
    el.querySelector('.toast-x[aria-label="Dismiss"]').click();
    assert.ok(!el.classList.contains('show'));
    assert.equal(el.querySelector('.toast-x'), null);
  });
});

// ── Copy ──────────────────────────────────────────────────────────────────────

test('the connection and settings screens say "this computer", not "this Mac"', async () => {
  for (const file of ['public/connection-popup.js', 'public/views/settings-view.js']) {
    const shown = (await read(file)).split('\n').filter((line) => !line.trim().startsWith('//')).join('\n');
    assert.doesNotMatch(shown, /this Mac\b/i, file);
  }
});

test('the add connection form renders profile assignment when profiles exist', async () => {
  await withDom('<main></main>', async ({ document }) => {
    const { openAddConnectionPopup, closeConnectionPopup } = await import('../public/connection-popup.js');
    const ctx = {
      esc,
      toast() {},
      auth: { mode: 'local' },
      api: async (url) => (url === '/api/profiles' ? { profiles: [{ id: 'proj-b', name: 'Project B' }] } : { mcps: [] }),
    };
    try {
      await openAddConnectionPopup(ctx, { tab: 'add', profile: 'proj-b' });
      const text = document.body.textContent;
      assert.match(text, /Cancel/, 'add: the form is on screen');
      assert.match(text, /Profiles \(optional\)/, 'add: shows Profiles selector');
      assert.match(text, /Project B/, 'add: shows active profile');
      closeConnectionPopup({ immediate: true, quiet: true });
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
  });
});

// ── Search ────────────────────────────────────────────────────────────────────

test('the palette opens from the top bar and navigates to #skills', async () => {
  const html = await read('public/index.html');
  await withDom(html.slice(html.indexOf('<header'), html.indexOf('</header>') + 9), async ({ document }) => {
    const went = [];
    const palette = initCommandPalette({ getSources: async () => [], navigate: (href) => went.push(href), onAction() {} });
    await palette.open();
    [...document.querySelectorAll('.cmdk-row')].find((row) => row.querySelector('.cmdk-t').textContent === 'Skills').click();
    assert.deepEqual(went, ['#skills']);
    palette.destroy();

    const { createDashboardEventsController } = await import('../public/views/dashboard-events.js');
    const events = createDashboardEventsController({
      auth: { signedIn: true },
      api: async (url) => (url === '/api/skills' ? { skills: [{ id: 'brief', name: 'Launch brief' }] } : {}),
    });
    const wired = events.initDashboardCommandPalette();
    await wired.open();
    await settle();
    [...document.querySelectorAll('.cmdk-row')].find((row) => row.textContent.includes('Launch brief')).click();
    assert.equal(location.hash, '#skills/brief');
    wired.destroy();
  });
});

// ── Live updates ──────────────────────────────────────────────────────────────

test('a data change waits to redraw while the owner is in a field', async () => {
  await withDom('<textarea></textarea><div contenteditable="true"></div><select></select><button></button>', async ({ document }) => {
    const { createDashboardEventsController } = await import('../public/views/dashboard-events.js');
    const listeners = {};
    Object.defineProperty(globalThis, 'EventSource', {
      configurable: true,
      writable: true,
      value: class {
        addEventListener(name, fn) { listeners[name] = fn; }
        close() {}
      },
    });
    let draws = 0;
    let shown = 'vault';
    const events = createDashboardEventsController({
      auth: { signedIn: true },
      render: () => { draws += 1; },
      uiState: {},
      clearPrefetch() {},
      getOAuthFinishing: () => false,
      getShownSection: () => shown,
    });
    events.syncDashboardEvents();
    events.startDeferredRefreshListeners();
    for (const selector of ['textarea', '[contenteditable]', 'select']) {
      document.querySelector(selector).focus();
      listeners.reload({ data: '{"kind":"vault"}' });
      assert.equal(draws, 0, selector);
    }
    document.querySelector('button').focus();
    document.dispatchEvent(new Event('focusout'));
    await new Promise((resolve) => setTimeout(resolve, 320));
    assert.equal(draws, 1, 'the held update is drawn once the field is left');
    listeners.reload({ data: '{}' });
    assert.equal(draws, 2);
    shown = 'welcome';
    listeners.reload({ data: '{}' });
    assert.equal(draws, 2, 'the setup is not drawn again: that loses the click on Continue that made the change');
  });
});

// ── Inline dialogs ────────────────────────────────────────────────────────────

test('an inline dialog keeps its dialog name and gives the focus back to its opener', async () => {
  await withDom('<main><div class="view"><div class="ctl-scroll"><div class="row"><button id="opener">Open</button></div></div></div></main>', async ({ document, focused }) => {
    await import('../public/inline-expand.js?dialog-test');
    const opener = document.getElementById('opener');
    opener.focus();
    const dialog = document.createElement('dialog');
    dialog.dataset.modal = '';
    dialog.innerHTML = '<h3>Add a secret</h3><input>';
    document.body.appendChild(dialog);
    dialog.showModal();
    assert.equal(dialog.getAttribute('role'), 'dialog');
    assert.equal(document.getElementById(dialog.getAttribute('aria-labelledby')).textContent, 'Add a secret');
    dialog.querySelector('input').focus();
    dialog.close();
    assert.equal(focused(), opener);
  });
});

// ── Contrast and landing order ────────────────────────────────────────────────

test('secondary text on the invite page meets 4.5:1', async () => {
  const luminance = (hex) => [1, 3, 5]
    .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const ratio = (a, b) => {
    const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (high + 0.05) / (low + 0.05);
  };
  const css = await read('public/invite.html');
  const pair = (name) => {
    const found = new RegExp(`--${name}:light-dark\\((#[0-9A-Fa-f]{3,6}), (#[0-9A-Fa-f]{6})\\)`).exec(css);
    return [found[1], found[2]].map((hex) => (hex.length === 4 ? `#${[...hex.slice(1)].map((c) => c + c).join('')}` : hex));
  };
  const faint = pair('faint');
  for (const surface of ['bg', 'card', 'tint']) {
    pair(surface).forEach((color, theme) => assert.ok(ratio(faint[theme], color) >= 4.5, `invite.html ${surface} ${theme ? 'dark' : 'light'}`));
  }
});

test('the landing page puts the headline and button before the picture', async () => {
  const html = await read('public/landing.html');
  assert.ok(html.indexOf('<h1>') > -1);
  assert.ok(html.indexOf('<h1>') < html.indexOf('hero-beacons'));
  assert.ok(html.indexOf('class="button solid" href') > -1);
  assert.ok(html.indexOf('class="button solid" href') < html.indexOf('hero-beacons'));
  assert.match(html, /id="overview"/);
});
