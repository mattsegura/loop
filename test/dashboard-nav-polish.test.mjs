// Dashboard navigation, routes, copy, accessibility, live updates, and contrast polish.
// Real modules run on a linkedom page. app.js starts the whole dashboard when it is imported, so the
// functions of it that are tested here are cut out of its source and run alone.

import assert from 'node:assert/strict';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { parseHTML } from 'linkedom';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFile(path.join(ROOT, file), 'utf8');
const APP = await read('public/app.js');
const settle = () => new Promise((resolve) => setImmediate(resolve));

// Top-level functions and objects of app.js, by name.
function fromApp(names, globals = {}) {
  const source = names.map((name) => {
    const found = new RegExp(`^(?:async function|function|const) ${name}\\b(?:.*;$|[^]*?^\\};?$)`, 'm').exec(APP);
    assert.ok(found, `public/app.js has a top-level ${name}`);
    return found[0];
  });
  return vm.runInNewContext(`${source.join('\n')}\n({ ${names.join(', ')} })`, { URLSearchParams, ...globals });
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

const { readRoute, movedTo } = fromApp(['HOME', 'AGENTS', 'PAGES', 'MOVED', 'SETTING', 'safeDecode', 'readRoute', 'movedSetting', 'movedTo']);

// The page of an address. One of an earlier version of Loop has a new address.
function route(hash) {
  const at = readRoute(hash);
  const moved = movedTo(at);
  return moved ? route(moved) : at;
}

test('the pages and the bookmarks of earlier versions lead to a page', () => {
  for (const [hash, section] of [
    ['#home', 'home'],
    ['#agents', 'agents'],
    ['#profiles/work', 'profiles'],
    ['#skills', 'skills'],
    ['#memory', 'memory'],
    ['#vault', 'vault'],
    ['#settings?tab=security', 'settings'],
    ['#install=v1.abc_123', 'install'],
    // Earlier versions.
    ['#profiles', 'agents'],
    ['#library', 'agents'],
    ['#library/projects', 'agents'],
    ['#library/memories', 'memory'],
    ['#library/skills?q=brief', 'skills'],
    ['#knowledge', 'agents'],
    ['#knowledge?focus=mem_1', 'memory'],
    ['#brain', 'agents'],
    ['#saved', 'home'],
    ['#files', 'home'],
    ['#tasks', 'home'],
    ['#schedules', 'home'],
  ]) {
    assert.equal(route(hash).section, section, hash);
  }
  assert.equal(route('#library/skills?q=brief').params.get('q'), 'brief');
  assert.equal(route('#knowledge?focus=mem_1').params.get('focus'), 'mem_1');
  assert.equal(route('#install=v1.AbC_123').link, 'v1.AbC_123');
});

test('an empty address is Home, and an unknown one is "This page is not here" with a way Home', async () => {
  assert.equal(route('').section, 'home');
  assert.equal(route('#').section, 'home');
  assert.equal(route('#main').section, 'home', 'the skip link is not a page');
  assert.equal(route('#does-not-exist').section, 'notfound');
  assert.equal(route('#loop').section, 'home');
  assert.equal(route('#approvals?id=a1').section, 'approvals');
  assert.equal(route('#settings?tab=security').section, 'settings');

  await withDom('', async () => {
    const view = {};
    fromApp(['says', 'notHere'], await import('../public/ui/kit.js')).notHere(view);
    assert.match(view.innerHTML, /This page is not here/);
    assert.match(view.innerHTML, /href="#home"[^>]*>Go to Home</);
  });
});

test('#settings?tab=… leads to the page that has that part now (routing removed)', () => {
  for (const [tab, page] of [
    ['security', '#settings/pin'],
    ['vault', '#vault'],
    ['computers', '#agents/computers'],
    ['agents', '#agents'],
    ['defaults', '#profiles/all'],
    ['routing', '#profiles/all'],
    ['plan', '#settings/plan'],
    ['billing', '#settings/plan'],
    ['team', '#settings/people'],
    ['general', '#settings'],
    // No row has these names: Settings opens with all rows closed.
    ['constructor', '#settings/constructor'],
    ['nope', '#settings/nope'],
  ]) {
    assert.equal(movedTo(readRoute(`#settings?tab=${tab}`)), page, tab);
  }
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

test('an error message stays until it is closed; other messages go away by themselves', async (t) => {
  await withDom('<div id="toast"></div>', async ({ document }) => {
    const { toast, pageTurned } = await import('../public/ui/shell.js');
    const el = document.getElementById('toast');
    const delays = [];
    globalThis.setTimeout = (fn, ms) => delays.push({ fn, ms });

    toast('Saved.');
    assert.deepEqual(delays.map((d) => d.ms), [6000]);
    delays[0].fn();
    assert.ok(!el.classList.contains('show'));

    toast('It failed.', { kind: 'err' });
    assert.equal(delays.length, 1, 'no timer for an error');
    assert.ok(el.classList.contains('show'));
    assert.equal(el.getAttribute('aria-live'), 'assertive');
    const later = Date.now() + 60_000;
    t.mock.method(Date, 'now', () => later);
    pageTurned(); // a change of page
    assert.ok(el.classList.contains('show'));
    el.querySelector('button[aria-label="Close this message"]').click();
    assert.ok(!el.classList.contains('show'));
  });
});

// ── Copy ──────────────────────────────────────────────────────────────────────

test('the pages say "This Mac" only on a Mac, and "this computer" on another one', async () => {
  for (const file of await readdir(path.join(ROOT, 'public/ui'))) {
    if (!file.endsWith('.js')) continue;
    const shown = (await read(`public/ui/${file}`)).replace(/\/\*[^]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '');
    for (const line of shown.split('\n').filter((one) => /\bthis Mac\b/i.test(one))) {
      assert.match(line, /(\/Mac\w*\/i?\.test\([^)]*\)|\bMAC) \? '(On )?This Mac' : /, `${file}: ${line.trim()}`);
    }
  }
});

test('the form for an own app asks who can use it, and the app goes into that profile', async () => {
  await withDom('<main></main>', async ({ window, document }) => {
    const { default: own } = await import('../public/ui/add-own.js');
    const root = document.querySelector('main');
    const overview = { mcps: [], agentKeys: [], profileRecords: [{ id: 'proj-b', name: 'Project B' }] };
    const sent = [];
    const ui = {
      title() {},
      load: async () => overview,
      peek: () => overview,
      fresh: async () => overview,
      go() {},
      toast() {},
      send: async (method, url, body) => {
        if (url === '/api/mcps/probe') return { status: 'api_key' };
        sent.push({ url, profiles: body.profiles });
        return { mcp: { id: 'acme' } };
      },
    };
    const page = await own(root, ui);
    const say = (name, type, value) => {
      const field = root.querySelector(`[name="${name}"]`);
      Object.defineProperty(field, 'value', { configurable: true, writable: true, value });
      field.dispatchEvent(new window.Event(type, { bubbles: true }));
    };
    try {
      assert.match(root.textContent, /Who can use it/);
      assert.deepEqual([...root.querySelectorAll('select[name="profile"] option')].map((o) => [o.getAttribute('value'), o.textContent]), [['all', 'General'], ['proj-b', 'General and Project B']]);
      say('text', 'input', 'https://mcp.acme.com');
      say('key', 'input', 'a-key');
      say('profile', 'change', 'proj-b');
      root.querySelector('form').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await settle();
      assert.deepEqual(sent, [{ url: '/api/mcps', profiles: ['all', 'proj-b'] }]);
    } finally {
      page.destroy();
    }
  });
});

// ── Search ────────────────────────────────────────────────────────────────────

test('the + of the menu leads to one field that finds a page and a skill, and opens them', async () => {
  const html = await read('public/index.html');
  await withDom(html.slice(html.indexOf('<header'), html.indexOf('<noscript>')), async ({ document }) => {
    assert.equal(document.getElementById('nav-add').getAttribute('href'), '#add');

    const { default: ask } = await import('../public/ui/add-ask.js');
    const answers = { '/api/overview': { mcps: [], agentKeys: [] }, '/api/catalog': { items: [] }, '/api/skills': { skills: [{ id: 'brief', name: 'Launch brief' }] } };
    const went = [];
    const ui = {
      peek: (url) => answers[url],
      load: async (url, fn) => fn(answers[url] || {}),
      onThisMac: () => false,
      go: (href) => went.push(href),
      toast() {},
    };
    for (const [typed, href] of [['Skills', '#skills'], ['launch brief', '#skills/brief']]) {
      const root = document.createElement('div');
      document.getElementById('main').replaceChildren(root);
      await ask(root, ui, { params: new URLSearchParams({ q: typed }) });
      await settle();
      root.querySelector('[data-act="pick"]').click();
      await settle();
      assert.deepEqual(went.splice(0), [href], typed);
    }
  });
});

// ── Live updates ──────────────────────────────────────────────────────────────

test('a data change leaves a field alone while the owner is in it, and a new version of Loop waits', async () => {
  await withDom('<main></main>', async ({ document, focused }) => {
    const { h, paint } = await import('../public/ui/kit.js');
    const main = document.querySelector('main');
    const draw = (secrets) => paint(main, h`<p>${secrets} secrets</p><textarea name="note"></textarea><button type="button">Save</button>`);
    draw(1);
    const [field, button] = [main.querySelector('textarea'), main.querySelector('button')];
    field.focus();
    field.value = 'Half a sent';
    draw(2);
    assert.match(main.textContent, /2 secrets/);
    assert.equal(main.querySelector('textarea'), field);
    assert.equal(focused(), field);
    assert.equal(field.value, 'Half a sent');
    assert.equal(main.querySelector('button'), button, 'a click that made the change is not lost');

    const { isBusy } = fromApp(['isBusy'], { document, current: null });
    assert.equal(isBusy(), true, 'no reload of the page now');
    button.focus();
    assert.equal(isBusy(), false);
  });
});

// ── Inline dialogs ────────────────────────────────────────────────────────────

test('a question in place keeps its dialog name and gives the focus back to its opener', async () => {
  await withDom('<main><div class="P"><button id="opener">Remove</button></div></main>', async ({ window, document, focused }) => {
    globalThis.matchMedia = () => ({ matches: true }); // no motion: what closes is gone at once
    const { confirmIn } = await import('../public/ui/kit.js?dialog-test');
    const opener = document.getElementById('opener');
    for (const close of ['button', 'Escape']) {
      opener.focus();
      const answer = confirmIn(document.querySelector('.P'), { text: 'Remove Slack?' });
      const dialog = document.querySelector('[role="alertdialog"]');
      assert.equal(dialog.getAttribute('aria-label'), 'Remove Slack?');
      const no = dialog.querySelector('[data-no]');
      assert.equal(focused(), no, 'a second Enter removes nothing');
      if (close === 'button') no.click();
      else document.dispatchEvent(Object.assign(new window.Event('keydown', { bubbles: true, cancelable: true }), { key: 'Escape' }));
      assert.equal(await answer, false, close);
      assert.equal(focused(), opener, close);
    }
  });
});

// ── Contrast and landing order ────────────────────────────────────────────────

test('secondary text on the invite page meets 4.5:1', { skip: !HAS_CLOUD_EXTENSION && 'requires hosted public/invite.html' }, async () => {
  const luminance = (color) => color
    .map((c) => c / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const ratio = (a, b) => {
    const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (high + 0.05) / (low + 0.05);
  };
  const html = await read('public/invite.html');
  for (const file of ['/tokens.css', '/ui/ui.css']) assert.ok(html.includes(`<link rel="stylesheet" href="${file}">`), file);

  // The faintest text (--fnt) is --soft. A dark Look mixes it with the background.
  const part = Number(/:root\[data-dark\] \{[^}]*--fnt: color-mix\(in srgb, var\(--soft\) (\d+)%, var\(--bg\)\);/.exec(await read('public/ui/ui.css'))[1]) / 100;
  const looks = [...(await read('public/tokens.css')).matchAll(/:root\[data-look="(\w+)"\] \{\s*color-scheme: (light|dark);([^}]*)\}/g)];
  assert.equal(looks.length, 7);
  for (const [, look, scheme, css] of looks) {
    const color = (name) => [1, 3, 5].map((i) => parseInt(new RegExp(`--${name}: (#[0-9A-Fa-f]{6});`).exec(css)[1].slice(i, i + 2), 16));
    const share = scheme === 'dark' ? part : 1;
    const faint = color('soft').map((c, i) => c * share + color('bg')[i] * (1 - share));
    for (const surface of ['bg', 'card', 'tint']) {
      const found = ratio(faint, color(surface));
      assert.ok(found >= 4.5, `${look} ${surface}: ${found.toFixed(2)}`);
    }
  }
});

test('the landing page puts the headline and button before the picture', { skip: !HAS_CLOUD_EXTENSION && 'requires hosted public/landing.html' }, async () => {
  const html = await read('public/landing.html');
  assert.ok(html.indexOf('<h1>') > -1);
  assert.ok(html.indexOf('<h1>') < html.indexOf('hero-beacons'));
  assert.ok(html.indexOf('class="button solid" href') > -1);
  assert.ok(html.indexOf('class="button solid" href') < html.indexOf('hero-beacons'));
  assert.match(html, /id="overview"/);
});
