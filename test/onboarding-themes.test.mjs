// The seven Looks (Midnight, Ivory, Paper, Night, Moss, Tide, Graphite): WCAG AA contrast in
// tokens.css, and theme-boot.js (pre-paint choice, Auto Midnight, and the move from the old light/dark/system choice).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TOKENS = readFileSync(path.join(ROOT, 'public/tokens.css'), 'utf8');
const BOOT = readFileSync(path.join(ROOT, 'public/theme-boot.js'), 'utf8');
const LOOKS = ['midnight', 'ivory', 'paper', 'night', 'moss', 'tide', 'graphite'];
const DARK_LOOKS = new Set(['midnight', 'night', 'graphite']);

function lookVars(look) {
  const m = TOKENS.match(new RegExp(`:root\\[data-look="${look}"\\]\\s*\\{([^}]*)\\}`));
  assert.ok(m, `tokens.css has a block for ${look}`);
  const vars = {};
  for (const [, k, v] of m[1].matchAll(/--([a-z0-9-]+)\s*:\s*([^;]+);/g)) vars[k] = v.trim();
  const scheme = m[1].match(/color-scheme:\s*(light|dark)/)?.[1];
  return { vars, scheme };
}

const lum = (hex) => {
  const h = hex.replace('#', '');
  const c = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const ratio = (a, b) => {
  const x = lum(a);
  const y = lum(b);
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
};

describe('tokens.css Looks', () => {
  const REQUIRED = ['bg', 'ink', 'text', 'muted', 'soft', 'faint', 'hair', 'line', 'card', 'card-line', 'border', 'tint', 'tint2',
    'brand', 'brown', 'brown-2', 'code-bg', 'code-ink', 'code-border', 'nav-bg', 'nav-ink', 'nav-active', 'nav-active-bg',
    'ok', 'ok-bg', 'warn', 'warn-bg', 'no', 'no-bg', 'info', 'info-bg',
    'map-about', 'map-preference', 'map-work', 'map-fact', 'map-memory', 'map-source', 'map-note', 'map-task',
    'map-people', 'map-connection', 'map-skill', 'map-vault', 'map-app'];

  for (const look of LOOKS) {
    it(`${look}: defines every token and passes WCAG AA (>= 4.5:1) for text`, () => {
      const { vars, scheme } = lookVars(look);
      for (const k of REQUIRED) assert.ok(vars[k], `${look} defines --${k}`);
      assert.equal(scheme, DARK_LOOKS.has(look) ? 'dark' : 'light');
      for (const fg of ['ink', 'text', 'muted', 'soft', 'faint', 'brand']) {
        for (const bg of ['bg', 'card', 'tint']) {
          const r = ratio(vars[fg], vars[bg]);
          assert.ok(r >= 4.5, `${look}: --${fg} on --${bg} is ${r.toFixed(2)}:1`);
        }
      }
      for (const s of ['ok', 'warn', 'no', 'info']) {
        const r = ratio(vars[s], vars[`${s}-bg`]);
        assert.ok(r >= 4.5, `${look}: --${s} on --${s}-bg is ${r.toFixed(2)}:1`);
        assert.ok(ratio(vars[s], vars.card) >= 4.5, `${look}: --${s} on --card`);
      }
      assert.ok(ratio(vars['code-ink'], vars['code-bg']) >= 4.5, `${look}: --code-ink on --code-bg`);
      assert.ok(ratio(vars['nav-ink'], vars['nav-bg']) >= 4.5, `${look}: --nav-ink on --nav-bg`);
      assert.ok(ratio(vars['nav-active'], vars['nav-bg']) >= 4.5, `${look}: --nav-active on --nav-bg`);
    });
  }

  it('keeps the shared map tokens for pages without a Look', () => {
    assert.match(TOKENS, /:root\s*\{[^}]*--map-connection:\s*light-dark\(/);
  });
});

function boot({ storage = {}, dark = false } = {}) {
  const store = new Map(Object.entries(storage));
  const attrs = new Map();
  const events = [];
  const mqListeners = [];
  const meta = { content: '#0C1424', setAttribute(k, v) { if (k === 'content') this.content = v; } };
  const root = {
    style: { colorScheme: '', setProperty() {} },
    setAttribute: (k, v) => attrs.set(k, String(v)),
    getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
    removeAttribute: (k) => attrs.delete(k),
  };
  const mq = {
    matches: dark,
    addEventListener: (_t, fn) => mqListeners.push(fn),
  };
  const sandbox = {
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    document: { documentElement: root, body: null, querySelector: (sel) => (sel.includes('theme-color') ? meta : null) },
    matchMedia: () => mq,
    addEventListener: () => {},
    dispatchEvent: (e) => events.push(e),
    CustomEvent: class { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
    setTimeout: (fn) => fn(),
  };
  sandbox.window = sandbox;
  vm.runInNewContext(BOOT, sandbox);
  return {
    attrs, store, meta, root, events, mq,
    api: sandbox.loopTheme,
    setDark(v) { mq.matches = v; mqListeners.forEach((fn) => fn()); },
  };
}

describe('theme-boot.js', () => {
  it('defaults to Midnight in both light and dark OS modes', () => {
    const light = boot();
    assert.equal(light.attrs.get('data-look'), 'midnight');
    assert.equal(light.attrs.get('data-look-choice'), 'midnight');
    assert.equal(light.attrs.get('data-theme'), 'dark');
    assert.equal(light.root.style.colorScheme, 'dark');
    assert.equal(light.attrs.has('data-dark'), true);
    assert.equal(light.meta.content, '#0C1424');
    const dark = boot({ dark: true });
    assert.equal(dark.attrs.get('data-look'), 'midnight');
    assert.equal(dark.attrs.get('data-look-choice'), 'midnight');
    assert.equal(dark.attrs.get('data-theme'), 'dark');
    assert.equal(dark.attrs.has('data-dark'), true);
    assert.equal(dark.meta.content, '#0C1424');
  });

  for (const look of LOOKS) {
    it(`applies ${look} before paint`, () => {
      const t = boot({ storage: { 'loop.look': look, 'loop.autoNight': '0' } });
      const isDark = DARK_LOOKS.has(look);
      assert.equal(t.attrs.get('data-look'), look);
      assert.equal(t.attrs.get('data-theme'), isDark ? 'dark' : 'light');
      assert.equal(t.root.style.colorScheme, isDark ? 'dark' : 'light');
      assert.equal(t.attrs.has('data-dark'), isDark);
      assert.equal(t.meta.content, t.api.BG[look]);
      assert.equal(t.events.at(-1).detail.look, look);
    });
  }

  it('moves the old light, dark and system choices to Looks once', () => {
    const l = boot({ storage: { 'loop.theme': 'light' }, dark: true });
    assert.equal(l.attrs.get('data-look'), 'ivory', 'light stays Ivory on a dark computer');
    assert.equal(l.store.get('loop.look'), 'ivory');
    assert.equal(l.store.get('loop.autoNight'), '0');
    assert.equal(l.store.has('loop.theme'), false);

    const d = boot({ storage: { 'loop.theme': 'dark' } });
    assert.equal(d.attrs.get('data-look'), 'midnight');
    assert.equal(d.store.get('loop.autoNight'), '0');

    const s = boot({ storage: { 'loop.theme': 'system' }, dark: true });
    assert.equal(s.store.get('loop.look'), 'ivory');
    assert.equal(s.store.get('loop.autoNight'), '1');
    assert.equal(s.attrs.get('data-look'), 'midnight');

    const sLight = boot({ storage: { 'loop.theme': 'system' }, dark: false });
    assert.equal(sLight.attrs.get('data-look'), 'ivory');

    const kept = boot({ storage: { 'loop.theme': 'dark', 'loop.look': 'tide', 'loop.autoNight': '0' } });
    assert.equal(kept.attrs.get('data-look'), 'tide', 'a Look that is already set wins over an old choice');
    assert.equal(kept.store.has('loop.theme'), false);

    const junk = boot({ storage: { 'loop.look': 'neon' } });
    assert.equal(junk.attrs.get('data-look'), 'midnight');
  });

  it('Auto Midnight changes a light Look to Midnight, keeps a dark Look, and follows the computer', () => {
    const ivory = boot({ storage: { 'loop.look': 'ivory', 'loop.autoNight': '1' } });
    assert.equal(ivory.attrs.get('data-look'), 'ivory');
    ivory.setDark(true);
    assert.equal(ivory.attrs.get('data-look'), 'midnight');
    assert.equal(ivory.attrs.get('data-look-choice'), 'ivory');
    ivory.setDark(false);
    assert.equal(ivory.attrs.get('data-look'), 'ivory');

    const moss = boot({ storage: { 'loop.look': 'moss', 'loop.autoNight': '1' } });
    assert.equal(moss.attrs.get('data-look'), 'moss');
    moss.setDark(true);
    assert.equal(moss.attrs.get('data-look'), 'midnight');
    assert.equal(moss.attrs.get('data-look-choice'), 'moss');
    moss.setDark(false);
    assert.equal(moss.attrs.get('data-look'), 'moss');

    const graphite = boot({ storage: { 'loop.look': 'graphite', 'loop.autoNight': '1' }, dark: true });
    assert.equal(graphite.attrs.get('data-look'), 'graphite');

    const off = boot({ storage: { 'loop.look': 'tide', 'loop.autoNight': '0' }, dark: true });
    assert.equal(off.attrs.get('data-look'), 'tide');
  });

  it('loopTheme.set and setAutoNight change, keep and announce the Look', () => {
    const t = boot({ dark: true });
    const s = t.api.set('tide', { autoNight: false });
    assert.deepEqual({ look: s.look, effective: s.effective, dark: s.dark }, { look: 'tide', effective: 'tide', dark: false });
    assert.equal(t.store.get('loop.look'), 'tide');
    assert.equal(t.attrs.get('data-look'), 'tide');
    t.api.setAutoNight(true);
    assert.equal(t.attrs.get('data-look'), 'midnight');
    t.api.set('dark');
    assert.equal(t.store.get('loop.look'), 'midnight');
    assert.equal(t.store.get('loop.autoNight'), '0');
    t.api.set('paper');
    assert.equal(t.attrs.get('data-look'), 'paper');
    t.api.set('night');
    assert.equal(t.attrs.get('data-look'), 'night');
    t.api.set('graphite');
    assert.equal(t.attrs.get('data-look'), 'graphite');
    assert.equal(t.events.at(-1).type, 'loop-theme');
    assert.equal(t.events.at(-1).detail.effective, 'graphite');
    assert.deepEqual([...t.api.LOOKS], LOOKS);
  });
});
