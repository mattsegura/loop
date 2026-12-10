// Behavior of the pages of Loop's dashboard, drawn in a real DOM (linkedom).
// The tests use the modules of the pages, and not the text of their source.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseHTML } from 'linkedom';

import { createData } from '../public/ui/data.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFile(path.join(ROOT, file), 'utf8');
const settle = () => new Promise((resolve) => setTimeout(resolve, 15));

async function withDom(html, fn) {
  const { window, document } = parseHTML(`<!doctype html><html><body>${html}</body></html>`);
  const { setTimeout: realTimeout, setInterval: realInterval } = globalThis;
  const timers = new Set();
  const kept = (real) => (cb, ms, ...args) => {
    const id = real(cb, ms, ...args);
    timers.add(id);
    return id;
  };

  let activeEl = document.body;
  Object.defineProperty(document, 'activeElement', { configurable: true, get: () => activeEl });
  window.HTMLElement.prototype.focus = function focusPatched() { activeEl = this; };
  window.scrollTo = () => {};

  const globals = {
    window,
    document,
    location: { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#home', href: 'http://127.0.0.1:8799/#home' },
    Element: window.Element,
    HTMLElement: window.HTMLElement,
    MutationObserver: class { observe() {} disconnect() {} },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    setTimeout: kept(realTimeout),
    setInterval: kept(realInterval),
  };
  const saved = Object.keys(globals).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  try {
    return await fn({ window, document, main: document.querySelector('main') });
  } finally {
    for (const id of timers) clearTimeout(id);
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
}

// What a page gets from app.js: `answers` is what Loop says, by address, and `sent` is what the page sent to Loop.
function dashboard(answers) {
  const sent = [];
  const get = (url) => answers[url] ?? (url.startsWith('/api/activity') ? { entries: [] } : {});
  const ui = {
    auth: { signedIn: true, vaultPinSet: true, vaultPinDigits: 4 },
    peek: (url) => answers[url],
    load: async (url, fn = () => {}) => { fn(get(url)); return get(url); },
    fresh: async (url) => get(url),
    api: async (url) => get(url),
    send: async (method, url, body) => { sent.push({ method, url, body }); return {}; },
    isCurrent: () => true,
    back() {},
    go() {},
    onLeave() {},
    onLive: () => () => {},
    title() {},
    toast() {},
  };
  return { ui, sent };
}

// The panel of one agent, as the page of the agents opens it.
async function openAgent(main, ui, agent) {
  const { agentPanel } = await import('../public/ui/agents-one.js');
  const overview = { mcps: [], agentKeys: [agent] };
  const panel = agentPanel({ ui, agents: [agent], overview, apps: [], sets: null, asks: { pending: [] }, saving: new Map(), programs: [], draw() {}, reload: async () => {} }, agent.id);
  main.append(panel.el);
  await settle();
  return panel.el;
}

// The line that is on each page while an agent waits for a yes.
async function questionLine(document, pending) {
  const { startStatus } = await import('../public/ui/status.js');
  const { showAsk, hideAsk } = await import('../public/ui/shell.js');
  const answers = { '/api/overview': { mcps: [], agentKeys: [] }, '/api/approvals': { pending } };
  startStatus({
    data: { peek: (url) => answers[url], fresh: async (url) => answers[url], watch() {} },
    shell: { showAsk, hideAsk, setAtWork() {}, setNeeds() {} },
    isSignedIn: () => true,
    section: () => 'agents',
  }).place();
  const line = document.getElementById('ask');
  assert.equal(line.hidden, false);
  return line;
}

// The page of one question.
async function openQuestion(main, pending, id) {
  const { default: asks } = await import('../public/ui/asks.js');
  await asks(main, dashboard({ '/api/overview': { mcps: [], agentKeys: [] }, '/api/approvals': { pending } }).ui, { params: new URLSearchParams({ id }) });
}

test('an app that cannot run in hosted mode says what it needs, without Try again or aria-modal', async () => {
  await withDom('<main></main>', async ({ main }) => {
    const { appPanel } = await import('../public/ui/app-panel.js');
    const conn = {
      id: 'local_tool',
      name: 'Local Stdio Tool',
      transport: 'stdio',
      enabled: true,
      profiles: ['all'],
      tools: [],
      authRequired: false,
      lastError: 'Local stdio servers are unavailable in hosted mode',
      readiness: {
        state: 'unsupported_workspace',
        ready: false,
        nextStep: 'Switch to local Loop on your computer to run this stdio server.',
      },
    };
    const panel = await appPanel(dashboard({ '/api/overview': { mcps: [conn], agentKeys: [] } }).ui, 'local_tool');
    main.append(panel);

    assert.equal(panel.querySelector('[aria-modal="true"]'), null, 'the panel must not set aria-modal');
    assert.match(panel.textContent, /Local Stdio Tool needs a computer/);
    assert.ok(panel.querySelector('a[href="#agents/add-computer"]'), 'the way to run it');
    assert.equal(panel.querySelector('[data-act="again"]'), null, 'an app that cannot run here must not show Try again');
    assert.doesNotMatch(panel.textContent, /Try again|Start it again/);
  });
});

test('the panel of an agent omits aria-modal, says what the agent can change, and keeps the focus on a click', async () => {
  await withDom('<main></main>', async ({ document, main }) => {
    const panel = await openAgent(main, dashboard({}).ui, {
      id: 'ag_broad',
      name: 'Claude Code',
      kind: 'claude-code',
      enabled: true,
      hasToken: true,
      profile: 'all',
      trustLevel: 'medium',
      canManage: true,
      memoryAccess: 'read_write',
      secrets: [],
    });
    const more = panel.querySelector('[data-act="more"]');
    more.focus();
    more.click();
    await settle();

    assert.equal(panel.querySelector('[aria-modal]'), null);
    assert.equal(panel.querySelector('[role="switch"][aria-label="It can change your Loop"]').getAttribute('aria-checked'), 'true');
    assert.doesNotMatch(panel.textContent, /\[object Object\]/);
    assert.equal(panel.querySelector('[data-act="more"]').textContent, 'Less');
    assert.equal(panel.querySelector('[data-act="more"]'), document.activeElement, 'the click must keep the focus on its button');
  });
});

test('the page of the skills shows a skill, and finds it by its name', async () => {
  await withDom('<main></main>', async ({ document }) => {
    const { default: skillsPage } = await import('../public/ui/skills.js');
    const skills = [
      { id: 'release-check', name: 'Release Check', description: 'Verify releases', profiles: ['all'], content: '# Release\n1. Check tests' },
    ];
    const { ui } = dashboard({ '/api/overview': { mcps: [], agentKeys: [] }, '/api/skills': { skills } });
    for (const q of ['', 'release']) {
      const root = document.createElement('main');
      document.body.append(root);
      await skillsPage(root, ui, { path: [], params: new URLSearchParams({ q }) });
      assert.match(root.textContent, /Release Check/);
      assert.ok(root.querySelector('a[href="#skills/release-check"]'));
      if (q) assert.match(root.textContent, /Verify releases/);
    }
  });
});

test('a question that has its answer says so, and asks nothing', async () => {
  await withDom('<main></main>', async ({ main }) => {
    const { default: asks } = await import('../public/ui/asks.js');
    await asks(main, dashboard({
      '/api/overview': { mcps: [], agentKeys: [] },
      '/api/approvals': { pending: [] },
      '/api/approvals/apr_done': { approval: { id: 'apr_done', status: 'approved', title: 'Charge $25', agentName: 'MausBot' } },
    }).ui, { params: new URLSearchParams({ id: 'apr_done' }) });
    await settle();
    assert.match(main.textContent, /MausBot can go on/);
    assert.match(main.textContent, /You said yes/);
    assert.match(main.textContent, /Charge \$25/);
    assert.equal(main.querySelector('[data-act="yes"], [data-act="no"]'), null);
  });
});

test('the line of a question floats over the page, and the text of a skill keeps its list markers', async () => {
  assert.match(await read('public/index.html'), /<div class="AK" id="ask"/);
  assert.match(await read('public/ui/ui.css'), /^\.AK \{ position: fixed;/m);
  const css = await read('public/ui/skills.css');
  assert.match(css, /^\.skl-md :is\(ul, ol\) \{[^}]*list-style: disc;/m);
  assert.match(css, /^\.skl-md ol \{ list-style: decimal; \}/m);
});

test('the line of a question leads to it, and a delete question hides dev plumbing and offers a yes for all deletes', async () => {
  await withDom('<div class="AK" id="ask" role="status" hidden></div><section></section><main></main>', async ({ document, main }) => {
    const pending = [
      {
        id: 'apr_1',
        kind: 'save',
        target: 'connection:delete:aws_mcp',
        title: 'Delete connection "aws-mcp"',
        reason: 'Action "delete" requires approval',
        agentName: 'MausBot',
        detail: {
          type: 'connection',
          action: 'delete',
          id: 'aws_mcp',
          name: 'aws-mcp',
          destination: '/Users/alex/.local/bin/uvx mcp-proxy-for-aws@1.6.4 https://aws-mcp.us-east-1.api.aws/mcp',
          rule: 'action:delete',
        },
      },
      {
        id: 'apr_2',
        kind: 'save',
        target: 'connection:delete:mobbin',
        title: 'Delete connection "mobbin"',
        reason: 'Action "delete" requires approval',
        agentName: 'MausBot',
        detail: {
          type: 'connection',
          action: 'delete',
          id: 'mobbin',
          name: 'mobbin',
          destination: 'api.mobbin.com',
          rule: 'action:delete',
        },
      },
    ];
    const plumbing = /connection:delete:aws_mcp|\/Users\/alex\/|requires approval/;

    const line = await questionLine(document, pending);
    assert.match(line.textContent, /MausBot and 1 more wait for you/);
    assert.equal(line.querySelector('a').getAttribute('href'), '#approvals?id=apr_1');
    assert.equal(line.querySelector('[data-act]'), null, 'it decides nothing');
    assert.doesNotMatch(line.innerHTML, plumbing);

    // Its row on Home: no yes, because the row does not show the whole question.
    const { needRows } = await import('../public/ui/asks.js');
    const { needsOf } = await import('../public/ui/needs.js');
    const home = document.querySelector('section');
    home.innerHTML = needRows(needsOf({}, { pending }), {}).join('');
    assert.equal(home.querySelectorAll('.R').length, 2);
    assert.match(home.textContent, /MausBot wants to delete an app/);
    assert.ok(home.querySelector('a[href="#approvals?id=apr_1"]'));
    assert.equal(home.querySelector('[data-act="need-yes"]'), null);
    assert.doesNotMatch(home.innerHTML, plumbing);

    // The question. What only a technical person needs is behind "Show everything".
    await openQuestion(main, pending, 'apr_1');
    assert.match(main.textContent, /Delete the app “aws-mcp”\?/);
    assert.match(main.querySelector('[data-act="always"]').textContent, /Always let every agent delete things in Loop/);
    assert.doesNotMatch(main.textContent, /connection:delete:aws_mcp|requires approval/);
    main.querySelector('[data-act="all"]').click();
    assert.match(main.textContent, /Why Loop asksAction "delete" requires approval/);
  });
});

test('a run question is not a delete question, and shows its whole command', async () => {
  const { readAsk } = await import('../public/ui/asks-read.js');
  const { alwaysAllowActionName } = await import('../lib/policies.mjs');
  for (const [always, ask] of [
    [false, { kind: 'run', title: 'Run cleanup helper: run_shell', target: 'x' }],
    [true, { kind: 'save', target: 'connection:delete:aws_mcp', detail: { action: 'delete', rule: 'action:delete' } }],
    [true, { kind: 'save', target: 'profile:delete', title: 'Delete profile', detail: { action: 'delete', rule: 'action:delete' } }],
    [false, { kind: 'save', target: 'profile:rename', title: 'Rename profile', detail: { rule: 'action:organize' } }],
  ]) {
    assert.equal(readAsk(ask).always?.value === 'action', always, ask.target);
    assert.equal(alwaysAllowActionName(ask) === 'delete', always, 'the server has the same rule');
  }

  const destination = '/Users/owner/projects/tidy/cleanup.sh';
  const runItem = {
    id: 'apr_run',
    kind: 'run',
    title: 'Run cleanup helper: run_shell',
    target: 'x',
    agentName: 'MausBot',
    detail: { destination },
  };
  await withDom('<div class="AK" id="ask" role="status" hidden></div><main></main>', async ({ document, main }) => {
    const line = await questionLine(document, [runItem]);
    assert.match(line.textContent, /MausBot waits for you/);
    assert.equal(line.querySelector('a').getAttribute('href'), '#approvals?id=apr_run');
    assert.equal(line.querySelector('[data-act]'), null);

    await openQuestion(main, [runItem], 'apr_run');
    assert.match(main.textContent, /\/Users\/owner\/projects\/tidy\/cleanup\.sh/);
    assert.equal(main.querySelector('[data-act="always"]'), null);
  });
});

test('the owner can let an agent act without questions, and delete things in Loop without questions', async () => {
  await withDom('<main></main>', async ({ main }) => {
    const { ui, sent } = dashboard({});
    const panel = await openAgent(main, ui, {
      id: 'ag_maus',
      name: 'MausBot',
      kind: 'openmausbot',
      enabled: true,
      hasToken: true,
      profile: 'all',
      canManage: true,
      memoryAccess: 'read_write',
      approvalMode: 'ask',
      secrets: [],
    });
    panel.querySelector('[data-act="more"]').click();
    await settle();
    const rule = panel.querySelector('[role="radiogroup"][aria-label="Before it acts"]');
    assert.equal(rule.querySelector('[aria-checked="true"]').textContent, 'Ask me');
    [...rule.querySelectorAll('button')].find((button) => button.textContent === 'Allow').click();
    await settle();
    assert.deepEqual(sent.splice(0), [{ method: 'PATCH', url: '/api/agents/ag_maus', body: { approvalMode: null } }]);

    // Settings, "Before an agent acts".
    const { rulesRow } = await import('../public/ui/settings-security.js');
    const policies = { default: 'auto', actions: { delete: 'always_ask', organize: 'always_ask', cleanup: 'always_ask' } };
    const rules = rulesRow({ ui, get: () => ({ policies }), set() {}, draw() {}, panel: () => main });
    main.innerHTML = String(rules.panel());
    const loop = main.querySelector('[role="radiogroup"][aria-label="Change Loop"]');
    assert.equal(loop.querySelector('[aria-checked="true"]').textContent, 'Ask me');
    await rules.acts.rule([...loop.querySelectorAll('button')].find((button) => button.textContent === 'Allow'));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].method, 'PATCH');
    assert.equal(sent[0].url, '/api/policies');
    assert.equal(sent[0].body.actions.delete, 'auto');
  });
});

test('the cache of the pages: an answer from before a change is asked again, and an empty answer is no crash', async () => {
  const asked = [];
  const data = createData((url) => new Promise((resolve) => asked.push({ url, resolve })));
  const seen = [];
  data.watch('/api/x', (value) => seen.push(value));

  const old = data.fresh('/api/x');
  data.changed();
  asked[0].resolve({ n: 1 });
  await new Promise(setImmediate);
  assert.equal(data.peek('/api/x'), undefined, 'the old answer gets to no page');
  asked[1].resolve({ n: 2 });
  assert.deepEqual(await old, { n: 2 });
  assert.deepEqual(seen, [{ n: 2 }]);

  // Two changes one after the other: the request that Loop has on its way then gives the answer.
  const late = data.fresh('/api/x');
  data.changed();
  const newer = data.fresh('/api/x');
  asked[3].resolve({ n: 3 });
  assert.deepEqual(await newer, { n: 3 });
  asked[2].resolve({ n: 'old' });
  data.clear(); // another person: an answer for the one before is kept for nobody
  await Promise.race([late, new Promise(setImmediate)]);
  assert.equal(data.peek('/api/x'), undefined);

  const none = data.fresh('/api/none');
  asked.at(-1).resolve(undefined);
  assert.equal(await none, undefined);
});
