// UX audit Wave 2B: P1-3 (key rotation link, sign-in repair, non-manager wait), P1-5 (a link to one Vault item
// on an agent's Access page) and P1-6 ("Turn on and allow <agent>" for a connection).
// Every check here also holds the rules of THREAT_MODEL.md: an agent never widens its own access, a link only
// pre-selects (the owner clicks to save), a guest's agent gets no dashboard link, a non-manager only reads the
// readiness it already sees in search, and a new key is typed by the owner in Loop, never in chat.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { parseHTML } from 'linkedom';

import { startServer } from '../server.mjs';
import {
  agentAccessUrl,
  allowVaultItemHint,
  buildConnectionForAgentUrl,
  buildConnectionUrl,
  buildRepairUrl,
} from '../lib/mcp/access-control.mjs';
import { vaultKeyAsked } from '../lib/mcp/handlers/search.mjs';
import { offMessage } from '../lib/mcp/handlers/shared.mjs';
import { signInFields } from '../lib/mcp/sign-in.mjs';
import { startSlowMcpServer } from './fixtures/load-scenario.mjs';
import { PASSWORD, request, rpcMessage } from './fixtures/loop-test-server.mjs';

const BASE = 'https://loop.example.test/';
const HELLO = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'ux-w2-signin-deeplinks', version: '1' } };
const agentAccess = (extra = {}) => ({
  dashboardUrl: BASE,
  agent: { id: 'bot', name: 'Bot', profile: 'all' },
  canManage: false,
  toolMode: 'gateway',
  ...extra,
});
const textOf = (result) => result?.content?.find((c) => c.type === 'text')?.text || '';
const bodyOf = (result) => JSON.parse(textOf(result));

/* ---------- links (lib/mcp/access-control.mjs) ---------- */

test('P1-3/P1-6 links: repair=1 and forAgent only for a signed-in agent of the owner', () => {
  assert.equal(buildRepairUrl(agentAccess(), 'gh work'), `${BASE}#connections?conn=gh%20work&repair=1`);
  assert.equal(buildConnectionForAgentUrl(agentAccess(), 'gh'), `${BASE}#connections?conn=gh&forAgent=bot`);
  assert.equal(
    buildConnectionForAgentUrl(agentAccess({ agent: { id: 'a&b=c', profile: 'all' } }), 'gh'),
    `${BASE}#connections?conn=gh&forAgent=a%26b%3Dc`,
    'the agent id is encoded, so it cannot add parameters',
  );
  // A guest's agent and the owner's own chat get the plain page.
  assert.equal(buildConnectionForAgentUrl(agentAccess({ memberAgent: true }), 'gh'), buildConnectionUrl(agentAccess(), 'gh'));
  assert.equal(buildConnectionForAgentUrl(agentAccess({ ownerSession: true }), 'gh'), `${BASE}#connections?conn=gh`);
  assert.equal(buildConnectionForAgentUrl({ dashboardUrl: BASE }, 'gh'), `${BASE}#connections?conn=gh`);
});

test('P1-5 links: agentAccessUrl and allowVaultItemHint take an optional Vault key and keep every old rule', () => {
  const access = agentAccess();
  const plain = `${BASE}#agents?agent=bot&tab=access`;
  assert.equal(agentAccessUrl(access), plain, 'no key: the same link as before');
  assert.equal(agentAccessUrl(access, {}), plain);
  assert.equal(agentAccessUrl(access, { secret: '' }), plain);
  assert.equal(agentAccessUrl(access, { secret: 'OPENAI_KEY' }), `${plain}&secret=OPENAI_KEY`);
  assert.equal(agentAccessUrl(access, { secret: 'a b&c' }), `${plain}&secret=a%20b%26c`);
  assert.equal(agentAccessUrl(access, { secret: 'x'.repeat(201) }), plain, 'an overlong key is left out');
  // Still no link for a guest, a project-bound agent, or a restricted access set, with or without a key.
  assert.equal(agentAccessUrl({ ...access, memberAgent: true }, { secret: 'K' }), null);
  assert.equal(agentAccessUrl({ ...access, agent: { id: 'bot', profile: 'work' } }, { secret: 'K' }), null);
  assert.equal(agentAccessUrl({ ...access, profile: 'work' }, { secret: 'K' }), null);
  assert.equal(agentAccessUrl({ ...access, accessSetRecord: { kind: 'read_only' } }, { secret: 'K' }), null);

  assert.equal(allowVaultItemHint(access), `the user can allow it here: ${plain}`);
  assert.equal(allowVaultItemHint(access, { secret: 'K' }), `the user can allow it here: ${plain}&secret=K`);
  assert.equal(allowVaultItemHint({ ...access, memberAgent: true }, { secret: 'K' }), 'the user can allow it under Agents on Loop Home.');
});

test('P1-5: the Vault key in a search hint is only the word the agent asked for', () => {
  assert.equal(vaultKeyAsked('OPENAI_KEY', []), 'OPENAI_KEY');
  assert.equal(vaultKeyAsked('  stripe.live:key-2  ', []), 'stripe.live:key-2');
  assert.equal(vaultKeyAsked('OPENAI_KEY', [{ key: 'OPENAI_KEY' }]), '', 'a key the agent already sees needs no link');
  assert.equal(vaultKeyAsked('my openai key', []), '', 'words are not a key');
  assert.equal(vaultKeyAsked('', []), '');
  assert.equal(vaultKeyAsked('k', []), '');
  assert.equal(vaultKeyAsked(undefined, []), '');
});

/* ---------- P1-3: sign-in fields ---------- */

const signInConn = { id: 'notes', name: 'Notes', transport: 'http', url: 'https://notes.example/mcp', enabled: true, authRequired: true };
const keyConn = { ...signInConn, id: 'keyed', name: 'Keyed', headers: { Authorization: 'Bearer {{vault:KEYED}}' } };
const brokenConn = { ...signInConn, id: 'broken', name: 'Broken', signInBroken: 'Could not discover OAuth metadata.' };

test('P1-3: a sign-in that cannot start links to the repair view, for every agent', () => {
  const viewer = signInFields(brokenConn, agentAccess());
  assert.equal(viewer.connectionUrl, `${BASE}#connections?conn=broken&repair=1`);
  assert.equal(viewer.signInBroken, brokenConn.signInBroken);
  assert.match(viewer.nextStep, /API key instead or remove Broken/);
  assert.match(viewer.nextStep, /Never ask for a key in chat/);
  assert.doesNotMatch(viewer.nextStep, /loop__save/);
  const manager = signInFields(brokenConn, agentAccess({ canManage: true }));
  assert.equal(manager.connectionUrl, `${BASE}#connections?conn=broken&repair=1`);
});

test('P1-3: a non-manager may check readiness by itself, read only, and still never gets loop__save', () => {
  const viewer = signInFields(signInConn, agentAccess());
  assert.equal(viewer.signInUrl, `${BASE}#connections?signin=notes`);
  assert.equal(viewer.checkReady, 'loop__search({ type: "connections", connection: "notes" })');
  assert.match(viewer.nextStep, /tell you when they are done/, 'the old way still works');
  assert.match(viewer.nextStep, /checkReady \(read only/);
  assert.match(viewer.nextStep, /connected: true, continue the original task/);
  assert.doesNotMatch(viewer.nextStep, /loop__save/);
  assert.match(signInFields(signInConn, agentAccess(), { retryRun: true }).nextStep, /connected: true, retry the same loop__run call/);

  const rotate = signInFields(keyConn, agentAccess());
  assert.equal(rotate.updateKeyUrl, `${BASE}#connections?conn=keyed`, 'the key link stays the one that loop__save gives');
  assert.equal(rotate.checkReady, 'loop__search({ type: "connections", connection: "keyed" })');
  assert.match(rotate.nextStep, /Never ask for the key in chat/);
  assert.doesNotMatch(rotate.nextStep, /loop__save/);

  // A manager keeps the blocking wait of loop__save, and has no reason to poll.
  const manager = signInFields(signInConn, agentAccess({ canManage: true }));
  assert.equal(manager.checkReady, undefined);
  assert.match(manager.nextStep, /waitForSignIn/);
});

/* ---------- P1-6: the "off" hint ---------- */

test('P1-6: the "is off" message of a manager agent adds the one-click link, but not for a guest', () => {
  const off = { id: 'old_gh', name: 'Old GitHub', enabled: false, profiles: ['all'] };
  const message = offMessage(off, agentAccess({ canManage: true }));
  assert.match(message, /loop__save\(\{ type: "connection", id: "old_gh", data: \{ enabled: true \} \}\)/);
  assert.ok(message.endsWith(`${BASE}#connections?conn=old_gh&forAgent=bot`), message);
  assert.doesNotMatch(offMessage(off, agentAccess({ canManage: true, memberAgent: true })), /https?:/);
  assert.equal(offMessage(off, agentAccess()), '', 'a non-manager is not told about connections that are off');
});

/* ---------- the dashboard (linkedom) ---------- */

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function withDom(fn) {
  const { window, document } = parseHTML('<!doctype html><html><body><main id="app"><div class="ctl-scroll"></div></main></body></html>');
  const names = ['window', 'document', 'location', 'history', 'Element', 'Node', 'HTMLElement', 'HTMLDialogElement', 'Event',
    'CustomEvent', 'CSS', 'matchMedia', 'MutationObserver', 'requestAnimationFrame', 'sessionStorage', 'localStorage'];
  const saved = Object.fromEntries(names.map((name) => [name, globalThis[name]]));
  const store = { getItem: () => null, setItem() {}, removeItem() {} };
  const values = {
    window,
    document,
    location: { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#home' },
    history: { replaceState() {} },
    Element: window.Element,
    Node: window.Node,
    HTMLElement: window.HTMLElement,
    HTMLDialogElement: window.HTMLDialogElement || class HTMLDialogElement { showModal() {} show() {} close() {} },
    Event: window.Event,
    CustomEvent: window.CustomEvent,
    CSS: { escape: (s) => String(s).replace(/([^\w-])/g, '\\$1') },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    MutationObserver: class MutationObserver { observe() {} disconnect() {} },
    requestAnimationFrame: (cb) => { cb(); return 1; },
    sessionStorage: store,
    localStorage: store,
  };
  for (const [name, value] of Object.entries(values)) {
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  }
  // linkedom keeps no focus: note the element that the page asks to focus.
  const focused = { el: null };
  window.HTMLElement.prototype.focus = function focus() { focused.el = this; };
  try {
    return await fn({ window, document, focused });
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete globalThis[name];
      else Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
    }
  }
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

function connApi({ mcps, agents = [], onPost = null }) {
  const calls = [];
  const api = async (route, opts = {}) => {
    calls.push({ route, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
    if (opts.method && opts.method !== 'GET') return onPost ? onPost(route, JSON.parse(opts.body || '{}')) : {};
    if (route === '/api/mcps') return { mcps: typeof mcps === 'function' ? mcps() : mcps };
    if (route === '/api/agents') return { agents: typeof agents === 'function' ? agents() : agents };
    if (route === '/api/services') return { services: [] };
    if (route === '/api/policies') return { policies: {} };
    return {};
  };
  return { api, calls, writes: () => calls.filter((c) => c.method !== 'GET') };
}

const httpConn = (extra) => ({
  transport: 'http',
  url: 'https://svc.example/mcp',
  enabled: true,
  profiles: ['all'],
  tools: [],
  ...extra,
});

test('P1-3 UI: a link to a rejected key opens one "Paste a new API key" form; other ways are one click away', async () => {
  await withDom(async ({ document, focused }) => {
    const { openConnectionPopup, closeConnectionPopup } = await import('../public/connection-popup.js');
    const mcp = httpConn({
      id: 'keyed', name: 'Keyed', authRequired: true, tokenRejected: true, headers: { Authorization: 'Bearer x' },
      readiness: { ready: false, state: 'token_rejected', label: 'Token rejected', action: 'update_key' },
    });
    const { api, writes } = connApi({ mcps: [mcp] });
    try {
      await openConnectionPopup({ esc, api, toast() {}, renderConnLogo: () => '' }, 'keyed', { fromLink: true });
      const card = document.querySelector('.cp-signin-card');
      assert.ok(card, 'the key form shows at once');
      assert.match(card.textContent, /Paste a new API key/);
      assert.match(card.textContent, /agents never see it/);
      assert.ok(card.querySelector('[data-cp-key-form] input[name="token"]'));
      assert.equal(card.querySelector('[data-cp-cred-tab]'), null, 'one form, no three tabs');
      assert.equal(focused.el?.getAttribute('name'), 'token', 'the cursor is in the key field');
      document.querySelector('[data-cp-repair-more]').click();
      assert.ok(document.querySelector('[data-cp-cred-tab="agent_login"]'), 'the other ways come back on one click');
      assert.equal(writes().length, 0, 'nothing is saved by opening the link');
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
    // Without a link the popup is as before: the three tabs.
    try {
      await openConnectionPopup({ esc, api, toast() {}, renderConnLogo: () => '' }, 'keyed');
      assert.ok(document.querySelector('[data-cp-cred-tab="api_key"]'));
      assert.doesNotMatch(document.querySelector('.cp-signin-card').textContent, /Paste a new API key/);
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
  });
});

test('P1-3 UI: repair=1 on a broken sign-in offers "Use an API key instead" and "Remove connection"', async () => {
  await withDom(async ({ document, focused }) => {
    const { openConnectionPopup, closeConnectionPopup } = await import('../public/connection-popup.js');
    const mcp = httpConn({
      id: 'broken', name: 'Broken', authRequired: true, signInBroken: 'Could not discover OAuth metadata.',
      readiness: { ready: false, state: 'setup_required', label: 'Setup required', action: 'repair' },
    });
    const { api, writes } = connApi({ mcps: [mcp] });
    const ctx = { esc, api, toast() {}, renderConnLogo: () => '' };
    try {
      await openConnectionPopup(ctx, 'broken', { repair: true, fromLink: true });
      const bar = document.querySelector('[data-cp-repair-bar]');
      assert.ok(bar, 'the repair bar shows');
      assert.match(bar.textContent, /Sign-in to Broken cannot start/);
      assert.match(bar.textContent, /Could not discover OAuth metadata/);
      assert.equal(bar.querySelector('[data-cp-repair-key]').textContent.trim(), 'Use an API key instead');
      assert.equal(bar.querySelector('[data-cp-repair-remove]').textContent.trim(), 'Remove connection');
      assert.equal(document.querySelector('[data-cp-key-form]'), null, 'no form until the owner picks a fix');

      bar.querySelector('[data-cp-repair-key]').click();
      assert.equal(document.querySelector('[data-cp-repair-bar]'), null);
      assert.ok(document.querySelector('[data-cp-key-form] input[name="token"]'), 'the API key form opens directly');
      assert.equal(focused.el?.getAttribute('name'), 'token');
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
    try {
      await openConnectionPopup(ctx, 'broken', { repair: true });
      document.querySelector('[data-cp-repair-remove]').click();
      const bar = document.querySelector('[data-cp-repair-bar]');
      assert.ok(bar.querySelector('[data-cp-remove-confirm]'), 'the remove question shows in the bar');
      assert.equal(document.querySelectorAll('[data-cp-remove-confirm]').length, 1, 'one remove question only');
      assert.equal(writes().length, 0, 'nothing is removed before the owner confirms');
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
    // Even without repair=1, a broken sign-in still surfaces the repair bar; a healthy connection does not.
    try {
      await openConnectionPopup(ctx, 'broken');
      assert.equal(Boolean(document.querySelector('[data-cp-repair-bar]')), true);
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
    const healthy = httpConn({ id: 'healthy', name: 'Healthy', readiness: { ready: true, state: 'ready', label: 'Ready' } });
    const healthyApi = connApi({ mcps: [healthy] }).api;
    try {
      await openConnectionPopup({ ...ctx, api: healthyApi }, 'healthy');
      assert.equal(Boolean(document.querySelector('[data-cp-repair-bar]')), false);
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
  });
});

test('P1-6 UI: forAgent shows "Turn on and allow <agent>"; one owner click makes one owner call', async () => {
  await withDom(async ({ document }) => {
    const { openConnectionPopup, closeConnectionPopup } = await import('../public/connection-popup.js');
    let enabled = false;
    let allowed = [];
    const agents = () => [
      { id: 'bot', name: 'Mail bot', profile: 'all', secrets: [], allowedConnections: [...allowed] },
      { id: 'free', name: 'Free bot', profile: 'all', secrets: [], allowedConnections: null },
    ];
    const mcps = () => [httpConn({ id: 'mail', name: 'Mail', enabled, readiness: enabled ? { ready: true, state: 'ready', label: 'Ready' } : { ready: false, state: 'disabled', label: 'Off' } })];
    const toasts = [];
    const { api, writes } = connApi({
      mcps,
      agents,
      onPost: (route, body) => {
        assert.equal(route, '/api/mcps/mail/enable-for-agent');
        assert.deepEqual(body, { agentId: 'bot' });
        enabled = true;
        allowed = ['mail'];
        return { mcp: mcps()[0], turnedOn: true, addedToAgent: true, agentCanUse: true };
      },
    });
    const ctx = { esc, api, toast: (msg, tone) => toasts.push({ msg, tone }), renderConnLogo: () => '' };
    try {
      await openConnectionPopup(ctx, 'mail', { forAgent: 'bot', fromLink: true });
      const bar = document.querySelector('[data-cp-for-agent-bar]');
      assert.ok(bar, 'the bar shows');
      assert.match(bar.textContent, /Mail bot asked to use Mail/);
      const btn = bar.querySelector('[data-cp-enable-for-agent]');
      assert.equal(btn.textContent.trim(), 'Turn on and allow Mail bot');
      assert.equal(writes().length, 0, 'opening the link changes nothing');
      btn.click();
      await settle();
      assert.equal(writes().length, 1, 'one call');
      assert.equal(document.querySelector('[data-cp-for-agent-bar]'), null, 'the bar goes away once done');
      assert.deepEqual(toasts.at(-1), { msg: 'Mail bot can use Mail now.', tone: 'ok' });
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }

    // On already, and the agent is allowed (or has no list): nothing to do, no bar.
    for (const id of ['bot', 'free']) {
      try {
        await openConnectionPopup(ctx, 'mail', { forAgent: id });
        assert.equal(document.querySelector('[data-cp-for-agent-bar]'), null, id);
      } finally {
        closeConnectionPopup({ immediate: true, quiet: true });
      }
    }
    // On, but not in the agent's list: "Allow <agent>".
    allowed = [];
    try {
      await openConnectionPopup(ctx, 'mail', { forAgent: 'bot' });
      assert.equal(document.querySelector('[data-cp-enable-for-agent]').textContent.trim(), 'Allow Mail bot');
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
    // An agent that is not in this Loop: no bar.
    try {
      await openConnectionPopup(ctx, 'mail', { forAgent: 'someone_else' });
      assert.equal(document.querySelector('[data-cp-for-agent-bar]'), null);
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true });
    }
  });
});

test('P1-3/P1-6 UI: the #connections link reads repair and forAgent, and drops a forAgent that is not an id', async () => {
  await withDom(async () => {
    const { connectionDeepLinkOptions } = await import('../public/views/auth-screens.js');
    assert.deepEqual(connectionDeepLinkOptions(new URLSearchParams('conn=x&repair=1&forAgent=mail_bot')), { repair: true, forAgent: 'mail_bot' });
    assert.deepEqual(connectionDeepLinkOptions(new URLSearchParams('conn=x&repair=0')), {});
    assert.deepEqual(connectionDeepLinkOptions(new URLSearchParams('conn=x&forAgent=%3Cscript%3E')), {});
    assert.deepEqual(connectionDeepLinkOptions(new URLSearchParams(`conn=x&forAgent=${'a'.repeat(121)}`)), {});
    assert.deepEqual(connectionDeepLinkOptions(null), {});
  });
});

test('P1-5 UI: a link to one Vault item pre-checks it, and only the owner\'s click on Allow saves it', async () => {
  await withDom(async ({ document }) => {
    const { openAgentPopup, closeAgentPopup, captureAgentAccessLink, takeAgentSecretLink } = await import('../public/agent-popup.js');

    // The key of the link is kept for the agent it names, once, for a short time.
    assert.deepEqual(captureAgentAccessLink('#agents?agent=ag1&tab=access&secret=OPENAI_KEY', 1000), { agent: 'ag1', secret: 'OPENAI_KEY', at: 1000 });
    assert.equal(takeAgentSecretLink('other', 1001), '');
    assert.equal(takeAgentSecretLink('ag1', 1001), 'OPENAI_KEY');
    assert.equal(takeAgentSecretLink('ag1', 1002), '', 'once only');
    captureAgentAccessLink('#agents?agent=ag1&tab=access&secret=OPENAI_KEY', 0);
    assert.equal(takeAgentSecretLink('ag1', 60_001), '', 'an old link is dropped');
    assert.equal(captureAgentAccessLink('#agents?agent=ag1&tab=access', 0), null, 'no key, nothing kept');
    assert.equal(captureAgentAccessLink('#vault?key=X', 0), null);

    const agent = { id: 'ag1', name: 'Mail bot', kind: 'other', enabled: true, profile: 'all', canManage: false, memoryAccess: 'read', secrets: [] };
    const patches = [];
    const ctx = {
      esc,
      toast() {},
      auth: { mode: 'local', workspace: 'local', hosted: false },
      async api(url, opts = {}) {
        if (opts.method === 'PATCH') {
          const body = JSON.parse(opts.body);
          patches.push(body);
          return { agent: { ...agent, ...body } };
        }
        if (url === '/api/agents') {
          return {
            agents: [agent],
            connected: [],
            profiles: [{ id: 'all', label: 'All' }],
            secrets: [{ key: 'OPENAI_KEY', type: 'api_key' }, { key: 'OTHER', type: 'api_key' }, { key: `capture_${'a'.repeat(32)}`, description: 'Stripe key' }],
          };
        }
        if (url.startsWith('/api/activity')) return { entries: [], total: 0, hasMore: false };
        if (url === '/api/services') return { services: [] };
        if (url === '/api/access-sets') return { sets: [] };
        return {};
      },
    };
    try {
      await openAgentPopup(ctx, 'ag1', '', { secret: `capture_${'a'.repeat(32)}` });
      const bar = document.querySelector('[data-ap-secret-confirm]');
      assert.ok(bar, 'the Access page opens with the confirm bar');
      assert.equal(bar.getAttribute('aria-label'), 'Allow Stripe key for Mail bot', 'the bar uses the name the owner knows');
      assert.match(bar.textContent, /Allow secret\?.*Stripe key/s);
      const box = document.querySelector(`[data-ap-secret][value="capture_${'a'.repeat(32)}"]`);
      assert.ok(box.hasAttribute('checked'), 'pre-checked in the page');
      assert.ok(box.hasAttribute('data-ap-secret-pending'));
      assert.ok(document.querySelector('[data-ap-secret-hl]'), 'the row is marked');
      assert.equal(patches.length, 0, 'nothing is saved by opening the link');

      // A click on another item saves that item only, not the pre-checked one.
      const other = document.querySelector('[data-ap-secret][value="OTHER"]');
      assert.equal(other.hasAttribute('checked'), false);
      Object.defineProperty(other, 'checked', { configurable: true, value: true });
      other.dispatchEvent(new Event('change', { bubbles: true }));
      assert.deepEqual(patches, [{ secrets: ['OTHER'] }]);
      assert.ok(document.querySelector('[data-ap-secret-confirm]'), 'the linked item still waits for the owner');

      document.querySelector('[data-ap-secret-allow]').click();
      assert.deepEqual(patches.at(-1), { secrets: ['OTHER', `capture_${'a'.repeat(32)}`] });
      assert.equal(document.querySelector('[data-ap-secret-confirm]'), null, 'the bar goes away once saved');
    } finally {
      closeAgentPopup({ immediate: true, quiet: true });
    }

    // Taking the pre-check off saves nothing. A key that the Vault does not have shows nothing.
    agent.secrets = [];
    patches.length = 0;
    try {
      await openAgentPopup(ctx, 'ag1', 'access', { secret: 'OPENAI_KEY' });
      const box = document.querySelector('[data-ap-secret][value="OPENAI_KEY"]');
      assert.ok(box.hasAttribute('checked'));
      Object.defineProperty(box, 'checked', { configurable: true, value: false });
      box.dispatchEvent(new Event('change', { bubbles: true }));
      assert.equal(patches.length, 0);
      assert.equal(document.querySelector('[data-ap-secret-confirm]'), null);
    } finally {
      closeAgentPopup({ immediate: true, quiet: true });
    }
    try {
      await openAgentPopup(ctx, 'ag1', 'access', { secret: 'NOT_IN_VAULT' });
      assert.equal(document.querySelector('[data-ap-secret-confirm]'), null);
      assert.equal(document.querySelector('[data-ap-secret-pending]'), null);
    } finally {
      closeAgentPopup({ immediate: true, quiet: true });
    }
  });
});

/* ---------- a live Loop ---------- */

async function liveLoop(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-ux-w2-signin-'));
  const upstream = await startSlowMcpServer({ delayMs: 1 });
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => {
    await srv.close().catch(() => {});
    await upstream.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const setup = await request(srv.port, '/api/auth/setup', { method: 'POST', body: { password: PASSWORD } });
  assert.equal(setup.status, 200, setup.text);
  const cookie = String([].concat(setup.headers['set-cookie'])[0] || '').split(';')[0];
  const owner = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...(opts.headers || {}) } });
  const added = await owner('/api/mcps', { method: 'POST', body: { name: 'Echo service', transport: 'http', url: upstream.url, token: upstream.token } });
  assert.equal(added.status, 201, added.text);
  const agent = async (body) => {
    const made = await owner('/api/agents', { method: 'POST', body: { kind: 'other', profile: 'all', ...body } });
    assert.equal(made.status, 201, made.text);
    const rpc = async (method, params = {}) => {
      const reply = await request(srv.port, '/mcp', {
        method: 'POST',
        headers: { Accept: 'application/json, text/event-stream', Authorization: `Bearer ${made.json.token}` },
        body: { jsonrpc: '2.0', id: 1, method, params },
      });
      assert.equal(reply.status, 200, reply.text);
      return rpcMessage(reply);
    };
    await rpc('initialize', HELLO);
    return {
      id: made.json.agent.id,
      token: made.json.token,
      call: async (name, args) => (await rpc('tools/call', { name, arguments: args })).result,
    };
  };
  return { port: srv.port, base: `http://127.0.0.1:${srv.port}/`, owner, agent, echoId: added.json.mcp.id };
}

test('P1-6 route: enable-for-agent turns the connection on and adds it to the agent\'s list, owner only', async (t) => {
  const loop = await liveLoop(t);
  const id = loop.echoId;
  const conn = async () => (await loop.owner('/api/mcps')).json.mcps.find((m) => m.id === id);
  const agentRecord = async (agentId) => (await loop.owner('/api/agents')).json.agents.find((a) => a.id === agentId);
  const enable = (agentId, opts = {}) => loop.owner(`/api/mcps/${id}/enable-for-agent`, { method: 'POST', body: { agentId }, ...opts });

  const listed = await loop.agent({ name: 'Listed bot', canManage: false, memoryAccess: 'read', allowedConnections: [] });
  const free = await loop.agent({ name: 'Free bot', canManage: false, memoryAccess: 'read' });
  const noConns = await loop.agent({ name: 'No connections bot', canManage: false, memoryAccess: 'read', modules: { connections: false } });
  assert.equal((await loop.owner(`/api/mcps/${id}`, { method: 'PATCH', body: { enabled: false } })).status, 200);

  // Neither an agent's key nor a caller with no session can use the owner route.
  const asAgent = await request(loop.port, `/api/mcps/${id}/enable-for-agent`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${listed.token}` },
    body: { agentId: listed.id },
  });
  assert.ok(asAgent.status === 401 || asAgent.status === 403, `agent key refused: ${asAgent.status}`);
  const anonymous = await request(loop.port, `/api/mcps/${id}/enable-for-agent`, { method: 'POST', body: { agentId: listed.id } });
  assert.ok(anonymous.status === 401 || anonymous.status === 403, `no session refused: ${anonymous.status}`);
  assert.equal((await conn()).enabled, false, 'still off');
  assert.deepEqual((await agentRecord(listed.id)).allowedConnections, [], 'still not allowed');

  // Bad input.
  assert.equal((await loop.owner(`/api/mcps/${id}/enable-for-agent`, { method: 'POST', body: {} })).status, 400);
  assert.equal((await enable('nobody')).status, 404);
  assert.equal((await loop.owner('/api/mcps/no_such_conn/enable-for-agent', { method: 'POST', body: { agentId: listed.id } })).status, 404);
  assert.equal((await conn()).enabled, false);

  // One owner call: on, and allowed.
  const done = await enable(listed.id);
  assert.equal(done.status, 200, done.text);
  assert.equal(done.json.turnedOn, true);
  assert.equal(done.json.addedToAgent, true);
  assert.equal(done.json.agentCanUse, true);
  assert.equal(done.json.mcp.enabled, true);
  assert.equal((await conn()).enabled, true);
  assert.deepEqual((await agentRecord(listed.id)).allowedConnections, [id]);
  const again = await enable(listed.id);
  assert.equal(again.json.turnedOn, false);
  assert.equal(again.json.addedToAgent, false);
  assert.deepEqual((await agentRecord(listed.id)).allowedConnections, [id], 'no second entry');

  // An agent with no list already reaches every connection: its record does not change.
  const freeDone = await enable(free.id);
  assert.equal(freeDone.json.addedToAgent, false);
  assert.equal(freeDone.json.agentCanUse, true);
  assert.equal((await agentRecord(free.id)).allowedConnections ?? null, null, 'no list is made for it');

  // The route never widens anything else: it says what still keeps the agent out.
  const blocked = await enable(noConns.id);
  assert.equal(blocked.json.agentCanUse, false);
  assert.equal(blocked.json.blockedBy, 'connections_module_off');
  assert.equal((await agentRecord(noConns.id)).modules?.connections, false, 'the module stays off');

  // The owner's call is in the activity log.
  const activity = (await loop.owner('/api/activity')).json.entries || [];
  assert.ok(activity.some((e) => e.method === 'connection/enable-for-agent' && e.target === `${id} → ${listed.id}`));
});

test('P1-3/P1-5/P1-6 live: off rows, Vault hint, and a non-manager that reads readiness but cannot sync', async (t) => {
  const loop = await liveLoop(t);
  const id = loop.echoId;
  const manager = await loop.agent({ name: 'Manager bot', canManage: true, memoryAccess: 'read_write' });
  const viewer = await loop.agent({ name: 'Viewer bot', canManage: false, memoryAccess: 'read_write' });

  // A non-manager reads readiness with the search it already has.
  const seen = bodyOf(await viewer.call('loop__search', { type: 'connections', connection: id }));
  const row = seen.connections.find((c) => c.id === id);
  assert.ok(row, 'the viewer sees the connection');
  assert.equal(typeof row.connected, 'boolean');
  // It still cannot change the connection.
  const sync = await viewer.call('loop__save', { type: 'connection', action: 'sync', id, data: { waitForSignIn: 0.1 } });
  assert.equal(sync.isError, true);
  assert.match(textOf(sync), /not allowed to change Loop items/);

  // A connection that is off: the manager gets the one-click page with its own id.
  assert.equal((await loop.owner(`/api/mcps/${id}`, { method: 'PATCH', body: { enabled: false } })).status, 200);
  const listed = bodyOf(await manager.call('loop__search', { type: 'connections' }));
  const off = (listed.off || []).find((c) => c.id === id);
  assert.ok(off, JSON.stringify(listed).slice(0, 400));
  assert.equal(off.turnOnUrl, `${loop.base}#connections?conn=${id}&forAgent=${manager.id}`);
  assert.match(listed.hint, /turnOnUrl/);

  // A Vault item the viewer asked for by its key and does not see: the Access link points at that key.
  const vault = bodyOf(await viewer.call('loop__search', { type: 'vault', query: 'OPENAI_KEY' }));
  assert.ok(vault.note.includes(`${loop.base}#agents?agent=${viewer.id}&tab=access&secret=OPENAI_KEY`), vault.note);
  const words = bodyOf(await viewer.call('loop__search', { type: 'vault', query: 'my openai key' }));
  assert.ok(words.note.endsWith(`${loop.base}#agents?agent=${viewer.id}&tab=access`), words.note);
});
