// UX audit Wave 2B: P1-3 (key rotation link, sign-in repair, non-manager wait), P1-5 (a link to one Vault item
// on an agent's Access page) and P1-6 ("Turn on and allow <agent>" for a connection).
// Every check here also holds the rules of THREAT_MODEL.md: an agent never widens its own access, a link only
// pre-selects (the owner clicks to save), a guest's agent gets no dashboard link, a non-manager only reads the
// readiness it already sees in search, and a new key is typed by the owner in Loop, never in chat.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { parseHTML } from 'linkedom';

import { startServer } from '../server.mjs';
import { decorateMcp } from '../lib/app/helpers.mjs';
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
  assert.equal(buildRepairUrl(agentAccess(), 'gh work'), `${BASE}#home?app=gh%20work&repair=1`);
  assert.equal(buildConnectionForAgentUrl(agentAccess(), 'gh'), `${BASE}#home?app=gh&forAgent=bot`);
  assert.equal(
    buildConnectionForAgentUrl(agentAccess({ agent: { id: 'a&b=c', profile: 'all' } }), 'gh'),
    `${BASE}#home?app=gh&forAgent=a%26b%3Dc`,
    'the agent id is encoded, so it cannot add parameters',
  );
  // A guest's agent and the owner's own chat get the plain page.
  assert.equal(buildConnectionForAgentUrl(agentAccess({ memberAgent: true }), 'gh'), buildConnectionUrl(agentAccess(), 'gh'));
  assert.equal(buildConnectionForAgentUrl(agentAccess({ ownerSession: true }), 'gh'), `${BASE}#home?app=gh`);
  assert.equal(buildConnectionForAgentUrl({ dashboardUrl: BASE }, 'gh'), `${BASE}#home?app=gh`);
});

test('P1-5 links: agentAccessUrl and allowVaultItemHint open the question about one Vault key, or the page of the agent', () => {
  const access = agentAccess();
  const plain = `${BASE}#agents/bot/more`;
  assert.equal(agentAccessUrl(access), plain, 'no key: the same link as before');
  assert.equal(agentAccessUrl(access, {}), plain);
  assert.equal(agentAccessUrl(access, { secret: '' }), plain);
  assert.equal(agentAccessUrl(access, { secret: 'OPENAI_KEY' }), `${BASE}#vault?key=OPENAI_KEY&agent=bot`);
  assert.equal(agentAccessUrl(access, { secret: 'a b&c' }), `${BASE}#vault?key=a%20b%26c&agent=bot`);
  assert.equal(agentAccessUrl(access, { secret: 'x'.repeat(201) }), plain, 'an overlong key is left out');
  // Still no link for a guest, a project-bound agent, or a restricted access set, with or without a key.
  assert.equal(agentAccessUrl({ ...access, memberAgent: true }, { secret: 'K' }), null);
  assert.equal(agentAccessUrl({ ...access, agent: { id: 'bot', profile: 'work' } }, { secret: 'K' }), null);
  assert.equal(agentAccessUrl({ ...access, profile: 'work' }, { secret: 'K' }), null);
  assert.equal(agentAccessUrl({ ...access, accessSetRecord: { kind: 'read_only' } }, { secret: 'K' }), null);

  assert.equal(allowVaultItemHint(access), `the user can allow it here: ${plain}`);
  assert.equal(allowVaultItemHint(access, { secret: 'K' }), `the user can allow it here: ${BASE}#vault?key=K&agent=bot`);
  assert.equal(allowVaultItemHint({ ...access, memberAgent: true }, { secret: 'K' }), 'the user can allow it in the Vault of Loop.');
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
  assert.equal(viewer.connectionUrl, `${BASE}#home?app=broken&repair=1`);
  assert.equal(viewer.signInBroken, brokenConn.signInBroken);
  assert.match(viewer.nextStep, /API key instead or remove Broken/);
  assert.match(viewer.nextStep, /Never ask for a key in chat/);
  assert.doesNotMatch(viewer.nextStep, /loop__save/);
  const manager = signInFields(brokenConn, agentAccess({ canManage: true }));
  assert.equal(manager.connectionUrl, `${BASE}#home?app=broken&repair=1`);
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
  assert.equal(rotate.updateKeyUrl, `${BASE}#home?app=keyed`, 'the key link stays the one that loop__save gives');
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
  assert.match(message, /loop__write\(\{ type: "connection", id: "old_gh", data: \{ enabled: true \} \}\)/);
  assert.ok(message.endsWith(`${BASE}#home?app=old_gh&forAgent=bot`), message);
  assert.doesNotMatch(offMessage(off, agentAccess({ canManage: true, memberAgent: true })), /https?:/);
  assert.equal(offMessage(off, agentAccess()), '', 'a non-manager is not told about connections that are off');
});

/* ---------- the dashboard (linkedom) ---------- */

async function withDom(fn) {
  const { window, document } = parseHTML('<!doctype html><html><body><main id="root"></main></body></html>');
  const globals = {
    window,
    document,
    Element: window.Element,
    HTMLElement: window.HTMLElement,
    MutationObserver: class { observe() {} disconnect() {} },
    location: { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#home' },
    history: { replaceState() {} },
  };
  const before = Object.keys(globals).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  window.scrollTo = () => {};
  window.HTMLElement.prototype.focus = () => {};
  window.HTMLElement.prototype.scrollIntoView = () => {};
  try {
    return await fn({ document, root: document.getElementById('root') });
  } finally {
    for (const [name, descriptor] of before) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

/** What a page of the dashboard gets (makeUi of public/app.js). `answers` has a function for each address that it reads. */
function dashboard(answers, onSend = () => ({})) {
  const [sent, went, said, leave] = [[], [], [], []];
  const get = (url) => answers[url]?.() ?? {};
  const ui = {
    auth: { signedIn: true, vaultPinSet: true, vaultPinDigits: 4 },
    peek: (url) => answers[url]?.(),
    load: async (url, fn = () => {}) => { fn(get(url)); return get(url); },
    fresh: async (url) => get(url),
    api: async (url) => get(url),
    send: async (method, url, body) => { sent.push({ method, url, body }); return onSend(method, url, body); },
    go: (hash) => went.push(hash),
    toast: (text) => said.push(text),
    title() {},
    back() {},
    isCurrent: () => true,
    lastSignIn: () => null,
    onLive: () => () => {},
    onLeave: (fn) => leave.push(fn),
  };
  return { ui, sent, went, said, leave };
}

// app.js starts the dashboard when it is loaded, so its functions run here alone.
const APP = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
function fromApp(names, globals = {}) {
  const source = names.map((name) => new RegExp(`^(?:async function|function|const) ${name}\\b(?:.*;$|[^]*?^\\};?$)`, 'm').exec(APP)[0]);
  return vm.runInNewContext(`${source.join('\n')}\n({ ${names.join(', ')} })`, { URLSearchParams, ...globals });
}

const httpConn = (extra) => ({ transport: 'http', url: 'https://svc.example/mcp', enabled: true, profiles: ['all'], tools: [], ...extra });

test('P1-3 UI: a link to a rejected key leads to one form for a new key; other ways are one click away', () => withDom(async ({ document, root }) => {
  const { appPanel } = await import('../public/ui/app-panel.js');
  const { default: addPage } = await import('../public/ui/add-account.js');
  const { ui, sent, went } = dashboard({ '/api/overview': () => ({ mcps: [decorateMcp(httpConn(keyConn))], agentKeys: [] }) });

  root.replaceChildren(await appPanel(ui, 'keyed', { repair: true }));
  const line = root.querySelector('[data-key="key:keyed"]');
  assert.match(line.textContent, /The key of Keyed does not work/);
  line.querySelector('button').click();
  assert.deepEqual(went, ['#add/keyed']);

  const page = document.createElement('div');
  root.replaceChildren(page);
  const open = await addPage(page, ui, { sub: 'keyed', params: new URLSearchParams() }, { ready() {} });
  try {
    assert.equal(page.querySelectorAll('form').length, 1, 'one form');
    const input = page.querySelector('form input');
    assert.equal(input.getAttribute('name'), 'token');
    assert.equal(input.getAttribute('type'), 'password');
    assert.ok(input.hasAttribute('data-focus'), 'the cursor is in the key field');
    assert.match(page.textContent, /Your agents use it by its name and never see it/);
    assert.equal(page.querySelector('[data-act="way"]'), null, 'no choice of ways');
    page.querySelector('[data-act="ways"]').click();
    assert.ok(page.querySelector('[data-act="way"][data-value="login"]'), 'the other ways come on one click');
    assert.deepEqual(sent, [], 'nothing is saved by opening the link');
  } finally {
    open.destroy();
  }
}));

test('P1-3 UI: repair=1 on a broken sign-in offers a key and Remove; nothing is removed before a second click', () => withDom(async ({ document, root }) => {
  const { appPanel } = await import('../public/ui/app-panel.js');
  const { default: addPage } = await import('../public/ui/add-account.js');
  const { ui, sent, went } = dashboard({ '/api/overview': () => ({ mcps: [decorateMcp(httpConn(brokenConn)), decorateMcp(httpConn({ id: 'healthy', name: 'Healthy', tools: [{ name: 'read' }] }))], agentKeys: [] }) });
  const show = async (id, opts) => { const panel = await appPanel(ui, id, opts); root.replaceChildren(panel); return panel; };

  let panel = await show('broken', { repair: true });
  const line = panel.querySelector('[data-key="key:broken"]');
  assert.match(line.textContent, /Loop cannot sign in to Broken/);
  assert.equal(panel.querySelector('form'), null, 'no form until the owner picks a fix');
  const key = line.querySelector('button');
  assert.equal(key.textContent, 'Use a key');
  key.click();
  assert.deepEqual(went, ['#add/broken']);
  const page = document.createElement('div');
  root.replaceChildren(page);
  const open = await addPage(page, ui, { sub: 'broken', params: new URLSearchParams() }, { ready() {} });
  open.destroy();
  assert.ok(page.querySelector('form input[name="token"][data-focus]'), 'the form for a key opens directly');

  panel = await show('broken', { repair: true });
  panel.querySelector('[data-act="remove"]').click();
  assert.match(panel.querySelector('[role="alertdialog"]').textContent, /Remove Broken\?/);
  assert.equal(panel.querySelectorAll('[data-yes]').length, 1, 'one question only');
  assert.deepEqual(sent, [], 'nothing is removed before the owner confirms');

  // It shows without repair=1 too. An app that works has no such line.
  assert.ok((await show('broken')).querySelector('[data-key="key:broken"]'));
  assert.equal((await show('healthy')).querySelector('[data-key="lines"]'), null);
}));

test('P1-6 UI: a link for an agent asks the owner, and one click on Allow makes one owner call', () => withDom(async ({ root }) => {
  const { appPanel } = await import('../public/ui/app-panel.js');
  const mail = httpConn({ id: 'mail', name: 'Mail', enabled: false, tools: [{ name: 'read' }] });
  const bot = { id: 'bot', name: 'Mail bot', profile: 'all', allowedConnections: [] };
  const free = { id: 'free', name: 'Free bot', profile: 'all', allowedConnections: null };
  const { ui, sent, said } = dashboard({ '/api/overview': () => ({ mcps: [decorateMcp(mail)], agentKeys: [bot, free] }) }, () => {
    mail.enabled = true;
    bot.allowedConnections = ['mail'];
    return { turnedOn: true, addedToAgent: true, agentCanUse: true };
  });
  const open = async (forAgent) => {
    const panel = await appPanel(ui, 'mail', { forAgent });
    root.replaceChildren(panel);
    return panel.querySelector('[data-key="for"]');
  };

  const line = await open('bot');
  assert.match(line.textContent, /Mail bot wants to use Mail/);
  assert.match(line.textContent, /It is off now/);
  assert.deepEqual(sent, [], 'opening the link changes nothing');
  line.querySelector('[data-act="allow"]').click();
  await settle();
  assert.deepEqual(sent, [{ method: 'POST', url: '/api/mcps/mail/enable-for-agent', body: { agentId: 'bot' } }], 'one call');
  assert.equal(root.querySelector('[data-key="for"]'), null, 'the question goes away once done');
  assert.deepEqual(said, ['Mail bot can use Mail now']);

  // On already, and the agent is allowed (or has no list): nothing to ask.
  for (const id of ['bot', 'free']) assert.equal(await open(id), null, id);
  // On, but not in the agent's list.
  bot.allowedConnections = [];
  assert.match((await open('bot')).textContent, /Its own list of apps does not have it/);
  // An agent that is not in this Loop.
  assert.equal(await open('someone_else'), null);
}));

test('P1-3/P1-6 UI: the #connections link reads repair and forAgent, and drops a forAgent that is not an id', async () => {
  const went = [];
  const { connectionsReturn } = fromApp(['connectionsReturn'], {
    location: { pathname: '/' },
    history: { replaceState() {} },
    captureOAuthFromHash() {},
    takePendingOAuth: () => null,
    someoneWaits: async () => false,
    returnToInvite: () => false,
    signInCameFrom: () => null,
    go: (hash) => went.push(hash),
  });
  for (const [link, page] of [
    ['conn=x&repair=1&forAgent=mail_bot', '#home?app=x&repair=1&forAgent=mail_bot'],
    ['conn=x&repair=0', '#home?app=x'],
    ['conn=x&forAgent=%3Cscript%3E', '#home?app=x'],
    [`conn=x&forAgent=${'a'.repeat(121)}`, '#home?app=x'],
  ]) {
    await connectionsReturn(new URLSearchParams(link));
    assert.equal(went.pop(), page, link);
  }
});

test('a sign-in that did not work goes to its own app: the app in the address, or the one that Loop names', async () => {
  const run = async ({ pending = null, data = null, waits = () => false, link = '' }) => {
    const went = [];
    const told = [];
    const { connectionsReturn } = fromApp(['connectionsReturn'], {
      location: { pathname: '/' },
      history: { replaceState() {} },
      captureOAuthFromHash() {},
      takePendingOAuth: () => pending,
      someoneWaits: async (id) => waits(id),
      tellWaiting: (answer) => told.push(answer),
      api: async () => { throw Object.assign(new Error('expired'), { data }); },
      problemCode: () => 'expired',
      problemText: (code) => code,
      returnToInvite: () => false,
      signInCameFrom: () => null,
      shell: { frame() {} }, sheet: () => '', empty: () => '', btn: () => '', $: () => ({}), window: {}, setTimeout() {},
      go: (hash) => went.push(hash),
    });
    await connectionsReturn(new URLSearchParams(link));
    return { went, told };
  };
  assert.deepEqual((await run({ pending: { error: 'denied', conn: 'mail' } })).went, ['#add/mail']);
  const code = { code: 'c', state: 's' };
  assert.deepEqual((await run({ pending: code, data: { connId: 'mail' } })).went, ['#add/mail']);

  const { went, told } = await run({ pending: code, data: { connId: 'mail' }, waits: () => true });
  assert.deepEqual(went, []);
  assert.deepEqual(told.map((answer) => [answer.ok, answer.id, answer.code]), [[false, 'mail', 'expired']]);
  // A window waits, but for another app: it does not get this answer.
  const other = await run({ pending: code, data: { connId: 'mail' }, waits: (id) => id !== 'mail' });
  assert.deepEqual([other.told, other.went], [[], ['#add/mail']]);
});

test('P1-5 UI: a link to one Vault item asks the owner, and only the click on Allow saves it', () => withDom(async ({ root }) => {
  const { default: vault } = await import('../public/ui/vault.js');
  const { readRoute, movedTo } = fromApp(['HOME', 'AGENTS', 'PAGES', 'MOVED', 'safeDecode', 'readRoute', 'movedTo']);
  const key = `capture_${'a'.repeat(32)}`;
  assert.equal(movedTo(readRoute('#agents?agent=ag1&tab=access&secret=OPENAI_KEY')), '#vault?key=OPENAI_KEY&agent=ag1');
  assert.equal(movedTo(readRoute('#agents?agent=ag1&tab=access')), '#agents/ag1/more', 'no key: the page of the agent');

  const agent = { id: 'ag1', name: 'Mail bot', profile: 'all', secrets: ['OTHER'] };
  const { ui, sent, went, leave } = dashboard({
    '/api/vault': () => ({ secrets: [{ key: 'OPENAI_KEY', type: 'api_key' }, { key: 'OTHER', type: 'api_key' }, { key, type: 'api_key', description: 'Stripe key' }] }),
    '/api/overview': () => ({ mcps: [], agentKeys: [agent] }),
    '/api/policies': () => ({ policies: {} }),
  }, (method, url, body) => Object.assign(agent, body));
  const open = async (secret, agentId = 'ag1') => {
    root.replaceChildren();
    root.hidden = true; // app.js shows the page when it is drawn
    await vault(root, ui, readRoute(movedTo(readRoute(`#agents?agent=${agentId}&tab=access&secret=${secret}`))));
    return root.querySelector('[data-key="allow"]');
  };
  try {
    const bar = await open(key);
    assert.match(bar.textContent, /Let Mail bot use the Stripe key\?/, 'the bar uses the name the owner knows');
    assert.deepEqual(sent, [], 'nothing is saved by opening the link');

    // A click on another item, or on "Not now", saves nothing.
    root.querySelector('[data-act="secret"][data-id="OPENAI_KEY"]').click();
    assert.deepEqual(went.splice(0), ['#vault/OPENAI_KEY']);
    assert.equal(bar.querySelector('a').getAttribute('href'), '#vault');
    assert.deepEqual(sent, []);

    bar.querySelector('[data-act="allow"]').click();
    await settle();
    assert.deepEqual(sent.splice(0), [{ method: 'PATCH', url: '/api/agents/ag1', body: { secrets: ['OTHER', key] } }]);
    assert.equal(root.querySelector('[data-key="allow"]'), null, 'the bar goes away once saved');

    // An agent that has it already, a key that the Vault does not have, an agent that is not in this Loop: nothing to ask.
    for (const [secret, id] of [[key, 'ag1'], ['NOT_IN_VAULT', 'ag1'], ['OPENAI_KEY', 'nobody']]) {
      assert.equal(await open(secret, id), null, `${secret} for ${id}`);
    }
  } finally {
    for (const fn of leave) fn();
  }
}));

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
  assert.equal(off.turnOnUrl, `${loop.base}#home?app=${id}&forAgent=${manager.id}`);
  assert.match(listed.hint, /turnOnUrl/);

  // A Vault item the viewer asked for by its key and does not see: the Access link points at that key.
  const vault = bodyOf(await viewer.call('loop__search', { type: 'vault', query: 'OPENAI_KEY' }));
  assert.ok(vault.note.includes(`${loop.base}#vault?key=OPENAI_KEY&agent=${viewer.id}`), vault.note);
  const words = bodyOf(await viewer.call('loop__search', { type: 'vault', query: 'my openai key' }));
  assert.ok(words.note.endsWith(`${loop.base}#agents/${viewer.id}/more`), words.note);
});
