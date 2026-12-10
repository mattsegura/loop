// A login that an agent asks for is saved in one request: the user name with its password (P0-1). The form says a
// failure in words of its own, and a key that was removed can be chosen again (P2-8). The Vault list never shows a
// secret as open when it does not have the rules of the kinds (P2-14d). Every value here is synthetic.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { parseHTML } from 'linkedom';

import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';

const PIN = '2468';
const PASSWORD = 'synthetic-login-password-not-real';
const USERNAME = 'synthetic.user@example.com';

async function localLoop(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-capture-login-'));
  t.after(async () => {
    closeAllWorkspaceDbs();
    await rm(dataDir, { recursive: true, force: true, maxRetries: 5 });
  });
  const srv = await startServer({
    port: 0,
    dataDir,
    authMode: 'local-test',
    detectLocalAgents: false,
    upstreamFetch: async () => Response.json({ ok: true }),
  });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Connection: 'close' },
    body: JSON.stringify({ password: 'synthetic-owner-password' }),
  });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const sent = []; // every request of the owner: [method, route]
  const owner = async (route, method = 'GET', body) => {
    sent.push([method, route]);
    const r = await fetch(`${base}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: cookie, Connection: 'close' },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* text */ }
    return { status: r.status, json, text };
  };
  const made = await owner('/api/agents', 'POST', { name: 'Muse', kind: 'claude-code', canManage: true });
  assert.equal(made.status, 201, made.text);
  let rpcId = 0;
  const save = async (args) => {
    const r = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${made.json.token}`, Connection: 'close' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method: 'tools/call', params: { name: 'loop__save', arguments: args } }),
    });
    const result = (await r.json()).result;
    return { ...result, text: (result?.content || []).map((c) => c.text).join('\n') };
  };
  const formOf = (rawUrl) => /^#vault\?capture=([0-9a-f]{48})$/.exec(new URL(rawUrl).hash)[1];
  /** An agent asks for a secret with no value: Loop gives a form of that type. → the id of the form. */
  const askFor = async (type, label) => {
    const res = await save({ type, action: 'capture', id: label });
    assert.notEqual(res.isError, true, res.text);
    assert.equal(res.structuredContent.saved, false);
    return formOf(res.structuredContent.formUrl);
  };
  const secrets = async () => (await owner('/api/vault')).json.secrets;
  return { dataDir, owner, sent, save, formOf, askFor, secrets, agentId: made.json.agent.id };
}

/* ---------- P0-1: one request saves the user name and the password ---------- */

test('P0-1: an owner with a Vault PIN saves a captured login, user name and password, in one request', async (t) => {
  const loop = await localLoop(t);
  assert.equal((await loop.owner('/api/auth/vault-pin', 'POST', { next: PIN })).status, 200);
  const form = await loop.askFor('login', 'Example account');
  assert.deepEqual((await loop.owner('/api/vault/capture', 'POST', { form })).json.type, 'login');

  loop.sent.length = 0;
  const saved = await loop.owner('/api/vault/capture', 'POST', { form, value: PASSWORD, username: `  ${USERNAME} `, allowAgent: true });
  assert.equal(saved.status, 201, saved.text);
  assert.deepEqual(loop.sent, [['POST', '/api/vault/capture']], 'one request, with no PIN: the login is new');
  assert.equal(saved.json.saved, true);
  assert.equal(saved.json.type, 'login');
  assert.equal(saved.json.grantsAdded, true);
  assert.equal(saved.text.includes(PASSWORD), false, 'the receipt has no value');

  const list = await loop.secrets();
  assert.equal(list.length, 1, 'one create');
  assert.equal(list[0].key, saved.json.key);
  assert.equal(list[0].type, 'login');
  assert.equal(list[0].username, USERNAME, 'the user name is on the login, with no spaces around it');
  assert.equal(await new Vault(loop.dataDir).get(saved.json.key), PASSWORD);

  // The form worked one time.
  assert.equal((await loop.owner('/api/vault/capture', 'POST', { form, value: PASSWORD, username: USERNAME })).status, 410);
  // What the page did before: a second request that replaces the new login. With a PIN, Loop refuses it, so the
  // user name was lost. This is why the user name must go in the first request.
  const second = await loop.owner('/api/vault', 'POST', { key: saved.json.key, value: PASSWORD, username: 'other@example.com', overwrite: true });
  assert.equal(second.status, 403);
  assert.equal(second.json.code, 'guard_password');
  assert.equal((await loop.secrets())[0].username, USERNAME);
});

test('P0-1: the user name is for the form of a login only, and only with a new password', async (t) => {
  const loop = await localLoop(t);
  const key = await loop.askFor('api_key', 'Example key');
  const refused = await loop.owner('/api/vault/capture', 'POST', { form: key, value: 'synthetic-key-not-real', username: USERNAME });
  assert.equal(refused.status, 400);
  assert.equal(refused.json.code, 'CAPTURE_USERNAME_NOT_LOGIN', 'the type comes from the form that Loop made');
  assert.equal((await loop.secrets()).length, 0);
  assert.equal((await loop.owner('/api/vault/capture', 'POST', { form: key })).status, 200, 'the form is still open');

  const login = await loop.askFor('login', 'Example account');
  const alone = await loop.owner('/api/vault/capture', 'POST', { form: login, username: USERNAME });
  assert.equal(alone.status, 400);
  assert.equal(alone.json.code, 'CAPTURE_USERNAME_NOT_NEW');

  // The Vault itself has the same rule, for a caller that does not come through the route.
  const vault = new Vault(loop.dataDir);
  await assert.rejects(vault.capture('synthetic-key-not-real', { label: 'Example', type: 'api_key', profile: 'all', username: USERNAME }), /Only a login has a user name/);
  await assert.rejects(vault.submitCaptureForm(key, 'synthetic-key-not-real', { username: USERNAME }), /Only a login has a user name/);
  assert.ok(vault.captureForm(key), 'a user name on the wrong form does not use the form up');
  assert.equal((await loop.secrets()).length, 0);
});

test('P0-1: a user name that is not valid saves nothing, and the same form then saves the login', async (t) => {
  const loop = await localLoop(t);
  assert.equal((await loop.owner('/api/auth/vault-pin', 'POST', { next: PIN })).status, 200);
  const form = await loop.askFor('login', 'Example account');
  for (const username of ['two\nlines', 'x'.repeat(321), 'tab\there', 42, null, ['a']]) {
    const bad = await loop.owner('/api/vault/capture', 'POST', { form, value: PASSWORD, username });
    assert.equal(bad.status, 400, JSON.stringify(username));
    assert.equal(bad.json.code, 'VAULT_USERNAME_INVALID', JSON.stringify(username));
    assert.equal(bad.text.includes(PASSWORD), false);
  }
  assert.equal((await loop.secrets()).length, 0, 'no login with half of its fields');
  assert.equal((await loop.owner('/api/vault/capture', 'POST', { form })).status, 200, 'the form is still open');

  // No user name is not an error: the login has a password only.
  const empty = await loop.askFor('login', 'Other account');
  const plain = await loop.owner('/api/vault/capture', 'POST', { form: empty, value: PASSWORD, username: '   ' });
  assert.equal(plain.status, 201, plain.text);

  const saved = await loop.owner('/api/vault/capture', 'POST', { form, value: PASSWORD, username: USERNAME });
  assert.equal(saved.status, 201, saved.text);
  const list = await loop.secrets();
  assert.equal(list.length, 2);
  assert.equal(list.find((s) => s.key === saved.json.key).username, USERNAME);
  assert.equal(list.find((s) => s.key === plain.json.key).username, undefined);
});

/* ---------- P2-8: a key that was removed ---------- */

test('P2-8: a selected key that was removed gives an error with a code, and the form still works', async (t) => {
  const loop = await localLoop(t);
  for (const key of ['BOAT_OLD', 'BOAT_SPARE']) {
    assert.equal((await loop.owner('/api/vault', 'POST', { key, value: `synthetic-${key}-not-real`, type: 'api_key' })).status, 201);
  }
  const asked = await loop.save({
    type: 'connection',
    data: { name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', headers: { Authorization: 'Bearer {{vault:BOAT_API_KEY}}' } },
  });
  assert.notEqual(asked.isError, true, asked.text);
  const form = loop.formOf(asked.structuredContent.setupUrl);
  const info = await loop.owner('/api/vault/capture', 'POST', { form });
  assert.deepEqual(info.json.existingSecrets.map((s) => s.key).sort(), ['BOAT_OLD', 'BOAT_SPARE']);

  // The owner removes the key in another tab, after the form showed it.
  assert.equal((await loop.owner('/api/vault/BOAT_OLD', 'DELETE')).status, 200);
  const gone = await loop.owner('/api/vault/capture', 'POST', { form, existingKey: 'BOAT_OLD', connect: true, bindDestination: true });
  assert.equal(gone.status, 404);
  assert.equal(gone.json.code, 'CAPTURE_PICK_GONE');
  assert.equal(gone.json.ref, 'BOAT_API_KEY', 'the row that has to be chosen again');
  assert.equal((await loop.owner('/api/mcps')).json.mcps.length, 0, 'nothing was connected');

  // A user name does not go with a saved key: it keeps its own.
  const withName = await loop.owner('/api/vault/capture', 'POST', { form, existingKey: 'BOAT_SPARE', username: USERNAME });
  assert.equal(withName.status, 400);
  assert.equal(withName.json.code, 'CAPTURE_USERNAME_NOT_NEW');
  const inRow = await loop.owner('/api/vault/capture', 'POST', { form, entries: [{ ref: 'BOAT_API_KEY', value: 'synthetic-boat-not-real', username: USERNAME }] });
  assert.equal(inRow.status, 400);
  assert.equal(inRow.json.code, 'CAPTURE_USERNAME_NOT_LOGIN', 'this form is for a key, not for a login');

  // The same form goes on: the list is new, and the other key connects.
  const again = await loop.owner('/api/vault/capture', 'POST', { form });
  assert.equal(again.status, 200);
  assert.deepEqual(again.json.existingSecrets.map((s) => s.key), ['BOAT_SPARE']);
  const done = await loop.owner('/api/vault/capture', 'POST', { form, existingKey: 'BOAT_SPARE', connect: true, bindDestination: true });
  assert.equal(done.status, 201, done.text);
  assert.equal(done.json.key, 'BOAT_SPARE');
  assert.equal(done.json.connection.name, 'Boat');
});

/* ---------- the pages, in a small DOM (linkedom) ---------- */

async function withDom(fn) {
  const { window, document } = parseHTML('<!doctype html><html><body><main id="root"></main></body></html>');
  const names = ['window', 'document', 'location', 'history', 'Element', 'Node', 'HTMLElement', 'Event', 'MutationObserver'];
  const kept = Object.fromEntries(names.map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]));
  const set = (name, value) => Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  window.HTMLElement.prototype.focus = function focus() {};
  window.HTMLElement.prototype.scrollIntoView = function scrollIntoView() {};
  window.scrollTo = () => {};
  set('window', window);
  set('document', document);
  for (const name of ['Element', 'Node', 'HTMLElement', 'Event', 'MutationObserver']) set(name, window[name]);
  set('location', { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#vault?capture=x', href: 'http://127.0.0.1:8799/#vault?capture=x' });
  set('history', { state: null, pushState() {}, replaceState() {} });
  try {
    return await fn({ window, document });
  } finally {
    for (const [name, desc] of Object.entries(kept)) {
      if (desc) Object.defineProperty(globalThis, name, desc);
      else delete globalThis[name];
    }
  }
}
// A check never gets a DOM node: when it fails, node prints the full node, and that takes all the memory.
const flush = async () => { for (let i = 0; i < 12; i += 1) await new Promise((resolve) => setImmediate(resolve)); };
const FORM = 'f'.repeat(48);
const refusal = (status, data) => Object.assign(new Error(data.error), { status, data });

/** The `ui` that a page gets, with a server that the test writes: answer(body) → the answer, or it throws. */
function captureUi(answer, auth = { vaultPinSet: true, vaultPinDigits: 4 }) {
  const sent = [];
  const toasts = [];
  return {
    sent,
    toasts,
    auth,
    async api(route, opts) {
      assert.equal(route, '/api/vault/capture', 'the form sends to its own address only');
      assert.equal(opts.method, 'POST');
      const body = JSON.parse(opts.body);
      sent.push(body);
      return answer(body);
    },
    async send(method, route) { throw new Error(`the form sent a second request: ${method} ${route}`); },
    load: async () => ({}),
    peek: () => null,
    isCurrent: () => true,
    back() {},
    title() {},
    toast(text) { toasts.push(text); },
    go() {},
  };
}
const submit = async (root, window) => {
  root.querySelector('form').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const click = async (el, window) => { el.dispatchEvent(new window.Event('click', { bubbles: true, cancelable: true })); await flush(); };

test('P0-1: the form of a login sends the user name with the password in one request, and a bad name keeps the form', async () => {
  await withDom(async ({ window, document }) => {
    const { capturePage } = await import('../public/ui/vault-capture.js');
    const root = document.getElementById('root');
    const info = { type: 'login', label: 'Example account', agent: { id: 'muse', name: 'Muse' } };
    let refuse = true;
    const ui = captureUi((body) => {
      if (body.value === undefined) return info;
      if (refuse) throw refusal(400, { error: 'Vault username must be a short single-line string.', code: 'VAULT_USERNAME_INVALID' });
      return { saved: true, key: 'capture_x', type: 'login', grantsAdded: true };
    });
    const page = await capturePage(root, ui, FORM);
    ui.sent.length = 0;
    const user = () => root.querySelector('input[name^="username"]');
    const pass = () => root.querySelector('input[type="password"]');
    assert.ok(user(), 'the form of a login has a field for the user name');

    user().value = 'x'.repeat(400);
    pass().value = PASSWORD;
    await submit(root, window);
    assert.deepEqual(ui.sent.splice(0), [{ form: FORM, value: PASSWORD, username: 'x'.repeat(400), allowAgent: true }]);
    assert.equal(root.querySelector('[role="alert"]').textContent, 'Use a shorter user name, on one line.');
    assert.ok(root.querySelector('[role="alert"]').closest('.FD').contains(user()), 'the line is at the field of the user name');
    assert.equal(root.textContent.includes('Vault username must be'), false, 'not the words of the server');
    assert.ok(root.querySelector('form'), 'the form is still there');
    assert.equal(page.busy(), true);

    // This small DOM keeps what was typed in the `value` attribute, so a new drawing empties the field here. A
    // browser keeps it: paint() leaves the typed text of a field alone (public/ui/kit.js update).
    refuse = false;
    user().value = ` ${USERNAME} `;
    pass().value = PASSWORD;
    await submit(root, window);
    assert.deepEqual(ui.sent, [{ form: FORM, value: PASSWORD, username: USERNAME, allowAgent: true }], 'one request for the login');
    assert.equal(root.querySelector('.pb') === null, true, 'a new login asks for no PIN');
    assert.deepEqual(ui.toasts, []);
    assert.match(root.textContent, /Muse can go on/);
    assert.ok(!root.innerHTML.includes(PASSWORD), 'the password is not on the page any more');
    page.destroy();
  });
});

test('P0-1: a login with no user name sends the password only', async () => {
  await withDom(async ({ window, document }) => {
    const { capturePage } = await import('../public/ui/vault-capture.js');
    const root = document.getElementById('root');
    const ui = captureUi((body) => (body.value === undefined ? { type: 'login', label: 'Example account' } : { saved: true, key: 'capture_x', type: 'login' }));
    const page = await capturePage(root, ui, FORM);
    ui.sent.length = 0;
    root.querySelector('input[type="password"]').value = PASSWORD;
    await submit(root, window);
    assert.deepEqual(ui.sent, [{ form: FORM, value: PASSWORD }]);
    assert.match(root.textContent, /It is saved/);
    page.destroy();
  });
});

test('P2-8: a selected key that was removed asks again at its field, and the person saves with another key', async () => {
  await withDom(async ({ window, document }) => {
    const { capturePage } = await import('../public/ui/vault-capture.js');
    const root = document.getElementById('root');
    const keys = [{ key: 'BOAT_OLD', name: 'BOAT_OLD', allowedSinks: [] }, { key: 'BOAT_SPARE', name: 'BOAT_SPARE', allowedSinks: [] }];
    const infoNow = () => ({
      type: 'api_key',
      label: 'Boat key',
      destination: 'api:https://boat.dev/api/v1',
      destinationLabel: 'https://boat.dev/api/v1',
      connection: { name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', mode: 'setup', missingKeys: ['BOAT_API_KEY'] },
      existingSecrets: keys.map((k) => ({ ...k })),
    });
    const ui = captureUi((body) => {
      if (body.existingKey === undefined && body.value === undefined) return infoNow();
      if (body.existingKey && !keys.some((k) => k.key === body.existingKey)) {
        throw refusal(404, { error: 'Selected Vault item was not found.', code: 'CAPTURE_PICK_GONE', ref: 'BOAT_API_KEY' });
      }
      return { saved: true, key: body.existingKey || 'capture_x', existing: Boolean(body.existingKey), connection: { name: 'Boat' } };
    });
    const page = await capturePage(root, ui, FORM);
    const choice = (key) => [...root.querySelectorAll('[data-act="pick"]')].find((b) => b.dataset.value === key);

    await click(root.querySelector('[data-act="have"]'), window);
    await click(choice('BOAT_OLD'), window);
    keys.shift(); // the owner removes it in another tab
    ui.sent.length = 0;
    await submit(root, window);
    assert.deepEqual(ui.sent.splice(0), [
      { form: FORM, existingKey: 'BOAT_OLD', bindDestination: true, connect: true },
      { form: FORM }, // the list of the page was old
    ]);
    const line = root.querySelector('[role="alert"]');
    assert.equal(line.textContent, 'That key was removed. Choose another one.');
    assert.ok(line.closest('.FD').querySelector('[role="radiogroup"]'), 'the line is at the keys to choose from');
    assert.equal(root.textContent.includes('Selected Vault item was not found'), false, 'not the words of the server');
    assert.equal(choice('BOAT_OLD') === undefined, true, 'the key that was removed is not offered again');
    assert.ok(choice('BOAT_SPARE'));
    assert.equal(root.querySelectorAll('[aria-checked="true"]').length, 0, 'Loop does not choose a key for the person');
    assert.equal(page.busy(), true, 'the link is still good');

    await submit(root, window);
    assert.deepEqual(ui.sent.splice(0), [], 'nothing is sent with no key chosen');
    assert.equal(root.querySelector('[role="alert"]').textContent, 'Choose a key first.');

    await click(choice('BOAT_SPARE'), window);
    assert.equal(root.querySelector('[role="alert"]') === null, true, 'the line goes when the person answers it');
    await submit(root, window);
    assert.deepEqual(ui.sent, [{ form: FORM, existingKey: 'BOAT_SPARE', bindDestination: true, connect: true }]);
    assert.match(root.textContent, /Boat works now/);
    page.destroy();
  });
});

test('P2-8: the last saved key was removed, so the form takes a new key; other failures have short words', async () => {
  await withDom(async ({ window, document }) => {
    const { capturePage } = await import('../public/ui/vault-capture.js');
    const root = document.getElementById('root');
    const keys = [{ key: 'BOAT_OLD', name: 'BOAT_OLD', allowedSinks: [] }];
    let fail = null;
    const ui = captureUi((body) => {
      if (body.existingKey === undefined && body.value === undefined) {
        return { type: 'api_key', label: 'Boat key', connection: { name: 'Boat', transport: 'rest', url: 'https://boat.dev/api/v1', mode: 'setup', missingKeys: ['BOAT_API_KEY'] }, existingSecrets: keys.map((k) => ({ ...k })) };
      }
      if (body.existingKey) throw refusal(404, { error: 'Selected Vault item was not found.', code: 'CAPTURE_PICK_GONE', ref: 'BOAT_API_KEY' });
      if (fail) throw fail;
      return { saved: true, key: 'capture_x', connection: { name: 'Boat' } };
    });
    const page = await capturePage(root, ui, FORM);
    await click(root.querySelector('[data-act="have"]'), window); // one key: Loop takes it
    keys.length = 0;
    await submit(root, window);
    const value = () => root.querySelector('input[type="password"]');
    assert.ok(value(), 'the field for a new key is back');
    assert.equal(root.querySelector('[role="alert"]').textContent, 'That key was removed. Paste a new one.');
    assert.ok(root.querySelector('[role="alert"]').closest('.FD').contains(value()));

    const says = async (error) => {
      fail = error;
      value().value = 'synthetic-boat-not-real';
      await submit(root, window);
      assert.ok(root.querySelector('form'), 'the form is still there');
      return root.querySelector('[role="alert"]').textContent;
    };
    assert.equal(await says(refusal(409, { error: 'Vault limit (500 secrets) reached. Delete unused secrets first.', code: 'VAULT_CAPACITY' })), 'Your Vault is full. Remove a secret that you do not use, then try again.');
    assert.equal(await says(refusal(400, { error: 'Each credential must be a non-empty text of at most 65536 characters.', code: 'CAPTURE_VALUE_INVALID' })), 'That is too long for a key. Paste only the key.');
    assert.equal(await says(refusal(409, { error: 'The connection changed after the agent asked. Ask the agent to send the change again.', code: 'CAPTURE_CONNECTION_CHANGED', step: 'connection' })), 'Boat changed after your agent asked. Ask your agent for a new link.');
    assert.equal(await says(refusal(400, { error: 'Could not check the connection.', step: 'connection' })), 'Loop could not connect Boat. Try again.');
    assert.equal(await says(refusal(400, { error: 'Invalid capture request.' })), 'Loop could not save this. Try again.');
    assert.equal(await says(refusal(500, { error: 'ENOENT: no such file or directory, open vault.json' })), 'Loop could not save this. Try again.');
    assert.equal(await says(new TypeError('fetch failed')), 'Loop does not answer. Look at your connection, then try again.');

    fail = refusal(410, { error: 'Capture form is expired or unavailable.', code: 'CAPTURE_FORM_GONE' });
    value().value = 'synthetic-boat-not-real';
    await submit(root, window);
    assert.match(root.textContent, /This link ended/);
    page.destroy();
  });
});

/* ---------- P2-14d: the rules of the kinds ---------- */

test('P2-14d: with no rules of the kinds a secret is not "Allow": Guard of its own stays, the rest is unknown', async () => {
  const { RULES, UNKNOWN_MODE, modeOf, rulesOf, subOf } = await import('../public/ui/vault-words.js');
  const policies = { vaultTypes: { login: 'guard', payment: 'always_ask' } };
  const own = { key: 'A', type: 'api_key', approval: 'guard' };
  const stepUp = { key: 'B', type: 'api_key', approval: 'inherit', credential: { mode: 'delegated_step_up' } };
  const ownAllow = { key: 'C', type: 'login', approval: 'auto' };
  const byKind = { key: 'D', type: 'login', approval: 'inherit' };
  const card = { key: 'E', type: 'payment', approval: 'inherit' };

  for (const none of [null, undefined]) {
    assert.equal(modeOf(own, none), 'guard');
    assert.equal(modeOf(stepUp, none), 'guard');
    assert.equal(modeOf(ownAllow, none), 'auto', 'a rule of its own needs no rules of the kinds');
    assert.equal(modeOf(byKind, none), UNKNOWN_MODE, 'never Allow: the kind can be on Guard');
  }
  assert.equal(modeOf(byKind, policies), 'guard');
  assert.equal(modeOf(card, policies), 'always_ask');
  assert.equal(modeOf({ key: 'F', type: 'note' }, policies), 'auto', 'the rules are here, and they have no rule for a note');
  assert.equal(subOf(card, { policies: null }), 'Loop does not have the rule for payments now');
  assert.equal(subOf(card, { policies }), 'Loop asks you before each payment');

  assert.deepEqual(rulesOf({ policies }), { policies, read: RULES.known });
  assert.deepEqual(rulesOf(null), { policies: null, read: RULES.failed });
  assert.deepEqual(rulesOf({}), { policies: null, read: RULES.failed });
  assert.deepEqual(rulesOf(null, policies), { policies, read: RULES.known }, 'a failed read keeps the rules that the page had');
});

test('P2-14d: the Vault list shows what it does not know, and "Try again" reads only the rules and puts Guard back', async () => {
  await withDom(async ({ window, document }) => {
    const { default: vaultPage } = await import('../public/ui/vault.js');
    const root = document.getElementById('root');
    const secrets = [
      { key: 'OWN_GUARD', type: 'api_key', approval: 'guard', description: 'Own guard' },
      { key: 'STEP_UP', type: 'api_key', approval: 'inherit', description: 'Step up', credential: { mode: 'delegated_step_up' } },
      { key: 'KIND_GUARD', type: 'login', approval: 'inherit', description: 'Kind guard', username: USERNAME },
      { key: 'KIND_ALLOW', type: 'api_key', approval: 'inherit', description: 'Kind allow' },
    ];
    const answers = { '/api/vault': { secrets }, '/api/overview': { agentKeys: [], mcps: [] }, '/api/activity?filter=vault&limit=500': { entries: [] } };
    let rulesWork = false;
    const read = [];
    const get = async (url) => {
      read.push(url);
      if (url === '/api/policies') {
        if (!rulesWork) throw refusal(503, { error: 'Loop does not answer.' });
        return { policies: { vaultTypes: { login: 'guard', api_key: 'auto' } } };
      }
      return answers[url];
    };
    const toasts = [];
    const ui = {
      auth: { signedIn: true, vaultPinSet: true, vaultPinDigits: 4, vaultPinOff: false },
      load: async (url, fn = () => {}) => { const value = await get(url); fn(value); return value; },
      fresh: get,
      peek: () => undefined,
      isCurrent: () => true,
      onLeave() {},
      back() {},
      title() {},
      toast(text) { toasts.push(text); },
      go() {},
    };
    const route = { name: 'vault', sub: '', path: [], params: new URLSearchParams(), hash: '#vault' };
    root.hidden = true; // as in the app: the page draws before it is on screen, and the menu waits for shown()
    assert.equal(root.hidden, true);
    const page = await vaultPage(root, ui, route);
    assert.ok(page);

    const chipOf = (key) => [...root.querySelectorAll('[data-key]')].find((el) => el.getAttribute('data-key') === key)?.querySelector('.CH')?.textContent || '';
    const bar = () => [...root.querySelectorAll('[data-key]')].find((el) => el.getAttribute('data-key') === 'rules');
    assert.equal(chipOf('OWN_GUARD'), 'Guard', 'Guard of the secret itself shows with no rules of the kinds');
    assert.equal(chipOf('STEP_UP'), 'Guard');
    assert.equal(chipOf('KIND_GUARD'), 'Rule unknown', 'not "no chip": that would say that it is open');
    assert.equal(chipOf('KIND_ALLOW'), 'Rule unknown');
    assert.match(bar().textContent, /Loop could not read the rules of your Vault/);

    // The read fails again: the page says so, and it still does not show the secret as open.
    read.length = 0;
    await click(bar().querySelector('[data-act="rules"]'), window);
    assert.deepEqual(read, ['/api/policies'], 'only the rules are read again');
    assert.deepEqual(toasts, ['Loop does not answer. Try again.']);
    assert.equal(chipOf('KIND_GUARD'), 'Rule unknown');
    assert.ok(bar().querySelector('[data-act="rules"]'), 'the person can try again');

    rulesWork = true;
    read.length = 0;
    await click(bar().querySelector('[data-act="rules"]'), window);
    assert.deepEqual(read, ['/api/policies']);
    assert.equal(chipOf('KIND_GUARD'), 'Guard', 'the rule of the kind is back');
    assert.equal(chipOf('KIND_ALLOW'), '');
    assert.equal(chipOf('OWN_GUARD'), 'Guard');
    assert.equal(bar() === undefined, true, 'the page has the rules: nothing to say');
    page.destroy();
  });
});
