// The use of a Vault item (arch-v2, the open part of step 1.7). On the dashboard: an item that an app signs in
// with is not for agents, and the sites that an item may go to. On a real Loop server: the kind of an item and
// its "allowed places" for tool arguments (the dashboard has no controls for these two now).
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseHTML } from 'linkedom';

import { isOpen, lockVault, openVault, vaultPin } from '../public/ui/vault-lock.js';
import { secretPanel } from '../public/ui/vault-secret.js';
import { isOfApp, isSite, sinksFrom, sitesOf } from '../public/ui/vault-words.js';
import { localLoop } from './fixtures/loop-test-server.mjs';

test('the pure rules of the Vault page: what an app signs in with, and the sites of an item', () => {
  assert.equal(isOfApp({ effectiveKind: 'connection_auth' }), true);
  assert.equal(isOfApp({ effectiveKind: 'explicit_arg_secret' }), false);
  assert.equal(isOfApp({}), false);

  assert.deepEqual(sinksFrom('pay.example.com, http://localhost:3000'), ['https://pay.example.com', 'http://localhost:3000']);
  assert.deepEqual(sinksFrom(' '), []);
  for (const site of ['pay.example.com', 'pay.example.com:8443/v1', 'http://localhost:3000']) assert.equal(isSite(sinksFrom(site)[0]), true, site);
  for (const text of ['charge', '/a~2b', 'https://']) assert.equal(isSite(sinksFrom(text)[0]), false, text);

  // A site shows once, without what only Loop reads.
  assert.deepEqual(sitesOf({ allowedSinks: ['origin:https://pay.example.com', 'origin:https://pay.example.com|m=GET', 'api:https://shop.example.com/v1|q=0123456789abcdef'] }), ['pay.example.com', 'shop.example.com/v1']);
  assert.deepEqual(sitesOf({}), []);
});

test('the panel of a Vault item in a real DOM', async () => {
  const { window, document } = parseHTML('<!doctype html><html><body></body></html>');
  const before = ['window', 'document', 'Element'].map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  Object.assign(globalThis, { window, document, Element: window.Element });
  window.HTMLElement.prototype.scrollIntoView = () => {};
  try {
    const sent = [];
    const ui = { auth: {}, toast() {}, send: async (method, url, body) => { sent.push({ method, url, body }); return {}; } };
    const panel = (secret, overview = {}) => {
      const { el } = secretPanel(ui, secret.key, { facts: () => ({ secrets: [secret], overview, policies: {}, uses: new Map() }), changed: async () => {}, gone: async () => {} });
      document.body.append(el);
      return el;
    };

    const auto = panel({ key: 'gh_token', type: 'api_key', effectiveKind: 'connection_auth' });
    assert.match(auto.textContent, /The app that it is for/);
    assert.equal(auto.querySelector('[data-part="who"]'), null, 'a connection sign-in has no agents to choose');
    assert.ok(!auto.textContent.includes('gh_token'), 'and no name that an agent can call it by');

    const evil = '<img src=x onerror=alert(1)>';
    const item = panel(
      { key: evil, type: 'api_key', effectiveKind: 'explicit_arg_secret', description: evil, allowedSinks: [`api:https://${evil}`] },
      { agentKeys: [{ id: 'one', name: evil, kind: 'other', profile: 'all', secrets: [] }, { id: 'two', name: 'Two', profile: 'all', secrets: [evil] }] },
    );
    item.querySelector('[data-part="who"]').click();
    item.querySelector('[data-form-name="rename"]').click();
    assert.equal(item.querySelectorAll('[data-act="who"]').length, 3, 'every agent, and each of the two');
    assert.equal(item.querySelector('img'), null, 'a key, a name and a site are text, not HTML');

    // A new site: the place that was there stays as it is, with its limits.
    const limited = 'origin:https://pay.example.com|m=GET|p=/v1/charges';
    const pay = panel({ key: 'pay_key', type: 'api_key', effectiveKind: 'explicit_arg_secret', allowedSinks: [limited] });
    const save = async (sites) => {
      pay.querySelector('[data-form-name="sites"]')?.click();
      pay.querySelector('input[name="sites"]').value = sites;
      pay.querySelector('[data-form="sites"]').dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((resolve) => setImmediate(resolve));
    };
    await save('pay.example.com, charge');
    assert.deepEqual(sent, [], 'a word that is no site saves nothing');
    await save('pay.example.com, shop.example.com');
    assert.deepEqual(sent, [{ method: 'PATCH', url: '/api/vault/pay_key', body: { allowedSinks: [limited, 'https://shop.example.com'] } }]);
  } finally {
    for (const [name, descriptor] of before) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
});

test('the kind and the allowed places of a Vault item work against a real Loop', { timeout: 60_000 }, async (t) => {
  const { owner } = await localLoop(t);
  const conn = await owner('/api/mcps', {
    method: 'POST',
    body: { name: 'pay-api', transport: 'http', url: 'https://pay-api.example.com/mcp', skipSync: true },
  });
  assert.equal(conn.status, 201, conn.text);
  const connectionId = conn.json.mcp.id;
  const made = await owner('/api/vault', { method: 'POST', body: { key: 'card_pan', value: 'fixture-not-a-card', type: 'api_key' } });
  assert.ok(made.status === 200 || made.status === 201, made.text);
  const item = async () => (await owner('/api/vault')).json.secrets.find((s) => s.key === 'card_pan');

  // A change sends the places that are there, and the new one. A place is sent without its destination.
  const bindingsForSave = (bindings) => (bindings || []).map((b) => ({ connectionId: b.connectionId, tool: b.tool, path: b.path }));
  const place = { connectionId, tool: 'charge', path: '/card/number' };
  const added = await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: [...bindingsForSave((await item()).argBindings), place] } });
  assert.equal(added.status, 200, added.text);
  let now = await item();
  assert.equal(now.kind, 'explicit_arg_secret');
  assert.deepEqual(now.argBindings.map((b) => [b.connectionId, b.tool, b.path]), [[connectionId, 'charge', '/card/number']]);
  assert.ok(now.argBindings[0].sink, 'the server sets the destination from the connection');

  // A second place, then the first one goes.
  const second = { connectionId, tool: 'refund', path: '/card/number' };
  await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: [...bindingsForSave(now.argBindings), second] } });
  now = await item();
  assert.equal(now.argBindings.length, 2);
  const removed = await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: bindingsForSave(now.argBindings.slice(1)) } });
  assert.equal(removed.status, 200, removed.text);
  assert.deepEqual((await item()).argBindings.map((b) => b.tool), ['refund']);

  // No kind of its own: the kind and the places go, and the server says which use applies.
  const automatic = await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: null } });
  assert.equal(automatic.status, 200, automatic.text);
  now = await item();
  assert.equal(now.kind, null);
  assert.deepEqual(now.argBindings, []);
  assert.equal(now.effectiveKind, 'explicit_arg_secret', 'no connection uses it');

  // A place on a connection that is not there is refused, and nothing changes.
  const bad = await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: [{ connectionId: 'nope', tool: 'x', path: '' }] } });
  assert.equal(bad.status, 400);
  assert.deepEqual((await item()).argBindings, []);
});

test('vault-lock tracks no-PIN unlock as a boolean and omits password on reveal when unlocked without PIN', async () => {
  const { window, document } = parseHTML('<!doctype html><html><body></body></html>');
  const before = ['window', 'document', 'Element'].map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  Object.assign(globalThis, { window, document, Element: window.Element });
  window.HTMLElement.prototype.scrollIntoView = () => {};
  let panel = null;
  try {
    const sent = [];
    const ui = {
      auth: { signedIn: true, vaultPinSet: false, vaultPinOff: true, vaultPinDigits: 4 },
      vaultOpen() {},
      toast() {},
      send: async (method, url, body) => { sent.push({ method, url, body }); return { value: 'top-secret' }; },
    };
    openVault(ui);
    assert.equal(isOpen(), true);
    assert.equal(vaultPin(), '', 'no-PIN unlock must never return a sentinel string');

    panel = secretPanel(ui, 'my_key', {
      facts: () => ({ secrets: [{ key: 'my_key', type: 'api_key' }], overview: {}, policies: {}, uses: new Map() }),
      changed: async () => {},
      gone: async () => {},
    });
    document.body.append(panel.el);
    panel.el.querySelector('[data-act="show"]').click();
    await new Promise((resolve) => setTimeout(resolve, 15));
    assert.deepEqual(sent, [{ method: 'POST', url: '/api/vault/my_key/reveal', body: {} }]);
    assert.equal('password' in sent[0].body, false);

    panel.destroy();
    lockVault();
    assert.equal(isOpen(), false);
  } finally {
    panel?.destroy?.();
    lockVault();
    for (const [name, descriptor] of before) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
});
