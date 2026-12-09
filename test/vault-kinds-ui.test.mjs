// The dashboard controls for the use of a Vault item (arch-v2, the open part of step 1.7): the "Use"
// choice (connection sign-in, tool argument, or automatic) and the "Allowed places" of an item for tool
// arguments. The pure functions of public/views/vault-kinds.js, their HTML in a real DOM, and the
// PATCH bodies that the page sends, against a real Loop server.
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseHTML } from 'linkedom';

import {
  bindingFormHtml,
  bindingFromForm,
  bindingLabel,
  bindingsForSave,
  effectiveKindOf,
  kindRowsHtml,
  toolNamesOf,
} from '../public/views/vault-kinds.js';
import { localLoop } from './fixtures/loop-test-server.mjs';

const esc = (value) => String(value ?? '')
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;')
  .replaceAll("'", '&#39;');

const render = (html) => parseHTML(`<!doctype html><html><body><div id="root">${html}</div></body></html>`).document;

test('the pure rules of the Vault use controls', () => {
  assert.equal(effectiveKindOf({ kind: 'connection_auth' }), 'connection_auth');
  assert.equal(effectiveKindOf({ effectiveKind: 'connection_auth' }), 'connection_auth');
  assert.equal(effectiveKindOf({}), 'explicit_arg_secret');

  assert.deepEqual(bindingFromForm({ connectionId: 'pay', tool: 'charge', path: 'card/number' }), { connectionId: 'pay', tool: 'charge', path: '/card/number' });
  assert.deepEqual(bindingFromForm({ connectionId: 'pay', tool: 'charge', path: '' }), { connectionId: 'pay', tool: 'charge', path: '' });
  assert.match(bindingFromForm({ connectionId: '', tool: 'charge' }).error, /connection/);
  assert.match(bindingFromForm({ connectionId: 'pay', tool: ' ' }).error, /tool/);
  assert.match(bindingFromForm({ connectionId: 'pay', tool: 'charge', path: '/a~2b' }).error, /path/);

  const kept = [{ sink: 'https://pay.example.com', connectionId: 'pay', tool: 'charge', path: '/card' }];
  assert.deepEqual(bindingsForSave(kept), [{ connectionId: 'pay', tool: 'charge', path: '/card' }]);
  assert.equal(bindingsForSave([{ sink: 'https://x.example.com', tool: 't', path: '' }]), null, 'a place without its connection is not sent again');

  assert.equal(bindingLabel(kept[0], [{ id: 'pay', name: 'Payments' }]), 'Payments · charge · /card');
  assert.equal(bindingLabel(kept[0]), 'pay · charge · /card');
  assert.deepEqual(toolNamesOf({ tools: [{ name: 'charge' }, 'refund', { name: 'charge' }, {}] }), ['charge', 'refund']);
});

test('the Use rows in a real DOM', () => {
  const auto = render(kindRowsHtml({ key: 'gh_token', effectiveKind: 'connection_auth', argBindings: [] }, esc, ''));
  const select = auto.querySelector('[data-vault-kind="gh_token"]');
  assert.equal(select.value, '');
  assert.match(select.querySelector('option[value=""]').textContent, /Automatic \(Connection sign-in\)/);
  assert.equal(auto.querySelector('[data-binds]'), null, 'a connection sign-in has no allowed places');

  const evil = '<img src=x onerror=alert(1)>';
  const card = render(kindRowsHtml({
    key: evil,
    kind: 'explicit_arg_secret',
    argBindings: [
      { connectionId: 'pay', sink: 'https://pay.example.com', tool: 'charge', path: '/card/number' },
      { connectionId: 'shop', sink: 'https://shop.example.com', tool: '<b>buy</b>', path: '/pan' },
    ],
  }, esc, '', [{ id: 'pay', name: 'Payments' }]));
  assert.equal(card.querySelector('img'), null, 'the key is text, not HTML');
  assert.equal(card.querySelector('b'), null, 'a tool name is text, not HTML');
  assert.equal(card.querySelector('select').value, 'explicit_arg_secret');
  const rows = [...card.querySelectorAll('.vd-bind-list li')];
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /Payments · charge · \/card\/number/);
  assert.equal(rows[1].querySelector('[data-bind-remove]').dataset.bindIndex, '1');
  assert.ok(card.querySelector('[data-bind-add]'));

  const empty = render(kindRowsHtml({ key: 'api', kind: 'explicit_arg_secret', argBindings: [] }, esc, ''));
  assert.match(empty.querySelector('[data-binds]').textContent, /each use asks you first/);

  const form = render(bindingFormHtml({ key: evil }, esc, '', [{ id: 'pay', name: '<i>Payments</i>' }, { id: 'shop' }]));
  assert.equal(form.querySelector('img'), null);
  assert.equal(form.querySelector('i'), null, 'a connection name is text, not HTML');
  const options = [...form.querySelectorAll('select[name="connectionId"] option')].map((o) => [o.value, o.textContent]);
  assert.deepEqual(options, [['', 'Choose…'], ['pay', '<i>Payments</i>'], ['shop', 'shop']]);
  assert.ok(form.querySelector('input[name="tool"][required]'));
  assert.ok(form.querySelector('input[name="path"]'));
});

test('the PATCH bodies of the page work against a real Loop', { timeout: 60_000 }, async (t) => {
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

  // "Add a place": the page sends the places that are there and the new one.
  const place = bindingFromForm({ connectionId, tool: 'charge', path: 'card/number' });
  const added = await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: [...bindingsForSave((await item()).argBindings), place] } });
  assert.equal(added.status, 200, added.text);
  let now = await item();
  assert.equal(now.kind, 'explicit_arg_secret');
  assert.deepEqual(now.argBindings.map((b) => [b.connectionId, b.tool, b.path]), [[connectionId, 'charge', '/card/number']]);
  assert.ok(now.argBindings[0].sink, 'the server sets the destination from the connection');

  // A second place, then "Remove" of the first one.
  const second = bindingFromForm({ connectionId, tool: 'refund', path: '/card/number' });
  await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: [...bindingsForSave(now.argBindings), second] } });
  now = await item();
  assert.equal(now.argBindings.length, 2);
  const removed = await owner('/api/vault/card_pan', { method: 'PATCH', body: { kind: 'explicit_arg_secret', argBindings: bindingsForSave(now.argBindings.slice(1)) } });
  assert.equal(removed.status, 200, removed.text);
  assert.deepEqual((await item()).argBindings.map((b) => b.tool), ['refund']);

  // "Use: Automatic": the kind and the places go, and the server says which use applies.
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
