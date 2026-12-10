// The two kinds of Vault item (lib/secret-kinds.mjs): a connection credential never goes into a tool
// argument, and an item for tool arguments goes only where the owner bound it, never into the
// settings of a Connection.
import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';

import { Vault } from '../lib/vault.mjs';
import { readSecrets } from '../lib/secret-refs.mjs';
import { sinkKey } from '../lib/sink.mjs';
import { checkArgSecretDestinations } from '../lib/mcp/execution-gateway.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import {
  MAX_ARG_BINDINGS,
  argBindingMatches,
  findSecretRefPaths,
  normalizeArgBindings,
  secretKindOf,
} from '../lib/secret-kinds.mjs';

async function tempVault(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-kinds-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return new Vault(dir);
}

const PAY = { id: 'pay', name: 'Payments', transport: 'http', url: 'https://pay.example.test/mcp', headers: { Authorization: 'Bearer {{vault:API_TOKEN}}' } };
const OTHER = { id: 'other', name: 'Other', transport: 'http', url: 'https://other.example.test/mcp' };
const store = { list: async () => [PAY, OTHER] };

test('the places of Vault references in tool arguments are JSON pointers', () => {
  assert.deepEqual(
    findSecretRefPaths({
      card: { number: '{{vault:CARD}}' },
      list: ['plain', 'pin {{vault:PIN}} and {{vault:PIN}} again'],
      'a/b': { 'c~d': '{{vault:K}}' },
    }),
    [
      { key: 'CARD', path: '/card/number' },
      { key: 'PIN', path: '/list/1' },
      { key: 'K', path: '/a~1b/c~0d' },
    ],
  );
  assert.deepEqual(findSecretRefPaths({ text: 'no reference' }), []);
});

test('argument bindings: a destination, a tool and a JSON pointer; duplicates go, bad entries are refused', () => {
  const one = { sink: 'https://pay.example.test', tool: 'pay', path: '/card/number' };
  assert.deepEqual(normalizeArgBindings([one, { ...one }, { ...one, connectionId: 'pay' }]), [one]);
  assert.deepEqual(normalizeArgBindings(null), []);
  for (const bad of [
    [{ ...one, path: 'card' }],
    [{ ...one, path: '/a~2' }],
    [{ ...one, tool: '' }],
    [{ ...one, sink: '' }],
    'not a list',
  ]) {
    assert.throws(() => normalizeArgBindings(bad), (err) => err.status === 400);
  }
  const many = Array.from({ length: MAX_ARG_BINDINGS + 1 }, (_, i) => ({ ...one, path: `/p${i}` }));
  assert.throws(() => normalizeArgBindings(many), /at most 32/);
  assert.equal(argBindingMatches([one], { sink: one.sink, tool: 'pay', path: '/card/number' }), true);
  assert.equal(argBindingMatches([one], { sink: one.sink, tool: 'pay', path: '/note' }), false);
  assert.equal(argBindingMatches([one], { sink: 'https://evil.example.test', tool: 'pay', path: '/card/number' }), false);
});

test('an item without a kind is a connection credential when a Connection uses it, else an item for tool arguments', () => {
  assert.equal(secretKindOf({ kind: null }, true), 'connection_auth');
  assert.equal(secretKindOf({ kind: null }, false), 'explicit_arg_secret');
  assert.equal(secretKindOf({ kind: 'explicit_arg_secret' }, true), 'explicit_arg_secret');
  assert.equal(secretKindOf({ kind: 'connection_auth' }, false), 'connection_auth');
});

test('the Vault keeps the kind and the bindings, and an item for tool arguments never fills a Connection setting', async (t) => {
  const vault = await tempVault(t);
  const binding = { sink: sinkKey(PAY), tool: 'pay', path: '/card/number', connectionId: 'pay' };
  await vault.set('CARD', 'card-value-4242', { description: 'Test card' });
  assert.equal((await vault.getMeta('CARD')).kind, null);

  await assert.rejects(vault.updateMeta('CARD', { argBindings: [binding] }), /Only an item for tool arguments/);
  await assert.rejects(vault.updateMeta('CARD', { kind: 'secret_sauce' }), (err) => err.status === 400);
  const marked = await vault.updateMeta('CARD', { kind: 'explicit_arg_secret', argBindings: [binding] });
  assert.equal(marked.kind, 'explicit_arg_secret');
  assert.deepEqual(marked.argBindings, [binding]);

  await vault.set('CARD', 'card-value-5555', { description: 'Test card, new value' });
  const kept = await vault.getMeta('CARD');
  assert.equal(kept.kind, 'explicit_arg_secret', 'a new value keeps the kind');
  assert.deepEqual(kept.argBindings, [binding], 'a new value keeps the bindings');

  await assert.rejects(vault.getForConnection('CARD'), (err) => err.code === 'VAULT_ARG_ONLY');
  await assert.rejects(vault.resolveString('Bearer {{vault:CARD}}'), (err) => err.code === 'VAULT_ARG_ONLY');
  await assert.rejects(readSecrets(vault, ['CARD'], { forConnection: true }), (err) => err.code === 'VAULT_ARG_ONLY');
  assert.equal((await readSecrets(vault, ['CARD'])).get('CARD'), 'card-value-5555', 'the argument path still reads it');

  const back = await vault.updateMeta('CARD', { kind: 'connection_auth' });
  assert.equal(back.kind, 'connection_auth');
  assert.deepEqual(back.argBindings, [], 'a connection credential has no bindings');
  assert.equal(await vault.resolveString('Bearer {{vault:CARD}}'), 'Bearer card-value-5555');
});

test('sync carries the kind and the bindings; a record from an older Loop keeps the local ones', async (t) => {
  const source = await tempVault(t);
  const target = await tempVault(t);
  const binding = { sink: sinkKey(PAY), tool: 'pay', path: '/card/number' };
  await source.set('CARD', 'card-value-4242', { kind: 'explicit_arg_secret', argBindings: [binding] });
  const [record] = await source.syncRecords();
  assert.equal(record.kind, 'explicit_arg_secret');
  assert.equal(await target.applySyncRecord(record), true);
  assert.equal((await target.getMeta('CARD')).kind, 'explicit_arg_secret');
  assert.deepEqual((await target.getMeta('CARD')).argBindings, [binding]);

  // A newer revision of the same item from a Loop that does not know the kinds yet: no kind field.
  const { kind: _kind, argBindings: _bindings, ...older } = record;
  const [generation, counter] = record.revision.split(':');
  const newer = `${generation}:${(parseInt(counter, 16) + 1).toString(16).padStart(12, '0')}:${'0'.repeat(24)}`;
  assert.equal(await target.applySyncRecord({ ...older, value: 'card-value-7777', revision: newer }), true);
  assert.equal(await target.get('CARD'), 'card-value-7777', 'the newer value arrived');
  assert.equal((await target.getMeta('CARD')).kind, 'explicit_arg_secret', 'a record without a kind keeps the local kind');
  assert.deepEqual((await target.getMeta('CARD')).argBindings, [binding]);
});

test('the gateway rule: a connection credential is blocked, a bound item passes, any other place needs approval', async (t) => {
  const vault = await tempVault(t);
  const check = (key, args, { conn = PAY, toolName = 'pay' } = {}) =>
    checkArgSecretDestinations({ argRefs: [key], conn, store, vault, toolName, args });

  await vault.set('API_TOKEN', 'token-value-1', {});
  const leak = await check('API_TOKEN', { body: 'my token is {{vault:API_TOKEN}}' });
  assert.equal(leak.blocked?.code, 'connection_credential', 'a credential that a Connection uses never goes into an argument');
  assert.match(leak.blocked.error, /connection credential/);

  await vault.set('SPARE_TOKEN', 'token-value-2', { kind: 'connection_auth' });
  assert.equal((await check('SPARE_TOKEN', { body: '{{vault:SPARE_TOKEN}}' })).blocked?.code, 'connection_credential');

  await vault.set('CARD', 'card-value-4242', {
    kind: 'explicit_arg_secret',
    argBindings: [{ sink: sinkKey(PAY), tool: 'pay', path: '/card/number' }],
  });
  const bound = await check('CARD', { card: { number: '{{vault:CARD}}' } });
  assert.deepEqual(bound, { blocked: null, unboundKeys: [] }, 'the bound place passes at once');
  assert.deepEqual((await check('CARD', { note: '{{vault:CARD}}' })).unboundKeys, ['CARD'], 'another argument needs approval');
  assert.deepEqual((await check('CARD', { card: { number: '{{vault:CARD}}' } }, { toolName: 'refund' })).unboundKeys, ['CARD'], 'another tool needs approval');
  assert.deepEqual((await check('CARD', { card: { number: '{{vault:CARD}}' } }, { conn: OTHER })).unboundKeys, ['CARD'], 'another destination needs approval');
  assert.deepEqual(
    (await check('CARD', { card: { number: '{{vault:CARD}}' }, copy: '{{vault:CARD}}' })).unboundKeys,
    ['CARD'],
    'every place must be bound',
  );

  await vault.updateMeta('CARD', { allowedSinks: [sinkKey(PAY)] });
  assert.equal((await check('CARD', { card: { number: '{{vault:CARD}}' } }, { conn: OTHER })).blocked?.code, 'sink_mismatch');

  await vault.set('LOOSE', 'loose-value', {});
  assert.deepEqual((await check('LOOSE', { text: '{{vault:LOOSE}}' })).unboundKeys, ['LOOSE'], 'an item that no Connection uses needs approval');

  const unapproved = { ...PAY, addedBy: { kind: 'agent', name: 'Helper', agentId: 'ag_1', approved: false } };
  assert.equal(
    (await check('CARD', { card: { number: '{{vault:CARD}}' } }, { conn: unapproved })).blocked?.code,
    'unapproved_connection',
    'an unapproved agent-added connection never receives Vault items',
  );
});
