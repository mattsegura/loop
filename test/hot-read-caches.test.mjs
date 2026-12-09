// The read caches of the Vault and the config store (arch-v2 step 1.9). Before, each tool call read and
// parsed vault.json about 30 times and copied the whole config 6 times; with 100 agents, Loop did 74
// calls per second (scripts/bench-agents-calls.mjs). The caches must never give an old value.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { Vault } from '../lib/vault.mjs';
import { LoopStore } from '../lib/store.mjs';
import { findAgentByToken, issueAgentToken } from '../lib/agents.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';

async function tempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-hot-caches-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

test('the Vault sees a change made by another Vault object of the same folder', async (t) => {
  const dir = await tempDir(t);
  const a = new Vault(dir, { keystore: 'file', kek: null });
  const b = new Vault(dir, { keystore: 'file', kek: null });
  await a.set('API_KEY', 'first-value-1234');
  assert.equal(await b.get('API_KEY'), 'first-value-1234');
  assert.equal(await a.get('API_KEY'), 'first-value-1234', 'a now has the document in its cache');

  await b.set('API_KEY', 'second-value-5678');
  assert.equal(await a.get('API_KEY'), 'second-value-5678', 'a does not give the old value');
  assert.equal(await b.delete('API_KEY'), true);
  assert.equal(await a.get('API_KEY'), null, 'a does not give a deleted item');
});

test('a cached Vault entry cannot change in place', async (t) => {
  const dir = await tempDir(t);
  const vault = new Vault(dir, { keystore: 'file', kek: null });
  await vault.set('API_KEY', 'value-for-freeze-1234');
  const { entries } = await vault._readDocument();
  assert.throws(() => {
    entries.API_KEY.description = 'changed';
  }, TypeError);
  entries.OTHER = { note: 'a key added to the copy' };
  assert.equal(Object.hasOwn((await vault._readDocument()).entries, 'OTHER'), false, 'each reader gets its own copy of the key map');
});

test('the redactor for traces masks every item, internal items too, and follows each change', async (t) => {
  const dir = await tempDir(t);
  const vault = new Vault(dir, { keystore: 'file', kek: null });
  await vault.set('API_KEY', 'visible-secret-1234');
  await vault.set('__agent_token_bot', 'lp_agent_internal_token_5678');

  const first = await vault.redactorForAllItems();
  assert.equal(await vault.redactorForAllItems(), first, 'built once for one version of vault.json');
  const masked = JSON.stringify(first.redact({ text: 'a visible-secret-1234 b lp_agent_internal_token_5678 c' }));
  assert.equal(masked.includes('visible-secret-1234'), false);
  assert.equal(masked.includes('lp_agent_internal_token_5678'), false);

  await vault.set('NEW_KEY', 'added-later-secret-9012');
  const second = await vault.redactorForAllItems();
  assert.notEqual(second, first, 'a write gives a new redactor');
  assert.equal(JSON.stringify(second.redact('x added-later-secret-9012 y')).includes('added-later-secret-9012'), false);

  // A change by another process: another Vault object stands in for it.
  await new Vault(dir, { keystore: 'file', kek: null }).set('FROM_ELSEWHERE', 'other-process-secret-3456');
  const third = await vault.redactorForAllItems();
  assert.equal(JSON.stringify(third.redact('x other-process-secret-3456 y')).includes('other-process-secret-3456'), false);
});

test('the read methods of the store give copies, and a change by another store object is seen', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const made = await store.addAgent({ name: 'Copy check', kind: 'other', profile: 'all' });
  await store.add({ name: 'Copy conn', transport: 'http', url: 'https://example.test/mcp' });
  const [conn] = (await store.list()).filter((m) => m.name === 'Copy conn');

  const agent = await store.getAgent(made.id);
  agent.name = 'changed by a caller';
  (await store.listAgents())[0].name = 'changed by a caller';
  const settings = await store.getSettings();
  settings.paused = true;
  const got = await store.get(conn.id);
  got.url = 'https://changed.test/mcp';
  assert.equal((await store.getAgent(made.id)).name, 'Copy check');
  assert.equal((await store.getSettings()).paused, false);
  assert.equal((await store.get(conn.id)).url, 'https://example.test/mcp');

  const other = new LoopStore(dir);
  await other.updateAgent(made.id, { name: 'Renamed elsewhere' });
  assert.equal((await store.getAgent(made.id)).name, 'Renamed elsewhere');
});

test('the token lookup gives a copy of the agent, not the cached object', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir, { keystore: 'file', kek: null });
  const made = await store.addAgent({ name: 'Token check', kind: 'other', profile: 'all' });
  const { token } = await issueAgentToken(store, vault, made.id);
  const found = await findAgentByToken(store, token);
  assert.equal(found.id, made.id);
  found.name = 'changed by a caller';
  assert.equal((await findAgentByToken(store, token)).name, 'Token check');
});
