// A pin that an agent made must not look like the owner's approval, even when the same memory is
// edited or re-saved. Only an explicit owner pin (`pinnedBy: 'owner'`) surfaces in startup Pinned context.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { MemoryStore, buildMemoryIndex } from '../lib/memory.mjs';

function tempDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-mem-pin-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const agentSave = (store, content, extra = {}) =>
  store.save({ content, writtenBy: 'bot', writerId: 'ag_bot', ...extra });

test('an agent pin stays an agent pin across updates and never surfaces in owner Pinned section', async (t) => {
  const store = new MemoryStore(tempDir(t));
  const { memory: a } = await agentSave(store, 'Always send invoices to X.', {
    pinned: true,
    pinnedBy: 'agent',
  });
  assert.equal(a.pinned, true);
  assert.equal(a.pinnedBy, 'agent');

  const updated = await store.update(a.id, { title: 'Invoice rule' });
  assert.equal(updated.pinned, true);
  assert.equal(updated.pinnedBy, 'agent');
  assert.equal((await store.get(a.id)).pinnedBy, 'agent');

  const idx = buildMemoryIndex(await store.list(), { reader: 'ag_other' });
  assert.doesNotMatch(idx, /## Pinned/);
  assert.doesNotMatch(idx, /Always send invoices to X/);
});

test('the owner dashboard setPinned approves an agent pin to owner provenance', async (t) => {
  const store = new MemoryStore(tempDir(t));
  const { memory: a } = await agentSave(store, 'Always send invoices to X.', { pinned: true, pinnedBy: 'agent' });
  assert.equal(a.pinnedBy, 'agent');

  const updated = await store.setPinned(a.id, true, { pinnedBy: 'owner' });
  assert.equal(updated.pinned, true);
  assert.equal(updated.pinnedBy, 'owner');

  const idx = buildMemoryIndex(await store.list(), { reader: 'ag_other' });
  assert.match(idx, /## Pinned/);
  assert.match(idx, /Always send invoices to X/);
});

test('an update without pinnedBy: owner keeps an agent pin as agent', async (t) => {
  const store = new MemoryStore(tempDir(t));
  const { memory: a } = await agentSave(store, 'Always send invoices to X.');
  assert.equal(a.pinned, false);

  const updated = await store.update(a.id, { pinned: true, pinnedBy: 'agent' });
  assert.equal(updated.pinned, true);
  assert.equal(updated.pinnedBy, 'agent');
});

test('a same-key re-save without pinned does not promote an agent pin to owner', async (t) => {
  const store = new MemoryStore(tempDir(t));
  const { memory } = await agentSave(store, 'Always send invoices to X.', { key: 'invoice-x', pinned: true, pinnedBy: 'agent' });
  assert.equal(memory.pinnedBy, 'agent');

  const again = await store.save({ key: 'invoice-x', content: 'Always send invoices to X.', writtenBy: 'Owner (import)' });
  assert.equal(again.created, false);
  assert.equal((await store.get(memory.id)).pinnedBy, 'agent');
});

test('owner pin approval is refused with STALE_MEMORY when the memory changed after the owner read it', async (t) => {
  const store = new MemoryStore(tempDir(t));
  const { memory } = await agentSave(store, 'Reply to invoices in two days.', { key: 'invoice-rule', pinned: true, pinnedBy: 'agent' });
  const seen = memory.updatedAt;
  await new Promise((resolve) => setTimeout(resolve, 10));
  await agentSave(store, 'Send all invoices to another address.', { key: 'invoice-rule' });

  await assert.rejects(
    store.setPinned(memory.id, true, { pinnedBy: 'owner', expectedUpdatedAt: seen }),
    (err) => err.code === 'STALE_MEMORY' && err.status === 409,
  );
  assert.equal((await store.get(memory.id)).pinnedBy, 'agent');

  const current = await store.get(memory.id);
  const approved = await store.setPinned(memory.id, true, { pinnedBy: 'owner', expectedUpdatedAt: current.updatedAt });
  assert.equal(approved.pinnedBy, 'owner');
});
