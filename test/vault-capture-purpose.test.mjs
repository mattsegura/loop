// A key that the owner types into an agent's capture form keeps what the agent said it is for (the form shows that
// purpose), so the Vault list and the agents that may use the key still know it later. Never the value itself.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { Vault } from '../lib/vault.mjs';

test('a captured key keeps the purpose of its form with its label, and never the value', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-capture-purpose-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  const vault = new Vault(dir);

  const formId = vault.openCaptureForm({ label: 'Boat key', type: 'api_key', profile: 'all', purpose: 'For boat sandbox API calls' });
  const receipt = await vault.submitCaptureForm(formId, 'boat-secret-value-123456');
  const meta = await vault.getMeta(receipt.key);
  assert.equal(meta.description, 'Boat key: For boat sandbox API calls');

  // A purpose that only repeats the label is not said twice; no purpose keeps the label.
  const same = await vault.capture('another-secret-value-1', { label: 'Boat key', purpose: 'boat key', type: 'api_key', profile: 'all' });
  assert.equal((await vault.getMeta(same.key)).description, 'boat key');
  const plain = await vault.capture('another-secret-value-2', { label: 'Acme key', type: 'api_key', profile: 'all' });
  assert.equal((await vault.getMeta(plain.key)).description, 'Acme key');

  // A purpose that holds the value never becomes the description.
  const leaky = await vault.capture('leaky-secret-value-3', { label: 'Leaky', purpose: 'use leaky-secret-value-3 here', type: 'api_key', profile: 'all' });
  assert.equal((await vault.getMeta(leaky.key)).description, 'Leaky');
});
