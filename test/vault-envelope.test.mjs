// The key envelope of the Vault (lib/vault-envelope.mjs): with a key-encryption key (KEK), the data
// key exists only wrapped, a plain vault.key is sealed at its first use, and a copy of the data folder
// opens nothing without the KEK.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { cp, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { Vault } from '../lib/vault.mjs';
import { DEK_FILENAME, kekFromEnv, kekId, readEnvelope, unwrapDek, wrapDek, writeEnvelope } from '../lib/vault-envelope.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';

const exists = (file) => stat(file).then(() => true, () => false);

async function tempDir(t, prefix = 'loop-envelope-') {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

test('the KEK setting: base64, hex or a file; a bad value is refused', async (t) => {
  const kek = randomBytes(32);
  assert.equal(kekFromEnv({}), null);
  assert.ok(kekFromEnv({ LOOP_VAULT_KEK: kek.toString('base64') }).equals(kek));
  assert.ok(kekFromEnv({ LOOP_VAULT_KEK: kek.toString('hex') }).equals(kek));
  const dir = await tempDir(t);
  const raw = path.join(dir, 'kek.bin');
  const text = path.join(dir, 'kek.txt');
  await writeFile(raw, kek);
  await writeFile(text, `${kek.toString('base64')}\n`);
  assert.ok(kekFromEnv({ LOOP_VAULT_KEK_FILE: raw }).equals(kek));
  assert.ok(kekFromEnv({ LOOP_VAULT_KEK_FILE: text }).equals(kek));
  for (const env of [
    { LOOP_VAULT_KEK: 'short' },
    { LOOP_VAULT_KEK: kek.toString('base64'), LOOP_VAULT_KEK_FILE: raw },
    { LOOP_VAULT_KEK_FILE: path.join(dir, 'missing') },
  ]) {
    assert.throws(() => kekFromEnv(env), (err) => err.code === 'VAULT_KEK_INVALID');
  }
  // The error never shows the key.
  try {
    kekFromEnv({ LOOP_VAULT_KEK: 'not-a-key-value' });
  } catch (err) {
    assert.equal(err.message.includes('not-a-key-value'), false);
  }
});

test('wrap and unwrap: only the same KEK opens the envelope', () => {
  const kek = randomBytes(32);
  const dek = randomBytes(32);
  const envelope = wrapDek(kek, dek);
  assert.equal(envelope.kek, kekId(kek));
  assert.equal(JSON.stringify(envelope).includes(dek.toString('base64')), false);
  assert.ok(unwrapDek(kek, envelope).equals(dek));
  assert.throws(() => unwrapDek(randomBytes(32), envelope), (err) => err.code === 'VAULT_KEK_MISMATCH');
  assert.throws(() => unwrapDek(kek, { ...envelope, data: Buffer.alloc(32).toString('base64') }), (err) => err.code === 'VAULT_DEK_INVALID');
});

test('a new Vault with a KEK keeps its data key only in the envelope', async (t) => {
  const dir = await tempDir(t);
  const kek = randomBytes(32);
  const vault = new Vault(dir, { kek });
  await vault.set('API_KEY', 'value-one', {});
  assert.equal(await exists(path.join(dir, 'vault.key')), false, 'no plain data key on disk');
  assert.equal(await exists(path.join(dir, DEK_FILENAME)), true);
  assert.equal(((await stat(path.join(dir, DEK_FILENAME))).mode & 0o777), 0o600);
  assert.equal(await new Vault(dir, { kek }).get('API_KEY'), 'value-one');
});

test('a plain vault.key is sealed at the first use, with no change to the entries', async (t) => {
  const dir = await tempDir(t);
  const plainVault = new Vault(dir, { kek: null });
  await plainVault.set('API_KEY', 'value-one', {});
  await plainVault.set('OTHER', 'value-two', {});
  const before = await readFile(path.join(dir, 'vault.json'), 'utf8');
  const kek = randomBytes(32);

  const sealed = new Vault(dir, { kek });
  assert.equal(await sealed.get('API_KEY'), 'value-one');
  assert.equal(await exists(path.join(dir, 'vault.key')), false, 'the plain key is gone');
  assert.equal(await readFile(path.join(dir, 'vault.json'), 'utf8'), before, 'the entries were not encrypted again');
  assert.equal(await new Vault(dir, { kek }).get('OTHER'), 'value-two');

  await assert.rejects(new Vault(dir, { kek: null }).get('API_KEY'), (err) => err.code === 'VAULT_SEALED');
  await assert.rejects(new Vault(dir, { kek: randomBytes(32) }).get('API_KEY'), (err) => err.code === 'VAULT_KEK_MISMATCH');
  assert.equal(await new Vault(dir, { kek }).get('API_KEY'), 'value-one', 'a refused open changed nothing');
});

test('a seal that stopped before its last step finishes at the next open; two different keys stop with no change', async (t) => {
  const dir = await tempDir(t);
  const kek = randomBytes(32);
  const plainVault = new Vault(dir, { kek: null });
  await plainVault.set('API_KEY', 'value-one', {});
  const plainKey = await readFile(path.join(dir, 'vault.key'));

  await writeEnvelope(dir, wrapDek(kek, plainKey)); // as if Loop stopped before it removed vault.key
  assert.equal(await new Vault(dir, { kek }).get('API_KEY'), 'value-one');
  assert.equal(await exists(path.join(dir, 'vault.key')), false);

  await writeFile(path.join(dir, 'vault.key'), randomBytes(32), { mode: 0o600 });
  await assert.rejects(new Vault(dir, { kek }).get('API_KEY'), (err) => err.code === 'VAULT_KEY_CONFLICT');
  assert.equal(await exists(path.join(dir, 'vault.key')), true, 'Loop changed nothing');
  assert.equal(await exists(path.join(dir, DEK_FILENAME)), true);
});

test('a new KEK wraps the same data key; the old KEK no longer opens the Vault', async (t) => {
  const dir = await tempDir(t);
  const oldKek = randomBytes(32);
  const newKek = randomBytes(32);
  await new Vault(dir, { kek: oldKek }).set('API_KEY', 'value-one', {});
  const before = await readFile(path.join(dir, 'vault.json'), 'utf8');
  const dek = unwrapDek(oldKek, await readEnvelope(dir));
  await writeEnvelope(dir, wrapDek(newKek, dek));
  assert.equal(await new Vault(dir, { kek: newKek }).get('API_KEY'), 'value-one');
  await assert.rejects(new Vault(dir, { kek: oldKek }).get('API_KEY'), (err) => err.code === 'VAULT_KEK_MISMATCH');
  assert.equal(await readFile(path.join(dir, 'vault.json'), 'utf8'), before);
});

test('a copy of the data folder opens only with the KEK: backup and restore', async (t) => {
  const source = await tempDir(t);
  const kek = randomBytes(32);
  const vault = new Vault(source, { kek });
  await vault.set('API_KEY', 'value-one', { description: 'Main key' });
  await vault.set('CARD', 'card-value', { kind: 'explicit_arg_secret' });

  const restored = await tempDir(t, 'loop-envelope-restore-');
  await cp(source, restored, { recursive: true });
  assert.equal(await exists(path.join(restored, 'vault.key')), false, 'the backup holds no plain key');
  await assert.rejects(new Vault(restored, { kek: null }).get('API_KEY'), (err) => err.code === 'VAULT_SEALED');
  const back = new Vault(restored, { kek });
  assert.equal(await back.get('API_KEY'), 'value-one');
  assert.equal(await back.get('CARD'), 'card-value');
  assert.equal((await back.getMeta('CARD')).kind, 'explicit_arg_secret');
});

test('without a KEK the Vault works as before: a plain vault.key and no envelope', async (t) => {
  const dir = await tempDir(t);
  const plain = new Vault(dir, { kek: null });
  await plain.set('API_KEY', 'value-one', {});
  assert.equal(await exists(path.join(dir, 'vault.key')), true);
  assert.equal(await exists(path.join(dir, DEK_FILENAME)), false);
  assert.equal(await new Vault(dir, { kek: null }).get('API_KEY'), 'value-one');
});
