#!/usr/bin/env node
// Key-encryption key (KEK) tools for the Loop Vault (lib/vault-envelope.mjs).
//
//   node scripts/vault-kek.mjs check  --data <dir> [--all]
//   node scripts/vault-kek.mjs seal   --data <dir> [--all]
//   node scripts/vault-kek.mjs rotate --data <dir> [--all]
//   node scripts/vault-kek.mjs unseal --data <dir> [--all]
//
// The KEK comes from LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE. rotate also reads the old KEK from
// LOOP_VAULT_KEK_OLD or LOOP_VAULT_KEK_OLD_FILE. --all also takes each signed-in workspace in
// <dir>/user-workspaces. Stop Loop before seal, rotate or unseal, and start it with the new setting.
//
//   check   Opens each Vault and reads every item. Changes nothing.
//   seal    Wraps each plain vault.key with the KEK (vault.dek), reads it back, removes vault.key.
//   rotate  Wraps the data key of each vault.dek again, from the old KEK to the new KEK.
//   unseal  Writes vault.key back from vault.dek, then removes vault.dek (to stop using a KEK).
//
// Make a KEK:  node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
// Keep the KEK outside the data folder and outside its backups (a password manager, a secrets file).
// Each command prints one line for each Vault and never prints a key or a value.
import { readFile, readdir, stat, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { Vault } from '../lib/vault.mjs';
import { DEK_FILENAME, kekFromEnv, readEnvelope, unwrapDek, wrapDek, writeEnvelope } from '../lib/vault-envelope.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';

const exists = (file) => stat(file).then(() => true, () => false);
const USAGE = 'Usage: node scripts/vault-kek.mjs <check|seal|rotate|unseal> --data <dir> [--all] [--require-sealed]';

function argValue(args, name) {
  const at = args.indexOf(name);
  return at === -1 ? undefined : args[at + 1];
}

async function vaultDirs(root, all) {
  const hasVault = async (dir) =>
    (await exists(path.join(dir, 'vault.json'))) || (await exists(path.join(dir, 'vault.key'))) || (await exists(path.join(dir, DEK_FILENAME)));
  const dirs = [];
  if (await hasVault(root)) dirs.push(root);
  if (all) {
    const usersDir = path.join(root, 'user-workspaces');
    const entries = await readdir(usersDir, { withFileTypes: true }).catch(() => []);
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const dir = path.join(usersDir, entry.name);
      if (entry.isDirectory() && (await hasVault(dir))) dirs.push(dir);
    }
  }
  return dirs;
}

// Reads every item with the data key that this Vault object opens. Throws when one does not decrypt.
async function readAll(vault) {
  const items = await vault.list({ includeInternal: true });
  for (const item of items) await vault.get(item.key);
  return items.length;
}

async function plainKeyOf(dir) {
  try {
    return await readFile(path.join(dir, 'vault.key'));
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
}

const commands = {
  async check(dir, { kek, requireSealed = false }) {
    const envelope = await readEnvelope(dir);
    const plain = await plainKeyOf(dir);
    if (envelope && plain) {
      if (!kek) return { ok: false, text: 'vault.key and vault.dek: set the KEK and run seal to finish' };
      const same = unwrapDek(kek, envelope).equals(plain);
      return { ok: same && !requireSealed, text: same ? 'a seal did not finish (same key in both files): run seal' : 'vault.key and vault.dek hold different keys' };
    }
    if (envelope) {
      if (!kek) return { ok: false, text: 'sealed, but no KEK is set' };
      return { ok: true, text: `sealed, ${await readAll(new Vault(dir, { kek, hosted: false }))} items open` };
    }
    if (plain) {
      const count = await readAll(new Vault(dir, { kek: null, hosted: false }));
      if (requireSealed) return { ok: false, text: `not sealed (plain vault.key), ${count} items open` };
      return { ok: true, text: `not sealed (plain vault.key), ${count} items open` };
    }
    const count = (await new Vault(dir, { kek: null, hosted: false }).list({ includeInternal: true })).length;
    return { ok: count === 0, text: count === 0 ? 'empty, no key yet' : `${count} items, but no vault.key and no vault.dek` };
  },

  async seal(dir, { kek }) {
    if (!kek) throw new Error('Set LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE.');
    const hadPlain = Boolean(await plainKeyOf(dir));
    if (!hadPlain && !(await readEnvelope(dir))) return { ok: true, text: 'no key yet, nothing to seal' };
    const count = await readAll(new Vault(dir, { kek, hosted: false })); // the Vault seals a plain key at its first use
    if (await plainKeyOf(dir)) return { ok: false, text: 'vault.key is still there' };
    return { ok: true, text: `${hadPlain ? 'sealed' : 'already sealed'}, ${count} items open` };
  },

  async rotate(dir, { kek, oldKek }) {
    if (!kek || !oldKek) throw new Error('Set the new KEK (LOOP_VAULT_KEK) and the old KEK (LOOP_VAULT_KEK_OLD).');
    const envelope = await readEnvelope(dir);
    if (!envelope) return { ok: false, text: 'not sealed: run seal first' };
    let dek;
    try {
      dek = unwrapDek(kek, envelope);
      return { ok: true, text: `already on the new KEK, ${await readAll(new Vault(dir, { kek, hosted: false }))} items open` };
    } catch (err) {
      if (err?.code !== 'VAULT_KEK_MISMATCH') throw err;
    }
    dek = unwrapDek(oldKek, envelope);
    await writeEnvelope(dir, wrapDek(kek, dek));
    return { ok: true, text: `rotated, ${await readAll(new Vault(dir, { kek, hosted: false }))} items open` };
  },

  async unseal(dir, { kek }) {
    if (!kek) throw new Error('Set LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE.');
    const envelope = await readEnvelope(dir);
    if (!envelope) return { ok: true, text: 'not sealed, nothing to do' };
    const dek = unwrapDek(kek, envelope);
    const plain = await plainKeyOf(dir);
    if (plain && !plain.equals(dek)) return { ok: false, text: 'vault.key and vault.dek hold different keys: nothing changed' };
    if (!plain) await writeFile(path.join(dir, 'vault.key'), dek, { mode: 0o600, flag: 'wx' });
    await unlink(path.join(dir, DEK_FILENAME));
    try {
      return { ok: true, text: `unsealed, ${await readAll(new Vault(dir, { kek: null, hosted: false }))} items open` };
    } catch (err) {
      await writeEnvelope(dir, envelope); // put the envelope back; vault.key holds the same key
      throw err;
    }
  },
};

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const data = argValue(args, '--data');
  if (!commands[command] || !data) {
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  let kek;
  let oldKek = null;
  try {
    kek = kekFromEnv(process.env);
    if (command === 'rotate') {
      oldKek = kekFromEnv({ LOOP_VAULT_KEK: process.env.LOOP_VAULT_KEK_OLD, LOOP_VAULT_KEK_FILE: process.env.LOOP_VAULT_KEK_OLD_FILE });
    }
  } catch (err) {
    console.error(`${err.code || 'ERROR'}: ${err.message}`);
    process.exitCode = 1;
    return;
  }
  const root = path.resolve(data);
  const requireSealed = args.includes('--require-sealed');
  const dirs = await vaultDirs(root, args.includes('--all'));
  let failed = 0;
  for (const dir of dirs) {
    const name = path.relative(root, dir) || '.';
    try {
      const { ok, text } = await commands[command](dir, { kek, oldKek, requireSealed });
      if (!ok) failed += 1;
      console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${text}`);
    } catch (err) {
      failed += 1;
      console.log(`FAIL ${name}: ${err.code ? `${err.code}: ` : ''}${err.message}`);
    } finally {
      closeAllWorkspaceDbs();
    }
  }
  if (dirs.length === 0) {
    console.log('No Vault found.');
  }
  if (failed > 0) process.exitCode = 1;
}

await main();
