// Hosted Vault KEK boot enforcement, local dev ergonomics, KEK-wrapped guest credential keys,
// and scripts/vault-kek.mjs compatibility under LOOP_HOSTED=1.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { Vault, isHostedVaultMode, requireHostedVaultKek } from '../lib/vault.mjs';
import { DEK_FILENAME } from '../lib/vault-envelope.mjs';
import { closeAllWorkspaceDbs, closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { startServer } from '../server.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const exists = (file) => stat(file).then(() => true, () => false);
const WS_A = 'a'.repeat(64);
const WS_B = 'b'.repeat(64);

async function tempDir(t, prefix = 'loop-hosted-kek-') {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function runProcess(file, args, extraEnv = {}) {
  const env = { ...process.env };
  for (const key of [
    'LOOP_HOSTED',
    'LOOP_VAULT_KEK',
    'LOOP_VAULT_KEK_FILE',
    'LOOP_VAULT_KEK_OLD',
    'LOOP_VAULT_KEK_OLD_FILE',
    'LOOP_VAULT_KEYSTORE',
    'LOOP_HUB_ALLOWED_HOSTS',
    'LOOP_PUBLIC_ORIGIN',
  ]) {
    delete env[key];
  }
  return new Promise((resolve) => {
    execFile(file, args, { cwd: ROOT, env: { ...env, ...extraEnv }, timeout: 20_000 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr, out: `${stdout}${stderr}` });
    });
  });
}

test('requireHostedVaultKek enforces a valid 32-byte KEK in hosted mode and stays optional in local mode', async (t) => {
  const dir = await tempDir(t);
  const kek = randomBytes(32);
  const kekFile = path.join(dir, 'vault.kek');
  await writeFile(kekFile, `${kek.toString('base64')}\n`, { mode: 0o600 });

  assert.equal(isHostedVaultMode({}), false);
  assert.equal(isHostedVaultMode({ LOOP_HOSTED: '0' }), false);
  assert.equal(isHostedVaultMode({ LOOP_HOSTED: '1' }), true);

  assert.equal(requireHostedVaultKek({ hosted: false, env: {} }), null);
  assert.throws(
    () => requireHostedVaultKek({ hosted: true, env: {} }),
    (err) => err.code === 'VAULT_KEK_REQUIRED' && /LOOP_VAULT_KEK/.test(err.message),
  );
  assert.throws(
    () => requireHostedVaultKek({ hosted: true, env: { LOOP_VAULT_KEK: 'bad-short-secret-value' } }),
    (err) => err.code === 'VAULT_KEK_INVALID' && !err.message.includes('bad-short-secret-value'),
  );
  assert.throws(
    () => requireHostedVaultKek({ hosted: true, kek: Buffer.alloc(16, 1) }),
    (err) => err.code === 'VAULT_KEK_INVALID',
  );
  assert.throws(
    () => requireHostedVaultKek({ hosted: true, env: { LOOP_VAULT_KEK: kek.toString('base64'), LOOP_VAULT_KEYSTORE: 'keychain' } }),
    (err) => err.code === 'KEYSTORE_CONFLICT',
  );

  assert.ok(requireHostedVaultKek({ hosted: true, env: { LOOP_VAULT_KEK: kek.toString('base64') } }).equals(kek));
  assert.ok(requireHostedVaultKek({ hosted: true, env: { LOOP_VAULT_KEK: kek.toString('hex') } }).equals(kek));
  assert.ok(requireHostedVaultKek({ hosted: true, env: { LOOP_VAULT_KEK_FILE: kekFile } }).equals(kek));
  assert.ok(requireHostedVaultKek({ hosted: true, kek }).equals(kek));
});

test('Vault refuses construction in hosted mode without KEK or with keychain, while local mode works zero-config', async (t) => {
  const dir = await tempDir(t);
  const kek = randomBytes(32);

  assert.throws(
    () => new Vault(dir, { hosted: true, env: {} }),
    (err) => err.code === 'VAULT_KEK_REQUIRED',
  );
  assert.throws(
    () => new Vault(dir, { env: { LOOP_HOSTED: '1' } }),
    (err) => err.code === 'VAULT_KEK_REQUIRED',
  );
  assert.throws(
    () => new Vault(dir, { hosted: true, kek, keystore: 'keychain', env: {} }),
    (err) => err.code === 'KEYSTORE_CONFLICT',
  );

  // Hosted Vault with valid KEK seals into vault.dek and never creates vault.key.
  const hostedVault = new Vault(dir, { hosted: true, env: { LOOP_VAULT_KEK: kek.toString('base64') } });
  await hostedVault.set('HOSTED_KEY', 'secret-hosted-value', {});
  assert.equal(await exists(path.join(dir, DEK_FILENAME)), true);
  assert.equal(await exists(path.join(dir, 'vault.key')), false);
  assert.equal(await hostedVault.get('HOSTED_KEY'), 'secret-hosted-value');

  // Local mode keeps zero-config ergonomics without any KEK.
  const localDir = await tempDir(t, 'loop-local-dev-');
  const localVault = new Vault(localDir, { hosted: false, env: {} });
  await localVault.set('LOCAL_KEY', 'secret-local-value', {});
  assert.equal(await exists(path.join(localDir, 'vault.key')), true);
  assert.equal(await exists(path.join(localDir, DEK_FILENAME)), false);
  assert.equal(await localVault.get('LOCAL_KEY'), 'secret-local-value');
});

test('startServer and CLI boot refuse hosted mode without KEK and boot cleanly with KEK or in local mode', { skip: !HAS_CLOUD_EXTENSION && 'hosted mode needs cloud/' }, async (t) => {
  const hostedDir = await tempDir(t, 'loop-hosted-boot-');
  const localDir = await tempDir(t, 'loop-local-boot-');
  const kek = randomBytes(32);

  await assert.rejects(
    () => startServer({
      port: 0,
      dataDir: hostedDir,
      hosted: true,
      vaultEnv: {},
      detectLocalAgents: false,
      autoSync: false,
    }),
    (err) => err.code === 'VAULT_KEK_REQUIRED',
  );

  // Hosted mode also refuses to boot when LOOP_VAULT_KEYSTORE=keychain is set even alongside a KEK.
  await assert.rejects(
    () => startServer({
      port: 0,
      dataDir: hostedDir,
      hosted: true,
      vaultEnv: { LOOP_VAULT_KEK: kek.toString('base64'), LOOP_VAULT_KEYSTORE: 'keychain' },
      detectLocalAgents: false,
      autoSync: false,
    }),
    (err) => err.code === 'KEYSTORE_CONFLICT',
  );

  // Real subprocess boot with LOOP_HOSTED=1 and no KEK exits non-zero immediately.
  const cliFail = await runProcess(process.execPath, ['server.mjs'], {
    LOOP_HOSTED: '1',
    LOOP_HUB_DATA: hostedDir,
    LOOP_HUB_PORT: '18999',
    LOOP_NO_SKILL_STUBS: '1',
    LOOP_NO_OPEN: '1',
  });
  assert.equal(cliFail.code, 1, cliFail.out);
  assert.match(cliFail.out, /VAULT_KEK_REQUIRED/);

  // Hosted mode boots cleanly when LOOP_VAULT_KEK is supplied.
  const hostedSrv = await startServer({
    port: 0,
    dataDir: hostedDir,
    hosted: true,
    vaultEnv: { LOOP_VAULT_KEK: kek.toString('base64') },
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
    billingEnv: {},
  });
  t.after(() => hostedSrv.close());
  const hRes = await fetch(`http://127.0.0.1:${hostedSrv.port}/health`);
  assert.equal(hRes.status, 200);

  // Local mode boots cleanly with zero KEK config.
  const localSrv = await startServer({
    port: 0,
    dataDir: localDir,
    hosted: false,
    vaultEnv: {},
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
    billingEnv: {},
  });
  t.after(() => localSrv.close());
  const lRes = await fetch(`http://127.0.0.1:${localSrv.port}/health`);
  assert.equal(lRes.status, 200);
});

test('vault-kek.mjs checks, seals, rotates, and unseals workspace Vaults under LOOP_HOSTED=1', async (t) => {
  const root = await tempDir(t, 'loop-hosted-kek-cli-');
  const wsDir = path.join(root, 'user-workspaces', WS_A);
  await mkdir(wsDir, { recursive: true });

  // Start with unsealed Vault (simulating pre-seal prod volume).
  await new Vault(wsDir, { hosted: false, kek: null }).set('WS_SECRET', 'workspace-val', {});
  closeAllWorkspaceDbs();

  const oldKek = randomBytes(32);
  const newKek = randomBytes(32);

  // Even when LOOP_HOSTED=1 is set in the container env, vault-kek.mjs check works and --require-sealed catches plain keys.
  let res = await runProcess(process.execPath, ['scripts/vault-kek.mjs', 'check', '--data', root, '--all'], {
    LOOP_HOSTED: '1',
  });
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /not sealed \(plain vault\.key\)/);

  res = await runProcess(process.execPath, ['scripts/vault-kek.mjs', 'check', '--data', root, '--all', '--require-sealed'], {
    LOOP_HOSTED: '1',
    LOOP_VAULT_KEK: oldKek.toString('base64'),
  });
  assert.equal(res.code, 1, 'require-sealed must fail before sealing');

  // Seal workspace Vault.
  res = await runProcess(process.execPath, ['scripts/vault-kek.mjs', 'seal', '--data', root, '--all'], {
    LOOP_HOSTED: '1',
    LOOP_VAULT_KEK: oldKek.toString('base64'),
  });
  assert.equal(res.code, 0, res.out);
  assert.equal(await exists(path.join(wsDir, DEK_FILENAME)), true);
  assert.equal(await exists(path.join(wsDir, 'vault.key')), false);
  assert.equal(await new Vault(wsDir, { hosted: true, kek: oldKek }).get('WS_SECRET'), 'workspace-val');
  closeAllWorkspaceDbs();

  // Check passes with --require-sealed under oldKek.
  res = await runProcess(process.execPath, ['scripts/vault-kek.mjs', 'check', '--data', root, '--all', '--require-sealed'], {
    LOOP_HOSTED: '1',
    LOOP_VAULT_KEK: oldKek.toString('base64'),
  });
  assert.equal(res.code, 0, res.out);

  // Rotate from oldKek -> newKek.
  res = await runProcess(process.execPath, ['scripts/vault-kek.mjs', 'rotate', '--data', root, '--all'], {
    LOOP_HOSTED: '1',
    LOOP_VAULT_KEK: newKek.toString('base64'),
    LOOP_VAULT_KEK_OLD: oldKek.toString('base64'),
  });
  assert.equal(res.code, 0, res.out);
  assert.equal(await new Vault(wsDir, { hosted: true, kek: newKek }).get('WS_SECRET'), 'workspace-val');
  closeAllWorkspaceDbs();

  // Unseal works cleanly even with LOOP_HOSTED=1 set in env.
  res = await runProcess(process.execPath, ['scripts/vault-kek.mjs', 'unseal', '--data', root, '--all'], {
    LOOP_HOSTED: '1',
    LOOP_VAULT_KEK: newKek.toString('base64'),
  });
  assert.equal(res.code, 0, res.out);
  assert.equal(await new Vault(wsDir, { hosted: false, kek: null }).get('WS_SECRET'), 'workspace-val');
  closeAllWorkspaceDbs();
});
