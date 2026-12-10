// The KEK tools (scripts/vault-kek.mjs) and the backup and restore scripts (deploy/backup.sh,
// deploy/restore.sh) on a data folder with a top Vault and signed-in workspaces.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readdir, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { Vault } from '../lib/vault.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const exists = (file) => stat(file).then(() => true, () => false);

function childEnv(extra = {}) {
  const env = { ...process.env, PATH: `${path.dirname(process.execPath)}:${process.env.PATH || ''}` };
  for (const name of ['LOOP_VAULT_KEK', 'LOOP_VAULT_KEK_FILE', 'LOOP_VAULT_KEK_OLD', 'LOOP_VAULT_KEK_OLD_FILE', 'LOOP_BACKUP_INCLUDE_KEY']) {
    delete env[name];
  }
  return { ...env, ...extra };
}

function run(file, args, extraEnv = {}) {
  return new Promise((resolve) => {
    execFile(file, args, { cwd: ROOT, env: childEnv(extraEnv), timeout: 60_000 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, out: `${stdout}${stderr}` });
    });
  });
}

const kekTool = (args, env) => run(process.execPath, ['scripts/vault-kek.mjs', ...args], env);
const hasCommand = async (name) => (await run('/bin/sh', ['-c', `command -v ${name}`])).code === 0;

async function dataRoot(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'loop-kek-tool-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(base);
    await rm(base, { recursive: true, force: true });
  });
  const root = path.join(base, 'data');
  const ws1 = path.join(root, 'user-workspaces', 'ws1');
  const ws2 = path.join(root, 'user-workspaces', 'ws2');
  await mkdir(ws1, { recursive: true });
  await mkdir(ws2, { recursive: true });
  await writeFile(path.join(ws2, 'notes.txt'), 'no vault here\n');
  const top = new Vault(root, { kek: null });
  await top.set('API_KEY', 'top-value-1', {});
  await top.set('OTHER', 'top-value-2', {});
  await new Vault(ws1, { kek: null }).set('WS_KEY', 'ws1-value', {});
  return { base, root, ws1 };
}

test('check, seal, rotate and unseal over the top Vault and every signed-in workspace', async (t) => {
  const { root, ws1 } = await dataRoot(t);
  const oldKek = randomBytes(32).toString('base64');
  const newKek = randomBytes(32).toString('base64');

  let res = await kekTool(['check', '--data', root, '--all']);
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /ok {3}\.: not sealed \(plain vault\.key\), 2 items open/);
  assert.match(res.out, /ok {3}user-workspaces\/ws1: not sealed/);
  assert.doesNotMatch(res.out, /ws2/, 'a folder without a Vault is skipped');

  res = await kekTool(['seal', '--data', root, '--all'], { LOOP_VAULT_KEK: oldKek });
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /\.: sealed, 2 items open/);
  for (const dir of [root, ws1]) {
    assert.equal(await exists(path.join(dir, 'vault.key')), false);
    assert.equal(await exists(path.join(dir, 'vault.dek')), true);
  }
  assert.equal((await kekTool(['check', '--data', root, '--all'])).code, 1, 'a sealed Vault does not open without the KEK');

  res = await kekTool(['rotate', '--data', root, '--all'], { LOOP_VAULT_KEK: newKek, LOOP_VAULT_KEK_OLD: oldKek });
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /\.: rotated, 2 items open/);
  res = await kekTool(['check', '--data', root, '--all'], { LOOP_VAULT_KEK: oldKek });
  assert.equal(res.code, 1);
  assert.match(res.out, /VAULT_KEK_MISMATCH/);
  assert.equal((await kekTool(['check', '--data', root, '--all'], { LOOP_VAULT_KEK: newKek })).code, 0);

  res = await kekTool(['unseal', '--data', root, '--all'], { LOOP_VAULT_KEK: newKek });
  assert.equal(res.code, 0, res.out);
  assert.equal(await exists(path.join(root, 'vault.key')), true);
  assert.equal(await exists(path.join(root, 'vault.dek')), false);
  assert.equal(await new Vault(root, { kek: null }).get('API_KEY'), 'top-value-1');
  assert.equal(await new Vault(ws1, { kek: null }).get('WS_KEY'), 'ws1-value');

  for (const out of [res.out]) {
    assert.equal(out.includes('top-value'), false, 'no value in the output');
    assert.equal(out.includes(newKek), false, 'no key in the output');
  }
});

test('a bad KEK setting: the tool stops without showing it, and the Vault refuses it at use, not at start', async (t) => {
  const { root } = await dataRoot(t);
  const bad = 'this-is-not-a-key';
  const res = await kekTool(['check', '--data', root], { LOOP_VAULT_KEK: bad });
  assert.equal(res.code, 1);
  assert.match(res.out, /VAULT_KEK_INVALID/);
  assert.equal(res.out.includes(bad), false);

  const probe = `
    import { Vault } from './lib/vault.mjs';
    const vault = new Vault(${JSON.stringify(root)});
    console.log('constructed');
    try { await vault.get('API_KEY'); console.log('opened'); } catch (err) { console.log(err.code); }
  `;
  const inChild = await run(process.execPath, ['--input-type=module', '-e', probe], { LOOP_VAULT_KEK: bad });
  assert.match(inChild.out, /constructed\nVAULT_KEK_INVALID/);
});

test('backup.sh snapshots live SQLite files and leaves out vault.key; restore.sh opens the copy with the KEK only', { skip: !HAS_CLOUD_EXTENSION && 'needs deploy/backup.sh' }, async (t) => {
  if (!(await hasCommand('rsync')) || !(await hasCommand('tar'))) {
    t.skip('rsync or tar is not on this computer');
    return;
  }
  const { base, root } = await dataRoot(t);
  const kek = randomBytes(32).toString('base64');
  assert.equal((await kekTool(['seal', '--data', root, '--all'], { LOOP_VAULT_KEK: kek })).code, 0);

  // A live database in WAL mode: its last rows are only in the -wal file while it stays open.
  const live = new DatabaseSync(path.join(root, 'workspace.db'));
  t.after(() => live.close());
  live.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE notes (body TEXT);');
  live.prepare('INSERT INTO notes (body) VALUES (?)').run('kept through the backup');
  assert.equal(await exists(path.join(root, 'workspace.db-wal')), true);

  const backups = path.join(base, 'backups');
  let res = await run('/bin/sh', ['deploy/backup.sh'], { LOOP_DATA_DIR: root, LOOP_BACKUP_DIR: backups });
  assert.equal(res.code, 0, res.out);
  const [archive] = (await readdir(backups)).filter((name) => /^loop-data-.*\.tar\.gz$/.test(name));
  assert.ok(archive, 'the backup made an archive');
  const listing = (await run('tar', ['-tzf', path.join(backups, archive)])).out;
  assert.match(listing, /vault\.dek/);
  assert.doesNotMatch(listing, /vault\.key/);
  assert.doesNotMatch(listing, /-wal|-shm/);

  const restored = path.join(base, 'restored');
  res = await run('/bin/sh', ['deploy/restore.sh', path.join(backups, archive), restored]);
  assert.equal(res.code, 1, 'without the KEK the restore check fails');
  assert.match(res.out, /did not open/);

  const second = path.join(base, 'restored-2');
  res = await run('/bin/sh', ['deploy/restore.sh', path.join(backups, archive), second], { LOOP_VAULT_KEK: kek });
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /every Vault opens and each database passes the integrity check/);
  assert.match(res.out, /Result: the copy is good\./);
  const copy = new DatabaseSync(path.join(second, 'workspace.db'));
  t.after(() => copy.close());
  assert.deepEqual(copy.prepare('SELECT body FROM notes').all().map((r) => r.body), ['kept through the backup']);
  assert.equal(await new Vault(second, { kek: Buffer.from(kek, 'base64') }).get('API_KEY'), 'top-value-1');
  assert.equal(await new Vault(path.join(second, 'user-workspaces', 'ws1'), { kek: Buffer.from(kek, 'base64') }).get('WS_KEY'), 'ws1-value');

  res = await run('/bin/sh', ['deploy/restore.sh', path.join(backups, archive), second], { LOOP_VAULT_KEK: kek });
  assert.equal(res.code, 1, 'a folder with content is never overwritten');
  assert.match(res.out, /not empty/);
});
