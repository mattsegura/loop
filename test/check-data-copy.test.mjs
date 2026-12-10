// arch-v2 step 2.7: scripts/check-data-copy.mjs checks a restored copy of a data folder. A damaged database, or a
// file, database or table of the source that is not in the copy, gives exit code 1. Other content and other row
// counts are only counted (Loop can write after the backup). The output never has a value of the data.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { cp, mkdir, mkdtemp, open, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const script = path.join(repoRoot, 'scripts', 'check-data-copy.mjs');
const SECRET = 'value-that-must-never-show-7d1e';

function check(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [script, ...args], { cwd: repoRoot, timeout: 60_000 }, (err, stdout, stderr) => {
      resolve({ code: err ? err.code : 0, stdout, stderr, out: `${stdout}${stderr}` });
    });
  });
}

/** A data folder: a database with two tables, a workspace database, a plain file and a vault.key. */
async function makeSource(base) {
  const source = path.join(base, 'source');
  await mkdir(path.join(source, 'user-workspaces', 'ws1'), { recursive: true });
  const db = new DatabaseSync(path.join(source, 'workspace.db'));
  db.exec('PRAGMA journal_mode = WAL; CREATE TABLE notes (body TEXT); CREATE TABLE tags (name TEXT);');
  const insert = db.prepare('INSERT INTO notes (body) VALUES (?)');
  for (let i = 0; i < 400; i += 1) insert.run(`${SECRET} ${i} ${'x'.repeat(200)}`);
  db.prepare('INSERT INTO tags (name) VALUES (?)').run(SECRET);
  db.close();
  const ws = new DatabaseSync(path.join(source, 'user-workspaces', 'ws1', 'workspace.db'));
  ws.exec('CREATE TABLE items (id TEXT)');
  ws.prepare('INSERT INTO items (id) VALUES (?)').run('one');
  ws.close();
  await writeFile(path.join(source, 'config.json'), JSON.stringify({ token: SECRET }));
  await writeFile(path.join(source, 'vault.key'), 'k'.repeat(32));
  return source;
}

async function withFolders(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'loop-copy-check-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const source = await makeSource(base);
  const copy = path.join(base, 'copy');
  await cp(source, copy, { recursive: true });
  return { source, copy };
}

test('a good copy passes, and the output has no value of the data', async (t) => {
  const { source, copy } = await withFolders(t);
  const res = await check(['--copy', copy, '--source', source]);
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /SQLite databases: 2/);
  assert.match(res.out, /Result: the copy is good\./);
  assert.equal(res.out.includes(SECRET), false);

  const json = await check(['--copy', copy, '--source', source, '--json']);
  const report = JSON.parse(json.stdout);
  assert.deepEqual(report.problems, []);
  assert.equal(report.source.files, 2, 'config.json and vault.key');
  assert.equal(json.out.includes(SECRET), false);
});

test('a missing file, database or table of the source gives exit code 1 and its name', async (t) => {
  const cases = [
    { take: (copy) => rm(path.join(copy, 'config.json')), shows: /files not in the copy: 1\n\s+config\.json/ },
    {
      take: (copy) => rm(path.join(copy, 'user-workspaces', 'ws1', 'workspace.db')),
      shows: /databases not in the copy: 1\n\s+user-workspaces\/ws1\/workspace\.db/,
    },
    {
      take: async (copy) => {
        const db = new DatabaseSync(path.join(copy, 'workspace.db'));
        db.exec('DROP TABLE tags');
        db.close();
      },
      shows: /tables not in the copy: 1\n\s+workspace\.db tags/,
    },
  ];
  for (const { take, shows } of cases) {
    const { source, copy } = await withFolders(t);
    await take(copy);
    const res = await check(['--copy', copy, '--source', source]);
    assert.equal(res.code, 1, res.out);
    assert.match(res.out, shows);
    assert.match(res.out, /Result: PROBLEM/);
  }
});

test('other content and other row counts are counted, and vault.key may stay out', async (t) => {
  const { source, copy } = await withFolders(t);
  // The same size, other bytes: only the hash finds the change.
  await writeFile(path.join(source, 'config.json'), JSON.stringify({ token: SECRET.toUpperCase() }));
  // Loop still runs: its new row is only in the WAL file of the source, which a backup never copies.
  const db = new DatabaseSync(path.join(source, 'workspace.db'));
  t.after(() => db.close());
  db.exec('PRAGMA wal_autocheckpoint = 0');
  db.prepare('INSERT INTO tags (name) VALUES (?)').run('written after the backup');
  assert.equal(existsSync(path.join(source, 'workspace.db-wal')), true);
  await rm(path.join(copy, 'vault.key'));
  await writeFile(path.join(copy, 'restore-note.txt'), 'made in the copy');

  const res = await check(['--copy', copy, '--source', source]);
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /files only in the copy: 1\n\s+restore-note\.txt/);
  assert.match(res.out, /files with other content \(Loop can write after the backup\): 1\n\s+config\.json/);
  assert.match(res.out, /tables with another row count \(source -> copy\): 1\n\s+workspace\.db tags: 2 -> 1/);
  assert.match(res.out, /vault\.key not in the copy/);
  assert.equal(res.out.includes(SECRET), false);
});

test('a damaged database of the copy gives exit code 1, also without --source', async (t) => {
  const pageSize = 4096;
  const cases = [
    {
      name: 'a page of a table is garbage: the reads fail',
      damage: async (file) => {
        const { size } = await stat(file);
        assert.ok(size >= pageSize * 6, 'the test database has enough pages');
        const handle = await open(file, 'r+');
        await handle.write(Buffer.alloc(pageSize, 0xab), 0, pageSize, pageSize * 3);
        await handle.close();
      },
    },
    {
      name: 'the list of free pages points at a used page: the reads work, only the integrity check finds it',
      damage: async (file) => {
        const db = new DatabaseSync(file);
        db.exec('CREATE TABLE junk (body TEXT)');
        for (let i = 0; i < 100; i += 1) db.prepare('INSERT INTO junk (body) VALUES (?)').run('j'.repeat(1000));
        db.exec('DROP TABLE junk');
        db.close();
        const handle = await open(file, 'r+');
        const page = Buffer.alloc(4);
        page.writeUInt32BE(2);
        await handle.write(page, 0, 4, 32); // the first page of the free list, in the database header
        await handle.close();
        const check = new DatabaseSync(file, { readOnly: true });
        assert.equal(check.prepare('SELECT COUNT(*) AS n FROM notes').get().n, 400, 'the reads still work');
        check.close();
      },
    },
  ];
  for (const { name, damage } of cases) {
    const { copy } = await withFolders(t);
    await damage(path.join(copy, 'workspace.db'));
    const res = await check(['--copy', copy]);
    assert.equal(res.code, 1, `${name}: ${res.out}`);
    assert.match(res.out, /failed the integrity check: 1\n\s+workspace\.db/, name);
    assert.equal(res.out.includes(SECRET), false, name);
  }
});

// deploy/backup.sh and this check share one list of what a backup leaves out (lib/backup-scope.mjs).
test('files that a backup leaves out on purpose (*.bak, caches) are not expected, other files still are', async (t) => {
  const { source, copy } = await withFolders(t);
  await writeFile(path.join(source, 'config.json.bak'), 'previous version');
  await writeFile(path.join(source, 'vault.json.bak'), 'previous version');
  await mkdir(path.join(source, 'search-runtime', 'cache'), { recursive: true });
  await writeFile(path.join(source, 'search-runtime', 'cache', 'index.bin'), 'cache');
  await writeFile(path.join(source, 'activity.jsonl'), '{}\n');
  const res = await check(['--copy', copy, '--source', source, '--json']);
  assert.equal(res.code, 0, res.out);
  assert.equal(JSON.parse(res.stdout).source.leftOutByBackup, 4);

  await rm(path.join(copy, 'config.json'));
  const incomplete = await check(['--copy', copy, '--source', source, '--json']);
  assert.equal(incomplete.code, 1, incomplete.out);
  assert.deepEqual(JSON.parse(incomplete.stdout).source.missingFiles, ['config.json']);
});

test('with the file list of backup-manifest.json, a file made after the backup is new, and a listed file is missing', async (t) => {
  const { source, copy } = await withFolders(t);
  const { backupFiles } = await import('../lib/backup-scope.mjs');
  const listed = backupFiles(source);
  assert.deepEqual(listed, ['config.json'], 'databases and vault.key are not in the list');
  await writeFile(path.join(copy, 'backup-manifest.json'), JSON.stringify({ version: 1, files: listed }));
  await writeFile(path.join(source, 'search-learned.json'), '{}');

  const res = await check(['--copy', copy, '--source', source, '--json']);
  assert.equal(res.code, 0, res.out);
  assert.deepEqual(JSON.parse(res.stdout).source.madeAfterBackup, ['search-learned.json']);

  await rm(path.join(copy, 'config.json'));
  const incomplete = await check(['--copy', copy, '--source', source, '--json']);
  assert.equal(incomplete.code, 1, incomplete.out);
  assert.deepEqual(JSON.parse(incomplete.stdout).source.missingFiles, ['config.json']);
});

// deploy/ is not in the public open-core export (scripts/export-open-core.mjs), so this test has nothing to read there.
const BACKUP_SH = path.join(repoRoot, 'deploy', 'backup.sh');
test('deploy/backup.sh gives rsync the same exclude list (lib/backup-scope.mjs), not its own', {
  skip: existsSync(BACKUP_SH) ? false : 'deploy/backup.sh is not in this tree (the open-core export leaves deploy/ out)',
}, async () => {
  const { readFile } = await import('node:fs/promises');
  const sh = await readFile(BACKUP_SH, 'utf8');
  assert.match(sh, /node "\$APP_DIR\/lib\/backup-scope\.mjs" > "\$EXCLUDES_FILE"/);
  assert.match(sh, /rsync -a --exclude-from="\$EXCLUDES_FILE"/);
  assert.doesNotMatch(sh, /--exclude='\*\.bak'/);
});
