#!/usr/bin/env node
// Checks a restored copy of a Loop data folder (arch-v2 step 2.7, working rule 4). Each SQLite database of the copy
// must pass the integrity check. With --source, the copy must also have each file, database and table of the data
// folder that it came from. Prints counts and file names only, never a value. deploy/restore.sh runs it.
//
//   node scripts/check-data-copy.mjs --copy <restored folder> [--source <data folder>] [--json]
//
// Exit code 1: a database of the copy is damaged, or a file, database or table of the source is not in the copy.
// Other content in a file or another row count in a table is only counted: Loop can write to the source after the
// backup. A file that a backup leaves out on purpose (lib/backup-scope.mjs, the list that deploy/backup.sh gives to
// rsync: WAL files, *.tmp and *.bak files, caches) is not expected in the copy, and vault.key is counted apart. When
// the copy holds the backup-manifest.json of backup.sh, it lists the files that the backup had to copy: a file of the
// source that is not in that list was made after the backup started, and is counted as new, not as missing.
import { createHash } from 'node:crypto';
import { createReadStream, existsSync, lstatSync, openSync, readFileSync, readSync, closeSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { backupExcludeFor } from '../lib/backup-scope.mjs';

const USAGE = 'Usage: node scripts/check-data-copy.mjs --copy <restored folder> [--source <data folder>] [--json]';
const NOT_COPIED = [/-wal$/, /-shm$/, /\.tmp$/, /(^|\/)backup-status\.json$/];
const MAX_NAMES = 10;

function fail(message) {
  console.error(message);
  process.exit(2);
}

function parseArgs(argv) {
  const out = { copy: null, source: null, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--copy') out.copy = argv[++i];
    else if (arg === '--source') out.source = argv[++i];
    else if (arg === '--json') out.json = true;
    else fail(`Unknown argument: ${arg}\n${USAGE}`);
  }
  if (!out.copy) fail(USAGE);
  for (const dir of [out.copy, out.source].filter(Boolean)) {
    if (!existsSync(dir) || !statSync(dir).isDirectory()) fail(`Not a folder: ${dir}`);
  }
  return out;
}

/** Each regular file under `root` (no links), by its path relative to `root`. */
function filesOf(root) {
  const out = new Map();
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) out.set(path.relative(root, full), full);
    }
  };
  walk(root);
  return out;
}

function isSqlite(file) {
  const head = Buffer.alloc(16);
  const fd = openSync(file, 'r');
  try {
    return readSync(fd, head, 0, 16, 0) === 16 && head.toString('latin1') === 'SQLite format 3\0';
  } finally {
    closeSync(fd);
  }
}

function digest(file) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    createReadStream(file).on('data', (chunk) => hash.update(chunk)).on('end', () => resolve(hash.digest('hex'))).on('error', reject);
  });
}

/** The row count of each table (a count that fails gives null) and the result of the integrity check. */
function readDatabase(file) {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    const tables = {};
    for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all()) {
      try {
        tables[name] = Number(db.prepare(`SELECT COUNT(*) AS n FROM "${name.replaceAll('"', '""')}"`).get().n);
      } catch {
        tables[name] = null;
      }
    }
    const rows = db.prepare('PRAGMA integrity_check').all().map((row) => Object.values(row)[0]);
    return { tables, ok: rows.length === 1 && rows[0] === 'ok' };
  } finally {
    db.close();
  }
}

function readDatabaseSafely(file) {
  try {
    return readDatabase(file);
  } catch (err) {
    return { tables: {}, ok: false, error: String(err?.code || 'error') };
  }
}

/**
 * The files that the backup of the copy had to hold (backup-manifest.json of deploy/backup.sh), or null when the
 * copy has no such list (another copy, or an older backup): then each file of the source is expected.
 */
function filesOfBackup(copyRoot) {
  try {
    const manifest = JSON.parse(readFileSync(path.join(copyRoot, 'backup-manifest.json'), 'utf8'));
    return Array.isArray(manifest?.files) ? new Set(manifest.files.filter((f) => typeof f === 'string')) : null;
  } catch {
    return null;
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const copyRoot = path.resolve(args.copy);
  const copyFiles = filesOf(copyRoot);
  const report = { copy: copyRoot, databases: 0, damaged: [], countFailed: [], problems: [] };

  const copyDbs = new Map();
  for (const [rel, full] of copyFiles) {
    if (!(rel.endsWith('.db') || rel.endsWith('.sqlite')) || !isSqlite(full)) continue;
    const read = readDatabaseSafely(full);
    copyDbs.set(rel, read);
    report.databases += 1;
    if (!read.ok) report.damaged.push(read.error ? `${rel} (${read.error})` : rel);
    for (const [table, n] of Object.entries(read.tables)) if (n === null) report.countFailed.push(`${rel} ${table}`);
  }
  if (report.damaged.length) report.problems.push(`${report.damaged.length} database(s) of the copy failed the integrity check`);

  if (args.source) {
    const sourceRoot = path.resolve(args.source);
    const sourceFiles = filesOf(sourceRoot);
    const compared = report.source = {
      path: sourceRoot, files: 0, databases: 0, missingFiles: [], otherContent: [], onlyInCopy: [],
      missingDatabases: [], missingTables: [], otherRowCounts: [], vaultKeyNotCopied: [],
      leftOutByBackup: 0, madeAfterBackup: [],
    };
    const backupList = filesOfBackup(copyRoot);
    const madeAfter = (rel) => backupList !== null && !backupList.has(rel.split(path.sep).join('/'));
    for (const [rel, full] of sourceFiles) {
      if (NOT_COPIED.some((re) => re.test(rel))) continue;
      const copy = copyFiles.get(rel);
      const sourceIsDb = (rel.endsWith('.db') || rel.endsWith('.sqlite')) && isSqlite(full);
      // A file that backup.sh leaves out on purpose. A database is snapshotted instead, and compared below.
      if (!sourceIsDb && !copy && backupExcludeFor(rel)) {
        compared.leftOutByBackup += 1;
        continue;
      }
      if (sourceIsDb) {
        compared.databases += 1;
        if (!copy || !copyDbs.has(rel)) {
          compared.missingDatabases.push(rel);
          continue;
        }
        const source = readDatabaseSafely(full);
        const copied = copyDbs.get(rel);
        for (const [table, n] of Object.entries(source.tables)) {
          if (!(table in copied.tables)) compared.missingTables.push(`${rel} ${table}`);
          else if (n !== copied.tables[table]) compared.otherRowCounts.push(`${rel} ${table}: ${n} -> ${copied.tables[table]}`);
        }
        continue;
      }
      compared.files += 1;
      if (!copy) {
        if (path.basename(rel) === 'vault.key') compared.vaultKeyNotCopied.push(rel);
        else if (madeAfter(rel)) compared.madeAfterBackup.push(rel);
        else compared.missingFiles.push(rel);
        continue;
      }
      if (lstatSync(full).size !== lstatSync(copy).size || (await digest(full)) !== (await digest(copy))) compared.otherContent.push(rel);
    }
    for (const rel of copyFiles.keys()) if (!sourceFiles.has(rel)) compared.onlyInCopy.push(rel);
    if (compared.missingFiles.length) report.problems.push(`${compared.missingFiles.length} file(s) of the source are not in the copy`);
    if (compared.missingDatabases.length) report.problems.push(`${compared.missingDatabases.length} database(s) of the source are not in the copy`);
    if (compared.missingTables.length) report.problems.push(`${compared.missingTables.length} table(s) of the source are not in the copy`);
  }

  if (args.json) {
    console.log(JSON.stringify(report));
  } else {
    const names = (list) => list.slice(0, MAX_NAMES).map((name) => `      ${name}`).join('\n') + (list.length > MAX_NAMES ? `\n      and ${list.length - MAX_NAMES} more` : '');
    const line = (label, list) => {
      console.log(`    ${label}: ${list.length}`);
      if (list.length) console.log(names(list));
    };
    console.log(`Copy check of ${copyRoot}`);
    console.log(`  SQLite databases: ${report.databases}`);
    line('failed the integrity check', report.damaged);
    line('tables whose row count failed (no value is read)', report.countFailed);
    if (report.source) {
      const s = report.source;
      console.log(`  Compared with ${s.path}: ${s.files} other files, ${s.databases} databases`);
      line('files not in the copy', s.missingFiles);
      line('databases not in the copy', s.missingDatabases);
      line('tables not in the copy', s.missingTables);
      line('files with other content (Loop can write after the backup)', s.otherContent);
      line('tables with another row count (source -> copy)', s.otherRowCounts);
      line('files only in the copy', s.onlyInCopy);
      line('files made after the backup started (not expected in it)', s.madeAfterBackup);
      if (s.leftOutByBackup) console.log(`    files that a backup leaves out on purpose (lib/backup-scope.mjs): ${s.leftOutByBackup}`);
      if (s.vaultKeyNotCopied.length) console.log(`    vault.key not in the copy (backup.sh leaves it out; keep it in a safe place): ${s.vaultKeyNotCopied.length}`);
    }
    console.log(report.problems.length === 0 ? 'Result: the copy is good.' : `Result: PROBLEM ${report.problems.join('; ')}`);
  }
  process.exit(report.problems.length === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(`Copy check failed: ${err?.message || err}`);
  process.exit(2);
});
