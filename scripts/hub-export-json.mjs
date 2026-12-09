#!/usr/bin/env node
// Writes the Shares, Teams and people of a Loop data folder from hub.db back to the JSON files of a Loop older
// than arch-v2 step 2.4 (shares.json, teams.json, people.json). Use it before a rollback to such a release:
// that release reads only these files, and without shares.json each Agent of a Guest would look like an Agent of
// the owner. Stop Loop first. The script prints counts only, never a value.
//
//   node scripts/hub-export-json.mjs --data <data folder> [--force]
//
// It does not overwrite a JSON file that is there, unless --force. For each file that it writes, it removes the
// mark of the import from hub.db: when this release starts again, it imports the file again, with the changes
// that the older release made, and the file replaces the rows. The *.migrated files stay as they are.
import { existsSync, renameSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

function fail(message) {
  console.error(message);
  process.exit(2);
}

function parseArgs(argv) {
  const out = { data: null, force: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--data') out.data = argv[++i];
    else if (arg === '--force') out.force = true;
    else fail(`Unknown argument: ${arg}\nUsage: node scripts/hub-export-json.mjs --data <data folder> [--force]`);
  }
  if (!out.data) fail('Usage: node scripts/hub-export-json.mjs --data <data folder> [--force]');
  return out;
}

function rowsOf(db, table) {
  try {
    return db.prepare(`SELECT key, record FROM ${table} ORDER BY rowid`).all().map((r) => ({ key: r.key, record: JSON.parse(r.record) }));
  } catch (err) {
    if (/no such table/.test(String(err?.message))) return null;
    throw new Error(`A row of ${table} cannot be read.`);
  }
}

function writePrivate(file, data) {
  const tmp = `${file}.${process.pid}.export.tmp`;
  writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  renameSync(tmp, file);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const base = path.resolve(args.data);
  if (!existsSync(base) || !statSync(base).isDirectory()) fail(`Not a folder: ${base}`);
  const dbFile = path.join(base, 'hub.db');
  if (!existsSync(dbFile)) fail(`No hub.db in ${base}: nothing to export.`);
  const db = new DatabaseSync(dbFile);
  db.exec('PRAGMA busy_timeout = 5000;');
  const out = [];
  try {
    const files = [
      {
        name: 'shares.json',
        tables: ['share_links', 'share_members'],
        build: ([links, members]) => ({
          links: Object.fromEntries(links.map((r) => [r.key, r.record])),
          members: members.map((r) => r.record),
        }),
        count: (d) => `${Object.keys(d.links).length} links, ${d.members.length} members`,
      },
      {
        name: 'teams.json',
        tables: ['teams'],
        build: ([teams]) => ({ version: 1, teams: Object.fromEntries(teams.map((r) => [r.key, r.record])) }),
        count: (d) => `${Object.keys(d.teams).length} teams`,
      },
      {
        name: 'people.json',
        tables: ['people_owners', 'people', 'people_invites'],
        build: ([owners, people, invites]) => ({
          owners: Object.fromEntries(owners.map((r) => [r.key, r.record])),
          people: people.map((r) => r.record),
          invites: invites.map((r) => r.record),
        }),
        count: (d) => `${d.people.length} people, ${d.invites.length} invites`,
      },
    ];
    for (const f of files) {
      const rows = f.tables.map((t) => rowsOf(db, t));
      if (rows.some((r) => r === null)) {
        out.push(`${f.name}: not in hub.db (this Loop never used it), skipped`);
        continue;
      }
      const target = path.join(base, f.name);
      if (existsSync(target) && !args.force) {
        out.push(`${f.name}: is there already, skipped (use --force to replace it)`);
        continue;
      }
      const data = f.build(rows);
      writePrivate(target, data);
      try {
        db.prepare('DELETE FROM _loop_migrations WHERE name = ?').run(f.name);
      } catch (err) {
        if (!/no such table/.test(String(err?.message))) throw err;
      }
      out.push(`${f.name}: written, ${f.count(data)}; this release imports it again at its next start`);
    }
  } finally {
    db.close();
  }
  console.log(`Export of hub.db in ${base}:`);
  for (const line of out) console.log(`  ${line}`);
}

try {
  main();
} catch (err) {
  console.error(`Export failed: ${err?.message || err}`);
  process.exit(1);
}
