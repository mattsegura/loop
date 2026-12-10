#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What a Loop backup leaves out of the data folder, in one place. deploy/backup.sh gives these patterns to rsync
// (`node lib/backup-scope.mjs` prints them, one per line, for --exclude-from), and scripts/check-data-copy.mjs
// skips the same files when it compares a restored copy with its source, so a correct archive passes.
// Before it copies, backup.sh also records the files that the backup must hold (`--files <data folder>`, into
// backup-manifest.json): a file of the source that is not in that list was made after the backup started.
//
// SQLite databases are not copied by rsync: backup.sh takes a VACUUM INTO snapshot of each one, and the copy check
// compares them as databases. vault.key is left out unless LOOP_BACKUP_INCLUDE_KEY=1 (backup.sh adds that pattern;
// the copy check counts it apart). Each pattern uses rsync rules: `*` matches within one path segment, a pattern
// without `/` matches a name in any folder, and a trailing `/` matches only a folder (and everything under it).
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { isMainModule } from './main-module.mjs';

export const BACKUP_EXCLUDES = Object.freeze([
  // Live SQLite files: backup.sh snapshots each database with VACUUM INTO (the snapshot holds the WAL rows).
  '*.sqlite', '*.sqlite-wal', '*.sqlite-shm',
  '*.db', '*.db-wal', '*.db-shm',
  // Temporary files, the previous version of each JSON store, and files that a migration left behind.
  '*.tmp', '*.bak', '*.migrated',
  // The status of the backup itself.
  'backup-status.json', 'backup-status.json.*.tmp',
  // The activity log mirror (the activity database holds it).
  'activity.jsonl', 'activity.jsonl.*',
  // Caches that Loop builds again.
  'map-pictures/',
  'search-vectors.bin', 'search-vectors-meta.json',
  'search-runtime/', 'search-models/',
]);

const DATABASE_PATTERNS = new Set(['*.sqlite', '*.db']);

function globToRegExp(glob) {
  const body = glob.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*');
  return new RegExp(`^${body}$`);
}

const MATCHERS = BACKUP_EXCLUDES.map((pattern) => ({
  pattern,
  dir: pattern.endsWith('/'),
  re: globToRegExp(pattern.replace(/\/$/, '')),
}));

/**
 * The exclude pattern that leaves `relPath` (relative to the data folder, either separator) out of the rsync copy,
 * or null. `{ databases: false }` ignores the database patterns, for a copy that holds the snapshots.
 */
export function backupExcludeFor(relPath, { databases = true } = {}) {
  const parts = String(relPath).split(/[\\/]/).filter(Boolean);
  for (const m of MATCHERS) {
    if (!databases && DATABASE_PATTERNS.has(m.pattern)) continue;
    // As in rsync: a folder pattern matches a folder of the path; another pattern matches any name of it (a folder
    // that it matches is left out with everything in it).
    const names = m.dir ? parts.slice(0, -1) : parts;
    if (names.some((name) => m.re.test(name))) return m.pattern;
  }
  return null;
}

/**
 * The regular files under `root` that a backup copies with rsync (relative paths with `/`, sorted): every file that
 * BACKUP_EXCLUDES does not leave out, without vault.key unless `includeKey`. Databases are not in it (see above).
 */
export function backupFiles(root, { includeKey = false } = {}) {
  const out = [];
  const walk = (dir, rel) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      // `<folder>/.` matches only when a pattern leaves the folder out (no pattern matches the name ".").
      if (entry.isDirectory()) {
        if (!backupExcludeFor(`${childRel}/.`)) walk(path.join(dir, entry.name), childRel);
      } else if (entry.isFile() && !backupExcludeFor(childRel) && (includeKey || entry.name !== 'vault.key')) {
        out.push(childRel);
      }
    }
  };
  walk(root, '');
  return out.sort();
}

if (isMainModule(import.meta.url)) {
  const at = process.argv.indexOf('--files');
  if (at > 0) {
    if (!process.argv[at + 1]) {
      console.error('Usage: node lib/backup-scope.mjs [--files <data folder>]');
      process.exit(2);
    }
    process.stdout.write(`${JSON.stringify(backupFiles(process.argv[at + 1], { includeKey: process.env.LOOP_BACKUP_INCLUDE_KEY === '1' }))}\n`);
  } else {
    process.stdout.write(`${BACKUP_EXCLUDES.join('\n')}\n`);
  }
}
