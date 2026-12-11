// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One-time import of a JSON store file into SQLite (docs/arch-v2/PLAN.md, step 1.8).
//
// The rows and the mark of the migration (`_loop_migrations`) commit in one transaction: a stop in
// the middle imports nothing, and the next start tries again. After the commit, Loop renames the
// JSON file (and its `.bak` copy) to `<file>.migrated`. That file stays as a backup of the old state,
// and no Loop reads it again. To roll back to a release older than the import, rename it back.
import { existsSync, renameSync } from 'node:fs';
import path from 'node:path';
import { backupPathFor, readJsonWithBackupSync } from '../base/json-file-store.mjs';
import { markMigrationDone, migrationDone, runDbTransaction } from './workspace-db.mjs';

/**
 * Imports `file` into `dbFile` once. `apply(db, data)` inserts the rows (synchronous). A file that
 * Loop cannot read stays in place, and the next start tries again. Returns { imported, unreadable }.
 */
export function importJsonFileOnce({ dbFile, file, name = path.basename(file), initSql = '', validate = null, apply }) {
  if (typeof apply !== 'function') throw new TypeError('importJsonFileOnce needs apply(db, data).');
  if (migrationDone(dbFile, name)) return { imported: false, unreadable: false };
  let read;
  try {
    read = readJsonWithBackupSync(file, { validate, strictMissingBackup: true });
  } catch {
    return { imported: false, unreadable: true };
  }
  runDbTransaction(dbFile, (db) => {
    if (read.data) apply(db, read.data);
    markMigrationDone(db, name);
  }, { initSql });
  if (!read.missing) {
    for (const source of [file, backupPathFor(file)]) {
      try {
        if (existsSync(source)) renameSync(source, `${source}.migrated`);
      } catch {
        // The mark stops a second import; the file only stays under its old name.
      }
    }
  }
  return { imported: Boolean(read.data), unreadable: false };
}
