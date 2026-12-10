// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared Node.js 22 native SQLite (node:sqlite) WAL connection manager for Loop workspaces.
// Consolidates per-workspace SQLite stores into a single `workspace.db` file with atomic
// one-time migration from legacy per-store `.db` files, real cross-table transactions,
// and atomic online backups via VACUUM INTO.
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';

export const WORKSPACE_DB_FILENAME = 'workspace.db';

const MIGRATIONS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS _loop_migrations (
  name TEXT PRIMARY KEY,
  migrated_at TEXT NOT NULL
);
`;

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function useFastTestDb() {
  return process.env.LOOP_TEST_FAST_DB === '1' && Boolean(process.env.NODE_TEST_CONTEXT);
}

const openDbs = new Map();
let nextGeneration = 0;
const dirGenerations = new Map(); // resolvedDir -> monotonic generation

const DEFAULT_MAX_OPEN_DBS = 128;
const DEFAULT_DB_IDLE_MS = 10 * 60_000;
const MIN_SWEEP_MS = 5_000;
const MAX_SWEEP_MS = 60_000;

function parsePositiveInt(raw, fallback, min = 1) {
  const n = Number.parseInt(String(raw ?? ''), 10);
  return Number.isFinite(n) && n >= min ? n : fallback;
}

let poolMaxOpen = parsePositiveInt(process.env.LOOP_MAX_OPEN_DBS, DEFAULT_MAX_OPEN_DBS, 4);
let poolIdleMs = parsePositiveInt(process.env.LOOP_DB_IDLE_MS, DEFAULT_DB_IDLE_MS, 1_000);
let idleSweepTimer = null;

function stopIdleSweep() {
  if (idleSweepTimer) {
    clearInterval(idleSweepTimer);
    idleSweepTimer = null;
  }
}

function pruneOrphanDirGenerations() {
  if (dirGenerations.size <= 64) return;
  for (const dirPrefix of [...dirGenerations.keys()]) {
    const withSep = dirPrefix.endsWith(path.sep) ? dirPrefix : dirPrefix + path.sep;
    let inUse = false;
    for (const key of openDbs.keys()) {
      if (key === dirPrefix || key.startsWith(withSep)) {
        inUse = true;
        break;
      }
    }
    if (!inUse) dirGenerations.delete(dirPrefix);
  }
}

function evictOverflow(protectedKey = null, now = Date.now()) {
  let evicted = 0;
  // Pass 1: close handles idle beyond poolIdleMs (never evict active transactions or the protected key).
  if (poolIdleMs > 0) {
    for (const [key, entry] of [...openDbs.entries()]) {
      if (key === protectedKey || entry.txDepth > 0) continue;
      if (now - entry.lastUsed >= poolIdleMs) {
        openDbs.delete(key);
        try { entry.db.close(); } catch { /* ignore */ }
        evicted += 1;
      }
    }
  }
  // Pass 2: enforce LRU maxOpen cap (Map preserves oldest-to-newest insertion order).
  if (openDbs.size > poolMaxOpen) {
    for (const [key, entry] of [...openDbs.entries()]) {
      if (openDbs.size <= poolMaxOpen) break;
      if (key === protectedKey || entry.txDepth > 0) continue;
      openDbs.delete(key);
      try { entry.db.close(); } catch { /* ignore */ }
      evicted += 1;
    }
  }
  if (openDbs.size === 0) stopIdleSweep();
  if (evicted > 0) pruneOrphanDirGenerations();
  return evicted;
}

function ensureIdleSweep() {
  if (idleSweepTimer || openDbs.size === 0 || poolIdleMs <= 0) return;
  const intervalMs = Math.max(MIN_SWEEP_MS, Math.min(MAX_SWEEP_MS, Math.floor(poolIdleMs / 2)));
  idleSweepTimer = setInterval(() => {
    evictIdleWorkspaceDbs();
  }, intervalMs);
  idleSweepTimer.unref?.();
}

export function configureWorkspaceDbPool({ maxOpen, idleMs } = {}) {
  if (Number.isInteger(maxOpen) && maxOpen >= 1) poolMaxOpen = maxOpen;
  if (Number.isInteger(idleMs) && idleMs >= 0) poolIdleMs = idleMs;
  stopIdleSweep();
  evictOverflow();
  ensureIdleSweep();
  return workspaceDbPoolStats();
}

export function evictIdleWorkspaceDbs({ maxIdleMs = poolIdleMs, now = Date.now() } = {}) {
  let closed = 0;
  for (const [key, entry] of [...openDbs.entries()]) {
    if (entry.txDepth > 0) continue;
    if (maxIdleMs <= 0 || now - entry.lastUsed >= maxIdleMs) {
      openDbs.delete(key);
      try { entry.db.close(); } catch { /* ignore */ }
      closed += 1;
    }
  }
  if (openDbs.size === 0) stopIdleSweep();
  if (closed > 0) pruneOrphanDirGenerations();
  return closed;
}

export function workspaceDbPoolStats() {
  return {
    open: openDbs.size,
    maxOpen: poolMaxOpen,
    idleMs: poolIdleMs,
  };
}

export function bumpWorkspaceDbGeneration(dir) {
  const prefix = path.resolve(dir);
  const prefixWithSep = prefix.endsWith(path.sep) ? prefix : prefix + path.sep;
  nextGeneration += 1;
  dirGenerations.set(prefix, nextGeneration);
  for (const [key, entry] of openDbs.entries()) {
    if (key === prefix || key.startsWith(prefixWithSep)) {
      entry.generation = nextGeneration;
    }
  }
  return nextGeneration;
}

export function workspaceDbGeneration(dir) {
  return dirGenerations.get(path.resolve(dir)) || 0;
}

function currentGenerationForFile(resolvedFile) {
  let matchedGen = 0;
  let matchedLen = -1;
  for (const [dirPrefix, gen] of dirGenerations.entries()) {
    const withSep = dirPrefix.endsWith(path.sep) ? dirPrefix : dirPrefix + path.sep;
    if ((resolvedFile === dirPrefix || resolvedFile.startsWith(withSep)) && dirPrefix.length > matchedLen) {
      matchedGen = gen;
      matchedLen = dirPrefix.length;
    }
  }
  return matchedGen;
}

// Only the user that runs Loop reads a database and its WAL files, as with the JSON files before them (0600).
function keepPrivate(file) {
  try {
    if (existsSync(file)) chmodSync(file, 0o600);
  } catch {
    // A file system without file modes.
  }
}

// SQLite does not wait for the busy timeout when two processes change a new database to WAL at the same moment:
// one of them gets "database is locked" at once. The change is safe to do again, so wait a moment and try again.
function execWhenFree(db, sql, tries = 40) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return db.exec(sql);
    } catch (err) {
      if (attempt >= tries || !/database is locked/i.test(String(err?.message || ''))) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20 + attempt * 5);
    }
  }
}

export function workspaceDbPath(dir) {
  return path.resolve(dir, WORKSPACE_DB_FILENAME);
}

export function openWorkspaceDb(dbFile, { initSql = '' } = {}) {
  const resolved = path.resolve(dbFile);
  let entry = openDbs.get(resolved);
  if (entry) {
    entry.lastUsed = Date.now();
    // Refresh LRU position in O(1) using Map insertion order.
    openDbs.delete(resolved);
    openDbs.set(resolved, entry);
    if (initSql && !entry.initializedSql.has(initSql)) {
      entry.db.exec(initSql);
      entry.initializedSql.add(initSql);
    }
    return entry.db;
  }
  mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(resolved);
  // Before the WAL files exist: SQLite gives them the mode of the database file.
  keepPrivate(resolved);
  const syncPragma = useFastTestDb()
    ? 'PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY;'
    : 'PRAGMA synchronous = NORMAL;';
  // The busy timeout comes first: the change to WAL takes a lock, and two processes that open a new database at
  // the same moment must wait for each other, not fail with "database is locked".
  execWhenFree(db, `PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; ${syncPragma} PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;`);
  keepPrivate(`${resolved}-wal`);
  keepPrivate(`${resolved}-shm`);
  const initializedSql = new Set();
  if (initSql) {
    db.exec(initSql);
    initializedSql.add(initSql);
  }
  entry = {
    db,
    lastUsed: Date.now(),
    initializedSql,
    checkedLegacy: new Set(),
    txDepth: 0,
    generation: currentGenerationForFile(resolved),
  };
  openDbs.set(resolved, entry);
  evictOverflow(resolved);
  ensureIdleSweep();
  return db;
}

function migrateLegacySqliteFile(db, dir, legacyFile, tables) {
  if (!legacyFile || !Array.isArray(tables) || tables.length === 0) return false;
  const legacyPath = path.resolve(dir, legacyFile);
  const resolvedMain = path.resolve(dir, WORKSPACE_DB_FILENAME);
  if (legacyPath === resolvedMain || !existsSync(legacyPath)) return false;

  const already = db.prepare('SELECT 1 FROM _loop_migrations WHERE name = ?').get(legacyFile);
  if (already) return true;

  // Ensure any open handle on the legacy DB is flushed and closed before attaching.
  closeWorkspaceDb(legacyPath);

  let attached = false;
  try {
    db.prepare('ATTACH DATABASE ? AS legacy_mig').run(legacyPath);
    attached = true;
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const table of tables) {
        if (!SAFE_IDENT_RE.test(table)) continue;
        const hasLegacyTable = db
          .prepare("SELECT 1 FROM legacy_mig.sqlite_master WHERE type = 'table' AND name = ?")
          .get(table);
        if (!hasLegacyTable) continue;
        const mainColInfo = db.prepare(`PRAGMA main.table_info("${table}")`).all();
        const legacyColSet = new Set(
          db.prepare(`PRAGMA legacy_mig.table_info("${table}")`).all().map((c) => c.name),
        );
        const sharedCols = mainColInfo.filter((c) => legacyColSet.has(c.name) && SAFE_IDENT_RE.test(c.name));
        if (sharedCols.length === 0) continue;
        const colList = sharedCols.map((c) => `"${c.name}"`).join(', ');
        const selectList = sharedCols
          .map((c) => (c.notnull && c.dflt_value !== null && c.dflt_value !== undefined
            ? `COALESCE("${c.name}", ${c.dflt_value})`
            : `"${c.name}"`))
          .join(', ');
        db.exec(`INSERT OR IGNORE INTO main."${table}" (${colList}) SELECT ${selectList} FROM legacy_mig."${table}"`);
      }
      db.prepare('INSERT OR REPLACE INTO _loop_migrations (name, migrated_at) VALUES (?, ?)').run(
        legacyFile,
        new Date().toISOString(),
      );
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
    return true;
  } catch {
    return false;
  } finally {
    if (attached) {
      try { db.exec('DETACH DATABASE legacy_mig'); } catch { /* ignore */ }
    }
  }
}

export function openUnifiedWorkspaceDb(dir, { initSql = '', legacyFile = '', tables = [] } = {}) {
  const dbFile = workspaceDbPath(dir);
  const db = openWorkspaceDb(dbFile, { initSql: MIGRATIONS_SCHEMA_SQL });
  if (initSql) {
    openWorkspaceDb(dbFile, { initSql });
  }
  const entry = openDbs.get(dbFile);
  if (legacyFile && entry && !entry.checkedLegacy.has(legacyFile)) {
    if (entry.txDepth > 0) {
      // SQLite forbids ATTACH DATABASE inside an active transaction; defer migration until
      // a subsequent call outside runWorkspaceTransaction.
      return db;
    }
    const legacyPath = path.resolve(dir, legacyFile);
    if (legacyPath === dbFile || !existsSync(legacyPath)) {
      entry.checkedLegacy.add(legacyFile);
    } else if (migrateLegacySqliteFile(db, dir, legacyFile, tables)) {
      entry.checkedLegacy.add(legacyFile);
    }
  }
  return db;
}

function asyncTransactionError() {
  const err = new TypeError(
    'A workspace transaction must be synchronous. Do async work (files, network, timers) before or after runWorkspaceTransaction.',
  );
  err.code = 'ASYNC_TRANSACTION';
  return err;
}

function isAsyncFunction(fn) {
  const name = fn?.constructor?.name;
  return name === 'AsyncFunction' || name === 'AsyncGeneratorFunction';
}

/**
 * Runs `fn(db)` in one transaction on the shared connection of the workspace.
 *
 * The callback must be synchronous. All stores of a workspace share one `DatabaseSync`
 * connection, so a transaction that stays open across an `await` would take in the writes of
 * other requests, and a rollback would undo them. An async callback is refused before the
 * transaction starts. A callback that returns a promise is rolled back and refused.
 *
 * A call inside the callback nests as a savepoint, so a store method can use this function
 * whether or not a caller already opened a transaction.
 */
export function runWorkspaceTransaction(dir, fn) {
  if (typeof fn !== 'function') throw new TypeError('runWorkspaceTransaction needs a function.');
  if (isAsyncFunction(fn)) throw asyncTransactionError();
  return runDbTransaction(workspaceDbPath(dir), fn, { initSql: MIGRATIONS_SCHEMA_SQL });
}

/**
 * The same as runWorkspaceTransaction, for any database file that Loop opens with openWorkspaceDb
 * (for example `hub.db`). The callback must be synchronous; a nested call is a savepoint.
 */
export function runDbTransaction(dbFile, fn, { initSql = '' } = {}) {
  if (typeof fn !== 'function') throw new TypeError('runDbTransaction needs a function.');
  if (isAsyncFunction(fn)) throw asyncTransactionError();
  const resolved = path.resolve(dbFile);
  const db = openWorkspaceDb(resolved, { initSql });
  const entry = openDbs.get(resolved);
  const nested = Boolean(entry && entry.txDepth > 0);
  const spName = nested ? `sp_loop_${entry.txDepth}` : '';
  db.exec(nested ? `SAVEPOINT ${spName}` : 'BEGIN IMMEDIATE');
  if (entry) entry.txDepth += 1;
  try {
    const result = fn(db);
    if (result && typeof result.then === 'function') {
      // The work after the first await would run outside this transaction. Keep a late
      // rejection from becoming an unhandled rejection, then refuse the whole call.
      result.then(() => {}, () => {});
      throw asyncTransactionError();
    }
    db.exec(nested ? `RELEASE SAVEPOINT ${spName}` : 'COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec(nested ? `ROLLBACK TO SAVEPOINT ${spName}; RELEASE SAVEPOINT ${spName}` : 'ROLLBACK');
    } catch { /* ignore */ }
    throw err;
  } finally {
    if (entry) entry.txDepth = Math.max(0, entry.txDepth - 1);
  }
}

/** True when the one-time migration `name` already ran in this database file. */
export function migrationDone(dbFile, name) {
  const db = openWorkspaceDb(dbFile, { initSql: MIGRATIONS_SCHEMA_SQL });
  return Boolean(db.prepare('SELECT 1 FROM _loop_migrations WHERE name = ?').get(String(name)));
}

/** Marks the one-time migration `name` as done. Call it inside the transaction of the migration. */
export function markMigrationDone(db, name, at = new Date().toISOString()) {
  db.exec(MIGRATIONS_SCHEMA_SQL);
  db.prepare('INSERT OR REPLACE INTO _loop_migrations (name, migrated_at) VALUES (?, ?)').run(String(name), at);
}

/** True while a transaction from runWorkspaceTransaction is open on this workspace. */
export function workspaceTransactionOpen(dir) {
  const entry = openDbs.get(workspaceDbPath(dir));
  return Boolean(entry && entry.txDepth > 0);
}

export function closeWorkspaceDb(dbFile, subFile = '') {
  const resolved = subFile ? path.resolve(dbFile, subFile) : path.resolve(dbFile);
  const entry = openDbs.get(resolved);
  if (!entry) return;
  openDbs.delete(resolved);
  try { entry.db.close(); } catch { /* ignore */ }
}

export function closeWorkspaceDbsInDir(dir, { generation = null } = {}) {
  const prefix = path.resolve(dir);
  if (generation !== null && generation !== undefined) {
    const currentGen = dirGenerations.get(prefix) || 0;
    if (currentGen !== generation) {
      return 0;
    }
  }
  const prefixWithSep = prefix.endsWith(path.sep) ? prefix : prefix + path.sep;
  let closedCount = 0;
  for (const [key, entry] of [...openDbs.entries()]) {
    if (key === prefix || key.startsWith(prefixWithSep)) {
      if (generation !== null && generation !== undefined && entry.generation > generation) {
        continue;
      }
      openDbs.delete(key);
      try { entry.db.close(); } catch { /* ignore */ }
      closedCount += 1;
    }
  }
  if (generation === null || generation === undefined) {
    for (const dirPrefix of [...dirGenerations.keys()]) {
      if (dirPrefix === prefix || dirPrefix.startsWith(prefixWithSep)) {
        dirGenerations.delete(dirPrefix);
      }
    }
  } else {
    dirGenerations.delete(prefix);
  }
  if (openDbs.size === 0) stopIdleSweep();
  return closedCount;
}

/** True while the shared connection of this workspace folder is open. */
export function workspaceDbOpen(dir) {
  return openDbs.has(workspaceDbPath(dir));
}

export function openWorkspaceDbCount() {
  return openDbs.size;
}

export function closeAllWorkspaceDbs() {
  stopIdleSweep();
  for (const [key, entry] of [...openDbs.entries()]) {
    openDbs.delete(key);
    try { entry.db.close(); } catch { /* ignore */ }
  }
  dirGenerations.clear();
}
