// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A receipt is a dispatch fence, not a result cache. SQLite serializes competing
// gateway processes; no transaction spans an upstream call. Crashes after the
// first commit therefore leave an uncertain receipt, never permission to resend.
//
// Capacity: a workspace keeps at most limitOf('operationReceipts') receipts, and one caller (scope)
// at most limitOf('operationReceiptsPerScope') of them, so one busy bot cannot fill the store for all
// others. A full store refuses new operations; it never drops a receipt early, so an uncertain
// write is never forgotten.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { LIMITS, limitOf } from './limits.mjs';

export const OPERATION_ID_PATTERN = '^[A-Za-z0-9_-][A-Za-z0-9._:-]{0,127}$';
export const OPERATION_WINDOW_MS = 7 * 86400_000;
// The default capacity of one workspace; the capacity in force comes from limitOf('operationReceipts').
export const OPERATION_LIMIT = LIMITS.operationReceipts.def;

function digest(input) {
  const canonical = JSON.stringify(input, (_, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]])) : value);
  return createHash('sha256').update(canonical).digest('hex');
}

function ensureSchema(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
    ticket TEXT NOT NULL, expires INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0)`);
  // Receipts from before the per-caller quota have no scope; they count only toward the total.
  const cols = new Set(db.prepare('PRAGMA table_info(receipts)').all().map(c => c.name));
  if (!cols.has('scope')) db.exec(`ALTER TABLE receipts ADD COLUMN scope TEXT NOT NULL DEFAULT ''`);
  db.exec(`CREATE INDEX IF NOT EXISTS receipts_expires ON receipts(expires);
    CREATE INDEX IF NOT EXISTS receipts_scope ON receipts(scope)`);
}

function withDb(dir, work) {
  const db = new DatabaseSync(join(dir, 'upstream-operations.sqlite'));
  try {
    db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
    ensureSchema(db);
    return work(db);
  } finally { db.close(); } // also rolls back an interrupted transaction
}

export function peekOperation(dir, scope, operationId, request, now = Date.now()) {
  const id = digest([scope, operationId]);
  const fingerprint = digest(request);
  return withDb(dir, db => {
    const row = db.prepare('SELECT fingerprint, done, expires FROM receipts WHERE id=?').get(id);
    if (!row || Number(row.expires) <= now) return { state: 'none' };
    return { state: row.fingerprint !== fingerprint ? 'conflict' : row.done ? 'completed' : 'uncertain' };
  });
}

export function reserveOperation(dir, scope, operationId, request, now = Date.now(), env = process.env) {
  const id = digest([scope, operationId]);
  const scopeKey = digest(scope);
  const fingerprint = digest(request);
  return withDb(dir, db => {
    db.exec('BEGIN IMMEDIATE');
    db.prepare('DELETE FROM receipts WHERE expires <= ?').run(now);
    const row = db.prepare('SELECT fingerprint, done FROM receipts WHERE id=?').get(id);
    let result;
    if (row) result = { state: row.fingerprint !== fingerprint ? 'conflict' : row.done ? 'completed' : 'uncertain' };
    else if (db.prepare('SELECT count(*) AS n FROM receipts').get().n >= limitOf('operationReceipts', env)) {
      result = { state: 'full' };
    } else if (db.prepare('SELECT count(*) AS n FROM receipts WHERE scope=?').get(scopeKey).n >= limitOf('operationReceiptsPerScope', env)) {
      result = { state: 'full', reason: 'scope' };
    } else {
      const ticket = randomUUID();
      db.prepare('INSERT INTO receipts(id,fingerprint,ticket,expires,scope) VALUES(?,?,?,?,?)')
        .run(id, fingerprint, ticket, now + OPERATION_WINDOW_MS, scopeKey);
      result = { state: 'reserved', id, ticket };
    }
    db.exec('COMMIT');
    return result;
  });
}

export function completeOperation(dir, { id, ticket }) {
  return withDb(dir, db => db.prepare('UPDATE receipts SET done=1 WHERE id=? AND ticket=?').run(id, ticket).changes === 1);
}

// Gives a reservation back when a call provably did not run upstream (Loop did not send it, or the
// upstream refused it before acting, such as `insufficient_scope`): then the same operationId can go
// again for the same request. Never call this after a timeout, a lost connection, or a 5xx: those
// stay uncertain. A completed receipt, or one replaced by another reservation, is never removed.
export function releaseOperation(dir, { id, ticket }) {
  return withDb(dir, db => db.prepare('DELETE FROM receipts WHERE id=? AND ticket=? AND done=0').run(id, ticket).changes === 1);
}
