// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One token refresh at a time for each refresh-token family, also across processes.
//
// Some providers rotate the refresh token at each use and end the whole sign-in when an old one comes
// back. In one process, refreshOAuthToken already shares one refresh among concurrent callers. This
// lock covers two processes on one data folder: the second waits, then reads the vault again and so
// uses the new refresh token, never the old one.
//
// The lock is a row with a lease in `refresh-locks.db`. A process that stops while it holds the
// lock blocks the family only until the lease ends.
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { openWorkspaceDb } from './workspace-db.mjs';

const LOCK_SQL = `
CREATE TABLE IF NOT EXISTS refresh_locks (
  family TEXT PRIMARY KEY,
  holder TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
`;

export const REFRESH_LOCK_FILENAME = 'refresh-locks.db';

function lockError(family) {
  const err = new Error(`Another process is renewing this sign-in (${family}). Try again shortly.`);
  err.code = 'REFRESH_LOCK_TIMEOUT';
  return err;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function tryAcquire(db, family, holder, leaseMs) {
  const now = Date.now();
  db.exec('BEGIN IMMEDIATE');
  try {
    const row = db.prepare('SELECT holder, expires_at FROM refresh_locks WHERE family = ?').get(family);
    if (row && row.expires_at > now && row.holder !== holder) {
      db.exec('COMMIT');
      return false;
    }
    db.prepare(`INSERT INTO refresh_locks (family, holder, expires_at) VALUES (?, ?, ?)
      ON CONFLICT(family) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at`)
      .run(family, holder, now + leaseMs);
    db.exec('COMMIT');
    return true;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    throw err;
  }
}

/**
 * Runs `fn` while this process holds the lock of `family` in `dir`. Without a folder (a vault that
 * lives only in memory) there is no other process, so `fn` runs at once.
 */
export async function withRefreshLock(dir, family, fn, { waitMs = 20_000, leaseMs = 30_000, pollMs = 50 } = {}) {
  if (!dir || !family) return fn();
  const db = openWorkspaceDb(path.join(path.resolve(dir), REFRESH_LOCK_FILENAME), { initSql: LOCK_SQL });
  const familyKey = String(family);
  const holder = `${process.pid}:${randomUUID()}`;
  const effectiveLeaseMs = Math.max(50, Number(leaseMs) || 30_000);
  const stepMs = Math.max(5, Number(pollMs) || 50);
  const deadline = Date.now() + Math.max(0, Number(waitMs) || 0);
  while (!tryAcquire(db, familyKey, holder, effectiveLeaseMs)) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw lockError(family);
    await sleep(Math.min(stepMs, remaining));
  }
  const renewEveryMs = effectiveLeaseMs >= 150 ? Math.max(50, Math.floor(effectiveLeaseMs / 3)) : 0;
  let renewTimer = null;
  if (renewEveryMs > 0) {
    renewTimer = setInterval(() => {
      try {
        db.prepare('UPDATE refresh_locks SET expires_at = ? WHERE family = ? AND holder = ?')
          .run(Date.now() + effectiveLeaseMs, familyKey, holder);
      } catch {
        // Ignore if the database was closed during shutdown.
      }
    }, renewEveryMs);
    renewTimer.unref?.();
  }
  try {
    return await fn();
  } finally {
    if (renewTimer) clearInterval(renewTimer);
    try {
      db.prepare('DELETE FROM refresh_locks WHERE family = ? AND holder = ?').run(familyKey, holder);
    } catch {
      // The lease ends by itself.
    }
  }
}
