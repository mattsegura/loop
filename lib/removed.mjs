// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What was removed from a workspace, kept for 30 days: lib/undo.mjs brings it back. One row in workspace.db holds
// one thing, with all that it needs. A secret is in its row as the Vault sealed it, and only lib/undo.mjs reads a
// row whole: a list gives the name, the kind and the day.

import { randomBytes } from 'node:crypto';
import { openUnifiedWorkspaceDb } from './storage/workspace-db.mjs';

const KEEP_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_THINGS = 200;
const MAX_BYTES = 20 * 1024 * 1024;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS removed_things (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  who TEXT NOT NULL,
  at INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  record TEXT NOT NULL
);
`;

const shown = (row) => ({
  id: row.id,
  kind: row.kind,
  name: row.name,
  by: row.who,
  at: new Date(row.at).toISOString(),
  until: new Date(row.at + KEEP_MS).toISOString(),
});

export class RemovedStore {
  constructor(dir, { now = () => Date.now() } = {}) {
    this.dir = dir;
    this.now = now;
  }

  _db() {
    return openUnifiedWorkspaceDb(this.dir, { initSql: SCHEMA_SQL });
  }

  /** Keeps a thing. Gives its id, or null when it is too large to keep. */
  add({ kind, name, who, record }) {
    const text = JSON.stringify(record);
    const bytes = Buffer.byteLength(text, 'utf8');
    if (bytes > MAX_BYTES) return null;
    const id = `rem_${randomBytes(12).toString('hex')}`;
    this._db().prepare('INSERT INTO removed_things (id, kind, name, who, at, bytes, record) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(id, kind, String(name || kind).slice(0, 200), String(who).slice(0, 120), this.now(), bytes, text);
    this._forgetOld();
    return id;
  }

  /** The removed things, newest first. */
  list() {
    this._forgetOld();
    return this._db().prepare('SELECT id, kind, name, who, at FROM removed_things ORDER BY seq DESC').all().map(shown);
  }

  /** One thing with its record, or null. */
  get(id) {
    const row = this._db().prepare('SELECT id, kind, name, who, at, record FROM removed_things WHERE id = ?').get(String(id || ''));
    return row && row.at > this.now() - KEEP_MS ? { ...shown(row), record: JSON.parse(row.record) } : null;
  }

  /** Forgets one thing: it cannot come back any more. */
  drop(id) {
    return this._db().prepare('DELETE FROM removed_things WHERE id = ?').run(String(id || '')).changes > 0;
  }

  /** Forgets all things. Gives how many. */
  clear() {
    return Number(this._db().prepare('DELETE FROM removed_things').run().changes);
  }

  // Past 30 days, and past the limits with the oldest first.
  _forgetOld() {
    const db = this._db();
    db.prepare('DELETE FROM removed_things WHERE at <= ?').run(this.now() - KEEP_MS);
    db.prepare(`
      DELETE FROM removed_things WHERE seq IN (
        SELECT seq FROM (SELECT seq, ROW_NUMBER() OVER newest AS n, SUM(bytes) OVER newest AS total FROM removed_things WINDOW newest AS (ORDER BY seq DESC))
        WHERE n > ? OR total > ?
      )`).run(MAX_THINGS, MAX_BYTES);
  }
}
