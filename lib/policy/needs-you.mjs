// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What is on the "Needs you" list and is not an approval (frame C3 of the revamp drawing):
// - `account_choice`: an agent called a service that has more than one account, and nothing told Loop which one.
//   The owner picks one; the next call of that agent uses it. No call waits for the answer.
// - `computer_offline`: Loop refused a call because the computer of the account was offline. Only for a short time
//   (OFFLINE_WINDOW_MS): it tells the owner which agents could not reach which computer.
// - `agent_stuck`: an agent made one call over and over (lib/mcp/execution-gateway.mjs). Loop refuses its calls as
//   long as the row is there: until the owner lets it go on.
// - `lent_ended`: another person stopped lending an app that an agent used (cloud/people.mjs).
// A key request (an open Vault form, lib/policy/vault-intake.mjs) is not kept here: the form itself is the request.
//
// The rows live in the workspace database, so the list is the same after a restart and in each process. One row for
// each kind, subject and agent: the same question again updates the row and does not add one.

import { randomBytes } from 'node:crypto';
import { openUnifiedWorkspaceDb } from '../storage/workspace-db.mjs';

export const ACCOUNT_QUESTION_TTL_MS = 24 * 60 * 60 * 1000;
export const OFFLINE_WINDOW_MS = 60 * 60 * 1000;
const MONTH_MS = 30 * 24 * 60 * 60 * 1000;
const LIFE_MS = Object.freeze({
  account_choice: ACCOUNT_QUESTION_TTL_MS, computer_offline: OFFLINE_WINDOW_MS, agent_stuck: MONTH_MS, lent_ended: MONTH_MS,
});
export const NEEDS_YOU_KINDS = Object.freeze(Object.keys(LIFE_MS));
const MAX_ROWS = 500;
const ID_RE = /^ny_[0-9a-f]{16}$/;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS needs_you (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  data TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS needs_you_key ON needs_you(kind, subject, agent_id);
CREATE INDEX IF NOT EXISTS needs_you_expires ON needs_you(expires_at);
`;

function cleanText(value, max) {
  return String(value ?? '').replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

function rowOut(row) {
  let data = {};
  try {
    const parsed = JSON.parse(row.data || '{}');
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) data = parsed;
  } catch {
    data = {};
  }
  return {
    id: row.id,
    kind: row.kind,
    subject: row.subject,
    agentId: row.agent_id || null,
    data,
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
    expiresAt: new Date(row.expires_at).toISOString(),
  };
}

export class NeedsYou {
  constructor(dir, { now = null, onChange = null } = {}) {
    this.dir = dir;
    this._now = typeof now === 'function' ? now : () => Date.now();
    this._onChange = typeof onChange === 'function' ? onChange : null;
  }

  _db() {
    return openUnifiedWorkspaceDb(this.dir, { initSql: SCHEMA_SQL });
  }

  _changed() {
    try { this._onChange?.(); } catch { /* a listener error does not stop the change */ }
  }

  /**
   * Adds the question, or updates the one with the same kind, subject and agent. Keeps the time it was first asked.
   * Returns the id of the row.
   */
  record(kind, subject, agentId, data = {}, { ttlMs } = {}) {
    if (!NEEDS_YOU_KINDS.includes(kind)) throw new TypeError(`Unknown Needs you kind: ${kind}`);
    const cleanSubject = cleanText(subject, 200);
    if (!cleanSubject) throw new TypeError('A Needs you row needs a subject.');
    const agent = cleanText(agentId, 120);
    const now = this._now();
    const life = Number.isFinite(ttlMs) && ttlMs > 0
      ? ttlMs
      : LIFE_MS[kind];
    const json = JSON.stringify(data && typeof data === 'object' && !Array.isArray(data) ? data : {});
    const db = this._db();
    db.prepare('DELETE FROM needs_you WHERE expires_at <= ?').run(now);
    db.prepare(`INSERT INTO needs_you (id, kind, subject, agent_id, data, created_at, updated_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(kind, subject, agent_id) DO UPDATE SET
        data = excluded.data, updated_at = excluded.updated_at, expires_at = excluded.expires_at`)
      .run(`ny_${randomBytes(8).toString('hex')}`, kind, cleanSubject, agent, json, now, now, now + life);
    const count = db.prepare('SELECT COUNT(*) AS n FROM needs_you').get().n;
    if (count > MAX_ROWS) {
      db.prepare('DELETE FROM needs_you WHERE id IN (SELECT id FROM needs_you ORDER BY updated_at ASC LIMIT ?)')
        .run(count - MAX_ROWS);
    }
    const row = db.prepare('SELECT id FROM needs_you WHERE kind = ? AND subject = ? AND agent_id = ?')
      .get(kind, cleanSubject, agent);
    this._changed();
    return row?.id || null;
  }

  /** The open rows of one kind (or of all kinds), newest first. */
  list(kind = null) {
    const now = this._now();
    const rows = kind
      ? this._db().prepare('SELECT * FROM needs_you WHERE kind = ? AND expires_at > ? ORDER BY updated_at DESC').all(kind, now)
      : this._db().prepare('SELECT * FROM needs_you WHERE expires_at > ? ORDER BY updated_at DESC').all(now);
    return rows.map(rowOut);
  }

  /** Is there a row of this kind, subject and agent? */
  has(kind, subject, agentId) {
    return Boolean(this._db().prepare('SELECT 1 FROM needs_you WHERE kind = ? AND subject = ? AND agent_id = ? AND expires_at > ?')
      .get(kind, cleanText(subject, 200), cleanText(agentId, 120), this._now()));
  }

  get(id) {
    if (!ID_RE.test(String(id || ''))) return null;
    const row = this._db().prepare('SELECT * FROM needs_you WHERE id = ? AND expires_at > ?').get(String(id), this._now());
    return row ? rowOut(row) : null;
  }

  /** Removes one row. True when a row was there. */
  remove(id) {
    if (!ID_RE.test(String(id || ''))) return false;
    const res = this._db().prepare('DELETE FROM needs_you WHERE id = ?').run(String(id));
    if (res.changes > 0) this._changed();
    return res.changes > 0;
  }

  /** Removes the row of this kind, subject and agent, if there is one (the question has its answer now). */
  clear(kind, subject, agentId) {
    const res = this._db().prepare('DELETE FROM needs_you WHERE kind = ? AND subject = ? AND agent_id = ?')
      .run(String(kind), cleanText(subject, 200), cleanText(agentId, 120));
    if (res.changes > 0) this._changed();
    return res.changes > 0;
  }
}
