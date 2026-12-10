// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The state of Loop's own OAuth server (lib/mcp-oauth.mjs) in SQLite (`hub.db`): the registered
// clients, the live refresh tokens and the used refresh tokens (for replay detection). Only hashes
// of refresh tokens are stored.
//
// Before arch-v2 step 1.8, two JSON files held this state. Loop wrote each file whole, 500 ms after
// a change, and kept only the newest 10,000 refresh tokens: above that number, the oldest agents
// lost their sign-in without a message. Now each change is one transaction, and a rotation (the old
// token used, the new token live) commits as one unit.
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { importJsonFileOnce } from './json-import.mjs';
import { openWorkspaceDb, runDbTransaction } from './workspace-db.mjs';

export const OAUTH_STATE_DB_FILENAME = 'hub.db';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS oauth_clients_created ON oauth_clients(created_at);
CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
  hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  agent_id TEXT,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER,
  entry TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS oauth_refresh_family ON oauth_refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS oauth_refresh_agent ON oauth_refresh_tokens(agent_id);
CREATE INDEX IF NOT EXISTS oauth_refresh_client ON oauth_refresh_tokens(client_id);
CREATE INDEX IF NOT EXISTS oauth_refresh_issued ON oauth_refresh_tokens(issued_at);
CREATE INDEX IF NOT EXISTS oauth_refresh_expires ON oauth_refresh_tokens(expires_at);
CREATE TABLE IF NOT EXISTS oauth_used_refresh_tokens (
  hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  used_at INTEGER NOT NULL,
  info TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS oauth_used_refresh_used_at ON oauth_used_refresh_tokens(used_at);
CREATE INDEX IF NOT EXISTS oauth_used_refresh_family ON oauth_used_refresh_tokens(family_id);
`;

// How often `prune` reads the whole table of used tokens for rows of an older Loop (see `prune`).
const LEGACY_GRACE_SCRUB_INTERVAL_MS = 24 * 60 * 60 * 1000;

function sanitizeUsedInfo(info) {
  if (!info || typeof info !== 'object') return info;
  if (!Object.hasOwn(info, 'rotatedResult') && !Object.hasOwn(info, 'rotatedToPayload')) {
    return info;
  }
  const { rotatedResult: _rr, rotatedToPayload: _rp, ...safe } = info;
  return safe;
}

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export class OAuthStateStore {
  /** `dataDir`: the folder of `hub.db`. Null: a private database in memory (a Loop without a data folder). */
  constructor(dataDir = null) {
    this.dbFile = dataDir ? path.join(path.resolve(dataDir), OAUTH_STATE_DB_FILENAME) : null;
    this._mem = null;
    this._memDepth = 0;
    // 0: the first `prune` after a start looks for the rows of an older Loop.
    this._nextLegacyGraceScrubAt = 0;
    if (!this.dbFile) {
      this._mem = new DatabaseSync(':memory:');
      this._mem.exec(SCHEMA_SQL);
    }
  }

  _db() {
    return this._mem || openWorkspaceDb(this.dbFile, { initSql: SCHEMA_SQL });
  }

  /** Runs `fn()` in one transaction (synchronous work only). A nested call is a savepoint. */
  transaction(fn) {
    if (!this._mem) return runDbTransaction(this.dbFile, () => fn(), { initSql: SCHEMA_SQL });
    const db = this._mem;
    const nested = this._memDepth > 0;
    const savepoint = `sp_oauth_${this._memDepth}`;
    db.exec(nested ? `SAVEPOINT ${savepoint}` : 'BEGIN IMMEDIATE');
    this._memDepth += 1;
    try {
      const result = fn();
      if (result && typeof result.then === 'function') throw new TypeError('An OAuth state transaction must be synchronous.');
      db.exec(nested ? `RELEASE SAVEPOINT ${savepoint}` : 'COMMIT');
      return result;
    } catch (err) {
      try {
        db.exec(nested ? `ROLLBACK TO SAVEPOINT ${savepoint}; RELEASE SAVEPOINT ${savepoint}` : 'ROLLBACK');
      } catch { /* ignore */ }
      throw err;
    } finally {
      this._memDepth -= 1;
    }
  }

  /**
   * Imports the JSON files of an older Loop once (oauth-clients.json, oauth-refresh.json). The
   * normalize functions return a row or null (a bad or expired entry is left out).
   */
  importLegacyFiles({ clientsFile, refreshFile, normalizeClient, normalizeRefresh, normalizeUsed }) {
    if (!this.dbFile) return;
    importJsonFileOnce({
      dbFile: this.dbFile,
      file: clientsFile,
      initSql: SCHEMA_SQL,
      validate: (d) => Boolean(d && typeof d === 'object' && Array.isArray(d.clients)),
      apply: (db, data) => {
        const insert = db.prepare('INSERT OR IGNORE INTO oauth_clients (client_id, created_at, record) VALUES (?, ?, ?)');
        for (const item of data.clients) {
          const record = normalizeClient(item);
          if (record) insert.run(record.client_id, Number(record.createdAt) || 0, JSON.stringify(record));
        }
      },
    });
    importJsonFileOnce({
      dbFile: this.dbFile,
      file: refreshFile,
      initSql: SCHEMA_SQL,
      validate: (d) => Boolean(d && typeof d === 'object' && Array.isArray(d.tokens)),
      apply: (db, data) => {
        for (const item of data.tokens) {
          const row = normalizeRefresh(item);
          if (row) this._insertRefresh(db, row.hash, row.entry, { orIgnore: true });
        }
        for (const item of Array.isArray(data.used) ? data.used : []) {
          const row = normalizeUsed(item);
          if (row) this._insertUsed(db, row.hash, row.info, { orIgnore: true });
        }
      },
    });
  }

  // ---- Clients ----

  /** All client records, oldest first. */
  listClients() {
    return this._db()
      .prepare('SELECT record FROM oauth_clients ORDER BY created_at ASC, client_id ASC')
      .all()
      .map((row) => parseJson(row.record))
      .filter(Boolean);
  }

  putClient(record) {
    this._db().prepare(`
      INSERT INTO oauth_clients (client_id, created_at, record) VALUES (?, ?, ?)
      ON CONFLICT(client_id) DO UPDATE SET created_at = excluded.created_at, record = excluded.record
    `).run(String(record.client_id), Number(record.createdAt) || 0, JSON.stringify(record));
  }

  deleteClient(clientId) {
    this._db().prepare('DELETE FROM oauth_clients WHERE client_id = ?').run(String(clientId));
  }

  /** Makes the stored clients the same as `records` (the clients in memory). */
  replaceClients(records) {
    this.transaction(() => {
      const keep = new Set(records.map((record) => String(record.client_id)));
      const stored = this._db().prepare('SELECT client_id FROM oauth_clients').all();
      for (const row of stored) {
        if (!keep.has(row.client_id)) this.deleteClient(row.client_id);
      }
      for (const record of records) this.putClient(record);
    });
  }

  // ---- Refresh tokens ----

  _insertRefresh(db, hash, entry, { orIgnore = false } = {}) {
    db.prepare(`
      INSERT ${orIgnore ? 'OR IGNORE' : 'OR REPLACE'} INTO oauth_refresh_tokens
        (hash, family_id, client_id, agent_id, issued_at, expires_at, entry)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      String(hash),
      String(entry.familyId),
      String(entry.clientId),
      entry.agentId || null,
      Number(entry.issuedAt) || 0,
      entry.expiresAt === null || entry.expiresAt === undefined ? null : Number(entry.expiresAt),
      JSON.stringify(entry),
    );
  }

  _insertUsed(db, hash, info, { orIgnore = false } = {}) {
    const safeInfo = sanitizeUsedInfo(info);
    db.prepare(`
      INSERT ${orIgnore ? 'OR IGNORE' : 'OR REPLACE'} INTO oauth_used_refresh_tokens (hash, family_id, used_at, info)
      VALUES (?, ?, ?, ?)
    `).run(String(hash), String(safeInfo.familyId), Number(safeInfo.usedAt) || 0, JSON.stringify(safeInfo));
  }

  /** The live refresh token with this hash, or null. */
  getRefresh(hash) {
    const row = this._db().prepare('SELECT entry FROM oauth_refresh_tokens WHERE hash = ?').get(String(hash));
    return row ? parseJson(row.entry) : null;
  }

  putRefresh(hash, entry) {
    this._insertRefresh(this._db(), hash, entry);
  }

  deleteRefresh(hash) {
    this._db().prepare('DELETE FROM oauth_refresh_tokens WHERE hash = ?').run(String(hash));
  }

  /** Removes every live token of a family. Returns how many there were. */
  deleteFamily(familyId) {
    return Number(this._db().prepare('DELETE FROM oauth_refresh_tokens WHERE family_id = ?').run(String(familyId)).changes);
  }

  /**
   * Live tokens that can match a revoke: in one of `familyIds`, of `agentId`, or of `clientId`.
   * The caller applies the exact rule. Returns [{ hash, entry }].
   */
  refreshCandidates({ familyIds = [], agentId = null, clientId = null } = {}) {
    const where = [];
    const params = [];
    const families = [...new Set(familyIds.filter((id) => typeof id === 'string' && id))];
    if (families.length > 0) {
      where.push(`family_id IN (${families.map(() => '?').join(', ')})`);
      params.push(...families);
    }
    if (agentId) {
      where.push('agent_id = ?');
      params.push(String(agentId));
    }
    if (clientId) {
      where.push('client_id = ?');
      params.push(String(clientId));
    }
    if (where.length === 0) return [];
    return this._db()
      .prepare(`SELECT hash, entry FROM oauth_refresh_tokens WHERE ${where.join(' OR ')} ORDER BY issued_at ASC`)
      .all(...params)
      .map((row) => ({ hash: row.hash, entry: parseJson(row.entry) }))
      .filter((row) => row.entry);
  }

  /** The used token with this hash ({ familyId, usedAt, agentId?, clientId?, workspaceId? }), or null. */
  getUsed(hash) {
    const row = this._db().prepare('SELECT info FROM oauth_used_refresh_tokens WHERE hash = ?').get(String(hash));
    return row ? parseJson(row.info) : null;
  }

  putUsed(hash, info) {
    this._insertUsed(this._db(), hash, info);
  }

  /** Removes grace metadata (and any legacy plaintext grace fields) from all used rows of a family. */
  clearFamilyGrace(familyId) {
    if (!familyId) return 0;
    const db = this._db();
    const rows = db
      .prepare('SELECT hash, info FROM oauth_used_refresh_tokens WHERE family_id = ?')
      .all(String(familyId));
    if (rows.length === 0) return 0;
    const update = db.prepare('UPDATE oauth_used_refresh_tokens SET info = ? WHERE hash = ?');
    let scrubbed = 0;
    for (const row of rows) {
      const parsed = parseJson(row.info);
      if (!parsed || typeof parsed !== 'object') continue;
      if (
        Object.hasOwn(parsed, 'graceUntil') ||
        Object.hasOwn(parsed, 'rotatedAt') ||
        Object.hasOwn(parsed, 'rotatedToHash') ||
        Object.hasOwn(parsed, 'rotatedResult') ||
        Object.hasOwn(parsed, 'rotatedToPayload')
      ) {
        const {
          graceUntil: _gu,
          rotatedAt: _ra,
          rotatedToHash: _rh,
          rotatedResult: _rr,
          rotatedToPayload: _rp,
          ...clean
        } = parsed;
        update.run(JSON.stringify(clean), row.hash);
        scrubbed += 1;
      }
    }
    return scrubbed;
  }

  /**
   * Housekeeping: drops expired live tokens, used tokens older than `usedBefore`, and the oldest rows
   * above `maxLive` and `maxUsed`. Also scrubs any legacy plaintext grace payloads from older hub.db files:
   * at the first call after a start, then one time each day. That search reads every used row (it has no
   * index) and stops the server for its whole time, and each write removes those fields now (_insertUsed),
   * so only an older Loop can make such a row. Returns the counts that it removed.
   */
  prune({ now = Date.now(), usedBefore = 0, maxLive = Infinity, maxUsed = Infinity } = {}) {
    const wallClock = Date.now();
    const scrubLegacyGrace = wallClock >= this._nextLegacyGraceScrubAt;
    const counts = this.transaction(() => {
      const db = this._db();
      const expired = Number(db.prepare('DELETE FROM oauth_refresh_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?').run(now).changes);
      let evicted = 0;
      if (Number.isFinite(maxLive)) {
        const live = Number(db.prepare('SELECT COUNT(*) AS n FROM oauth_refresh_tokens').get().n);
        if (live > maxLive) {
          evicted = Number(db.prepare(`
            DELETE FROM oauth_refresh_tokens WHERE hash IN (
              SELECT hash FROM oauth_refresh_tokens ORDER BY issued_at ASC, hash ASC LIMIT ?
            )
          `).run(live - maxLive).changes);
        }
      }
      let used = Number(db.prepare('DELETE FROM oauth_used_refresh_tokens WHERE used_at < ?').run(usedBefore).changes);
      if (Number.isFinite(maxUsed)) {
        const count = Number(db.prepare('SELECT COUNT(*) AS n FROM oauth_used_refresh_tokens').get().n);
        if (count > maxUsed) {
          used += Number(db.prepare(`
            DELETE FROM oauth_used_refresh_tokens WHERE hash IN (
              SELECT hash FROM oauth_used_refresh_tokens ORDER BY used_at ASC, hash ASC LIMIT ?
            )
          `).run(count - maxUsed).changes);
        }
      }
      if (scrubLegacyGrace) {
        const legacyGraceRows = db
          .prepare(`SELECT hash, info FROM oauth_used_refresh_tokens WHERE instr(info, '"rotatedResult"') > 0 OR instr(info, '"rotatedToPayload"') > 0`)
          .all();
        if (legacyGraceRows.length > 0) {
          const update = db.prepare('UPDATE oauth_used_refresh_tokens SET info = ? WHERE hash = ?');
          for (const row of legacyGraceRows) {
            const parsed = parseJson(row.info);
            if (!parsed || typeof parsed !== 'object') continue;
            update.run(JSON.stringify(sanitizeUsedInfo(parsed)), row.hash);
          }
        }
      }
      return { expired, evicted, used };
    });
    // Set only when the transaction of this call ended without an error: after an error, the next call searches again.
    if (scrubLegacyGrace) this._nextLegacyGraceScrubAt = wallClock + LEGACY_GRACE_SCRUB_INTERVAL_MS;
    return counts;
  }

  counts() {
    const db = this._db();
    return {
      clients: Number(db.prepare('SELECT COUNT(*) AS n FROM oauth_clients').get().n),
      live: Number(db.prepare('SELECT COUNT(*) AS n FROM oauth_refresh_tokens').get().n),
      used: Number(db.prepare('SELECT COUNT(*) AS n FROM oauth_used_refresh_tokens').get().n),
    };
  }
}
