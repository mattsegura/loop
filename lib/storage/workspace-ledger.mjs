// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Unified row-level SQLite ledger in `workspace.db` for Loop workspace records:
// - Connections + sidecar catalogs committed atomically in one transaction (no partial-write split-brain).
// - Agents + O(1) SHA-256 token lookup index (`ws_agent_tokens`) committed atomically with agent writes.
// - Workspace metadata (`settings`, `profiles`, `jobDefaults`, `savedServices`).
// - Memory notes + config + FTS5 full-text index (`memory_notes`, `memory_notes_fts`, `memory_config`).
//
// All mutations run synchronously inside `runWorkspaceTransaction` on the shared `workspace.db` handle.

import { openUnifiedWorkspaceDb, runWorkspaceTransaction } from './workspace-db.mjs';

export const WORKSPACE_LEDGER_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS ws_connections (
  id TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  service_key TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  data_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_connections_pos ON ws_connections(position);

CREATE TABLE IF NOT EXISTS ws_catalogs (
  conn_id TEXT PRIMARY KEY,
  data_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ws_agents (
  id TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  oauth_client_id TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  data_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_agents_pos ON ws_agents(position);
CREATE INDEX IF NOT EXISTS idx_ws_agents_oauth ON ws_agents(oauth_client_id);

CREATE TABLE IF NOT EXISTS ws_agent_tokens (
  hash TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  oauth_client_id TEXT,
  expires_at INTEGER,
  agent_expires_at INTEGER,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_agent_tokens_agent ON ws_agent_tokens(agent_id);

CREATE TABLE IF NOT EXISTS ws_meta (
  key TEXT PRIMARY KEY,
  data_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
`;

export const MEMORY_LEDGER_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS memory_notes (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL,
  profile TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'fact',
  pinned INTEGER NOT NULL DEFAULT 0,
  archived INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_memory_notes_key_profile ON memory_notes(key, profile);
CREATE INDEX IF NOT EXISTS idx_memory_notes_live ON memory_notes(archived, pinned, updated_at);

CREATE TABLE IF NOT EXISTS memory_config (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  data_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS memory_notes_fts USING fts5(
  id UNINDEXED,
  title,
  key,
  kind,
  tags,
  content,
  tokenize='unicode61'
);
`;

function openStoreDb(dir) {
  return openUnifiedWorkspaceDb(dir, { initSql: WORKSPACE_LEDGER_SCHEMA_SQL });
}

function openMemoryDb(dir) {
  return openUnifiedWorkspaceDb(dir, { initSql: MEMORY_LEDGER_SCHEMA_SQL });
}

function safeParseJson(raw, fallback = null) {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export function extractAgentTokenRows(agents, now = Date.now()) {
  const rows = [];
  const seen = new Set();
  for (const agent of Array.isArray(agents) ? agents : []) {
    if (!agent || typeof agent !== 'object' || !agent.id) continue;
    const enabled = agent.enabled !== false ? 1 : 0;
    const oauthClientId = typeof agent.oauthClientId === 'string' && agent.oauthClientId ? agent.oauthClientId : null;
    const expiries = agent.tokenExpiries && typeof agent.tokenExpiries === 'object' ? agent.tokenExpiries : null;
    const agentExpMs = agent.ephemeral && agent.expiresAt ? Date.parse(agent.expiresAt) : NaN;
    const agentExpiresAt = Number.isFinite(agentExpMs) ? Math.floor(agentExpMs) : null;
    const hashes = [];
    if (typeof agent.tokenHash === 'string' && agent.tokenHash) hashes.push(agent.tokenHash);
    if (Array.isArray(agent.tokenHashes)) {
      for (const h of agent.tokenHashes) {
        if (typeof h === 'string' && h && !hashes.includes(h)) hashes.push(h);
      }
    }
    for (const hash of hashes) {
      if (seen.has(hash)) continue;
      seen.add(hash);
      const exp = expiries ? Number(expiries[hash]) : NaN;
      const expiresAt = Number.isFinite(exp) ? Math.floor(exp) : null;
      rows.push({
        hash,
        agentId: agent.id,
        enabled,
        oauthClientId,
        expiresAt,
        agentExpiresAt,
        updatedAt: now,
      });
    }
  }
  return rows;
}

/**
 * Commits normalized hot workspace config + any changed/removed catalogs + O(1) agent token rows
 * inside a single atomic `workspace.db` transaction.
 */
export function syncWorkspaceLedger(dir, config, {
  catalogUpdates = null, // Map<connId, catalogObj>
  catalogDeletes = null, // Iterable<connId>
  statKey = '',
  now = Date.now(),
} = {}) {
  if (!dir || !config || typeof config !== 'object') return;
  openStoreDb(dir);
  runWorkspaceTransaction(dir, (db) => {
    db.exec(WORKSPACE_LEDGER_SCHEMA_SQL);

    // 1. Connections
    const mcps = Array.isArray(config.mcps) ? config.mcps : [];
    db.exec('DELETE FROM ws_connections');
    const insConn = db.prepare(
      'INSERT INTO ws_connections (id, position, service_key, enabled, data_json, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
    );
    for (let i = 0; i < mcps.length; i += 1) {
      const m = mcps[i];
      if (!m || !m.id) continue;
      insConn.run(
        m.id,
        i,
        typeof m.serviceKey === 'string' ? m.serviceKey : '',
        m.enabled === false ? 0 : 1,
        JSON.stringify(m),
        now,
      );
    }

    // 2. Catalog updates / deletes (atomic with connection rows!)
    if (catalogUpdates && catalogUpdates.size > 0) {
      const upsertCat = db.prepare(`
        INSERT INTO ws_catalogs (conn_id, data_json, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(conn_id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at
      `);
      for (const [connId, catalog] of catalogUpdates.entries()) {
        upsertCat.run(connId, JSON.stringify(catalog), now);
      }
    }
    if (catalogDeletes) {
      const delCat = db.prepare('DELETE FROM ws_catalogs WHERE conn_id = ?');
      for (const connId of catalogDeletes) {
        delCat.run(connId);
      }
    }

    // 3. Agents + O(1) token hash table (atomic with agent state!)
    const agents = Array.isArray(config.agents) ? config.agents : [];
    db.exec('DELETE FROM ws_agents');
    const insAgent = db.prepare(
      'INSERT INTO ws_agents (id, position, oauth_client_id, enabled, data_json, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
    );
    for (let i = 0; i < agents.length; i += 1) {
      const a = agents[i];
      if (!a || !a.id) continue;
      insAgent.run(
        a.id,
        i,
        typeof a.oauthClientId === 'string' && a.oauthClientId ? a.oauthClientId : null,
        a.enabled === false ? 0 : 1,
        JSON.stringify(a),
        now,
      );
    }

    const tokenRows = extractAgentTokenRows(agents, now);
    db.exec('DELETE FROM ws_agent_tokens');
    const insTok = db.prepare(`
      INSERT INTO ws_agent_tokens (hash, agent_id, enabled, oauth_client_id, expires_at, agent_expires_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of tokenRows) {
      insTok.run(r.hash, r.agentId, r.enabled, r.oauthClientId, r.expiresAt, r.agentExpiresAt, r.updatedAt);
    }

    // 4. Meta blobs (settings, profiles, jobDefaults, savedServices, config_stat)
    const upsertMeta = db.prepare(`
      INSERT INTO ws_meta (key, data_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at
    `);
    upsertMeta.run('settings', JSON.stringify(config.settings || {}), now);
    upsertMeta.run('profiles', JSON.stringify(config.profiles || []), now);
    upsertMeta.run('jobDefaults', JSON.stringify(config.jobDefaults || []), now);
    upsertMeta.run('savedServices', JSON.stringify(config.savedServices || []), now);
    if (statKey) upsertMeta.run('config_stat', JSON.stringify(statKey), now);
  });
}

export function upsertCatalogInLedger(dir, connId, catalog, now = Date.now()) {
  if (!dir || !connId) return;
  openStoreDb(dir);
  runWorkspaceTransaction(dir, (db) => {
    db.exec(WORKSPACE_LEDGER_SCHEMA_SQL);
    db.prepare(`
      INSERT INTO ws_catalogs (conn_id, data_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(conn_id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at
    `).run(connId, JSON.stringify(catalog), now);
  });
}

export function deleteCatalogFromLedger(dir, connId) {
  if (!dir || !connId) return;
  openStoreDb(dir);
  runWorkspaceTransaction(dir, (db) => {
    db.exec(WORKSPACE_LEDGER_SCHEMA_SQL);
    db.prepare('DELETE FROM ws_catalogs WHERE conn_id = ?').run(connId);
  });
}

/** O(1) read of one connection's catalog from `workspace.db`, or null if absent. */
export function readCatalogFromLedger(dir, connId) {
  if (!dir || !connId) return null;
  const db = openStoreDb(dir);
  const row = db.prepare('SELECT data_json FROM ws_catalogs WHERE conn_id = ?').get(connId);
  return row ? safeParseJson(row.data_json, null) : null;
}

/** Single-query batch read of all connection catalogs from `workspace.db` (replaces N file stats). */
export function readAllCatalogsFromLedger(dir) {
  const out = new Map();
  if (!dir) return out;
  const db = openStoreDb(dir);
  const rows = db.prepare('SELECT conn_id, data_json FROM ws_catalogs').all();
  for (const row of rows) {
    const parsed = safeParseJson(row.data_json, null);
    if (parsed) out.set(row.conn_id, parsed);
  }
  return out;
}

/**
 * O(1) lookup of an agent by SHA-256 token hash inside `workspace.db`.
 * Enforces token expiry and ephemeral agent expiry. Returns parsed agent object or null.
 */
export function findAgentByTokenHashInLedger(dir, hash, { now = Date.now(), includeDisabled = false } = {}) {
  if (!dir || typeof hash !== 'string' || !hash) return null;
  const db = openStoreDb(dir);
  const row = db.prepare(`
    SELECT t.enabled AS tok_enabled, t.expires_at, t.agent_expires_at, a.data_json
    FROM ws_agent_tokens t
    JOIN ws_agents a ON a.id = t.agent_id
    WHERE t.hash = ?
  `).get(hash);
  if (!row) return null;
  if (!includeDisabled && row.tok_enabled === 0) return null;
  if (row.expires_at !== null && Number.isFinite(row.expires_at) && row.expires_at <= now) return null;
  if (row.agent_expires_at !== null && Number.isFinite(row.agent_expires_at) && row.agent_expires_at <= now) return null;
  return safeParseJson(row.data_json, null);
}

/** Reads the `ws_meta` stat marker last synced from `config.json`. */
export function readLedgerConfigStat(dir) {
  if (!dir) return '';
  const db = openStoreDb(dir);
  const row = db.prepare("SELECT data_json FROM ws_meta WHERE key = 'config_stat'").get();
  return row ? String(safeParseJson(row.data_json, '') || '') : '';
}

/* ---------------- Memory Notes Ledger + FTS5 ---------------- */

function insertMemoryFtsRow(stmt, note) {
  const tags = Array.isArray(note.tags) ? note.tags.join(' ') : '';
  stmt.run(
    note.id,
    String(note.title || ''),
    String(note.key || ''),
    String(note.kind || ''),
    tags,
    String(note.content || ''),
  );
}

export function syncMemoryLedger(dir, notes, config) {
  if (!dir) return;
  openMemoryDb(dir);
  const now = new Date().toISOString();
  runWorkspaceTransaction(dir, (db) => {
    db.exec(MEMORY_LEDGER_SCHEMA_SQL);
    db.exec('DELETE FROM memory_notes');
    db.exec('DELETE FROM memory_notes_fts');
    const insNote = db.prepare(`
      INSERT INTO memory_notes (id, key, profile, kind, pinned, archived, updated_at, data_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const insFts = db.prepare(`
      INSERT INTO memory_notes_fts (id, title, key, kind, tags, content)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const note of Array.isArray(notes) ? notes : []) {
      if (!note || !note.id) continue;
      insNote.run(
        note.id,
        String(note.key || ''),
        typeof note.profile === 'string' ? note.profile : '',
        String(note.kind || 'fact'),
        note.pinned ? 1 : 0,
        note.archived ? 1 : 0,
        String(note.updatedAt || now),
        JSON.stringify(note),
      );
      insertMemoryFtsRow(insFts, note);
    }
    db.prepare(`
      INSERT INTO memory_config (singleton, data_json, updated_at)
      VALUES (1, ?, ?)
      ON CONFLICT(singleton) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at
    `).run(JSON.stringify(config || {}), now);
  });
}

export function upsertMemoryNoteInLedger(dir, note, config = null) {
  if (!dir || !note?.id) return;
  openMemoryDb(dir);
  const now = new Date().toISOString();
  runWorkspaceTransaction(dir, (db) => {
    db.exec(MEMORY_LEDGER_SCHEMA_SQL);
    db.prepare(`
      INSERT INTO memory_notes (id, key, profile, kind, pinned, archived, updated_at, data_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        key = excluded.key,
        profile = excluded.profile,
        kind = excluded.kind,
        pinned = excluded.pinned,
        archived = excluded.archived,
        updated_at = excluded.updated_at,
        data_json = excluded.data_json
    `).run(
      note.id,
      String(note.key || ''),
      typeof note.profile === 'string' ? note.profile : '',
      String(note.kind || 'fact'),
      note.pinned ? 1 : 0,
      note.archived ? 1 : 0,
      String(note.updatedAt || now),
      JSON.stringify(note),
    );
    db.prepare('DELETE FROM memory_notes_fts WHERE id = ?').run(note.id);
    insertMemoryFtsRow(
      db.prepare('INSERT INTO memory_notes_fts (id, title, key, kind, tags, content) VALUES (?, ?, ?, ?, ?, ?)'),
      note,
    );
    if (config) {
      db.prepare(`
        INSERT INTO memory_config (singleton, data_json, updated_at)
        VALUES (1, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at
      `).run(JSON.stringify(config), now);
    }
  });
}

export function deleteMemoryNoteInLedger(dir, noteId) {
  if (!dir || !noteId) return;
  openMemoryDb(dir);
  runWorkspaceTransaction(dir, (db) => {
    db.exec(MEMORY_LEDGER_SCHEMA_SQL);
    db.prepare('DELETE FROM memory_notes WHERE id = ?').run(noteId);
    db.prepare('DELETE FROM memory_notes_fts WHERE id = ?').run(noteId);
  });
}

export function updateMemoryConfigInLedger(dir, config) {
  if (!dir) return;
  openMemoryDb(dir);
  const now = new Date().toISOString();
  runWorkspaceTransaction(dir, (db) => {
    db.exec(MEMORY_LEDGER_SCHEMA_SQL);
    db.prepare(`
      INSERT INTO memory_config (singleton, data_json, updated_at)
      VALUES (1, ?, ?)
      ON CONFLICT(singleton) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at
    `).run(JSON.stringify(config || {}), now);
  });
}

/** O(1) indexed lookup of candidate notes matching id or key in `workspace.db`. */
export function findMemoryNotesByIdOrKeyInLedger(dir, idOrKey, sluggedKey = '') {
  if (!dir || !idOrKey) return [];
  const db = openMemoryDb(dir);
  const rows = sluggedKey && sluggedKey !== idOrKey
    ? db.prepare('SELECT data_json FROM memory_notes WHERE archived = 0 AND (id = ? OR key = ? OR key = ?)').all(idOrKey, idOrKey, sluggedKey)
    : db.prepare('SELECT data_json FROM memory_notes WHERE archived = 0 AND (id = ? OR key = ?)').all(idOrKey, idOrKey);
  return rows.map((r) => safeParseJson(r.data_json, null)).filter(Boolean);
}

/** O(1) lookup of the live note for `(key, profile)`. */
export function findMemoryNoteForKeyInLedger(dir, key, profile) {
  if (!dir || !key) return null;
  const db = openMemoryDb(dir);
  const cleanProfile = typeof profile === 'string' ? profile : '';
  const row = db.prepare(
    'SELECT data_json FROM memory_notes WHERE archived = 0 AND key = ? AND profile = ? LIMIT 1',
  ).get(key, cleanProfile);
  return row ? safeParseJson(row.data_json, null) : null;
}

/** Reads all memory notes from `workspace.db`, optionally filtered by archived/kind. */
export function readMemoryNotesFromLedger(dir, { includeArchived = false, kind = '' } = {}) {
  if (!dir) return [];
  const db = openMemoryDb(dir);
  const clauses = [];
  const params = [];
  if (!includeArchived) clauses.push('archived = 0');
  if (kind) {
    clauses.push('kind = ?');
    params.push(kind);
  }
  const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db.prepare(`SELECT data_json FROM memory_notes ${where}`).all(...params);
  return rows.map((r) => safeParseJson(r.data_json, null)).filter(Boolean);
}
