// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Token routes of a hosted Loop: which signed-in workspace holds a token (by its hash).
//
// A hosted Loop must find the workspace of a bearer token before it can check the token. Before
// this index, a token that was not in memory made the server read the config file of every user
// workspace. The index keeps the routes in SQLite (`hub.db`), so a lookup is one key read, and a
// rescan reads only the workspace files that changed since the last scan.
//
// A route is a hint for routing only. The workspace still checks the token itself, so a stale
// route can never let a token in; it can only send it to a workspace that refuses it.
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { hashAgentToken, isLoopToken } from '../agents.mjs';
import { openWorkspaceDb } from './workspace-db.mjs';

const WS_RE = /^[0-9a-f]{64}$/;
const FULL_RESCAN_MS = 10 * 60 * 1000;

export const HUB_DB_FILENAME = 'hub.db';
// A route that was learned from a fresh token but that no workspace file confirmed after this long
// is dropped at the next rescan of its workspace.
const REMEMBER_GRACE_MS = 10 * 60 * 1000;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS token_routes (
  kind TEXT NOT NULL,
  hash TEXT NOT NULL,
  workspace TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'enabled',
  extra TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'scan',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (kind, hash)
);
CREATE INDEX IF NOT EXISTS token_routes_workspace ON token_routes(kind, workspace);
CREATE TABLE IF NOT EXISTS token_scan_files (
  kind TEXT NOT NULL,
  workspace TEXT NOT NULL,
  mtime_ms REAL NOT NULL,
  size INTEGER NOT NULL,
  PRIMARY KEY (kind, workspace)
);
CREATE TABLE IF NOT EXISTS credentials (
  hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'agent',
  workspace TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  family_id TEXT NOT NULL DEFAULT '',
  expires_at INTEGER,
  revoked_at INTEGER,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS credentials_workspace ON credentials(workspace, kind);
CREATE INDEX IF NOT EXISTS credentials_family ON credentials(family_id);
`;

export class TokenIndex {
  constructor(dir) {
    this.dbFile = path.join(path.resolve(dir), HUB_DB_FILENAME);
  }

  _db() {
    return openWorkspaceDb(this.dbFile, { initSql: SCHEMA_SQL });
  }

  /** The route of a token hash, or null: { workspace, state, extra }. */
  get(kind, hash) {
    const row = this._db()
      .prepare('SELECT workspace, state, extra FROM token_routes WHERE kind = ? AND hash = ?')
      .get(String(kind), String(hash));
    return row ? { workspace: row.workspace, state: row.state, extra: row.extra } : null;
  }

  /** A token that was just issued: route it at once, before any file shows it. */
  remember(kind, hash, workspace, { state = 'enabled', extra = '', now = Date.now() } = {}) {
    this._db().prepare(`
      INSERT INTO token_routes (kind, hash, workspace, state, extra, source, updated_at)
      VALUES (?, ?, ?, ?, ?, 'remember', ?)
      ON CONFLICT(kind, hash) DO UPDATE SET workspace = excluded.workspace, state = excluded.state,
        extra = excluded.extra, updated_at = excluded.updated_at
    `).run(String(kind), String(hash), String(workspace), String(state), String(extra), now);
  }

  forget(kind, hash) {
    const db = this._db();
    db.prepare('DELETE FROM token_routes WHERE kind = ? AND hash = ?').run(String(kind), String(hash));
    db.prepare('UPDATE credentials SET revoked_at = ? WHERE kind = ? AND hash = ? AND revoked_at IS NULL')
      .run(Date.now(), String(kind), String(hash));
  }

  /** Atomically records a credential in both `credentials` and `token_routes`. */
  rememberCredential({
    hash,
    kind = 'agent',
    workspace,
    agentId = '',
    familyId = '',
    expiresAt = null,
    state = 'enabled',
    now = Date.now(),
  }) {
    const db = this._db();
    const k = String(kind);
    const h = String(hash);
    const ws = String(workspace);
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`
        INSERT INTO credentials (hash, kind, workspace, agent_id, family_id, expires_at, revoked_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
        ON CONFLICT(hash) DO UPDATE SET
          kind = excluded.kind,
          workspace = excluded.workspace,
          agent_id = excluded.agent_id,
          family_id = excluded.family_id,
          expires_at = excluded.expires_at,
          revoked_at = NULL,
          updated_at = excluded.updated_at
      `).run(h, k, ws, String(agentId || ''), String(familyId || ''), expiresAt ?? null, now);
      db.prepare(`
        INSERT INTO token_routes (kind, hash, workspace, state, extra, source, updated_at)
        VALUES (?, ?, ?, ?, ?, 'remember', ?)
        ON CONFLICT(kind, hash) DO UPDATE SET workspace = excluded.workspace, state = excluded.state,
          extra = excluded.extra, updated_at = excluded.updated_at
      `).run(k, h, ws, String(state), String(agentId || ''), now);
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  }

  /** Atomically revokes one credential hash (or an entire token family) across `credentials` and `token_routes`. */
  revokeCredential({ hash = null, familyId = null, agentId = null, workspace = null, kind = 'agent', now = Date.now() } = {}) {
    const db = this._db();
    const k = String(kind);
    db.exec('BEGIN IMMEDIATE');
    try {
      if (hash) {
        const h = String(hash);
        db.prepare('UPDATE credentials SET revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE hash = ?').run(now, now, h);
        db.prepare('DELETE FROM token_routes WHERE kind = ? AND hash = ?').run(k, h);
      } else if (familyId) {
        const fam = String(familyId);
        const rows = db.prepare('SELECT hash FROM credentials WHERE family_id = ?').all(fam);
        db.prepare('UPDATE credentials SET revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE family_id = ?').run(now, now, fam);
        const del = db.prepare('DELETE FROM token_routes WHERE kind = ? AND hash = ?');
        for (const r of rows) del.run(k, r.hash);
      } else if (agentId && workspace) {
        const rows = db.prepare('SELECT hash FROM credentials WHERE workspace = ? AND agent_id = ?').all(String(workspace), String(agentId));
        db.prepare('UPDATE credentials SET revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE workspace = ? AND agent_id = ?')
          .run(now, now, String(workspace), String(agentId));
        const del = db.prepare('DELETE FROM token_routes WHERE kind = ? AND hash = ?');
        for (const r of rows) del.run(k, r.hash);
      }
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  }

  getCredential(hash) {
    const row = this._db()
      .prepare('SELECT hash, kind, workspace, agent_id, family_id, expires_at, revoked_at FROM credentials WHERE hash = ?')
      .get(String(hash));
    if (!row) return null;
    return {
      hash: row.hash,
      kind: row.kind,
      workspace: row.workspace,
      agentId: row.agent_id,
      familyId: row.family_id,
      expiresAt: row.expires_at,
      revokedAt: row.revoked_at,
    };
  }

  /** The size and time of the workspace file at the last scan, or null. */
  fileState(kind, workspace) {
    const row = this._db()
      .prepare('SELECT mtime_ms, size FROM token_scan_files WHERE kind = ? AND workspace = ?')
      .get(String(kind), String(workspace));
    return row ? { mtimeMs: row.mtime_ms, size: row.size } : null;
  }

  /**
   * Replaces the routes of one workspace with the routes from its file, in one transaction.
   * `entries`: [{ hash, state?, extra? }]. Fresh routes from remember() stay for a short time.
   */
  reindexWorkspace(kind, workspace, entries, file, now = Date.now()) {
    const db = this._db();
    const k = String(kind);
    const ws = String(workspace);
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`DELETE FROM token_routes WHERE kind = ? AND workspace = ?
        AND (source = 'scan' OR updated_at < ?)`).run(k, ws, now - REMEMBER_GRACE_MS);
      const put = db.prepare(`
        INSERT INTO token_routes (kind, hash, workspace, state, extra, source, updated_at)
        VALUES (?, ?, ?, ?, ?, 'scan', ?)
        ON CONFLICT(kind, hash) DO UPDATE SET workspace = excluded.workspace, state = excluded.state,
          extra = excluded.extra, source = 'scan', updated_at = excluded.updated_at
      `);
      for (const entry of entries) {
        if (!entry || typeof entry.hash !== 'string' || !entry.hash) continue;
        put.run(k, entry.hash, ws, String(entry.state || 'enabled'), String(entry.extra || ''), now);
      }
      if (file) {
        db.prepare(`
          INSERT INTO token_scan_files (kind, workspace, mtime_ms, size) VALUES (?, ?, ?, ?)
          ON CONFLICT(kind, workspace) DO UPDATE SET mtime_ms = excluded.mtime_ms, size = excluded.size
        `).run(k, ws, Number(file.mtimeMs) || 0, Number(file.size) || 0);
      } else {
        db.prepare('DELETE FROM token_scan_files WHERE kind = ? AND workspace = ?').run(k, ws);
      }
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
  }

  /** Drops the routes and scan state of every workspace of `kind` that is not in `keep`. */
  dropWorkspacesNotIn(kind, keep) {
    const db = this._db();
    const k = String(kind);
    const known = db.prepare('SELECT DISTINCT workspace FROM token_scan_files WHERE kind = ?').all(k).map((r) => r.workspace);
    const routed = db.prepare("SELECT DISTINCT workspace FROM token_routes WHERE kind = ? AND source = 'scan'").all(k).map((r) => r.workspace);
    const gone = [...new Set([...known, ...routed])].filter((ws) => !keep.has(ws));
    if (gone.length === 0) return 0;
    db.exec('BEGIN IMMEDIATE');
    try {
      const dropRoutes = db.prepare("DELETE FROM token_routes WHERE kind = ? AND workspace = ? AND source = 'scan'");
      const dropFile = db.prepare('DELETE FROM token_scan_files WHERE kind = ? AND workspace = ?');
      for (const ws of gone) {
        dropRoutes.run(k, ws);
        dropFile.run(k, ws);
      }
      db.exec('COMMIT');
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw err;
    }
    return gone.length;
  }
}

// Finds the signed-in workspace of an agent token in a hosted Loop. The routes live in an index
// (hub.db); a token that the index does not know makes a rescan that reads only workspace config
// files that changed (at most once in `rescanMs`, and fully every 10 minutes).
export class TokenRouter {
  constructor(usersDir, { rescanMs = 3000, hubDir = usersDir } = {}) {
    this.usersDir = path.resolve(usersDir);
    this.rescanMs = rescanMs;
    this.index = new TokenIndex(hubDir);
    this.lastScan = 0;
    this.lastFullScan = 0;
    this._scan = null;
  }

  remember(token, workspaceId, meta = {}) {
    if (typeof token === 'string' && WS_RE.test(String(workspaceId || ''))) {
      const hash = hashAgentToken(token);
      if (meta && (meta.agentId || meta.familyId || meta.expiresAt !== undefined)) {
        this.index.rememberCredential({
          hash,
          kind: 'agent',
          workspace: workspaceId,
          agentId: meta.agentId || '',
          familyId: meta.familyId || '',
          expiresAt: meta.expiresAt ?? null,
        });
      } else {
        this.index.remember('agent', hash, workspaceId);
      }
    }
  }

  forget(token) {
    if (typeof token === 'string' && token) {
      this.index.revokeCredential({ hash: hashAgentToken(token), kind: 'agent' });
    }
  }

  forgetHash(hash) {
    if (typeof hash === 'string' && hash) {
      this.index.revokeCredential({ hash, kind: 'agent' });
    }
  }

  forgetAgent(workspaceId, agentId) {
    if (WS_RE.test(String(workspaceId || '')) && typeof agentId === 'string' && agentId) {
      this.index.revokeCredential({ workspace: workspaceId, agentId, kind: 'agent' });
    }
  }

  async _rescan() {
    const now = Date.now();
    const full = now - this.lastFullScan >= FULL_RESCAN_MS;
    let dirs = [];
    try {
      dirs = await readdir(this.usersDir);
    } catch {
      dirs = [];
    }
    const seen = new Set();
    for (const id of dirs) {
      if (!WS_RE.test(id)) continue;
      seen.add(id);
      const file = path.join(this.usersDir, id, 'config.json');
      let info;
      try {
        info = await stat(file);
      } catch {
        this.index.reindexWorkspace('agent', id, [], null);
        continue;
      }
      const prev = this.index.fileState('agent', id);
      if (!full && prev && prev.mtimeMs === info.mtimeMs && prev.size === info.size) continue;
      let cfg;
      try {
        cfg = JSON.parse(await readFile(file, 'utf8'));
      } catch {
        continue;
      }
      const entries = [];
      for (const agent of Array.isArray(cfg?.agents) ? cfg.agents : []) {
        const enabled = agent.enabled !== false;
        if (!enabled && !agent.oauthClientId) continue;
        const state = enabled ? 'enabled' : 'disabled_oauth';
        if (typeof agent.tokenHash === 'string') entries.push({ hash: agent.tokenHash, state });
        for (const hash of Array.isArray(agent.tokenHashes) ? agent.tokenHashes : []) {
          if (typeof hash === 'string') entries.push({ hash, state });
        }
      }
      this.index.reindexWorkspace('agent', id, entries, { mtimeMs: info.mtimeMs, size: info.size });
    }
    this.index.dropWorkspacesNotIn('agent', seen);
    this.lastScan = Date.now();
    if (full) this.lastFullScan = this.lastScan;
  }

  _routeOf(hash, includeDisabledOAuth) {
    const route = this.index.get('agent', hash);
    if (!route) return null;
    if (route.state === 'enabled') return route.workspace;
    if (route.state === 'disabled_oauth' && includeDisabledOAuth) return route.workspace;
    return null;
  }

  async resolve(token, { includeDisabledOAuth = false } = {}) {
    if (!isLoopToken(token)) return null;
    const hash = hashAgentToken(token);
    const known = this._routeOf(hash, includeDisabledOAuth);
    if (known) return known;
    if (Date.now() - this.lastScan >= this.rescanMs) {
      if (!this._scan) this._scan = this._rescan().finally(() => { this._scan = null; });
      await this._scan;
    }
    return this._routeOf(hash, includeDisabledOAuth);
  }
}
