// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// SQLite WAL Activity log with 30-day retention, a row cap (limitOf('activityRows')), unique call_ reference IDs,
// and structured filters (agents, people, vault, approvals, stopped, before, exact callId).
// Arguments and secret values are never stored. The few facts of a call (lib/activity-facts.mjs: who, what and how
// much) are stored only while the owner has that on, only in the database, and go when the owner turns it off.

import { randomBytes } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync } from 'node:fs';
import path from 'node:path';
import { openUnifiedWorkspaceDb, workspaceDbPath } from './storage/workspace-db.mjs';
import { defaultDataDir } from './vault.mjs';
import { limitOf } from './limits.mjs';

const RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const PRUNE_EVERY_WRITES = 100;
// The JSON-lines mirror (activity.jsonl) moves to activity.jsonl.1 at this size, so it never grows
// without end; one older copy is kept.
export const ACTIVITY_MIRROR_MAX_BYTES = 16 * 1024 * 1024;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS activity_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id TEXT NOT NULL,
  at TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  agent_name TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  connection_id TEXT NOT NULL DEFAULT '',
  account TEXT NOT NULL DEFAULT '',
  tool TEXT NOT NULL DEFAULT '',
  tool_kind TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT 'ok',
  ok INTEGER NOT NULL DEFAULT 1,
  ms INTEGER,
  vault_key TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  extra_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_activity_at ON activity_log(at DESC, seq DESC);
CREATE INDEX IF NOT EXISTS idx_activity_agent ON activity_log(agent_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_activity_call_id ON activity_log(call_id);
CREATE INDEX IF NOT EXISTS idx_activity_outcome ON activity_log(outcome, seq DESC);
`;

// Who answered an approval, and where (the History rows of frame E). The label of the answer gives the place.
const ANSWER_PLACES = Object.freeze({
  'Owner (dashboard)': { answeredBy: 'owner', via: 'dashboard' },
  'Owner (text)': { answeredBy: 'owner', via: 'text' },
  'Owner (client app)': { answeredBy: 'owner', via: 'app' },
});
const ANSWER_METHODS = new Set(['approval/approve', 'approval/deny', 'approval/always-allow']);
const APPROVAL_ID_IN_TARGET = /\((apr_[0-9a-f]{12})\)\s*$/;
const MAX_REMEMBERED_ANSWERS = 500;

export function generateCallId() {
  return `call_${randomBytes(7).toString('hex')}`;
}

function deriveOutcome(entry) {
  if (typeof entry?.outcome === 'string' && ['ok', 'error', 'blocked', 'waiting'].includes(entry.outcome)) {
    return entry.outcome;
  }
  if (entry?.ok === false) {
    const err = String(entry?.error || '').toLowerCase();
    if (/block|denied|policy|access_set|rate_limit|local_only|sink_mismatch|not shared|account_choice/.test(err)) {
      return 'blocked';
    }
    return 'error';
  }
  return 'ok';
}

function rowToEntry(row) {
  if (!row) return null;
  let extra = {};
  if (row.extra_json) {
    try { extra = JSON.parse(row.extra_json); } catch { extra = {}; }
  }
  return {
    ...extra,
    callId: row.call_id,
    at: row.at,
    agentId: row.agent_id || null,
    agentName: row.agent_name || undefined,
    method: row.method || undefined,
    target: row.target || undefined,
    ...(row.connection_id ? { connectionId: row.connection_id } : {}),
    ...(row.account ? { account: row.account } : {}),
    ...(row.tool ? { tool: row.tool } : {}),
    ...(row.tool_kind ? { toolKind: row.tool_kind } : {}),
    outcome: row.outcome || (row.ok ? 'ok' : 'error'),
    ok: Boolean(row.ok),
    ...(row.ms !== null && row.ms !== undefined ? { ms: Number(row.ms) } : {}),
    ...(row.vault_key ? { vaultKey: row.vault_key } : {}),
    ...(row.error ? { error: row.error } : {}),
  };
}

export class ActivityLog {
  constructor(dir = defaultDataDir(), { writeMirror = true, retentionDays = null, maxRows = null, onFirstToolCall = null, keepsFacts = null } = {}) {
    this.dir = dir;
    this.file = path.join(dir, 'activity.jsonl');
    this.dbFile = workspaceDbPath(dir);
    this.writeMirror = writeMirror !== false;
    this.retentionMs = Number.isFinite(Number(retentionDays)) && Number(retentionDays) > 0
      ? Number(retentionDays) * 24 * 60 * 60 * 1000
      : RETENTION_MS;
    this.maxRows = Number.isFinite(Number(maxRows)) && Number(maxRows) > 0 ? Math.trunc(Number(maxRows)) : null;
    this.onFirstToolCall = typeof onFirstToolCall === 'function' ? onFirstToolCall : null;
    this.keepsFacts = typeof keepsFacts === 'function' ? keepsFacts : () => false;
    this.lastSeen = new Map(); // agentId -> ISO timestamp of last request of any kind
    this._queue = Promise.resolve();
    this._listeners = new Set();
    this._migrated = false;
    this._writesSincePrune = 0;
  }

  _db() {
    const db = openUnifiedWorkspaceDb(this.dir, {
      initSql: SCHEMA_SQL,
      legacyFile: 'activity.db',
      tables: ['activity_log'],
    });
    if (!this._migrated) {
      this._migrated = true;
      this._migrateLegacyJsonl(db);
      this._hydrateLastSeen(db);
    }
    return db;
  }

  _migrateLegacyJsonl(db) {
    try {
      const count = db.prepare('SELECT COUNT(*) AS n FROM activity_log').get()?.n || 0;
      if (count > 0 || !existsSync(this.file)) return;
      const raw = readFileSync(this.file, 'utf8');
      const lines = raw.split('\n').filter(Boolean).slice(-limitOf('activityRows'));
      const insert = db.prepare(`
        INSERT INTO activity_log (
          call_id, at, agent_id, agent_name, method, target, connection_id, account,
          tool, tool_kind, outcome, ok, ms, vault_key, error, extra_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line);
          if (!parsed || typeof parsed !== 'object') continue;
          const full = this._normalizeEntry(parsed);
          this._insertRow(insert, full);
        } catch {
          // Skip corrupt legacy line.
        }
      }
    } catch {
      // Never fail startup on legacy activity import.
    }
  }

  _hydrateLastSeen(db) {
    try {
      const rows = db.prepare(`
        SELECT agent_id, MAX(at) AS last_at
        FROM activity_log
        WHERE agent_id != ''
        GROUP BY agent_id
      `).all();
      for (const r of rows) {
        if (r.agent_id && r.last_at) this.lastSeen.set(r.agent_id, r.last_at);
      }
    } catch {
      // Ignore read errors.
    }
  }

  // answeredBy and via for an answer to an approval, and for the use of that answer (approval/consume). Entries
  // from before this change have neither field.
  _answerFields(entry) {
    const method = typeof entry?.method === 'string' ? entry.method : '';
    if (!method.startsWith('approval/')) return {};
    if (typeof entry.answeredBy === 'string' && typeof entry.via === 'string') return { answeredBy: entry.answeredBy, via: entry.via };
    const approvalId = typeof entry.target === 'string' ? entry.target.match(APPROVAL_ID_IN_TARGET)?.[1] || '' : '';
    if (ANSWER_METHODS.has(method)) {
      const place = ANSWER_PLACES[entry.agentName];
      if (!place) return {};
      if (approvalId && entry.ok !== false) {
        if (!this._answers) this._answers = new Map();
        this._answers.delete(approvalId);
        this._answers.set(approvalId, place);
        if (this._answers.size > MAX_REMEMBERED_ANSWERS) this._answers.delete(this._answers.keys().next().value);
      }
      return { ...place };
    }
    if (method !== 'approval/consume' || !approvalId) return {};
    const known = this._answers?.get(approvalId);
    if (known) return { ...known };
    // After a restart: the answer row in the log.
    try {
      const row = this._db()
        .prepare("SELECT extra_json FROM activity_log WHERE method IN ('approval/approve', 'approval/always-allow') AND target LIKE ? ORDER BY seq DESC LIMIT 1")
        .get(`%(${approvalId})`);
      const extra = row?.extra_json ? JSON.parse(row.extra_json) : null;
      if (extra && typeof extra.answeredBy === 'string' && typeof extra.via === 'string') return { answeredBy: extra.answeredBy, via: extra.via };
    } catch {
      // No answer row: the entry has no answeredBy.
    }
    return {};
  }

  _normalizeEntry(entry) {
    const at = typeof entry?.at === 'string' && entry.at ? entry.at : new Date().toISOString();
    const callId = typeof entry?.callId === 'string' && entry.callId.trim() ? entry.callId.trim() : generateCallId();
    const ok = entry?.ok !== undefined ? Boolean(entry.ok) : true;
    const outcome = deriveOutcome({ ...entry, ok });
    let connectionId = typeof entry?.connectionId === 'string' ? entry.connectionId : '';
    let tool = typeof entry?.tool === 'string' ? entry.tool : '';
    // "stripe__create_charge", or "STRIPE_KEY → stripe__create_charge" for the use of a secret.
    const name = typeof entry?.target === 'string' ? entry.target.split('→').pop().trim() : '';
    if (!connectionId && !tool && name.includes('__')) {
      const sep = name.indexOf('__');
      connectionId = name.slice(0, sep);
      tool = name.slice(sep + 2).split(/\s+/)[0];
    }
    let vaultKey = typeof entry?.vaultKey === 'string' ? entry.vaultKey : '';
    if (!vaultKey && String(entry?.method || '').startsWith('secret/') && typeof entry?.target === 'string') {
      vaultKey = entry.target.split(/\s*→\s*/)[0].trim().slice(0, 100);
    }
    return {
      ...entry,
      ...this._answerFields(entry),
      callId,
      at,
      agentId: entry?.agentId ? String(entry.agentId) : null,
      agentName: typeof entry?.agentName === 'string' ? entry.agentName.slice(0, 120) : '',
      method: typeof entry?.method === 'string' ? entry.method.slice(0, 120) : '',
      target: typeof entry?.target === 'string' ? entry.target.slice(0, 300) : '',
      connectionId: connectionId.slice(0, 120),
      account: typeof entry?.account === 'string' ? entry.account.slice(0, 80) : '',
      tool: tool.slice(0, 120),
      toolKind: typeof entry?.toolKind === 'string' ? entry.toolKind.slice(0, 32) : '',
      outcome,
      ok,
      ms: Number.isFinite(Number(entry?.ms)) ? Math.max(0, Math.round(Number(entry.ms))) : null,
      vaultKey: vaultKey.slice(0, 120),
      error: typeof entry?.error === 'string' ? entry.error.slice(0, 240) : '',
    };
  }

  _insertRow(stmt, full) {
    const known = new Set([
      'callId', 'at', 'agentId', 'agentName', 'method', 'target', 'connectionId', 'account',
      'tool', 'toolKind', 'outcome', 'ok', 'ms', 'vaultKey', 'error',
    ]);
    const extra = {};
    for (const [k, v] of Object.entries(full)) {
      if (!known.has(k) && v !== undefined) extra[k] = v;
    }
    const extraJson = Object.keys(extra).length > 0 ? JSON.stringify(extra) : '';
    stmt.run(
      full.callId,
      full.at,
      full.agentId || '',
      full.agentName || '',
      full.method || '',
      full.target || '',
      full.connectionId || '',
      full.account || '',
      full.tool || '',
      full.toolKind || '',
      full.outcome || 'ok',
      full.ok ? 1 : 0,
      full.ms,
      full.vaultKey || '',
      full.error || '',
      extraJson,
    );
  }

  _pruneIfNeeded(db) {
    this._writesSincePrune += 1;
    if (this._writesSincePrune < PRUNE_EVERY_WRITES) return;
    this._writesSincePrune = 0;
    if (this.writeMirror) this._rotateMirrorIfNeeded();
    const cutoffIso = new Date(Date.now() - this.retentionMs).toISOString();
    db.prepare('DELETE FROM activity_log WHERE at < ?').run(cutoffIso);
    // Keep the newest rows: find the last row that is over the cap by the key, then delete it and
    // every older row. No full count, so this stays fast on a large record.
    const rowCap = this.maxRows ?? limitOf('activityRows');
    const over = db.prepare('SELECT seq FROM activity_log ORDER BY seq DESC LIMIT 1 OFFSET ?').get(rowCap);
    if (over) db.prepare('DELETE FROM activity_log WHERE seq <= ?').run(over.seq);
  }

  _rotateMirrorIfNeeded(maxBytes = ACTIVITY_MIRROR_MAX_BYTES) {
    try {
      if (statSync(this.file).size < maxBytes) return false;
      renameSync(this.file, `${this.file}.1`);
      return true;
    } catch {
      return false; // No mirror yet, or the move failed: the next check tries again.
    }
  }

  subscribe(fn) {
    if (typeof fn !== 'function') return () => {};
    this._listeners.add(fn);
    return () => {
      this._listeners.delete(fn);
    };
  }

  _notify(entry) {
    for (const fn of this._listeners) {
      try {
        fn(entry);
      } catch {
        // Ignore SSE listener errors.
      }
    }
  }

  touch(agentId) {
    if (agentId) this.lastSeen.set(agentId, new Date().toISOString());
  }

  // Loop's own tools (loop__search and the rest) are not written to the log, so a new agent that
  // only asks "what can you do with Loop?" left no trace. Write one entry for each agent's first
  // tool call: Get started on Home ticks its "Let it use Loop" step from it.
  noteToolCall(agent, toolName) {
    const agentId = agent?.id;
    if (!agentId) return;
    this._toolCallers ??= new Set();
    if (this._toolCallers.has(agentId)) return;
    this._toolCallers.add(agentId);
    this._queue = this._queue.then(() => {
      try {
        const db = this._db();
        const seen = db.prepare("SELECT 1 FROM activity_log WHERE agent_id = ? AND method IN ('tools/call', 'run') LIMIT 1").get(agentId);
        if (seen) return;
      } catch {
        return;
      }
      this.record({
        agentId,
        agentName: agent.name || 'Agent',
        method: 'tools/call',
        target: String(toolName || '').slice(0, 200),
        tool: String(toolName || '').slice(0, 200),
        ok: true,
      });
      try { this.onFirstToolCall?.({ agent, toolName: String(toolName || '') }); } catch { /* ignore */ }
    }).catch(() => {});
  }

  record(entry) {
    const { facts, ...full } = this._normalizeEntry(entry);
    this.touch(full.agentId);
    this._queue = this._queue
      .then(async () => {
        try {
          const kept = facts && (await Promise.resolve().then(this.keepsFacts).catch(() => false)) === true ? { facts } : null;
          const db = this._db();
          const insert = db.prepare(`
            INSERT INTO activity_log (
              call_id, at, agent_id, agent_name, method, target, connection_id, account,
              tool, tool_kind, outcome, ok, ms, vault_key, error, extra_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `);
          this._insertRow(insert, { ...full, ...kept });
          this._pruneIfNeeded(db);
          if (this.writeMirror) {
            try {
              mkdirSync(this.dir, { recursive: true, mode: 0o700 });
              appendFileSync(this.file, `${JSON.stringify(full)}\n`, { mode: 0o600 });
            } catch {
              // Mirror write is best-effort for legacy audit/file readers.
            }
          }
        } catch {
          // Log write errors must never break or fail an active tool call.
        }
        this._notify(full);
        return full;
      })
      .catch(() => full);
    return this._queue;
  }

  /** The owner turned the facts off: Loop forgets the ones that it kept. */
  forgetFacts() {
    const done = this._queue.then(() => {
      this._db().prepare("UPDATE activity_log SET extra_json = json_remove(extra_json, '$.facts') WHERE extra_json LIKE '%\"facts\"%'").run();
    });
    this._queue = done.catch(() => {});
    return done;
  }

  async getByCallId(callId) {
    await this._queue;
    const exactRef = String(callId || '').trim();
    if (!exactRef) return null;
    try {
      const row = this._db().prepare('SELECT * FROM activity_log WHERE call_id = ? LIMIT 1').get(exactRef);
      return row ? rowToEntry(row) : null;
    } catch {
      return null;
    }
  }

  async listPage({ agentId = null, actor = '', filter = '', outcome = '', before = '', since = '', callId = '', connectionIds = null, query = '', limit = 100, offset = 0 } = {}) {
    await this._queue;
    const safeLimit = Math.max(1, Math.min(Math.floor(Number(limit) || 100), 500));
    const safeOffset = Math.max(0, Math.floor(Number(offset) || 0));
    try {
      const db = this._db();
      const exactRef = String(callId || '').trim();
      if (exactRef) {
        const row = db.prepare('SELECT * FROM activity_log WHERE call_id = ? LIMIT 1').get(exactRef);
        const entries = row ? [rowToEntry(row)] : [];
        return { entries, total: entries.length, hasMore: false, nextSince: row ? `seq:${row.seq}` : null };
      }

      const clauses = [];
      const params = [];
      if (agentId) {
        clauses.push('agent_id = ?');
        params.push(String(agentId));
      }
      const cleanActor = String(actor || '').trim().slice(0, 64);
      if (cleanActor) {
        clauses.push('extra_json LIKE ?');
        params.push(`%"actor":${JSON.stringify(cleanActor)}%`);
      }
      if (before && typeof before === 'string' && before.trim()) {
        clauses.push('at < ?');
        params.push(before.trim());
      }
      const cleanSince = typeof since === 'string' ? since.trim() : '';
      if (cleanSince) {
        if (cleanSince.startsWith('seq:')) {
          const seqNum = Number(cleanSince.slice(4));
          if (Number.isSafeInteger(seqNum) && seqNum >= 0) {
            clauses.push('seq > ?');
            params.push(seqNum);
          }
        } else {
          clauses.push('at > ?');
          params.push(cleanSince);
        }
      }
      // One Connection, or the Connections of one computer. An empty list matches nothing.
      if (Array.isArray(connectionIds)) {
        const ids = [...new Set(connectionIds.map((v) => String(v || '').trim()).filter(Boolean))].slice(0, 200);
        if (ids.length === 0) return { entries: [], total: 0, hasMore: false };
        clauses.push(`connection_id IN (${ids.map(() => '?').join(', ')})`);
        params.push(...ids);
      }
      // Text: the agent, the action, the target, the tool, the account, the error or the facts.
      const cleanQuery = String(query || '').trim().slice(0, 100);
      if (cleanQuery) {
        const like = `%${cleanQuery.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
        clauses.push("(agent_name LIKE ? ESCAPE '\\' OR method LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR tool LIKE ? ESCAPE '\\' OR account LIKE ? ESCAPE '\\' OR error LIKE ? ESCAPE '\\' OR (extra_json LIKE '%\"facts\"%' AND json_extract(extra_json, '$.facts') LIKE ? ESCAPE '\\'))");
        params.push(like, like, like, like, like, like, like);
      }
      const cleanOutcome = String(outcome || '').trim().toLowerCase();
      if (['ok', 'error', 'blocked', 'waiting'].includes(cleanOutcome)) {
        clauses.push('outcome = ?');
        params.push(cleanOutcome);
      }
      const cleanFilter = String(filter || '').trim().toLowerCase();
      if (cleanFilter === 'agents') {
        clauses.push("agent_id != ''");
      } else if (cleanFilter === 'people') {
        clauses.push("(method LIKE 'people/%' OR method LIKE 'share/%')");
      } else if (cleanFilter === 'vault') {
        clauses.push("(vault_key != '' OR method LIKE 'secret/%' OR method LIKE 'vault/%')");
      } else if (cleanFilter === 'approvals') {
        clauses.push("method LIKE 'approval/%'");
      } else if (cleanFilter === 'stopped') {
        clauses.push("(outcome = 'blocked' OR ok = 0)");
      }

      const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
      const total = db.prepare(`SELECT COUNT(*) AS n FROM activity_log ${where}`).get(...params)?.n || 0;
      const rows = db
        .prepare(`SELECT * FROM activity_log ${where} ORDER BY seq DESC LIMIT ? OFFSET ?`)
        .all(...params, safeLimit, safeOffset);
      const entries = rows.map(rowToEntry);
      let nextSince = null;
      if (rows.length > 0 && Number.isSafeInteger(Number(rows[0].seq))) {
        nextSince = `seq:${rows[0].seq}`;
      } else if (cleanSince) {
        nextSince = cleanSince;
      } else {
        const latestSeq = db.prepare('SELECT MAX(seq) AS n FROM activity_log').get()?.n;
        if (Number.isSafeInteger(Number(latestSeq)) && Number(latestSeq) > 0) {
          nextSince = `seq:${latestSeq}`;
        }
      }
      return {
        entries,
        total,
        hasMore: safeOffset + entries.length < total,
        ...(nextSince ? { nextSince } : {}),
      };
    } catch {
      return { entries: [], total: 0, hasMore: false };
    }
  }

  async list(opts = {}) {
    const page = await this.listPage(opts);
    return page.entries;
  }

  // Which agent used which connection in the kept days: one row for each pair, with the last time and the
  // number of calls. Home ("Apps in use") and the app pages read it.
  async uses({ since = '' } = {}) {
    await this._queue;
    try {
      const rows = this._db().prepare(`
        SELECT connection_id, agent_id, MAX(agent_name) AS agent_name, MAX(at) AS at, COUNT(*) AS n
        FROM activity_log
        WHERE connection_id != '' AND agent_id != '' AND method = 'tools/call' AND at >= ?
        GROUP BY connection_id, agent_id
        ORDER BY at DESC
        LIMIT 1000
      `).all(String(since || ''));
      return rows.map((r) => ({ connectionId: r.connection_id, agentId: r.agent_id, agentName: r.agent_name || '', at: r.at, count: Number(r.n) || 0 }));
    } catch {
      return [];
    }
  }

  async lastSeenFor(agentId) {
    try { this._db(); } catch { /* ignore */ }
    return this.lastSeen.get(agentId) || null;
  }

  async flush() {
    await this._queue;
  }
}
