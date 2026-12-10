// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// MCP Events for approvals (extension `io.modelcontextprotocol/events`, SEP-3415).
// An agent that waits for an approval reads the events of Loop with `events/poll`, or gets them on an
// `events/stream`. The task inbox events were removed with Tasks; old stored task events are never delivered.
//
// Loop offers the poll and push modes. It does not offer the webhook mode: Loop already sends signed alerts to
// the addresses that the owner registers (lib/outbound-alerts.mjs).
//
// Rules of this file:
// - A payload names things only: ids, a title, a status, a link to the Loop page. Never the arguments of a call,
//   the detail of an approval, or a secret.
// - Loop checks who may see an event when it delivers the event, not when it stores the event (`visibleTo`).
// - The log keeps an in-memory ring and optionally persists to the workspace SQLite database (`mcp_events`,
//   pruned to the last 2,000 rows) so restarts preserve pending inbox and approval events. A cursor of another
//   process/epoch, or of a position that the log no longer holds, gives `truncated: true` and a new cursor, never an error.

import { randomBytes } from 'node:crypto';
import { openUnifiedWorkspaceDb } from '../storage/workspace-db.mjs';

const RING_CAPACITY = 1_000;
export const MCP_EVENTS_PERSIST_MAX_ROWS = 2_000;
const DEFAULT_MAX_EVENTS = 50;
const HARD_MAX_EVENTS = 200;
export const EVENTS_NEXT_POLL_MS = 5_000;
export const EVENTS_HEARTBEAT_MS = 30_000;

export const MCP_EVENTS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS mcp_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  epoch TEXT NOT NULL,
  name TEXT NOT NULL,
  event_id TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  at_ms INTEGER NOT NULL,
  data_json TEXT NOT NULL,
  audience_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_events_name_seq ON mcp_events(name, seq);
CREATE TABLE IF NOT EXISTS mcp_events_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;

const NO_ARGUMENTS = Object.freeze({ type: 'object', properties: {}, additionalProperties: false });
const text = (description) => ({ type: 'string', description });

const APPROVAL_PAYLOAD = Object.freeze({
  type: 'object',
  properties: {
    approvalId: text('The id of the approval request.'),
    kind: text('What needs approval: run, save, …'),
    target: text('The tool or item that the request is about.'),
    title: text('A short title of the request.'),
    status: text('pending, approved, denied or expired.'),
    guard: { type: 'boolean', description: 'True when only the owner, with the Vault PIN, can approve.' },
    agentId: text('The agent that asked.'),
    agentName: text('The name of the agent that asked.'),
    expiresAt: { type: 'string', format: 'date-time' },
    decidedAt: { type: 'string', format: 'date-time' },
    approveUrl: text('The Loop page on which the owner decides.'),
  },
  required: ['approvalId', 'status'],
});

/** The event types of Loop. The list is fixed, so Loop declares no `listChanged`. */
export const EVENT_TYPES = Object.freeze([
  {
    name: 'approval.requested',
    description: 'A call of this agent waits for the owner to approve it in Loop.',
    delivery: ['poll', 'push'],
    inputSchema: NO_ARGUMENTS,
    payloadSchema: APPROVAL_PAYLOAD,
  },
  {
    name: 'approval.decided',
    description: 'The owner approved or denied a request of this agent, or the request expired.',
    delivery: ['poll', 'push'],
    inputSchema: NO_ARGUMENTS,
    payloadSchema: APPROVAL_PAYLOAD,
  },
]);

const EVENT_NAMES = new Set(EVENT_TYPES.map((type) => type.name));

export function isEventName(name) {
  return typeof name === 'string' && EVENT_NAMES.has(name);
}

function clip(value, max) {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

/**
 * Who reads events, from the access of a request (lib/mcp/access-control.mjs).
 * `manager`: the owner's own session or an agent that may manage the workspace; it sees the approvals of all agents.
 */
export function eventViewerOf(access) {
  const agent = access?.agent || null;
  const guest = access?.memberAgent === true;
  const fullWorkspaceManager = Boolean(
    !guest && (
      access?.ownerSession === true || (
        access?.canManage === true &&
        (!access?.profile || access.profile === 'all') &&
        access?.allowedConnections == null &&
        agent?.toolGrants == null &&
        (!access?.accessSetRecord || access.accessSetRecord.kind === 'all')
      )
    ),
  );
  return {
    agentId: agent?.id || null,
    identity: {
      id: agent?.id || '',
      name: agent?.name || '',
      kind: agent?.kind || '',
      clientName: agent ? '' : (access?.clientInfo?.name || ''),
    },
    manager: fullWorkspaceManager,
    profile: access?.profile && access.profile !== 'all' ? access.profile : null,
  };
}

function visibleTo(record, viewer) {
  // No viewer: the caller lost its access.
  if (!viewer) return false;
  const aud = record.audience;
  if (aud.type === 'approval') {
    if (viewer.manager) return true;
    return aud.agentId === viewer.agentId;
  }
  return false;
}

export class McpEventLog {
  constructor(opts = {}) {
    const {
      capacity,
      now = () => Date.now(),
      db = null,
      persistDir = null,
      maxPersistedRows = MCP_EVENTS_PERSIST_MAX_ROWS,
    } = opts;
    this._persistMaxRows = Math.max(1, Number(maxPersistedRows) || MCP_EVENTS_PERSIST_MAX_ROWS);
    const hasExplicitCapacity = Number.isInteger(capacity) && capacity > 0;
    this._now = now;
    this._epoch = randomBytes(6).toString('hex');
    this._seq = 0;
    this._ring = [];
    this._listeners = new Set();
    this._db = null;
    this._persistedCount = 0;

    if (db || (typeof persistDir === 'string' && persistDir.trim())) {
      try {
        const handle = db || openUnifiedWorkspaceDb(persistDir, { initSql: MCP_EVENTS_SCHEMA_SQL });
        if (db) handle.exec(MCP_EVENTS_SCHEMA_SQL);
        this._db = handle;
        this._capacity = hasExplicitCapacity ? capacity : Math.max(RING_CAPACITY, this._persistMaxRows);
        this._hydrateFromDb();
      } catch {
        // Fall back cleanly to the in-memory ring if SQLite cannot be opened.
        this._db = null;
        this._capacity = Math.max(1, hasExplicitCapacity ? capacity : RING_CAPACITY);
      }
    } else {
      this._capacity = Math.max(1, hasExplicitCapacity ? capacity : RING_CAPACITY);
    }
  }

  _hydrateFromDb() {
    if (!this._db) return;
    const metaRow = this._db.prepare("SELECT value FROM mcp_events_meta WHERE key = 'epoch'").get();
    if (metaRow && typeof metaRow.value === 'string' && /^[0-9a-f]{12}$/.test(metaRow.value)) {
      this._epoch = metaRow.value;
    } else {
      this._db.prepare("INSERT OR REPLACE INTO mcp_events_meta (key, value) VALUES ('epoch', ?)").run(this._epoch);
    }
    const maxRow = this._db.prepare('SELECT MAX(seq) AS max_seq FROM mcp_events').get();
    const maxSeq = Number(maxRow?.max_seq);
    if (Number.isFinite(maxSeq) && maxSeq > 0) this._seq = maxSeq;

    const rows = this._db
      .prepare(
        `SELECT seq, name, event_id, timestamp, at_ms, data_json, audience_json
         FROM mcp_events
         WHERE epoch = ?
         ORDER BY seq DESC
         LIMIT ?`,
      )
      .all(this._epoch, this._capacity);
    rows.reverse();
    for (const row of rows) {
      let data = {};
      let audience = {};
      try { data = JSON.parse(row.data_json || '{}'); } catch { data = {}; }
      try { audience = JSON.parse(row.audience_json || '{}'); } catch { audience = {}; }
      this._ring.push({
        seq: Number(row.seq),
        name: String(row.name),
        eventId: String(row.event_id),
        timestamp: String(row.timestamp),
        atMs: Number(row.at_ms) || 0,
        data,
        audience,
      });
    }
    const countRow = this._db.prepare('SELECT COUNT(*) AS n FROM mcp_events').get();
    this._persistedCount = Number(countRow?.n) || this._ring.length;
  }

  _persistRecord(record) {
    if (!this._db) return null;
    try {
      const info = this._db
        .prepare(
          `INSERT INTO mcp_events (epoch, name, event_id, timestamp, at_ms, data_json, audience_json)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          this._epoch,
          record.name,
          record.eventId,
          record.timestamp,
          record.atMs,
          JSON.stringify(record.data ?? {}),
          JSON.stringify(record.audience ?? {}),
        );
      const insertedSeq = Number(info?.lastInsertRowid);
      this._persistedCount += 1;
      if (this._persistedCount > this._persistMaxRows) {
        const cutoff = this._db
          .prepare('SELECT seq FROM mcp_events ORDER BY seq DESC LIMIT 1 OFFSET ?')
          .get(this._persistMaxRows - 1);
        if (cutoff && Number.isFinite(Number(cutoff.seq))) {
          this._db.prepare('DELETE FROM mcp_events WHERE seq < ?').run(Number(cutoff.seq));
        }
        this._persistedCount = this._persistMaxRows;
      }
      return Number.isFinite(insertedSeq) && insertedSeq > 0 ? insertedSeq : null;
    } catch {
      return null;
    }
  }

  listTypes() {
    return EVENT_TYPES.map((type) => ({ ...type }));
  }

  _cursor(seq) {
    return Buffer.from(`${this._epoch}.${seq}`, 'utf8').toString('base64url');
  }

  /** The position of a cursor in this log: { seq } or { gap: true } when the log cannot serve from it. */
  _read(cursor) {
    if (cursor === undefined || cursor === null) return { seq: this._seq, fresh: true };
    if (typeof cursor !== 'string' || cursor.length > 128) return { invalid: true };
    let decoded = '';
    try { decoded = Buffer.from(cursor, 'base64url').toString('utf8'); } catch { return { invalid: true }; }
    const m = /^([0-9a-f]{12})\.(\d{1,15})$/.exec(decoded);
    if (!m) return { invalid: true };
    const seq = Number(m[2]);
    const oldest = this._ring.length ? this._ring[0].seq : this._seq + 1;
    if (m[1] !== this._epoch || seq > this._seq || seq < oldest - 1) return { gap: true };
    return { seq };
  }

  /**
   * Stores one occurrence. `audience` says who may see it and is never sent.
   * `eventId` is stable for the thing that happened, so a client can drop a duplicate.
   */
  emit(name, { eventId, data, audience, timestamp = null }) {
    if (!isEventName(name)) return null;
    const atMs = this._now();
    const record = {
      seq: this._seq + 1,
      name,
      eventId: String(eventId),
      timestamp: timestamp || new Date(atMs).toISOString(),
      atMs,
      data,
      audience,
    };
    const persistedSeq = this._persistRecord(record);
    if (persistedSeq !== null) {
      record.seq = persistedSeq;
      this._seq = Math.max(this._seq + 1, persistedSeq);
    } else {
      this._seq += 1;
      record.seq = this._seq;
    }
    this._ring.push(record);
    if (this._ring.length > this._capacity) this._ring.splice(0, this._ring.length - this._capacity);
    for (const fn of [...this._listeners]) {
      try { fn(record); } catch { /* a listener must not break the emitter */ }
    }
    return record;
  }

  _occurrence(record, { withCursor = false } = {}) {
    return {
      eventId: record.eventId,
      name: record.name,
      timestamp: record.timestamp,
      data: record.data,
      ...(withCursor ? { cursor: this._cursor(record.seq) } : {}),
    };
  }

  /** `events/poll`. Returns the result, or { invalid: true } for a cursor that is not one of Loop. */
  poll({ name, cursor = null, maxEvents = undefined, maxAgeMs = undefined }, viewer) {
    const at = this._read(cursor);
    if (at.invalid) return { invalid: true };
    const base = { events: [], truncated: false, hasMore: false, nextPollMs: EVENTS_NEXT_POLL_MS };
    if (at.fresh) return { ...base, cursor: this._cursor(this._seq) };
    if (at.gap) return { ...base, cursor: this._cursor(this._seq), truncated: true };
    const cap = Number.isInteger(maxEvents) && maxEvents > 0 ? Math.min(maxEvents, HARD_MAX_EVENTS) : DEFAULT_MAX_EVENTS;
    const floor = Number.isFinite(maxAgeMs) && maxAgeMs >= 0 ? this._now() - maxAgeMs : null;
    const events = [];
    let truncated = false;
    let last = at.seq;
    let hasMore = false;
    for (const record of this._ring) {
      if (record.seq <= at.seq) continue;
      if (record.name === name && visibleTo(record, viewer)) {
        if (floor !== null && record.atMs < floor) {
          truncated = true;
        } else if (events.length >= cap) {
          hasMore = true;
          break;
        } else {
          events.push(this._occurrence(record));
        }
      }
      last = record.seq;
    }
    return { ...base, events, cursor: this._cursor(hasMore ? last : this._seq), truncated, hasMore };
  }

  /**
   * Push delivery for one `events/stream`: first what the cursor missed, then each new occurrence.
   * `deliver(occurrence)` gets the occurrence with its cursor. Returns { cursor, truncated, replay, head, stop }.
   *
   * `viewerNow()` gives who reads, at the time of each delivery. A stream stays open for a long time, and the owner
   * can make the access of its agent smaller in that time. So with `refresh` (an async function that brings what
   * `viewerNow` gives up to date), Loop calls it before each delivery and checks the event against the result.
   * The deliveries of one stream keep their order. When `refresh` fails, the event is not delivered.
   */
  follow({ name, cursor = null, maxAgeMs = undefined }, viewerNow, deliver, { refresh = null } = {}) {
    const at = this._read(cursor);
    if (at.invalid) return { invalid: true };
    const start = at.fresh || at.gap ? this._seq : at.seq;
    const floor = Number.isFinite(maxAgeMs) && maxAgeMs >= 0 ? this._now() - maxAgeMs : null;
    let truncated = Boolean(at.gap);
    const backlog = [];
    for (const record of this._ring) {
      if (record.seq <= start || record.name !== name || !visibleTo(record, viewerNow())) continue;
      if (floor !== null && record.atMs < floor) truncated = true;
      else backlog.push(record);
    }
    let stopped = false;
    let chain = Promise.resolve();
    const admit = (record) => {
      // The check is made for each delivery: the caller can have lost its access since it subscribed.
      if (!stopped && visibleTo(record, viewerNow())) deliver(this._occurrence(record, { withCursor: true }));
    };
    const listener = (record) => {
      if (record.name !== name) return;
      if (typeof refresh !== 'function') return admit(record);
      chain = chain.then(async () => {
        if (stopped) return;
        try { await refresh(); } catch { return; }
        admit(record);
      });
    };
    this._listeners.add(listener);
    return {
      cursor: this._cursor(start),
      truncated,
      replay: () => { for (const record of backlog) deliver(this._occurrence(record, { withCursor: true })); },
      head: () => this._cursor(this._seq),
      stop: () => {
        stopped = true;
        this._listeners.delete(listener);
      },
    };
  }

  close() {
    this._listeners.clear();
    this._ring = [];
  }
}

/* ---------------- What Loop puts in the log ---------------- */

/** From an event of the approval queue (lib/policies.mjs: "approval.requested", "approval.decided"). */
export function emitApprovalEvent(log, eventType, approval, { approveUrl = '' } = {}) {
  if (!log || !approval?.id || !isEventName(eventType)) return null;
  const decided = eventType === 'approval.decided';
  return log.emit(eventType, {
    eventId: `${approval.id}:${decided ? approval.status || 'decided' : 'requested'}`,
    data: {
      approvalId: approval.id,
      ...(approval.kind ? { kind: clip(approval.kind, 40) } : {}),
      ...(approval.target ? { target: clip(approval.target, 200) } : {}),
      ...(approval.title ? { title: clip(approval.title, 200) } : {}),
      status: clip(approval.status || 'pending', 20),
      ...(approval.guard ? { guard: true } : {}),
      ...(approval.agentId ? { agentId: approval.agentId } : {}),
      ...(approval.agentName ? { agentName: clip(approval.agentName, 80) } : {}),
      ...(approval.expiresAt ? { expiresAt: approval.expiresAt } : {}),
      ...(decided && approval.decidedAt ? { decidedAt: approval.decidedAt } : {}),
      ...(!decided && approveUrl ? { approveUrl } : {}),
    },
    audience: { type: 'approval', agentId: approval.agentId || null },
  });
}

