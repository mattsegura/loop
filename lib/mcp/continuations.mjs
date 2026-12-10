// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Durable human-in-the-loop Continuation store (`cont_...`) for Loop MCP calls.
//
// Every pause that waits for a human — owner approval (Ask or Guard), connection OAuth / API key,
// hub app sign-in, Vault capture form, or account choice — is frozen into one uniform SQLite record
// so agents do not have to re-send arguments, shift `$from` batch indices, or hold a 50s HTTP call
// open on standard chat clients. One call (`loop__resume({ continuationId })`) resumes the exact
// frozen operation once the user completes the action.
//
// Invariants:
// - Never stores raw Vault values or credentials (only safe metadata / placeholders / resolved non-secret refs).
// - Strictly caller-isolated: a continuation belongs to the caller that created it (or ownerSession).
// - Backed by `workspace.db` via `openUnifiedWorkspaceDb` when `dir` is set, with in-memory fallback.

import { createHash, randomBytes } from 'node:crypto';
import { extractUrlSecrets, secretArgs } from '../connection-admission.mjs';
import { approvalGuidance } from '../error-codes.mjs';
import { detectBatchPause } from './tool-naming.mjs';
import { openUnifiedWorkspaceDb } from '../storage/workspace-db.mjs';

export const RUN_CONTINUATION = Symbol('durable run continuation');
export const CONTINUATION_WAIT = Symbol('pending durable continuation');
export const CONTINUATION_RUNNING = Symbol('durable continuation is running');
export const CONTINUATION_TTL_MS = 30 * 60_000;
export const MAX_CONTINUATIONS_PER_CALLER = 50;
// The one next step after the owner denied a request: loop__run with an approvalId (execution-gateway.mjs:
// approvalResponse) and loop__resume of a denied continuation (handlers/resume.mjs) both give it.
export const APPROVAL_DENIED_NEXT_STEP = approvalGuidance({ code: 'denied' });
const HANDLE_RE = /^cont_[0-9a-f]{20}$/;

const CONTINUATIONS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS mcp_continuations (
  id TEXT PRIMARY KEY,
  caller TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  tool TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL DEFAULT 'all',
  operation_id TEXT,
  approval_ids_json TEXT NOT NULL DEFAULT '[]',
  connection_id TEXT,
  sign_in_ids_json TEXT NOT NULL DEFAULT '[]',
  form_key TEXT,
  dedupe_key TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_continuation_steps (
  continuation_id TEXT NOT NULL, slot INTEGER NOT NULL, status TEXT NOT NULL,
  PRIMARY KEY (continuation_id, slot)
);
CREATE TRIGGER IF NOT EXISTS delete_mcp_continuation_steps AFTER DELETE ON mcp_continuations
BEGIN DELETE FROM mcp_continuation_steps WHERE continuation_id = OLD.id; END;
CREATE INDEX IF NOT EXISTS idx_mcp_continuations_caller ON mcp_continuations(caller, status);
CREATE INDEX IF NOT EXISTS idx_mcp_continuations_expires ON mcp_continuations(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_mcp_continuations_dedupe ON mcp_continuations(caller, dedupe_key);
`;

export function isContinuationId(id) {
  return typeof id === 'string' && HANDLE_RE.test(id.trim());
}

export function continuationCallerOf(access) {
  if (access?.lentTo) return `person:${access.lentTo}`;
  if (access?.agent?.id) return `agent:${access.agent.id}`;
  const profile = access?.profile && access.profile !== 'all' && !access?.ownerProjectFocus ? access.profile : null;
  const role = access?.accessSetRecord && access.accessSetRecord.kind !== 'all'
    ? (access.accessSetRecord.id || access.accessSetRecord.kind)
    : null;
  if (profile || role) return `scoped:${profile || 'all'}:${role || 'all'}`;
  return 'owner';
}

function safeJsonParse(raw, fallback) {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    return parsed !== undefined ? parsed : fallback;
  } catch {
    return fallback;
  }
}

// Strip any accidental raw Vault secret values from continuation payloads before storing.
function sanitizeContinuationPayload(value, seen = new WeakSet()) {
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return null;
  seen.add(value);
  const out = Array.isArray(value) ? [] : Object.create(null);
  for (const [k, v] of Object.entries(value)) {
    if (k === 'rawSecret' || k === 'secretValue') continue;
    out[k] = sanitizeContinuationPayload(v, seen);
  }
  seen.delete(value);
  return out;
}

// Names that may hold a credential. Fail closed: a key ending in "value" counts too, since "set a secret or variable"
// APIs carry the secret in a plain `value` (env vars, Actions secrets, password-manager fields). With a Vault the
// paused call is sealed and resumable anyway; only a vault-less pause makes the agent send it again.
const credentialKey = /value$|secret|token|pass(word|wd|phrase|code)|api[_-]?key|private[_-]?key|authorization|cookie|credential|bearer|^otp$|^cv[vc]$|^pin$|^headers$|^env$/i;

function containsCredential(value) {
  if (!value || typeof value !== 'object') return false;
  return Object.entries(value).some(([key, entry]) => credentialKey.test(key) || containsCredential(entry));
}

export async function createRunContinuation(store, vault, options) {
  const { payload, caller, access } = options;
  if (!vault?.sealContinuation) {
    if (containsCredential(payload) || payload.priorRefSlots?.some(Boolean)) return null;
    return store.create(options);
  }
  const scope = JSON.stringify([caller, continuationAuthority(access).fingerprint]);
  let sealed;
  try {
    sealed = await vault.sealContinuation(canonicalJson(payload), scope);
  } catch {
    return null;
  }
  return store.create({ ...options, payload: { sealed, stepCount: payload.remainingCalls?.length ?? 1 } });
}

// A paused write never keeps Vault input (a key, a token), not even sealed: the caller sends the item
// again with it (returns null). Every other paused write gets its continuation.
export function createWriteContinuation(store, options) {
  return (options.payload.remainingItems || [options.payload.args]).some(needsFreshWriteInput) ? null : store.create(options);
}

function canonicalJson(value) {
  return JSON.stringify(value, (_, v) => v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, v[key]]))
    : v);
}

function digest(value) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

// Store the grant ceiling and a fingerprint for rights that cannot safely be combined
// (e.g. a changed account choice or custom role). Never freeze agent credentials.
export function continuationAuthority(access) {
  const agent = access?.agent;
  const agentRights = Object.fromEntries([
    'id', 'profile', 'kind', 'parentAgentId', 'toolGrants', 'secrets', 'modules', 'canManage',
    'rateLimitPerMin', 'pinnedSkills', 'mounts', 'tokenHash', 'accountChoice', 'accessSet', 'approvalMode', 'approvalTtlSeconds', 'hostApprovalDelegation',
    'memoryAccess', 'memoryOff', 'noPersonalCredentials', 'ephemeral', 'oauthClientId',
  ].map((key) => [key, agent?.[key]]));
  const grants = Object.fromEntries([
    'ownerSession', 'profile', 'memberAgent', 'shareProject', 'shareMemberId', 'lentTo',
    'accessSetRecord', 'canManage', 'memoryAccess', 'memoryEnabled', 'modules', 'personal',
    'localPrograms', 'hostedExecutor', 'sharePreferences', 'workspaceId',
  ].map((key) => [key, access?.[key]]));
  grants.ownerProjectFocus = access?.ownerProjectFocus === true;
  return {
    actor: access?.actor || null, agentId: agent?.id || null, ownerSession: access?.ownerSession === true,
    ownerProjectFocus: access?.ownerProjectFocus === true,
    executionDevice: access?.executionDevice || null,
    role: access?.accessSetRecord?.id || null,
    allowedConnections: agent?.allowedConnections ?? null, allowedSkills: agent?.allowedSkills ?? null,
    fingerprint: digest([agentRights, grants]),
  };
}

// A paused answer names loop__resume only when Loop really stored a continuation for it.
export function withResumeHint(nextStep, continuationId) {
  const hint = `Or call loop__resume({ continuationId: "${continuationId}" }) to finish it without sending the arguments again.`;
  return typeof nextStep === 'string' && nextStep.trim() ? `${nextStep.trim()} ${hint}` : hint.replace(/^Or call/, 'Call');
}

// The latest moment a continuation may live: never after the approval it waits on (ms, or null).
export function approvalDeadlineMs(approvalQueue, approvalIds = [], fallbackExpiresAt = null) {
  const times = [];
  for (const id of approvalIds) {
    const rec = typeof approvalQueue?.get === 'function' ? approvalQueue.get(id) : null;
    const at = Date.parse(rec?.expiresAt ?? '');
    if (Number.isFinite(at)) times.push(at);
  }
  const fallback = Date.parse(fallbackExpiresAt ?? '');
  if (!times.length && Number.isFinite(fallback)) times.push(fallback);
  return times.length ? Math.min(...times) : null;
}

// A paused call that waits for a connection is over when that connection is gone (deleted).
export async function expireOrphanedContinuations(cStore, store, records) {
  const kept = [];
  const exists = new Map();
  for (const rec of records) {
    const waitsOnConnection = rec.connectionId && rec.status === 'pending' &&
      (rec.tool === 'loop__run' || ['sign_in', 'app_sign_in'].includes(rec.kind));
    if (waitsOnConnection && typeof store?.get === 'function') {
      if (!exists.has(rec.connectionId)) exists.set(rec.connectionId, Boolean(await store.get(rec.connectionId).catch(() => null)));
      if (!exists.get(rec.connectionId)) {
        cStore.setStatus(rec.id, 'expired');
        continue;
      }
    }
    kept.push(rec);
  }
  return kept;
}

// Loop never stores these handoff calls: a secret capture may carry the secret itself.
function handoffNeedsFreshInput(args) {
  return !args || typeof args !== 'object' || args.action === 'capture_secret' || containsCredential(args);
}

export function needsFreshWriteInput(item) {
  if (!item || typeof item !== 'object') return false;
  if (item.action === 'capture_secret' || Object.hasOwn(item, 'value')) return true;
  if (!item.data || typeof item.data !== 'object') return false;
  const type = String(item.type || '').trim().toLowerCase();
  if (['connection', 'connections'].includes(type)) {
    if (['token', 'headers', 'oauth', 'env', 'mcpServers'].some((key) => Object.hasOwn(item.data, key))) return true;
    for (const rawUrl of [item.data.url, item.data.specUrl]) {
      if (typeof rawUrl === 'string' && rawUrl && extractUrlSecrets(rawUrl).secrets.length > 0) return true;
    }
    if (Array.isArray(item.data.args) && secretArgs(item.data.args).length > 0) return true;
  }
  return Object.hasOwn(item.data, 'value') ||
    (['api_key', 'login', 'payment', 'note', 'vault'].includes(type)
      && String(item.action || 'save').trim().toLowerCase() !== 'delete');
}

function rowToRecord(row) {
  if (!row) return null;
  const payload = safeJsonParse(row.payload_json, {});
  const formKeys = Array.isArray(payload?.formKeys) && payload.formKeys.length > 0
    ? payload.formKeys.filter((k) => typeof k === 'string' && k.trim())
    : (row.form_key ? [row.form_key] : []);
  return {
    id: row.id,
    caller: row.caller,
    kind: row.kind,
    status: row.status,
    tool: row.tool,
    url: row.url || '',
    summary: row.summary || '',
    profile: row.profile || 'all',
    operationId: row.operation_id || null,
    approvalIds: safeJsonParse(row.approval_ids_json, []),
    connectionId: row.connection_id || null,
    signInIds: safeJsonParse(row.sign_in_ids_json, []),
    formKey: row.form_key || formKeys[0] || null,
    formKeys,
    dedupeKey: row.dedupe_key || '',
    payload,
    createdAtMs: Number(row.created_at_ms) || 0,
    expiresAtMs: Number(row.expires_at_ms) || 0,
  };
}

export class ContinuationStore {
  constructor({ dir = null, db = null, now = () => Date.now(), ttlMs = CONTINUATION_TTL_MS } = {}) {
    this._dir = typeof dir === 'string' && dir.trim() ? dir.trim() : null;
    this._db = db || null;
    this._now = now;
    this._ttlMs = Math.max(60_000, Number(ttlMs) || CONTINUATION_TTL_MS);
    this._mem = new Map();
    this._schemaReady = false;
    this._legacyCleaned = false;
  }

  _scrubLegacyRows(db) {
    if (this._legacyCleaned || !db) return;
    this._legacyCleaned = true;
    try {
      // Earlier writes have no verifiable authority and may contain raw Vault input.
      const w = db.prepare(
        `UPDATE mcp_continuations SET payload_json = '{}',
           status = CASE WHEN status = 'pending' THEN 'expired' ELSE status END
         WHERE tool IN ('loop__write', 'loop__save') AND payload_json != '{}'
           AND json_extract(payload_json, '$.authority.fingerprint') IS NULL`,
      ).run();
      // Pre-hardening runs could contain literal credentials and complete provider replies.
      const r = db.prepare(
        `UPDATE mcp_continuations SET payload_json = '{}', summary = '',
           status = CASE WHEN status = 'pending' THEN 'expired' ELSE status END
         WHERE tool = 'loop__run' AND payload_json != '{}'
           AND json_extract(payload_json, '$.storageVersion') IS NULL`,
      ).run();
      if ((w?.changes || 0) + (r?.changes || 0) > 0) {
        try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch { /* in-memory or busy */ }
      }
    } catch {
      // Best-effort legacy scrub.
    }
  }

  _storageDb() {
    if (this._db) {
      if (!this._schemaReady) {
        this._db.exec(CONTINUATIONS_SCHEMA_SQL);
        this._schemaReady = true;
      }
      this._scrubLegacyRows(this._db);
      return this._db;
    }
    if (this._dir) {
      const db = openUnifiedWorkspaceDb(this._dir, { initSql: CONTINUATIONS_SCHEMA_SQL });
      this._scrubLegacyRows(db);
      return db;
    }
    return null;
  }

  prune(now = this._now()) {
    for (const [id, rec] of this._mem) {
      if (rec.expiresAtMs <= now) this._mem.delete(id);
    }
    const db = this._storageDb();
    if (db) {
      try {
        db.prepare('DELETE FROM mcp_continuations WHERE expires_at_ms <= ?').run(now);
      } catch {
        // Best-effort prune.
      }
    }
  }

  create({
    caller = 'owner',
    kind = 'approval',
    tool = 'loop__run',
    url = '',
    summary = '',
    profile = 'all',
    operationId = null,
    approvalIds = [],
    connectionId = null,
    signInIds = [],
    formKey = null,
    formKeys = [],
    access = null,
    replacing = null,
    payload = {},
    ttlMs = null,
    notAfterMs = null,
  } = {}) {
    const now = this._now();
    this.prune(now);
    const cleanApprovalIds = [...new Set((Array.isArray(approvalIds) ? approvalIds : []).filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim()))];
    const cleanSignInIds = [...new Set((Array.isArray(signInIds) ? signInIds : []).filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim()))];
    const cleanConnId = typeof connectionId === 'string' && connectionId.trim() ? connectionId.trim() : null;
    const cleanFormKeys = [...new Set([
      ...(Array.isArray(formKeys) ? formKeys : []),
      ...(typeof formKey === 'string' ? [formKey] : []),
    ].filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim()))];
    const cleanFormKey = cleanFormKeys[0] || null;
    const cleanOpId = typeof operationId === 'string' && operationId.trim() ? operationId.trim() : null;
    if (['loop__write', 'loop__save', 'loop__handoff'].includes(tool) &&
        (payload.remainingItems || [payload.args]).some(needsFreshWriteInput)) {
      throw new Error('Vault input must be supplied again after approval.');
    }
    if (tool === 'loop__handoff' && handoffNeedsFreshInput(payload.args)) {
      throw new Error('Handoff input must be supplied again.');
    }
    if (tool === 'loop__run' && (containsCredential(payload) || payload.priorRefSlots?.some(Boolean))) {
      throw new Error('Sensitive run input requires encrypted storage.');
    }
    const safePayload = sanitizeContinuationPayload({
      ...payload,
      ...(cleanFormKeys.length > 0 ? { formKeys: cleanFormKeys } : {}),
      ...(tool === 'loop__run' ? { storageVersion: 2 } : {}),
      authority: continuationAuthority(access),
    });
    const payloadJson = JSON.stringify(safePayload);
    const payloadIdentity = ({ successor: _successor, ...input }) =>
      input.sealed ? { ...input, sealed: input.sealed.fingerprint } : input;
    const identity = [kind, tool, cleanApprovalIds.slice().sort(), cleanConnId, cleanSignInIds.slice().sort(), cleanFormKeys.slice().sort(), profile, payloadIdentity(safePayload)];
    const dedupeKey = digest(cleanOpId ? [tool, cleanOpId] : identity);
    // A continuation never outlives the approval it waits on.
    const ttlEnd = now + (Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : this._ttlMs);
    const expiresAtMs = Number.isFinite(notAfterMs) && notAfterMs > now ? Math.min(ttlEnd, notAfterMs) : ttlEnd;
    // A continuation stands for one call. Calls that wait on the same sign-in each get their own: only an
    // identical call (same dedupe key) gets the one it made before, and the per-caller cap bounds the rest.
    const match = (existing) => {
      if (digest(payloadIdentity(existing.payload)) !== digest(payloadIdentity(safePayload))) throw new Error('Operation identity conflicts with a frozen request.');
      return existing;
    };
    const db = this._storageDb();
    const insert = () => {
      const existing = db.prepare(
        `SELECT * FROM mcp_continuations WHERE caller = ? AND dedupe_key = ? AND id != ?
         AND (
           status IN ('pending','running','uncertain')
           OR (? = 1 AND status = 'completed' AND json_extract(payload_json, '$.successor') IS NULL)
         ) AND expires_at_ms > ?
         ORDER BY created_at_ms DESC, rowid DESC LIMIT 1`,
      ).get(caller, dedupeKey, replacing || '', cleanOpId ? 1 : 0, now);
      if (existing) return match(rowToRecord(existing));
      // Enforce bounded pending continuations per caller (drop oldest pending).
      const countRow = db.prepare(`SELECT COUNT(*) AS n FROM mcp_continuations WHERE caller = ? AND status = 'pending'`).get(caller);
      if (Number(countRow?.n || 0) >= MAX_CONTINUATIONS_PER_CALLER) {
        const excess = Number(countRow.n) - MAX_CONTINUATIONS_PER_CALLER + 1;
        db.prepare(
          `DELETE FROM mcp_continuations WHERE id IN (SELECT id FROM mcp_continuations WHERE caller = ? AND status = 'pending' ORDER BY created_at_ms ASC LIMIT ?)`,
        ).run(caller, excess);
      }
      const id = `cont_${randomBytes(10).toString('hex')}`;
      db.prepare(
        `INSERT INTO mcp_continuations (
          id, caller, kind, status, tool, url, summary, profile, operation_id,
          approval_ids_json, connection_id, sign_in_ids_json, form_key, dedupe_key,
          payload_json, created_at_ms, expires_at_ms
        ) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        id,
        caller,
        String(kind || 'approval'),
        String(tool || 'loop__run'),
        String(url || ''),
        String(summary || '').slice(0, 300),
        String(profile || 'all'),
        cleanOpId,
        JSON.stringify(cleanApprovalIds),
        cleanConnId,
        JSON.stringify(cleanSignInIds),
        cleanFormKey,
        dedupeKey,
        payloadJson,
        now,
        expiresAtMs,
      );
      return rowToRecord(db.prepare('SELECT * FROM mcp_continuations WHERE id = ?').get(id));
    };
    if (db) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const record = insert();
        db.exec('COMMIT');
        return record;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    }

    for (const existing of [...this._mem.values()].reverse()) {
      const matchable = ['pending', 'running', 'uncertain'].includes(existing.status)
        || (Boolean(cleanOpId) && existing.status === 'completed' && !existing.payload?.successor);
      if (existing.id !== replacing && existing.caller === caller && existing.dedupeKey === dedupeKey &&
          existing.expiresAtMs > now && matchable) {
        return match(structuredClone(existing));
      }
    }
    const pendingForCaller = [...this._mem.values()]
      .filter((r) => r.caller === caller && r.status === 'pending')
      .sort((a, b) => a.createdAtMs - b.createdAtMs);
    while (pendingForCaller.length >= MAX_CONTINUATIONS_PER_CALLER) {
      const oldest = pendingForCaller.shift();
      if (oldest) this._mem.delete(oldest.id);
    }
    const rec = {
      id: `cont_${randomBytes(10).toString('hex')}`,
      caller,
      kind: String(kind || 'approval'),
      status: 'pending',
      tool: String(tool || 'loop__run'),
      url: String(url || ''),
      summary: String(summary || '').slice(0, 300),
      profile: String(profile || 'all'),
      operationId: cleanOpId,
      approvalIds: cleanApprovalIds,
      connectionId: cleanConnId,
      signInIds: cleanSignInIds,
      formKey: cleanFormKey,
      formKeys: cleanFormKeys,
      dedupeKey,
      payload: safePayload,
      createdAtMs: now,
      expiresAtMs,
    };
    this._mem.set(rec.id, rec);
    return structuredClone(rec);
  }

  get(id, caller, { canReadAll = false } = {}) {
    if (!isContinuationId(id)) return null;
    const now = this._now();
    this.prune(now);
    const db = this._storageDb();
    const rec = db
      ? rowToRecord(db.prepare('SELECT * FROM mcp_continuations WHERE id = ?').get(id.trim()))
      : (this._mem.get(id.trim()) ? structuredClone(this._mem.get(id.trim())) : null);
    if (!rec) return null;
    if (!canReadAll && rec.caller !== caller) return null;
    if (rec.expiresAtMs <= now && rec.status === 'pending') return null;
    return rec;
  }

  // A sign-in can lead to approval. Both original handles follow the replacement.
  latest(id, caller, options) {
    let rec = this.get(id, caller, options);
    const seen = new Set();
    while (rec?.status === 'completed' && rec.payload.successor) {
      if (seen.has(rec.id)) return null;
      seen.add(rec.id);
      rec = this.get(rec.payload.successor, rec.caller);
    }
    return rec;
  }

  list(caller, { canReadAll = false, includeClosed = false } = {}) {
    const now = this._now();
    this.prune(now);
    const db = this._storageDb();
    let rows;
    if (db) {
      const raw = db.prepare(`SELECT * FROM mcp_continuations WHERE expires_at_ms > ?
        AND (? OR caller = ?) AND (? OR status = 'pending') ORDER BY created_at_ms DESC LIMIT 50`)
        .all(now, Number(canReadAll), caller, Number(includeClosed));
      rows = raw.map(rowToRecord);
    } else {
      rows = [...this._mem.values()]
        .filter((r) => (canReadAll || r.caller === caller) && r.expiresAtMs > now && (includeClosed || r.status === 'pending'))
        .sort((a, b) => b.createdAtMs - a.createdAtMs)
        .slice(0, 50)
        .map((r) => structuredClone(r));
    }
    return rows;
  }

  async runStep(id, slot, run) {
    const db = this._storageDb();
    const rec = this._mem.get(id);
    if (db) {
      const started = db.prepare(`INSERT INTO mcp_continuation_steps
        SELECT id, ?, 'uncertain' FROM mcp_continuations WHERE id = ? AND status = 'running'`).run(slot, id);
      if (!started.changes) throw new Error('Continuation is no longer running.');
    } else {
      if (rec?.status !== 'running') throw new Error('Continuation is no longer running.');
      rec.steps ??= {};
      if (Object.hasOwn(rec.steps, slot)) throw new Error('Step already dispatched.');
      rec.steps[slot] = 'uncertain';
    }
    // A crash or exception leaves a durable, identifiable uncertain step. Never replay it.
    const result = await run();
    const pause = detectBatchPause(result, Boolean(result?.isError));
    let status = result?.isError ? 'uncertain' : 'returned';
    if (pause) {
      const details = safeJsonParse(result.content?.[0]?.text, {});
      status = details?.mayHaveWritten ? 'uncertain' : pause.status;
    }
    if (db) db.prepare('UPDATE mcp_continuation_steps SET status = ? WHERE continuation_id = ? AND slot = ?').run(status, id, slot);
    else rec.steps[slot] = status;
    return result;
  }

  steps(id) {
    const db = this._storageDb();
    return db
      ? db.prepare('SELECT slot, status FROM mcp_continuation_steps WHERE continuation_id = ? ORDER BY slot').all(id)
      : Object.entries(this._mem.get(id)?.steps || {}).map(([slot, status]) => ({ slot: Number(slot), status }));
  }

  setStatus(id, status, from = 'pending', successor = null) {
    const allowed = new Set(['running', 'completed', 'uncertain', 'denied', 'expired', 'cancelled']);
    if (!isContinuationId(id) || !allowed.has(status)) return false;
    if (from !== 'pending' && !(from === 'running' && ['completed', 'uncertain', 'denied'].includes(status))) return false;
    const db = this._storageDb();
    if (db) {
      return db.prepare(`UPDATE mcp_continuations SET status = ?,
        payload_json = CASE WHEN ? IS NULL THEN payload_json ELSE json_set(payload_json, '$.successor', ?) END
        WHERE id = ? AND status = ? AND (status != 'pending' OR expires_at_ms > ?)`).run(status, successor, successor, id.trim(), from, this._now()).changes > 0;
    }
    const rec = this._mem.get(id.trim());
    if (!rec || rec.status !== from || (from === 'pending' && rec.expiresAtMs <= this._now())) return false;
    rec.status = status;
    if (successor) rec.payload.successor = successor;
    return true;
  }
}

const MAX_STORES_BY_DIR = 64;
const storesByDir = new Map();
const ephemeralByStore = new WeakMap();

export function continuationStoreFor(store = null, explicit = null) {
  if (explicit && typeof explicit.create === 'function') return explicit;
  const dir = typeof store?.dir === 'string' && store.dir.trim() ? store.dir.trim() : null;
  if (dir) {
    let cs = storesByDir.get(dir);
    if (cs) {
      storesByDir.delete(dir);
      storesByDir.set(dir, cs);
      return cs;
    }
    cs = new ContinuationStore({ dir });
    if (storesByDir.size >= MAX_STORES_BY_DIR) {
      storesByDir.delete(storesByDir.keys().next().value);
    }
    storesByDir.set(dir, cs);
    return cs;
  }
  if (store && typeof store === 'object') {
    let cs = ephemeralByStore.get(store);
    if (!cs) {
      cs = new ContinuationStore();
      ephemeralByStore.set(store, cs);
    }
    return cs;
  }
  return new ContinuationStore();
}

/**
 * Summarizes a Continuation record for LLM tool responses (never leaks internal payload internals).
 */
export function wireContinuation(rec) {
  if (!rec) return null;
  return {
    continuationId: rec.id,
    kind: rec.kind,
    status: rec.status === 'pending' ? 'needs_user' : rec.status,
    tool: rec.tool,
    ...(rec.url ? { url: rec.url } : {}),
    ...(rec.summary ? { summary: rec.summary } : {}),
    ...(rec.approvalIds?.length ? { approvalIds: rec.approvalIds } : {}),
    ...(rec.connectionId ? { connectionId: rec.connectionId } : {}),
    ...(rec.formKey ? { formKey: rec.formKey } : {}),
    ...(rec.formKeys?.length > 1 ? { formKeys: rec.formKeys } : {}),
    expiresAt: new Date(rec.expiresAtMs).toISOString(),
  };
}
