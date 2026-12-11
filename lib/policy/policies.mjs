// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Cryptographic approval fingerprinting and single-use owner approval queue with atomic JSON persistence.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const DEFAULT_TTL_MS = 5 * 60 * 1000;
const MAX_PENDING_PER_AGENT = 25;
const MAX_PENDING_TOTAL = 200;
const MAX_RETAINED_TERMINAL = 200;
const APPROVAL_FINGERPRINT_KEY = randomBytes(32);

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const out = {};
  for (const key of Object.keys(value).sort()) {
    if (value[key] !== undefined) out[key] = canonicalize(value[key]);
  }
  return out;
}

export function approvalFingerprint(payload = {}) {
  const input = {
    kind: payload?.kind ?? null,
    target: payload?.target ?? null,
    args: payload?.args === undefined ? null : payload.args,
  };
  if (payload && payload.sink !== undefined && payload.sink !== null) {
    input.sink = payload.sink;
  }
  return createHmac('sha256', APPROVAL_FINGERPRINT_KEY)
    .update(JSON.stringify(canonicalize(input)), 'utf8')
    .digest('hex');
}

function normalizeAgentId(raw) {
  if (raw === null || raw === undefined) return null;
  const clean = String(raw).trim();
  return clean || null;
}

function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function cloneDetail(detail) {
  if (detail === undefined || detail === null) return null;
  if (typeof detail === 'object') return structuredClone(detail);
  return detail;
}

export class ApprovalQueue {
  constructor(options = {}) {
    const opts = typeof options === 'number' ? { ttlMs: options } : options || {};
    this.ttlMs = typeof opts.ttlMs === 'number' && Number.isFinite(opts.ttlMs) && opts.ttlMs >= 0
      ? opts.ttlMs
      : DEFAULT_TTL_MS;
    this.consumeTtlMs = typeof opts.consumeTtlMs === 'number' && Number.isFinite(opts.consumeTtlMs) && opts.consumeTtlMs >= 0
      ? opts.consumeTtlMs
      : this.ttlMs;
    this.maxPendingPerAgent = Number.isInteger(opts.maxPendingPerAgent) && opts.maxPendingPerAgent > 0
      ? opts.maxPendingPerAgent
      : MAX_PENDING_PER_AGENT;
    this.maxPendingTotal = Number.isInteger(opts.maxPendingTotal) && opts.maxPendingTotal > 0
      ? opts.maxPendingTotal
      : MAX_PENDING_TOTAL;
    this._now = typeof opts.now === 'function' ? opts.now : () => Date.now();
    this.dir = typeof opts.dir === 'string' && opts.dir.trim() ? path.resolve(opts.dir.trim()) : null;
    this.file = this.dir ? path.join(this.dir, 'approvals.json') : null;
    this._records = new Map();
    this._listeners = new Set();
    this._seq = 0;

    if (typeof opts.onChange === 'function') this._listeners.add(opts.onChange);
    if (this.file) this._loadFromDisk();
  }

  _isExpired(record, nowMs = this._now()) {
    return nowMs >= record._expiresAtMs;
  }

  _diskShape(record) {
    return {
      id: record.id,
      kind: record.kind,
      target: record.target,
      title: record.title,
      detail: cloneDetail(record.detail),
      reason: record.reason,
      agentId: record.agentId,
      agentName: record.agentName,
      fingerprint: record.fingerprint,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      decidedAt: record.decidedAt,
      consumedAt: record.consumedAt,
      _createdAtMs: record._createdAtMs,
      _expiresAtMs: record._expiresAtMs,
      _seq: record._seq,
    };
  }

  _publicRecord(record) {
    const out = {
      id: record.id,
      kind: record.kind,
      target: record.target,
      title: record.title,
      detail: cloneDetail(record.detail),
      reason: record.reason,
      agentId: record.agentId,
      agentName: record.agentName,
      fingerprint: record.fingerprint,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
    };
    if (record.decidedAt) out.decidedAt = record.decidedAt;
    if (record.consumedAt) out.consumedAt = record.consumedAt;
    return out;
  }

  _loadFromDisk() {
    if (!this.file || !existsSync(this.file)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.file, 'utf8'));
      const list = Array.isArray(parsed?.records) ? parsed.records : [];
      const nowMs = this._now();
      for (const r of list) {
        if (!r || typeof r.id !== 'string') continue;
        const expiresAtMs = Number(r._expiresAtMs) || Date.parse(r.expiresAt) || 0;
        const status = (r.status === 'pending' || r.status === 'approved') && nowMs >= expiresAtMs ? 'expired' : r.status;
        if (status === 'expired' && nowMs - expiresAtMs > 60_000) continue;
        const seq = Number(r._seq) || ++this._seq;
        if (seq > this._seq) this._seq = seq;
        this._records.set(r.id, {
          id: r.id,
          kind: String(r.kind || ''),
          target: String(r.target || ''),
          title: String(r.title || ''),
          detail: cloneDetail(r.detail),
          reason: String(r.reason || ''),
          agentId: normalizeAgentId(r.agentId),
          agentName: r.agentName || null,
          fingerprint: String(r.fingerprint || ''),
          status,
          createdAt: r.createdAt || new Date(nowMs).toISOString(),
          expiresAt: r.expiresAt || new Date(expiresAtMs).toISOString(),
          decidedAt: r.decidedAt || null,
          consumedAt: r.consumedAt || null,
          _createdAtMs: Number(r._createdAtMs) || Date.parse(r.createdAt) || nowMs,
          _expiresAtMs: expiresAtMs,
          _seq: seq,
        });
      }
    } catch {
      // Corrupt or unreadable approval snapshot starts fresh.
    }
  }

  _persist() {
    if (!this.file) return;
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const records = [...this._records.values()]
      .filter((r) => r.status === 'pending' || r.status === 'approved' || r.status === 'denied' || r.status === 'consumed')
      .map((r) => this._diskShape(r));
    const tmp = `${this.file}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      writeFileSync(tmp, `${JSON.stringify({ version: 1, seq: this._seq, records }, null, 2)}\n`, { mode: 0o600 });
      renameSync(tmp, this.file);
    } catch {
      try { unlinkSync(tmp); } catch { /* ignore */ }
    }
  }

  _pruneExpired(nowMs = this._now()) {
    let changed = false;
    for (const record of this._records.values()) {
      if ((record.status === 'pending' || record.status === 'approved') && this._isExpired(record, nowMs)) {
        record.status = 'expired';
        changed = true;
      }
    }
    if (this._records.size > MAX_RETAINED_TERMINAL) {
      for (const [id, record] of this._records) {
        if (record.status !== 'pending' && record.status !== 'approved' && this._records.size > MAX_RETAINED_TERMINAL) {
          this._records.delete(id);
          changed = true;
        }
      }
    }
    if (changed) this._persist();
    return changed;
  }

  _notify(nowMs = this._now()) {
    if (this._listeners.size === 0) return;
    const pending = this._buildPendingList(nowMs, { prune: false });
    for (const fn of [...this._listeners]) {
      try { fn(pending); } catch { /* ignore listener errors */ }
    }
  }

  _buildPendingList(nowMs = this._now(), { prune = true } = {}) {
    if (prune) this._pruneExpired(nowMs);
    const pending = [];
    for (const record of this._records.values()) {
      if (record.status === 'pending') pending.push(record);
    }
    pending.sort((a, b) => b._createdAtMs - a._createdAtMs || b._seq - a._seq);
    return pending.map((r) => this._publicRecord(r));
  }

  _generateId() {
    let id;
    do {
      id = `apr_${randomBytes(6).toString('hex')}`;
    } while (this._records.has(id));
    return id;
  }

  create({
    kind = '',
    target = '',
    title = '',
    detail = null,
    reason = '',
    agentId = null,
    agentName = null,
    fingerprint = '',
    ttlMs = null,
  } = {}) {
    const nowMs = this._now();
    this._pruneExpired(nowMs);

    const cleanAgentId = normalizeAgentId(agentId);
    const cleanFp = typeof fingerprint === 'string' ? fingerprint : '';

    if (cleanFp) {
      for (const existing of this._records.values()) {
        if (existing.status === 'pending' && existing.agentId === cleanAgentId && safeEqualStrings(existing.fingerprint, cleanFp)) {
          return this._publicRecord(existing);
        }
      }
    }

    let totalPending = 0;
    let agentPending = 0;
    for (const existing of this._records.values()) {
      if (existing.status !== 'pending') continue;
      totalPending += 1;
      if (existing.agentId === cleanAgentId) agentPending += 1;
    }
    if (agentPending >= this.maxPendingPerAgent || totalPending >= this.maxPendingTotal) {
      throw Object.assign(
        new Error('Too many pending approval requests. Wait for existing approvals to be decided.'),
        { status: 429 },
      );
    }

    const effectiveTtlMs = typeof ttlMs === 'number' && Number.isFinite(ttlMs) && ttlMs > 0
      ? Math.min(Math.max(ttlMs, 10_000), 24 * 60 * 60 * 1000)
      : this.ttlMs;

    const id = this._generateId();
    const record = {
      id,
      kind: String(kind ?? ''),
      target: String(target ?? ''),
      title: String(title ?? ''),
      detail: cloneDetail(detail),
      reason: String(reason ?? ''),
      agentId: cleanAgentId,
      agentName: agentName ? String(agentName).trim() : null,
      fingerprint: cleanFp,
      status: 'pending',
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + effectiveTtlMs).toISOString(),
      decidedAt: null,
      consumedAt: null,
      _createdAtMs: nowMs,
      _expiresAtMs: nowMs + effectiveTtlMs,
      _seq: ++this._seq,
    };

    this._records.set(id, record);
    this._persist();
    this._notify(nowMs);
    return this._publicRecord(record);
  }

  listPending() {
    return this._buildPendingList(this._now(), { prune: true });
  }

  get(id) {
    if (typeof id !== 'string' || !id) return null;
    const record = this._records.get(id);
    if (!record) return null;
    if ((record.status === 'pending' || record.status === 'approved') && this._isExpired(record)) {
      record.status = 'expired';
      this._persist();
    }
    return this._publicRecord(record);
  }

  resolve(id, decision) {
    let approved;
    if (typeof decision === 'boolean') approved = decision;
    else if (decision === 'approved' || decision === 'approve') approved = true;
    else if (decision === 'denied' || decision === 'deny') approved = false;
    else throw new TypeError('Approval decision must be boolean or "approved" / "denied".');

    const record = typeof id === 'string' && id ? this._records.get(id) : null;
    if (!record) {
      return { ok: false, status: 404, reason: 'not_found', approval: null, error: 'Approval request not found.' };
    }

    const nowMs = this._now();
    if (record.status === 'pending' && this._isExpired(record, nowMs)) {
      record.status = 'expired';
      this._persist();
      this._notify(nowMs);
      return { ok: false, status: 410, reason: 'expired', approval: this._publicRecord(record), error: 'Approval request has expired.' };
    }
    if (record.status !== 'pending') {
      return {
        ok: false,
        status: 409,
        reason: 'already_decided',
        approval: this._publicRecord(record),
        error: `Approval request has already been ${record.status}.`,
      };
    }

    record.status = approved ? 'approved' : 'denied';
    record.decidedAt = new Date(nowMs).toISOString();
    if (approved) {
      record._expiresAtMs = nowMs + this.consumeTtlMs;
      record.expiresAt = new Date(record._expiresAtMs).toISOString();
    }
    this._persist();
    this._notify(nowMs);
    return { ok: true, status: 200, reason: record.status, approval: this._publicRecord(record), error: null };
  }

  consume(id, fingerprint, options = {}) {
    const record = typeof id === 'string' && id ? this._records.get(id) : null;
    if (!record) return { ok: false, status: 'not_found', error: 'Approval request not found.' };

    const callerAgentId = normalizeAgentId(options?.agentId);
    if (record.agentId !== callerAgentId) {
      return { ok: false, status: 'forbidden', error: 'Approval belongs to a different agent.' };
    }
    if (record.status === 'consumed') return { ok: false, status: 'consumed', error: 'Approval has already been used.' };
    if (record.status === 'denied') return { ok: false, status: 'denied', error: 'Approval request was denied.' };

    const nowMs = this._now();
    if (record.status === 'expired' || this._isExpired(record, nowMs)) {
      record.status = 'expired';
      this._persist();
      this._notify(nowMs);
      return { ok: false, status: 'expired', error: 'Approval request has expired.' };
    }
    if (record.status === 'pending') return { ok: false, status: 'pending', error: 'Approval request is still pending.' };
    if (record.status !== 'approved') return { ok: false, status: record.status, error: `Approval request is ${record.status}.` };

    if (!safeEqualStrings(record.fingerprint, fingerprint)) {
      return { ok: false, status: 'mismatch', error: 'Approval does not match these call arguments.' };
    }

    record.status = 'consumed';
    record.consumedAt = new Date(nowMs).toISOString();
    this._persist();
    this._notify(nowMs);
    return { ok: true, status: 'consumed', approval: this._publicRecord(record), error: null };
  }
}
