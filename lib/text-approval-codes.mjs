// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one-time code of a typed text approval (docs/arch-v2/PLAN.md, Decisions: Text approvals; 5A.3). A text that
// says "YES" can come from anybody who can text the bridge, and a bridge can match a "yes" to the wrong request. So a
// typed yes approves only with the code that Loop made for that one approval: "YES 482913". A code has 6 digits and
// lasts 10 minutes (not past the approval). One approval takes at most 3 wrong codes, also over new codes; after
// that, only the approval link or the Loop page can approve it. A tapped approval link (`source: "link"`) and a "no"
// need no code. A Guard approval (also each use of a Step-up credential) gets no code: a text or a link never
// approves it.
//
// Loop keeps only an HMAC of each code, with a key derived from the shared secret (when configured
// for multi-replica deployments) or a per-process random key, bound to the approval id and its fingerprint.
// The codes are in memory: after a restart of Loop, the bridge asks for a new code.

import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { openUnifiedWorkspaceDb } from './storage/workspace-db.mjs';

export const TEXT_CODE_TTL_MS = 10 * 60_000;
export const TEXT_CODE_TRIES = 3;
const MAX_ENTRIES = 1_000;
const KEY_DOMAIN_PREFIX = 'loop-text-approval-codes-v1\n';

const TEXT_CODES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS text_approval_codes (
  approval_id TEXT PRIMARY KEY,
  mac_hex TEXT,
  expires_at_ms INTEGER NOT NULL,
  wrong INTEGER NOT NULL DEFAULT 0,
  end_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_text_codes_end ON text_approval_codes(end_ms);
`;

function deriveKey(secret, dir = null) {
  const hasSecret =
    (typeof secret === 'string' && secret.length > 0) ||
    (Buffer.isBuffer(secret) && secret.length > 0);
  if (hasSecret) {
    return createHash('sha256').update(KEY_DOMAIN_PREFIX).update(secret).digest();
  }
  if (typeof dir === 'string' && dir.trim()) {
    const keyFile = path.join(dir.trim(), 'text-approval-codes.key');
    try {
      if (existsSync(keyFile)) {
        const raw = readFileSync(keyFile, 'utf8').trim();
        if (/^[0-9a-f]{64}$/i.test(raw)) return Buffer.from(raw, 'hex');
      }
      mkdirSync(dir.trim(), { recursive: true, mode: 0o700 });
      const generated = randomBytes(32);
      writeFileSync(keyFile, `${generated.toString('hex')}\n`, { mode: 0o600 });
      chmodSync(keyFile, 0o600);
      return generated;
    } catch {
      // Fall back to ephemeral process key if directory is not writable.
    }
  }
  return randomBytes(32);
}

/** The different 6-digit numbers of a typed reply. */
function codesInReply(raw) {
  return [...new Set(String(raw ?? '').match(/(?<!\d)\d{6}(?!\d)/g) || [])];
}

/** The 6 digits of a typed reply ("482913", "YES 482913", "yes, 482913"), or '' when it has not exactly one code. */
export function codeOfReply(raw) {
  const found = codesInReply(raw);
  return found.length === 1 ? found[0] : '';
}

export class TextApprovalCodes {
  constructor({ now = () => Date.now(), secret = null, db = null, dir = null } = {}) {
    this._dir = typeof dir === 'string' && dir.trim() ? dir.trim() : null;
    this._key = deriveKey(secret, this._dir);
    // approval id -> { mac (null: no live code), expiresAtMs, wrong, endMs (the end of the approval) }
    this._codes = new Map();
    this._now = now;
    this._db = db || null;
    this._schemaReady = false;
  }

  _storageDb() {
    if (this._db) {
      if (!this._schemaReady) {
        this._db.exec(TEXT_CODES_SCHEMA_SQL);
        this._schemaReady = true;
      }
      return this._db;
    }
    if (this._dir) {
      return openUnifiedWorkspaceDb(this._dir, { initSql: TEXT_CODES_SCHEMA_SQL });
    }
    return null;
  }

  _readEntry(approvalId) {
    const db = this._storageDb();
    if (!db) return this._codes.get(approvalId) || null;
    const row = db.prepare(
      'SELECT mac_hex, expires_at_ms, wrong, end_ms FROM text_approval_codes WHERE approval_id = ?',
    ).get(approvalId);
    if (!row) {
      this._codes.delete(approvalId);
      return null;
    }
    const entry = {
      mac: typeof row.mac_hex === 'string' && row.mac_hex ? Buffer.from(row.mac_hex, 'hex') : null,
      expiresAtMs: Number(row.expires_at_ms) || 0,
      wrong: Number(row.wrong) || 0,
      endMs: Number(row.end_ms) || 0,
    };
    this._codes.set(approvalId, entry);
    return entry;
  }

  _mac(approval, code) {
    return createHmac('sha256', this._key).update(`${approval.id}\n${approval.fingerprint || ''}\n${code}`).digest();
  }

  _prune(now) {
    for (const [id, entry] of this._codes) if (entry.endMs <= now) this._codes.delete(id);
    const db = this._storageDb();
    if (db) {
      try {
        db.prepare('DELETE FROM text_approval_codes WHERE end_ms <= ?').run(now);
      } catch {
        // Best-effort DB prune.
      }
    }
    if (this._codes.size <= MAX_ENTRIES) return;
    // Never evict locked (wrong >= TEXT_CODE_TRIES) entries before endMs so flooding cannot reset lockouts.
    const evictable = [...this._codes]
      .filter(([, entry]) => entry.wrong < TEXT_CODE_TRIES)
      .sort((a, b) => a[1].endMs - b[1].endMs);
    const excess = this._codes.size - MAX_ENTRIES;
    for (const [id] of evictable.slice(0, excess)) this._codes.delete(id);
  }

  /**
   * A new code for this pending approval. It replaces the code before it; the wrong tries stay.
   * Gives { ok, code, expiresAt, triesLeft } or { ok: false, reason: 'locked' }.
   */
  issue(approval) {
    const now = this._now();
    this._prune(now);
    const before = this._readEntry(approval.id);
    const wrong = before?.wrong || 0;
    if (wrong >= TEXT_CODE_TRIES) return { ok: false, reason: 'locked' };
    const end = Date.parse(approval.expiresAt);
    const endMs = Number.isFinite(end) ? end : now + TEXT_CODE_TTL_MS;
    const expiresAtMs = Math.min(now + TEXT_CODE_TTL_MS, endMs);
    const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
    const mac = this._mac(approval, code);
    const db = this._storageDb();
    if (db) {
      const macHex = mac.toString('hex');
      const existing = db.prepare('SELECT wrong FROM text_approval_codes WHERE approval_id = ?').get(approval.id);
      if (existing) {
        if (Number(existing.wrong) >= TEXT_CODE_TRIES) return { ok: false, reason: 'locked' };
        const res = db.prepare(
          'UPDATE text_approval_codes SET mac_hex = ?, expires_at_ms = ?, end_ms = ? WHERE approval_id = ? AND wrong < ?',
        ).run(macHex, expiresAtMs, endMs, approval.id, TEXT_CODE_TRIES);
        if (!res || res.changes !== 1) return { ok: false, reason: 'locked' };
      } else {
        db.prepare(
          'INSERT INTO text_approval_codes (approval_id, mac_hex, expires_at_ms, wrong, end_ms) VALUES (?, ?, ?, 0, ?)',
        ).run(approval.id, macHex, expiresAtMs, endMs);
      }
      const freshWrong = Number(db.prepare('SELECT wrong FROM text_approval_codes WHERE approval_id = ?').get(approval.id)?.wrong) || 0;
      this._codes.set(approval.id, { mac, expiresAtMs, wrong: freshWrong, endMs });
      return { ok: true, code, expiresAt: new Date(expiresAtMs).toISOString(), triesLeft: TEXT_CODE_TRIES - freshWrong };
    }
    this._codes.set(approval.id, { mac, expiresAtMs, wrong, endMs });
    return { ok: true, code, expiresAt: new Date(expiresAtMs).toISOString(), triesLeft: TEXT_CODE_TRIES - wrong };
  }

  /**
   * Checks the typed reply of a yes. Right: the code is used up. Wrong: one try less. Gives { ok: true }, or
   * { ok: false, reason } with reason "required" (no digit in the reply: it uses no try, so that a plain "YES"
   * from anybody cannot close the typed way), "ambiguous" (more than one code in the reply: no try either, because
   * Loop does not know which one the person means), "expired" (no live code: none, ended, or used up), "wrong" (with
   * triesLeft) or "locked" (3 wrong codes).
   */
  check(approval, reply) {
    const now = this._now();
    const entry = this._readEntry(approval.id);
    if (entry && entry.wrong >= TEXT_CODE_TRIES) return { ok: false, reason: 'locked', triesLeft: 0 };
    const typed = String(reply ?? '').trim();
    if (!/\d/.test(typed)) return { ok: false, reason: 'required' };
    if (!entry?.mac || entry.expiresAtMs <= now) return { ok: false, reason: 'expired' };
    const codes = codesInReply(typed);
    if (codes.length > 1) return { ok: false, reason: 'ambiguous', triesLeft: TEXT_CODE_TRIES - entry.wrong };
    const code = codes[0] || '';
    const db = this._storageDb();
    if (code && timingSafeEqual(entry.mac, this._mac(approval, code))) {
      if (db) {
        const res = db.prepare(
          'DELETE FROM text_approval_codes WHERE approval_id = ? AND mac_hex = ? AND wrong < ? AND expires_at_ms > ?',
        ).run(approval.id, entry.mac.toString('hex'), TEXT_CODE_TRIES, now);
        this._codes.delete(approval.id);
        if (!res || res.changes !== 1) {
          const after = this._readEntry(approval.id);
          if (after && after.wrong >= TEXT_CODE_TRIES) return { ok: false, reason: 'locked', triesLeft: 0 };
          return { ok: false, reason: 'expired' };
        }
        return { ok: true };
      }
      this._codes.delete(approval.id);
      return { ok: true };
    }
    if (db) {
      db.prepare(
        'UPDATE text_approval_codes SET wrong = wrong + 1, mac_hex = CASE WHEN wrong + 1 >= ? THEN NULL ELSE mac_hex END WHERE approval_id = ?',
      ).run(TEXT_CODE_TRIES, approval.id);
      const updated = this._readEntry(approval.id);
      const wrongCount = updated ? updated.wrong : entry.wrong + 1;
      if (wrongCount >= TEXT_CODE_TRIES) {
        return { ok: false, reason: 'locked', triesLeft: 0 };
      }
      return { ok: false, reason: 'wrong', triesLeft: TEXT_CODE_TRIES - wrongCount };
    }
    entry.wrong += 1;
    if (entry.wrong >= TEXT_CODE_TRIES) {
      entry.mac = null;
      return { ok: false, reason: 'locked', triesLeft: 0 };
    }
    return { ok: false, reason: 'wrong', triesLeft: TEXT_CODE_TRIES - entry.wrong };
  }

  /** The approval is decided: its code goes. */
  forget(approvalId) {
    if (typeof approvalId !== 'string' || !approvalId) return;
    this._codes.delete(approvalId);
    const db = this._storageDb();
    if (db) {
      try {
        db.prepare('DELETE FROM text_approval_codes WHERE approval_id = ?').run(approvalId);
      } catch {
        // Best-effort cleanup.
      }
    }
  }
}
