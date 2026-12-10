// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Where Loop keeps a large tool result for paging (lib/mcp/result-spill.mjs, loop__inspect type "result").
// It is not a file of the user: each result is two files in <workspace>/result-spills, the bytes (<id>.txt) and
// its record (<id>.json). An evicted result keeps its record without bytes, so its handle answers "expired" and
// not "unknown". The caller masks secrets before it calls saveSpill(): what arrives here goes to disk as it is.
import { randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const ID_PATTERN = /^spill_[0-9a-f]{24}$/;
const evictionQueues = new Map();

export class SpillStore {
  constructor(workspaceDir) {
    this.dir = path.join(String(workspaceDir || '.'), 'result-spills');
  }

  _paths(id) {
    return { bytes: path.join(this.dir, `${id}.txt`), meta: path.join(this.dir, `${id}.json`) };
  }

  async _records() {
    const names = await fs.readdir(this.dir).catch(() => []);
    const out = [];
    for (const name of names) {
      if (!name.endsWith('.json')) continue;
      const id = name.slice(0, -5);
      if (!ID_PATTERN.test(id)) continue;
      const meta = await fs.readFile(this._paths(id).meta, 'utf8').then(JSON.parse).catch(() => null);
      if (meta && typeof meta === 'object') out.push({ ...meta, id });
    }
    return out.sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  }

  async saveSpill({ buffer, mimeType = 'text/plain', note = '', writtenBy = 'owner', now = new Date() } = {}) {
    if (!Buffer.isBuffer(buffer) || buffer.byteLength === 0) throw new Error('A spilled result cannot be empty.');
    await fs.mkdir(this.dir, { recursive: true, mode: 0o700 });
    const id = `spill_${randomBytes(12).toString('hex')}`;
    const createdAt = (now instanceof Date ? now : new Date(now)).toISOString();
    const files = this._paths(id);
    await fs.writeFile(files.bytes, buffer, { mode: 0o600 });
    const meta = {
      sizeBytes: buffer.byteLength,
      mimeType: String(mimeType || 'text/plain').slice(0, 120),
      note: String(note || '').slice(0, 2000),
      writtenBy: String(writtenBy || 'owner').slice(0, 120),
      createdAt,
      expired: false,
    };
    try {
      await fs.writeFile(files.meta, JSON.stringify(meta), { mode: 0o600 });
    } catch (err) {
      await fs.rm(files.bytes, { force: true }).catch(() => {});
      throw err;
    }
    return { id, sizeBytes: buffer.byteLength, createdAt };
  }

  /** A spilled result with its bytes; `{ expired: true }` for one that was evicted or exceeded maxAgeMs; null when unknown. */
  async readSpill(id, { maxAgeMs = 0, now = new Date() } = {}) {
    const clean = String(id || '');
    if (!ID_PATTERN.test(clean)) return null;
    const files = this._paths(clean);
    const meta = await fs.readFile(files.meta, 'utf8').then(JSON.parse).catch(() => null);
    if (!meta || typeof meta !== 'object') return null;
    const record = {
      id: clean,
      sizeBytes: Number(meta.sizeBytes) || 0,
      mimeType: meta.mimeType,
      note: meta.note || '',
      writtenBy: meta.writtenBy || '',
      createdAt: meta.createdAt,
    };
    if (meta.expired) return { ...record, expired: true };
    if (maxAgeMs > 0 && meta.createdAt) {
      const createdMs = Date.parse(meta.createdAt);
      const nowMs = (now instanceof Date ? now : new Date(now)).getTime();
      if (Number.isFinite(createdMs) && nowMs - createdMs >= maxAgeMs) {
        return { ...record, expired: true };
      }
    }
    const buffer = await fs.readFile(files.bytes).catch(() => null);
    if (!buffer) return { ...record, expired: true };
    return { ...record, buffer };
  }

  /**
   * Makes room for `incomingBytes` under `budgetBytes`: the oldest results go first, and so does every one older
   * than `maxAgeMs`. Only the newest `keepMarkers` records of evicted results are kept.
   * Serialized per directory so concurrent spills cannot race eviction accounting.
   */
  evictSpills(opts = {}) {
    const key = path.resolve(this.dir);
    const prev = evictionQueues.get(key) || Promise.resolve();
    const next = prev.catch(() => {}).then(() => this._evictSpillsNow(opts));
    const tracked = next.finally(() => {
      if (evictionQueues.get(key) === tracked) evictionQueues.delete(key);
    });
    evictionQueues.set(key, tracked);
    return next;
  }

  async _evictSpillsNow({ budgetBytes, incomingBytes = 0, maxAgeMs = 0, now = new Date(), keepMarkers = 500 } = {}) {
    const nowDate = now instanceof Date ? now : new Date(now);
    const records = await this._records();
    const live = records.filter((r) => !r.expired);
    let used = live.reduce((sum, r) => sum + (Number(r.sizeBytes) || 0), 0);
    const budget = Number.isFinite(Number(budgetBytes)) ? Math.max(0, Number(budgetBytes)) : Infinity;
    const cutoff = maxAgeMs > 0 ? new Date(nowDate.getTime() - maxAgeMs).toISOString() : '';
    let evicted = 0;
    let freedBytes = 0;
    for (const r of live) {
      const tooOld = cutoff && String(r.createdAt) < cutoff;
      if (!tooOld && used + incomingBytes <= budget) break;
      const files = this._paths(r.id);
      const { id: _id, ...meta } = r;
      await fs.writeFile(files.meta, JSON.stringify({ ...meta, sizeBytes: 0, expired: true, expiredAt: nowDate.toISOString() }), { mode: 0o600 }).catch(() => {});
      await fs.rm(files.bytes, { force: true }).catch(() => {});
      used -= Number(r.sizeBytes) || 0;
      freedBytes += Number(r.sizeBytes) || 0;
      evicted += 1;
    }
    if (evicted > 0) {
      const existingMarkers = records.filter((r) => r.expired);
      const newlyExpired = live.slice(0, evicted);
      const markers = [...existingMarkers, ...newlyExpired];
      const extra = markers.length - Math.max(0, Number(keepMarkers) || 0);
      for (const r of markers.slice(0, Math.max(0, extra))) {
        await fs.rm(this._paths(r.id).meta, { force: true }).catch(() => {});
      }
    }
    return { evicted, freedBytes, usedBytes: used };
  }

  /** Total live (non-expired) bytes and count in this workspace's spill folder. */
  async spillUsage() {
    const live = (await this._records()).filter((r) => !r.expired);
    const bytes = live.reduce((sum, r) => sum + (Number(r.sizeBytes) || 0), 0);
    return { bytes, count: live.length };
  }
}
