// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Zero-dependency in-process runtime coordinator (`MemoryCoordinator`) for Local Loop.
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';

export const DEFAULT_PREFIX = 'loop:';
const DEFAULT_PING_TIMEOUT_MS = 1_500;
const DEFAULT_MAX_KEYS = 50_000;
const DEFAULT_SWEEP_INTERVAL_MS = 60_000;

export function createMemoryBus() {
  const bus = new EventEmitter();
  bus.setMaxListeners(0);
  return bus;
}

export function closedError() {
  const err = new Error('Coordinator is closed.');
  err.code = 'COORDINATOR_CLOSED';
  return err;
}

export function normalizePositiveMs(value, name) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) {
    throw new RangeError(`${name} must be a positive number.`);
  }
  return Math.max(1, Math.ceil(num));
}

export function encodeValue(value) {
  if (value === undefined) {
    throw new TypeError('Coordinator value must be JSON-serializable (not undefined).');
  }
  const encoded = JSON.stringify(value);
  if (typeof encoded !== 'string') {
    throw new TypeError('Coordinator value must be JSON-serializable.');
  }
  return encoded;
}

export function encodePayload(payload) {
  return JSON.stringify(payload === undefined ? null : payload);
}

export function decodeValue(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== 'string') return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}


export function invokeHandlerSafely(handler, raw, channel) {
  let decoded;
  try {
    decoded = JSON.parse(raw);
  } catch {
    decoded = raw;
  }
  try {
    const out = handler(decoded, channel);
    if (out && typeof out.then === 'function') {
      out.catch(() => {});
    }
  } catch {
    // Isolate listener errors so one bad listener never breaks others.
  }
}

export class MemoryCoordinator {
  constructor({
    prefix = DEFAULT_PREFIX,
    instanceId,
    bus = null,
    maxKeys = DEFAULT_MAX_KEYS,
    sweepIntervalMs = DEFAULT_SWEEP_INTERVAL_MS,
    now = Date.now,
  } = {}) {
    this.kind = 'memory';
    this.prefix = String(prefix ?? DEFAULT_PREFIX);
    this.instanceId = instanceId || randomUUID();
    this._now = typeof now === 'function' ? now : Date.now;
    this._maxKeys = Math.max(1, Math.floor(Number(maxKeys) || DEFAULT_MAX_KEYS));
    this._store = new Map();
    this._bus = bus || createMemoryBus();
    this._subscriptions = new Set();
    this._closed = false;
    this._sweepTimer = null;

    const interval = Number(sweepIntervalMs);
    if (Number.isFinite(interval) && interval > 0) {
      this._sweepTimer = setInterval(() => this._sweepExpired(this._now()), interval);
      this._sweepTimer.unref?.();
    }
  }

  _key(key) {
    return `${this.prefix}${String(key)}`;
  }

  _channel(channel) {
    return `${this.prefix}${String(channel)}`;
  }

  _assertOpen() {
    if (this._closed) throw closedError();
  }

  _readLive(fullKey, now) {
    const entry = this._store.get(fullKey);
    if (!entry) return null;
    if (entry.expiresAt !== null && entry.expiresAt <= now) {
      this._store.delete(fullKey);
      return null;
    }
    return entry;
  }

  _sweepExpired(now) {
    for (const [key, entry] of this._store.entries()) {
      if (entry.expiresAt !== null && entry.expiresAt <= now) {
        this._store.delete(key);
      }
    }
  }

  _writeEntry(fullKey, raw, expiresAt, now) {
    if (this._store.has(fullKey)) {
      this._store.delete(fullKey);
    }
    this._store.set(fullKey, { raw, expiresAt });
    if (this._store.size > this._maxKeys) {
      this._sweepExpired(now);
      while (this._store.size > this._maxKeys) {
        const oldestKey = this._store.keys().next().value;
        if (oldestKey === undefined) break;
        this._store.delete(oldestKey);
      }
    }
  }

  isConnected() {
    return !this._closed;
  }

  async ping({ timeoutMs = DEFAULT_PING_TIMEOUT_MS } = {}) {
    void timeoutMs;
    if (this._closed) {
      return { ok: false, kind: this.kind, latencyMs: 0, error: 'closed' };
    }
    return { ok: true, kind: this.kind, latencyMs: 0 };
  }

  async get(key) {
    this._assertOpen();
    const entry = this._readLive(this._key(key), this._now());
    if (!entry) return null;
    return decodeValue(entry.raw);
  }

  async set(key, value, { ttlMs } = {}) {
    this._assertOpen();
    const encoded = encodeValue(value);
    const fullKey = this._key(key);
    const now = this._now();
    if (ttlMs !== undefined && ttlMs !== null) {
      const num = Number(ttlMs);
      if (!Number.isFinite(num)) {
        throw new RangeError('ttlMs must be a finite number.');
      }
      if (num <= 0) {
        this._store.delete(fullKey);
        return false;
      }
      this._writeEntry(fullKey, encoded, now + Math.max(1, Math.ceil(num)), now);
      return true;
    }
    this._writeEntry(fullKey, encoded, null, now);
    return true;
  }

  async setJsonIf(key, expectedField, expectedValue, next, { deleteKey } = {}) {
    this._assertOpen();
    const fullKey = this._key(key);
    const cleanupKey = deleteKey == null ? null : this._key(deleteKey);
    const now = this._now();
    const entry = this._readLive(fullKey, now);
    const current = entry && decodeValue(entry.raw);
    if (!current || typeof current !== 'object' || Array.isArray(current) || !Object.hasOwn(current, expectedField) || current[expectedField] !== expectedValue) return false;
    this._writeEntry(fullKey, encodeValue(next), entry.expiresAt, now);
    if (cleanupKey !== null) this._store.delete(cleanupKey);
    return true;
  }

  async del(key) {
    this._assertOpen();
    const fullKey = this._key(key);
    const entry = this._readLive(fullKey, this._now());
    if (!entry) return false;
    return this._store.delete(fullKey);
  }

  async getDel(key) {
    this._assertOpen();
    const fullKey = this._key(key);
    const entry = this._readLive(fullKey, this._now());
    if (!entry) return null;
    this._store.delete(fullKey);
    return decodeValue(entry.raw);
  }

  async incrWindow(key, windowMs) {
    this._assertOpen();
    const ttl = normalizePositiveMs(windowMs, 'windowMs');
    const fullKey = this._key(key);
    const now = this._now();
    const existing = this._readLive(fullKey, now);
    if (!existing) {
      const resetAt = now + ttl;
      this._writeEntry(fullKey, '1', resetAt, now);
      return { count: 1, resetAt };
    }
    const prev = Number.parseInt(existing.raw, 10);
    if (!Number.isFinite(prev)) {
      throw new Error(`Coordinator key "${String(key)}" does not hold an integer value.`);
    }
    const next = prev + 1;
    const resetAt = existing.expiresAt === null ? now + ttl : existing.expiresAt;
    existing.raw = String(next);
    existing.expiresAt = resetAt;
    return { count: next, resetAt };
  }

  async acquireLock(key, ttlMs, { token = randomUUID() } = {}) {
    this._assertOpen();
    const ttl = normalizePositiveMs(ttlMs, 'ttlMs');
    const lockToken = String(token || randomUUID());
    const fullKey = this._key(key);
    const now = this._now();
    const existing = this._readLive(fullKey, now);
    if (existing) {
      return { acquired: false, token: null };
    }
    this._writeEntry(fullKey, lockToken, now + ttl, now);
    return { acquired: true, token: lockToken };
  }

  async releaseLock(key, token) {
    this._assertOpen();
    if (token === null || token === undefined || token === '') return false;
    const fullKey = this._key(key);
    const existing = this._readLive(fullKey, this._now());
    if (!existing || existing.raw !== String(token)) return false;
    return this._store.delete(fullKey);
  }

  async renewLock(key, token, ttlMs) {
    this._assertOpen();
    if (token === null || token === undefined || token === '') return false;
    const ttl = normalizePositiveMs(ttlMs, 'ttlMs');
    const fullKey = this._key(key);
    const now = this._now();
    const existing = this._readLive(fullKey, now);
    if (!existing || existing.raw !== String(token)) return false;
    existing.expiresAt = now + ttl;
    return true;
  }

  async publish(channel, payload) {
    this._assertOpen();
    const fullChannel = this._channel(channel);
    const raw = encodePayload(payload);
    const count = typeof this._bus.listenerCount === 'function'
      ? this._bus.listenerCount(fullChannel)
      : 0;
    this._bus.emit(fullChannel, raw);
    return count;
  }

  async subscribe(channel, handler) {
    this._assertOpen();
    if (typeof handler !== 'function') {
      throw new TypeError('subscribe requires a handler function.');
    }
    const channelName = String(channel);
    const fullChannel = this._channel(channelName);
    const wrapper = (raw) => invokeHandlerSafely(handler, raw, channelName);
    const subRecord = { fullChannel, wrapper };
    this._subscriptions.add(subRecord);
    this._bus.on(fullChannel, wrapper);

    let removed = false;
    return async () => {
      if (removed) return;
      removed = true;
      this._subscriptions.delete(subRecord);
      this._bus.off(fullChannel, wrapper);
    };
  }

  async close() {
    if (this._closed) return;
    this._closed = true;
    if (this._sweepTimer) {
      clearInterval(this._sweepTimer);
      this._sweepTimer = null;
    }
    for (const { fullChannel, wrapper } of [...this._subscriptions]) {
      this._bus.off(fullChannel, wrapper);
    }
    this._subscriptions.clear();
    this._store.clear();
  }
}
