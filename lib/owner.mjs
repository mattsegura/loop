// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Owner sign-in for the Loop dashboard: one password (scrypt-hashed in owner.json)
// and persistent hashed sessions (sessions.json, 0600) carried in an HttpOnly, SameSite=Strict cookie.
// The Vault PIN (vault-pin.json) is apart from it: it shows secrets and confirms Guard, and never signs in.

import { createHash, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import {
  atomicWriteFile,
  atomicWriteFileSync,
  backupPathFor,
  createWriteQueue,
  readJsonWithBackup,
} from './json-file-store.mjs';
import { defaultDataDir } from './vault.mjs';

const scrypt = promisify(scryptCb);
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const TEST_FAST_SCRYPT = { N: 2 ** 10, r: 8, p: 1, maxmem: 16 * 1024 * 1024 };
const KEY_LEN = 32;
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_CONCURRENT_SCRYPT = 2;
const TEST_MAX_CONCURRENT_SCRYPT = 8;
export const MIN_PASSWORD = 8;

// The Vault PIN: 6 digits, kept as a salted scrypt hash. A PIN is far weaker than a password, so
// its wrong tries are kept on disk (vault-pin-tries.json) and a restart does not reset them.
// A PIN set before 6 digits has 4 digits (its record has no `digits`): it works until the owner changes it.
export const PIN_LENGTH = 6;
const LEGACY_PIN_LENGTH = 4;
const PIN_SHAPE = /^[0-9]{6}$/;
const PIN_FREE_TRIES = 4;
/** The window after a sign-in in which the owner may reset a forgotten Vault PIN. */
export const PIN_RESET_WINDOW_MS = 10 * 60 * 1000;
const PIN_FIRST_LOCK_MS = 30 * 1000;
const PIN_MAX_LOCK_MS = 24 * 60 * 60 * 1000;

export function isPinShape(value) {
  return typeof value === 'string' && PIN_SHAPE.test(value);
}

/** The number of digits of a stored PIN record. */
export function pinDigitsOf(record) {
  return record?.digits === PIN_LENGTH ? PIN_LENGTH : LEGACY_PIN_LENGTH;
}

function matchesPinRecordShape(value, record) {
  return typeof value === 'string' && value.length === pinDigitsOf(record) && /^[0-9]+$/.test(value);
}

/**
 * The wait after `failures` wrong PINs in a row: none for the first 4, then 30 seconds, doubling
 * with each wrong try up to one day. About 16 tries in the first day and a half, then one a day:
 * guessing one of 1,000,000 PINs is not practical. Only the right PIN or a reset clears it.
 */
export function pinLockMs(failures) {
  if (!(failures > PIN_FREE_TRIES)) return 0;
  return Math.min(PIN_MAX_LOCK_MS, PIN_FIRST_LOCK_MS * 2 ** Math.min(30, failures - PIN_FREE_TRIES - 1));
}

function waitText(ms) {
  const [n, unit] = ms < 60000
    ? [Math.ceil(ms / 1000), 'second']
    : ms < 3600000 ? [Math.ceil(ms / 60000), 'minute'] : [Math.ceil(ms / 3600000), 'hour'];
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

function useFastTestKdf() {
  return process.env.LOOP_TEST_FAST_KDF === '1' && Boolean(process.env.NODE_TEST_CONTEXT);
}

export function currentScryptParams() {
  return useFastTestKdf() ? TEST_FAST_SCRYPT : SCRYPT;
}

// Process-wide semaphore so concurrent password operations across tenants cannot
// saturate the shared libuv threadpool.
let activeScrypt = 0;
const scryptWaiters = [];

function acquireScryptSlot() {
  const limit = useFastTestKdf() ? TEST_MAX_CONCURRENT_SCRYPT : MAX_CONCURRENT_SCRYPT;
  if (activeScrypt < limit) {
    activeScrypt += 1;
    return Promise.resolve();
  }
  return new Promise((resolve) => scryptWaiters.push(resolve));
}

function releaseScryptSlot() {
  const next = scryptWaiters.shift();
  if (next) {
    next();
  } else {
    activeScrypt -= 1;
  }
}

async function runScrypt(password, salt, params = currentScryptParams()) {
  await acquireScryptSlot();
  try {
    return await scrypt(String(password), salt, KEY_LEN, params);
  } finally {
    releaseScryptSlot();
  }
}

function sha(token) {
  return createHash('sha256').update(token).digest('hex');
}

function pathExistsSync(filePath) {
  try {
    lstatSync(filePath);
    return true;
  } catch (err) {
    return err?.code !== 'ENOENT';
  }
}

function isValidOwnerRecord(parsed) {
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    typeof parsed.salt !== 'string' ||
    !parsed.salt.trim() ||
    typeof parsed.hash !== 'string' ||
    !parsed.hash.trim()
  ) {
    return false;
  }
  return Buffer.from(parsed.salt, 'base64').length > 0 && Buffer.from(parsed.hash, 'base64').length > 0;
}

export class OwnerAuth {
  constructor(dir = defaultDataDir(), port = 0) {
    this.dir = dir;
    this.file = path.join(dir, 'owner.json');
    this.sessionsFile = path.join(dir, 'sessions.json');
    this.pinFile = path.join(dir, 'vault-pin.json');
    this.pinTriesFile = path.join(dir, 'vault-pin-tries.json');
    this.cookieName = `loop_session_${port}`;
    this.sessions = new Map(); // sha(token) -> expiresAt
    this.failures = 0;
    this.lockedUntil = 0;
    this._record = undefined;
    this._pin = undefined;
    // Single per-instance mutex serializing setup, setVaultPassword, changePassword, login, and verify.
    this._authQueue = createWriteQueue();
    this._loadSessions();
  }

  _withAuthLock(fn) {
    return this._authQueue(fn);
  }

  hasPasswordSync() {
    return pathExistsSync(this.file) || pathExistsSync(backupPathFor(this.file));
  }

  _loadSessions() {
    try {
      const raw = JSON.parse(readFileSync(this.sessionsFile, 'utf8'));
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
      const now = Date.now();
      for (const [k, exp] of Object.entries(raw)) {
        if (typeof exp === 'number' && Number.isFinite(exp) && exp > now) this.sessions.set(k, exp);
      }
    } catch {
      // no sessions file yet
    }
  }

  _saveSessions() {
    try {
      const now = Date.now();
      const out = {};
      for (const [k, exp] of this.sessions) {
        if (exp > now) out[k] = exp;
        else this.sessions.delete(k);
      }
      atomicWriteFileSync(this.sessionsFile, JSON.stringify(out) + '\n', {
        mode: 0o600,
        backup: false,
        fsync: true,
      });
    } catch {
      // best effort
    }
  }

  setPort(port) {
    this.cookieName = `loop_session_${port}`;
  }

  async _load() {
    if (this._record) return this._record;
    let res;
    try {
      res = await readJsonWithBackup(this.file, {
        validate: isValidOwnerRecord,
        fallbackToBackup: true,
      });
    } catch (err) {
      throw Object.assign(
        new Error(
          'Owner password file is corrupted or unreadable. Restore owner.json from backup or remove it to reset the password.',
        ),
        { status: 500, code: 'OWNER_FILE_CORRUPT', cause: err },
      );
    }
    if (res.missing) {
      this._record = null;
      return null;
    }
    if (res.recoveredFromBackup) {
      console.warn(`Recovered owner password record from backup (${backupPathFor(this.file)}).`);
      try {
        await atomicWriteFile(this.file, JSON.stringify(res.data, null, 2) + '\n', {
          mode: 0o600,
          backup: false,
          fsync: true,
        });
      } catch {
        // Best-effort primary repair; still serve recovered record.
      }
    }
    this._record = res.data;
    return this._record;
  }

  async isSetUp() {
    return Boolean(await this._load());
  }

  async _hash(password, salt, params = currentScryptParams()) {
    return runScrypt(password, salt, params);
  }

  async _write(password) {
    if (typeof password !== 'string' || password.length < MIN_PASSWORD) {
      throw Object.assign(new Error(`Use a password with at least ${MIN_PASSWORD} characters.`), { status: 400 });
    }
    const salt = randomBytes(16);
    const params = currentScryptParams();
    const hash = await this._hash(password, salt, params);
    const record = {
      version: 1,
      salt: salt.toString('base64'),
      hash: hash.toString('base64'),
      updatedAt: new Date().toISOString(),
      ...(params !== SCRYPT ? { scryptN: params.N } : {}),
    };
    await atomicWriteFile(this.file, JSON.stringify(record, null, 2) + '\n', {
      mode: 0o600,
      backup: true,
      fsync: true,
    });
    this._record = record;
  }

  async setup(password) {
    return this._withAuthLock(async () => {
      if (await this._load()) {
        throw Object.assign(new Error('Loop already has a password.'), { status: 409 });
      }
      await this._write(password);
      return this.createSession();
    });
  }

  lockedFor() {
    return Math.max(0, this.lockedUntil - Date.now());
  }

  // Serializes verification and credential writes per OwnerAuth instance so concurrent
  // bursts cannot bypass the failure lockout or race setup/password changes.
  verify(password) {
    return this._withAuthLock(() => this._verifyOnce(password));
  }

  async _verifyOnce(password) {
    const wait = this.lockedFor();
    if (wait > 0) {
      throw Object.assign(new Error(`Too many tries. Wait ${Math.ceil(wait / 1000)} seconds.`), { status: 429 });
    }
    const record = await this._load();
    if (!record) return false;
    const expected = Buffer.from(record.hash, 'base64');
    const verifyParams =
      useFastTestKdf() && record.scryptN === TEST_FAST_SCRYPT.N ? TEST_FAST_SCRYPT : SCRYPT;
    const actual = await this._hash(password ?? '', Buffer.from(record.salt, 'base64'), verifyParams);
    const ok = actual.length === expected.length && timingSafeEqual(actual, expected);
    if (ok) {
      this.failures = 0;
    } else {
      this.failures += 1;
      if (this.failures >= 5) this.lockedUntil = Date.now() + Math.min(60000, 1000 * 2 ** (this.failures - 5));
    }
    return ok;
  }

  async login(password) {
    return this._withAuthLock(async () => {
      if (!(await this._verifyOnce(password))) {
        throw Object.assign(new Error('Wrong password.'), { status: 401 });
      }
      return this.createSession();
    });
  }

  // Retired in app mode: Vault and Guard use the 6-digit Vault PIN, separate from auth passwords.
  async setVaultPassword() {
    throw Object.assign(new Error('Loop uses a Vault PIN for the Vault. Set it in Settings, under Security.'), { status: 409 });
  }

  async changePassword(current, next) {
    return this._withAuthLock(async () => {
      if (!(await this._verifyOnce(current))) {
        throw Object.assign(new Error('Current password is wrong.'), { status: 401 });
      }
      await this._write(next);
      this.sessions.clear();
      return this.createSession();
    });
  }

  /* ---------- Vault PIN: shows secrets and confirms Guard; never signs in, never makes a session ---------- */

  async _loadPin() {
    if (this._pin) return this._pin;
    let res;
    try {
      // strictMissingBackup: a PIN backup that cannot be read is not "no PIN" (fail closed).
      res = await readJsonWithBackup(this.pinFile, { validate: isValidOwnerRecord, fallbackToBackup: true, strictMissingBackup: true });
    } catch (err) {
      throw Object.assign(new Error('The Vault PIN could not be read. Restore vault-pin.json from backup or remove it to reset the PIN.'), {
        status: 500,
        code: 'PIN_FILE_CORRUPT',
        cause: err,
      });
    }
    if (res.missing) return null;
    if (res.recoveredFromBackup) {
      try {
        await atomicWriteFile(this.pinFile, JSON.stringify(res.data, null, 2) + '\n', { mode: 0o600, backup: false, fsync: true });
      } catch {
        // Best-effort primary repair; still use the recovered record.
      }
    }
    this._pin = res.data;
    return this._pin;
  }

  /** True when a Vault PIN exists (also when its file cannot be read: then only a reset opens the Vault). */
  async hasPin() {
    try {
      return Boolean(await this._loadPin());
    } catch {
      return true;
    }
  }

  /** True when a Vault or Guard step can be confirmed (requires a Vault PIN, never the auth password). */
  async hasVaultSecret() {
    return this.hasPin();
  }

  async _readPinTries() {
    try {
      const raw = JSON.parse(await readFile(this.pinTriesFile, 'utf8'));
      const failures = Number.isSafeInteger(raw?.failures) && raw.failures >= 0 ? raw.failures : PIN_FREE_TRIES + 1;
      const lockedUntil = Number.isFinite(raw?.lockedUntil) ? Math.min(raw.lockedUntil, Date.now() + PIN_MAX_LOCK_MS) : 0;
      return { failures, lockedUntil };
    } catch (err) {
      if (err?.code === 'ENOENT') return { failures: 0, lockedUntil: 0 };
      // A file that cannot be read never wipes the count: it counts as a run of wrong tries.
      return { failures: PIN_FREE_TRIES + 1, lockedUntil: 0 };
    }
  }

  _writePinTries(state) {
    return atomicWriteFile(this.pinTriesFile, JSON.stringify(state) + '\n', { mode: 0o600, backup: false, fsync: true });
  }

  async _verifyPinOnce(pin) {
    const tries = await this._readPinTries();
    const wait = tries.lockedUntil - Date.now();
    if (wait > 0) {
      throw Object.assign(new Error(`Too many wrong PINs. Try again in ${waitText(wait)}.`), { status: 429 });
    }
    const record = await this._loadPin();
    if (!record) return false;
    // Anything that does not have the digits of the stored PIN cannot be the PIN. It is not counted.
    if (!matchesPinRecordShape(pin, record)) return false;
    // The try counts before the check, so a crash in between still counts it.
    const failures = tries.failures + 1;
    await this._writePinTries({ failures, lockedUntil: Date.now() + pinLockMs(failures) });
    const expected = Buffer.from(record.hash, 'base64');
    const verifyParams = useFastTestKdf() && record.scryptN === TEST_FAST_SCRYPT.N ? TEST_FAST_SCRYPT : SCRYPT;
    const actual = await this._hash(pin, Buffer.from(record.salt, 'base64'), verifyParams);
    const ok = actual.length === expected.length && timingSafeEqual(actual, expected);
    if (ok) await this._writePinTries({ failures: 0, lockedUntil: 0 });
    return ok;
  }

  /**
   * A Vault or Guard step (show a secret, a Guard yes, taking something off Guard).
   * Always checks the Vault PIN only, never the auth password in owner.json.
   */
  verifyVault(secret) {
    return this._withAuthLock(() => this._verifyPinOnce(secret));
  }

  /**
   * Sets or changes the Vault PIN. Creating the first PIN needs only a signed-in session (never the
   * auth password). Changing an existing PIN requires the current PIN, so a session alone cannot
   * replace it. Never signs in and never makes a session.
   */
  async setPin(current, next) {
    return this._withAuthLock(async () => {
      if (!isPinShape(next)) {
        throw Object.assign(new Error(`Use a PIN of exactly ${PIN_LENGTH} digits.`), { status: 400 });
      }
      let pin;
      try {
        pin = await this._loadPin();
      } catch {
        pin = 'unreadable';
      }
      if (pin) {
        const proof = typeof current === 'string' ? current : '';
        const ok = pin !== 'unreadable' && (await this._verifyPinOnce(proof));
        if (!ok) {
          if (pin === 'unreadable') {
            throw Object.assign(
              new Error('The Vault PIN could not be read. Restore vault-pin.json from backup or remove it to reset the PIN.'),
              { status: 500, code: 'PIN_FILE_CORRUPT' },
            );
          }
          throw Object.assign(new Error('The current PIN is wrong.'), { status: 401 });
        }
      }
      const salt = randomBytes(16);
      const params = currentScryptParams();
      const hash = await this._hash(next, salt, params);
      const record = {
        version: 1,
        salt: salt.toString('base64'),
        hash: hash.toString('base64'),
        digits: PIN_LENGTH,
        updatedAt: new Date().toISOString(),
        ...(params !== SCRYPT ? { scryptN: params.N } : {}),
      };
      await atomicWriteFile(this.pinFile, JSON.stringify(record, null, 2) + '\n', { mode: 0o600, backup: true, fsync: true });
      this._pin = record;
      await this._writePinTries({ failures: 0, lockedUntil: 0 });
    });
  }

  /** The digits of the stored PIN (4 for a PIN set before 6 digits), or null when there is no PIN. */
  async pinDigits() {
    try {
      const record = await this._loadPin();
      return record ? pinDigitsOf(record) : null;
    } catch {
      return PIN_LENGTH;
    }
  }

  /**
   * Replaces a forgotten Vault PIN. The caller (server.mjs) first proves a fresh sign-in (the sign-in
   * password, or a Clerk session younger than PIN_RESET_WINDOW_MS) and cancels the Guard approvals that wait. This never
   * needs the old PIN, and it also replaces a PIN file that cannot be read. Clears the wrong tries.
   */
  async resetPin(next) {
    return this._withAuthLock(async () => {
      if (!isPinShape(next)) {
        throw Object.assign(new Error(`Use a PIN of exactly ${PIN_LENGTH} digits.`), { status: 400 });
      }
      const salt = randomBytes(16);
      const params = currentScryptParams();
      const hash = await this._hash(next, salt, params);
      const record = {
        version: 1,
        salt: salt.toString('base64'),
        hash: hash.toString('base64'),
        digits: PIN_LENGTH,
        updatedAt: new Date().toISOString(),
        ...(params !== SCRYPT ? { scryptN: params.N } : {}),
      };
      await atomicWriteFile(this.pinFile, JSON.stringify(record, null, 2) + '\n', { mode: 0o600, backup: true, fsync: true });
      this._pin = record;
      await this._writePinTries({ failures: 0, lockedUntil: 0 });
    });
  }

  createSession() {
    const token = randomBytes(32).toString('base64url');
    this.sessions.set(sha(token), Date.now() + SESSION_MS);
    this._saveSessions();
    return token;
  }

  tokenFrom(req) {
    const header = String(req.headers.cookie || '');
    for (const part of header.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      if (k === this.cookieName) return rest.join('=');
    }
    return null;
  }

  isSignedIn(req) {
    const token = this.tokenFrom(req);
    if (!token) return false;
    const key = sha(token);
    const expires = this.sessions.get(key);
    if (!expires) return false;
    if (expires < Date.now()) {
      this.sessions.delete(key);
      this._saveSessions();
      return false;
    }
    return true;
  }

  logout(req) {
    const token = this.tokenFrom(req);
    if (token) {
      this.sessions.delete(sha(token));
      this._saveSessions();
    }
  }

  cookie(token) {
    return `${this.cookieName}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}`;
  }

  clearCookie() {
    return `${this.cookieName}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
  }
}
