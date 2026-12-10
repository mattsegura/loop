// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local encrypted secret vault backed by AES-256-GCM with an owner-only key file.

import { AsyncLocalStorage } from 'node:async_hooks';
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { chmod, mkdir, open, readFile, stat, unlink, writeFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { currentRevision, updatedRevisions, validateRevision } from './sync-revisions.mjs';
import os from 'node:os';
import path from 'node:path';
import { atomicWriteFile, readJsonWithBackup } from './json-file-store.mjs';
import { deepFreeze } from './frozen.mjs';
import {
  MAX_PROFILES,
  PROFILE_CONTROL_RE,
  itemMatchesProfile,
  normalizeItemProfiles,
  normalizeProfileTag,
  stripProfileFromItemProfiles,
} from './profiles.mjs';
import { PLACEHOLDER_RE, VAULT_KEY_PATTERN, createRedactor, isInternalVaultKey } from './secret-refs.mjs';
import { mergeAllowedSinks, normalizeAllowedSinkEntry, normalizeAllowedSinks, sinkKey } from './sink.mjs';
import { CAPTURE_KEY_RE, CAPTURE_SLUG_MAX, DEFAULT_VAULT_LABEL, VaultIntake } from './vault-intake.mjs';
import { kekFromEnv, readEnvelope, unwrapDek, wrapDek, writeEnvelope } from './vault-envelope.mjs';
import { codeAddress, codeOf, keyOf } from './one-time-code.mjs';
import { SECRET_KINDS, argOnlyError, normalizeArgBindings, normalizeSecretKind } from './secret-kinds.mjs';
import { normalizeCredential } from './credential-modes.mjs';
import { sourceError } from './one-password.mjs';
import { defaultDataDir } from './data-dir.mjs';

const execFileAsync = promisify(execFile);

// The part of a capture key that comes from its label: lowercase letters, digits and "_" (lib/vault-intake.mjs: CAPTURE_KEY_RE).
// The default label (an item that got no name) gives none.
export function captureKeySlug(label) {
  const text = String(label || '').trim();
  if (text.toLowerCase() === DEFAULT_VAULT_LABEL.toLowerCase()) return '';
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+/, '')
    .slice(0, CAPTURE_SLUG_MAX)
    .replace(/_+$/, '');
}

const AES_ALGO = 'aes-256-gcm';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const VAULT_AAD_PREFIX = 'loop:vault:v2:';

async function defaultOsKeychainGet(account) {
  if (process.platform === 'darwin') {
    try {
      const { stdout } = await execFileAsync('security', [
        'find-generic-password', '-s', 'sh.useloop.vault', '-a', account, '-w',
      ], { timeout: 5000 });
      const b64 = String(stdout || '').trim();
      return b64 ? Buffer.from(b64, 'base64') : null;
    } catch (err) {
      if (err?.code === 44 || /could not be found/i.test(String(err?.stderr || err?.message || ''))) return null;
      throw Object.assign(new Error('OS keychain is unavailable for Loop Vault.'), { code: 'KEYCHAIN_UNAVAILABLE' });
    }
  }
  if (process.platform === 'linux') {
    try {
      const { stdout } = await execFileAsync('secret-tool', [
        'lookup', 'service', 'sh.useloop.vault', 'account', account,
      ], { timeout: 5000 });
      const b64 = String(stdout || '').trim();
      return b64 ? Buffer.from(b64, 'base64') : null;
    } catch (err) {
      if (err?.code === 1) return null;
      throw Object.assign(new Error('OS keychain (secret-tool) is unavailable for Loop Vault.'), { code: 'KEYCHAIN_UNAVAILABLE' });
    }
  }
  throw Object.assign(new Error(`OS keychain is not supported on platform "${process.platform}".`), { code: 'KEYCHAIN_UNAVAILABLE' });
}

async function defaultOsKeychainSet(account, keyBuf) {
  const b64 = keyBuf.toString('base64');
  if (process.platform === 'darwin') {
    try {
      await execFileAsync('security', [
        'add-generic-password', '-U', '-s', 'sh.useloop.vault', '-a', account, '-w', b64,
      ], { timeout: 5000 });
      return;
    } catch {
      throw Object.assign(new Error('Failed to store Loop Vault key in macOS Keychain.'), { code: 'KEYCHAIN_UNAVAILABLE' });
    }
  }
  throw Object.assign(new Error(`Storing keys in OS keychain is not supported on platform "${process.platform}".`), { code: 'KEYCHAIN_UNAVAILABLE' });
}

export const VAULT_TYPES = Object.freeze(['api_key', 'login', 'payment', 'note']);
export const APPROVAL_MODES = Object.freeze(['inherit', 'auto', 'always_ask', 'guard']);

const VAULT_TYPE_SET = new Set(VAULT_TYPES);
const APPROVAL_MODE_SET = new Set(APPROVAL_MODES);

function normalizeVaultType(raw, fallback = 'api_key') {
  const clean = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return VAULT_TYPE_SET.has(clean) ? clean : fallback;
}

function normalizeApprovalMode(raw, fallback = 'inherit') {
  const clean = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return APPROVAL_MODE_SET.has(clean) ? clean : fallback;
}

/**
 * Who may use a captured item and its kind, from the owner's capture form (P1-7). The default (nothing set) is a
 * Workspace credential (org_shared) with the kind that Loop applies. A Guest credential never comes from a capture
 * by the owner: only the agent of that guest saves one (captureGuest).
 */
function captureAccessOf({ credential, kind }) {
  const out = {};
  if (credential !== undefined && credential !== null && credential !== '') {
    const normalized = normalizeCredential(credential);
    if (normalized) out.credential = normalized;
  }
  if (kind !== undefined && kind !== null && kind !== '') {
    const normalizedKind = normalizeSecretKind(kind);
    if (normalizedKind) out.kind = normalizedKind;
  }
  return out;
}

function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 });
}

/**
 * The user name of a login, as the Vault keeps it: one short line, with no spaces around it. `null` takes it away
 * (''). It is not secret: it stays in the clear beside the encrypted password. Throws for anything else.
 */
export function normalizeVaultUsername(raw) {
  if (raw !== null && (typeof raw !== 'string' || raw.length > 320 || /[\u0000-\u001f\u007f]/.test(raw))) {
    throw Object.assign(badRequest('Vault username must be a short single-line string.'), { code: 'VAULT_USERNAME_INVALID' });
  }
  return raw === null ? '' : raw.trim();
}

/**
 * The user name that a capture form sends with a new login, or undefined when it sends none. Only a login has
 * one: `type` is the type of the form that Loop made, never a word of the request. The rule for the name is the
 * rule of the Vault (normalizeVaultUsername). Checked before the form is used, so a bad name does not use it up.
 */
export function captureUsernameOf(raw, type) {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string') {
    throw Object.assign(badRequest('Vault username must be a short single-line string.'), { code: 'VAULT_USERNAME_INVALID' });
  }
  const username = normalizeVaultUsername(raw);
  if (type !== 'login') {
    throw Object.assign(badRequest('Only a login has a user name.'), { code: 'CAPTURE_USERNAME_NOT_LOGIN' });
  }
  return username || undefined;
}

// A Vault category is a free name for the group an item shows under ("SSH keys", "Crypto").
// Empty means the item's type picks its group. The type still decides the approval rule.
export const VAULT_CATEGORY_MAX = 40;
export function normalizeVaultCategory(raw) {
  if (raw === undefined || raw === null) return '';
  if (typeof raw !== 'string') throw badRequest('Vault category must be a string.');
  return raw
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, VAULT_CATEGORY_MAX)
    .trim();
}

function withCategory(entry, category) {
  const next = { ...entry };
  if (category) next.category = category;
  else delete next.category;
  return next;
}

function isAllProfiles(profiles) {
  return Array.isArray(profiles) && profiles.length === 1 && profiles[0] === 'all';
}

function profilesEqual(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function validateVaultProfiles(raw) {
  if (typeof raw === 'string') {
    if (PROFILE_CONTROL_RE.test(raw)) {
      throw badRequest('Vault profiles cannot contain control characters.');
    }
    return normalizeItemProfiles(raw);
  }
  if (!Array.isArray(raw)) {
    throw badRequest('Vault profiles must be a string or an array of strings.');
  }
  if (raw.length > MAX_PROFILES) {
    throw badRequest(`Vault secret can belong to at most ${MAX_PROFILES} profiles.`);
  }
  for (const item of raw) {
    if (typeof item !== 'string') {
      throw badRequest('Each Vault profile must be a string.');
    }
    if (PROFILE_CONTROL_RE.test(item)) {
      throw badRequest('Vault profiles cannot contain control characters.');
    }
  }
  return normalizeItemProfiles(raw);
}

function withProfiles(entry, profiles) {
  const next = { ...entry };
  const normalized = normalizeItemProfiles(profiles);
  if (isAllProfiles(normalized)) {
    delete next.profiles;
  } else {
    next.profiles = normalized;
  }
  return next;
}

function validateVaultPayload(parsed) {
  return Boolean(
    parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      parsed.entries &&
      typeof parsed.entries === 'object' &&
      !Array.isArray(parsed.entries),
  );
}

// The kind and the argument bindings of a stored entry (lib/secret-kinds.mjs). A bad stored value
// reads as "none", never as an error.
function storedKind(entry) {
  return SECRET_KINDS.includes(entry?.kind) ? entry.kind : null;
}

function storedArgBindings(entry) {
  if (storedKind(entry) !== 'explicit_arg_secret') return [];
  try {
    return normalizeArgBindings(entry?.argBindings);
  } catch {
    return [];
  }
}

// Only an item for tool arguments has argument bindings.
function kindAndBindings(kind, bindings, { refuse = false } = {}) {
  if (kind === 'explicit_arg_secret') return { kind, argBindings: bindings };
  if (refuse && bindings.length > 0) {
    throw badRequest('Only an item for tool arguments (kind "explicit_arg_secret") can have argument bindings.');
  }
  return { kind, argBindings: [] };
}

function applyKind(entry, { kind, argBindings }) {
  if (kind) entry.kind = kind;
  else delete entry.kind;
  if (argBindings.length > 0) entry.argBindings = argBindings;
  else delete entry.argBindings;
  return entry;
}

// The mode of an item (lib/credential-modes.mjs), or null for a Workspace credential. A stored mode that this Loop
// cannot read stays a mode that nobody can use: the item fails closed, it does not become a Workspace credential.
function storedCredential(entry) {
  if (!entry?.credential) return null;
  try {
    return normalizeCredential(entry.credential);
  } catch {
    return { mode: 'unknown', holder: '' };
  }
}

// The mode that a set stores. The owner routes check a mode before the set (normalizeCredential gives a 400). A mode
// that this release cannot read, from a newer Loop by Loop Connect or from a restore, is kept as it is: the item stays
// closed to each caller (storedCredential), and a later release can read it again. getMeta shows such a mode as
// "unknown": a set with it keeps the mode that is stored.
const UNREADABLE_MODE = Symbol('unreadable credential mode');
function credentialOfSet(input) {
  try {
    return normalizeCredential(input);
  } catch {
    if (input?.mode === 'unknown') return UNREADABLE_MODE;
    return { mode: String(input?.mode ?? '').slice(0, 64) || 'unknown', holder: String(input?.holder ?? '').slice(0, 128) };
  }
}

function applyCredential(entry, credential) {
  if (credential) entry.credential = { ...credential };
  else delete entry.credential;
  return entry;
}

// What makes the one-time codes of a login (lib/one-time-code.mjs). It is sealed apart from the password.
const otpName = (key) => `${key}:otp`;

// From a save: undefined = as it is, '' = none.
const otpOfSave = (given) => (given === undefined ? undefined : given === null || given === '' ? '' : codeAddress(given));

/** The limit of a card for one day: a whole number of dollars, or null for none (lib/card-limit.mjs). */
function dayLimitOfSave(raw) {
  if (raw === undefined) return undefined;
  if (raw === null || raw === '') return null;
  const limit = Number(raw);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100_000) throw badRequest('The limit is a whole number of dollars, from 1 to 100,000.');
  return limit;
}

function otpWithoutLogin() {
  return badRequest('Only a login has one-time codes.');
}

function entryToMeta(key, entry) {
  const credential = storedCredential(entry);
  const type = normalizeVaultType(entry.type, 'api_key');
  return {
    key,
    description: typeof entry.description === 'string' ? entry.description : '',
    type,
    category: typeof entry.category === 'string' ? entry.category : '',
    ...(typeof entry.username === 'string' && entry.username ? { username: entry.username } : {}),
    ...(type === 'login' ? { hasCode: Boolean(entry.otp || entry.sourceCode) } : {}),
    ...(entry.source ? { source: entry.source } : {}),
    ...(type === 'payment' && entry.dayLimit ? { dayLimit: entry.dayLimit } : {}),
    approval: normalizeApprovalMode(entry.approval, 'inherit'),
    updatedAt: entry.updatedAt || null,
    masked: entry.masked === '' ? '' : '••••',
    allowedSinks: Array.isArray(entry.allowedSinks) ? normalizeAllowedSinks(entry.allowedSinks) : [],
    profiles: normalizeItemProfiles(entry?.profiles),
    kind: storedKind(entry),
    argBindings: storedArgBindings(entry),
    ...(credential ? { credential } : {}),
    ...(storedApprovedSinks(entry).length ? { approvedSinks: storedApprovedSinks(entry) } : {}),
    ...(typeof entry.generatedFor === 'string' && entry.generatedFor ? { generatedFor: entry.generatedFor } : {}),
  };
}

// Destinations where the owner said yes to a Connection that uses this item, though the item has no binding
// (lib/connection-admission.mjs). Loop asks the owner once for each item and destination.
function storedApprovedSinks(entry) {
  return Array.isArray(entry?.approvedSinks) ? normalizeAllowedSinks(entry.approvedSinks) : [];
}

const GENERATED_FOR_RE = /^[a-z0-9_]{1,120}$/;

// The Connection that Loop made this item for, when Loop moved a raw key of that Connection into the Vault.
function normalizeGeneratedFor(raw) {
  if (raw === null || raw === '') return null;
  const text = String(raw).trim();
  if (!GENERATED_FOR_RE.test(text)) throw badRequest('Vault generatedFor must be a connection id.');
  return text;
}

function applyApprovalFields(nextEntry, { approvedSinks, generatedFor }) {
  if (approvedSinks !== undefined) {
    if (approvedSinks.length) nextEntry.approvedSinks = approvedSinks;
    else delete nextEntry.approvedSinks;
  }
  if (generatedFor !== undefined) {
    if (generatedFor) nextEntry.generatedFor = generatedFor;
    else delete nextEntry.generatedFor;
  }
  return nextEntry;
}

// The data folder of Loop: lib/data-dir.mjs has it, so that the `loop` command needs no Vault to read it.
export { defaultDataDir };

function maskSecret(value) {
  if (typeof value !== 'string' || value.length === 0) return '';
  return '••••';
}

// All writers in this server process serialize by backing file, even across workspace reloads.
const pendingWrites = new Map();
const activeVaultLocks = new AsyncLocalStorage();
const VAULT_LOCK_TIMEOUT_MS = 10_000;
const VAULT_LOCK_STALE_MS = 15_000;
const VAULT_LOCK_HOST = os.hostname().replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 64) || 'local';
const VAULT_LOCK_TOKEN_RE = /^([^:]+):(\d+):(\d+):([0-9a-f]{16})$/;

function isProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code !== 'ESRCH';
  }
}

async function acquireVaultFileLock(file) {
  const lockFile = `${file}.lock`;
  const token = `${VAULT_LOCK_HOST}:${process.pid}:${Date.now()}:${randomBytes(8).toString('hex')}`;
  const deadline = Date.now() + VAULT_LOCK_TIMEOUT_MS;
  let dirEnsured = false;
  let waitMs = 10;

  while (true) {
    let handle = null;
    let created = false;
    try {
      handle = await open(lockFile, 'wx', 0o600);
      created = true;
      await handle.writeFile(token, 'utf8');
      await handle.close();
      handle = null;
      return {
        async release() {
          try {
            const current = await readFile(lockFile, 'utf8').catch(() => null);
            if (current === token) {
              await unlink(lockFile).catch(() => {});
            }
          } catch {
            // Ignore cleanup errors.
          }
        },
      };
    } catch (err) {
      if (handle) await handle.close().catch(() => {});
      if (created) await unlink(lockFile).catch(() => {});
      if (err?.code === 'ENOENT' && !dirEnsured) {
        dirEnsured = true;
        await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
        continue;
      }
      if (err?.code !== 'EEXIST') throw err;

      const st = await stat(lockFile).catch(() => null);
      if (!st) continue;
      const ageMs = Date.now() - st.mtimeMs;
      let stale = ageMs > VAULT_LOCK_STALE_MS;
      if (!stale && ageMs > 50) {
        const raw = await readFile(lockFile, 'utf8').catch(() => '');
        const match = VAULT_LOCK_TOKEN_RE.exec(raw.trim());
        if (match && match[1] === VAULT_LOCK_HOST) {
          const holderPid = Number(match[2]);
          if (Number.isInteger(holderPid) && holderPid > 0 && holderPid !== process.pid && !isProcessAlive(holderPid)) {
            stale = true;
          }
        }
      }
      if (stale) {
        await unlink(lockFile).catch(() => {});
        continue;
      }
      if (Date.now() >= deadline) {
        throw Object.assign(new Error('Timed out waiting for Vault write lock.'), { code: 'VAULT_LOCK_TIMEOUT' });
      }
      await new Promise((resolve) => setTimeout(resolve, waitMs));
      waitMs = Math.min(50, waitMs + 5);
    }
  }
}

// The same file, not changed: a write replaces the file (new inode) and changes its time and size.
function sameFileVersion(a, b) {
  return a.ino === b.ino && a.dev === b.dev && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}


export function isHostedVaultMode(env = process.env) {
  return String(env?.LOOP_HOSTED ?? '').trim() === '1';
}

/**
 * Enforces that hosted Loop servers configure a valid 32-byte Vault KEK
 * (`LOOP_VAULT_KEK` or `LOOP_VAULT_KEK_FILE`) before booting or opening any Vault.
 * Local mode (`hosted: false`) remains zero-config and returns `null`.
 */
export function requireHostedVaultKek({ hosted = false, env = process.env, kek = undefined, keystore = null } = {}) {
  if (!hosted) return null;
  const mode = String(keystore || env?.LOOP_VAULT_KEYSTORE || 'file').trim().toLowerCase();
  if (mode === 'keychain') {
    throw Object.assign(
      new Error('Hosted mode requires LOOP_VAULT_KEK (or LOOP_VAULT_KEK_FILE), not LOOP_VAULT_KEYSTORE=keychain.'),
      { code: 'KEYSTORE_CONFLICT' },
    );
  }
  const resolved = kek !== undefined ? kek : kekFromEnv(env);
  if (!resolved) {
    throw Object.assign(
      new Error(
        'Hosted mode requires a Vault key-encryption key (KEK). Set LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE before starting Loop. '
          + 'Generate one with: node -e "console.log(require(\'node:crypto\').randomBytes(32).toString(\'base64\'))" '
          + '(or unset LOOP_HOSTED for local mode).',
      ),
      { code: 'VAULT_KEK_REQUIRED' },
    );
  }
  if (!Buffer.isBuffer(resolved) || resolved.length !== KEY_BYTES) {
    throw Object.assign(
      new Error('LOOP_VAULT_KEK must hold a 32-byte key in base64 or hex.'),
      { code: 'VAULT_KEK_INVALID' },
    );
  }
  return resolved;
}

export class Vault {
  constructor(dir = defaultDataDir(), { keystore = null, keychainBridge = null, kek = undefined, hosted = undefined, env = process.env } = {}) {
    this.dir = dir;
    this.hosted = hosted !== undefined ? Boolean(hosted) : isHostedVaultMode(env);
    const mode = String(keystore || env?.LOOP_VAULT_KEYSTORE || 'file').trim().toLowerCase();
    this.keystore = mode === 'keychain' ? 'keychain' : 'file';
    // A key-encryption key of the server wraps the data key (lib/vault-envelope.mjs).
    // Hosted mode fails fast when the KEK is missing or invalid so a cloud deployment never boots
    // with plaintext vault.key files on the volume. Local mode keeps lazy KEK checks so local
    // installs remain zero-config and a bad optional KEK only surfaces when the Vault is opened.
    this._kek = null;
    this._kekError = null;
    if (this.hosted) {
      this._kek = requireHostedVaultKek({ hosted: true, env, kek, keystore: this.keystore });
    } else {
      try {
        this._kek = kek !== undefined ? kek : kekFromEnv(env);
      } catch (err) {
        this._kekError = err;
      }
    }
    this.keyFile = path.join(dir, 'vault.key');
    this.file = path.join(dir, 'vault.json');
    this.keychainBridge = keychainBridge || { get: defaultOsKeychainGet, set: defaultOsKeychainSet };
    this._keychainAccount = `vault-${createHash('sha256').update(path.resolve(dir)).digest('hex').slice(0, 16)}`;
    // Capture forms live in the workspace database, so a link works after a restart (lib/vault-intake.mjs).
    this.intake = new VaultIntake(dir);
    this.writeGeneration = 0;
    this._key = null;
    this._keyPromise = null;
    // The parsed vault.json while the file stays the same (see _loadDocument).
    this._doc = null;
    // Reads the items that another program keeps (`source` of an entry): { read(source, ref), known(source, ref) }.
    this.sources = null;
  }

  _withLock(fn) {
    const file = path.resolve(this.file);
    const held = activeVaultLocks.getStore();
    if (held && held.has(file)) {
      return Promise.resolve().then(fn);
    }
    const tail = pendingWrites.get(file) || Promise.resolve();
    const run = () => {
      const nextHeld = new Set(held || []);
      nextHeld.add(file);
      return activeVaultLocks.run(nextHeld, async () => {
        const lock = await acquireVaultFileLock(file);
        try {
          this._doc = null;
          return await fn();
        } finally {
          await lock.release();
        }
      });
    };
    const write = tail.then(run, run);
    pendingWrites.set(file, write);
    const release = () => { if (pendingWrites.get(file) === write) pendingWrites.delete(file); };
    write.then(release, release);
    return write;
  }

  async _loadOrCreateKey() {
    if (this._key) return this._key;
    if (this._keyPromise) return this._keyPromise;

    this._keyPromise = (async () => {
      if (this._kekError) throw this._kekError;
      if (this.hosted && !this._kek) {
        requireHostedVaultKek({ hosted: true, kek: null });
      }
      if (this._kek) {
        const sealed = await this._loadSealedKey({ create: true });
        this._key = sealed;
        return sealed;
      }
      await this._refuseSealedWithoutKek();
      if (this.keystore === 'keychain') {
        // Refuse silent keystore switches when a local vault.key file already exists.
        const hasDiskKey = await stat(this.keyFile).then(() => true, () => false);
        if (hasDiskKey) {
          throw Object.assign(
            new Error('vault.key already exists on disk while LOOP_VAULT_KEYSTORE=keychain is set. Migrate explicitly before switching keystores.'),
            { code: 'KEYSTORE_CONFLICT' },
          );
        }
        const fromKc = await this.keychainBridge.get(this._keychainAccount);
        if (fromKc) {
          const buf = Buffer.isBuffer(fromKc) ? fromKc : Buffer.from(String(fromKc), 'base64');
          if (buf.length !== KEY_BYTES) {
            throw new Error(`Invalid OS keychain vault key (expected ${KEY_BYTES} bytes).`);
          }
          this._key = buf;
          return buf;
        }
        const existingEntries = await this._readRaw();
        if (Object.keys(existingEntries).length > 0) {
          throw new Error('OS keychain vault key is missing while vault.json contains encrypted secrets.');
        }
        const key = randomBytes(KEY_BYTES);
        await this.keychainBridge.set(this._keychainAccount, key);
        this._key = key;
        return key;
      }

      try {
        const existing = await readFile(this.keyFile);
        if (existing.length !== KEY_BYTES) {
          throw new Error(`Invalid vault key in ${this.keyFile} (expected ${KEY_BYTES} bytes).`);
        }
        this._key = existing;
        return existing;
      } catch (err) {
        if (err?.code !== 'ENOENT') throw err;
      }

      const existingEntries = await this._readRaw();
      if (Object.keys(existingEntries).length > 0) {
        throw new Error(
          'Vault key file (vault.key) is missing while vault.json contains encrypted secrets. Restore vault.key or remove vault.json before saving new secrets.',
        );
      }

      await mkdir(this.dir, { recursive: true, mode: 0o700 });
      const key = randomBytes(KEY_BYTES);
      try {
        await writeFile(this.keyFile, key, { mode: 0o600, flag: 'wx' });
        await chmod(this.keyFile, 0o600);
        this._key = key;
        return key;
      } catch (err) {
        if (err?.code === 'EEXIST') {
          const existing = await readFile(this.keyFile);
          if (existing.length !== KEY_BYTES) {
            throw new Error(`Invalid vault key in ${this.keyFile} (expected ${KEY_BYTES} bytes).`);
          }
          this._key = existing;
          return existing;
        }
        throw err;
      }
    })();

    try {
      return await this._keyPromise;
    } finally {
      this._keyPromise = null;
    }
  }

  async _loadKeyOnly() {
    if (this._key) return this._key;
    if (this._kekError) throw this._kekError;
    if (this.hosted && !this._kek) {
      requireHostedVaultKek({ hosted: true, kek: null });
    }
    if (this._kek) {
      const sealed = await this._loadSealedKey({ create: false });
      this._key = sealed;
      return sealed;
    }
    await this._refuseSealedWithoutKek();
    if (this.keystore === 'keychain') {
      const fromKc = await this.keychainBridge.get(this._keychainAccount);
      if (!fromKc) throw new Error('OS keychain vault key not found.');
      const buf = Buffer.isBuffer(fromKc) ? fromKc : Buffer.from(String(fromKc), 'base64');
      if (buf.length !== KEY_BYTES) {
        throw new Error(`Invalid OS keychain vault key (expected ${KEY_BYTES} bytes).`);
      }
      this._key = buf;
      return buf;
    }
    const existing = await readFile(this.keyFile);
    if (existing.length !== KEY_BYTES) {
      throw new Error(`Invalid vault key in ${this.keyFile} (expected ${KEY_BYTES} bytes).`);
    }
    this._key = existing;
    return existing;
  }

  /**
   * Can this Vault open its key? For /health?detail=1: `{ state: 'open' | 'empty' | 'locked' | 'unchecked', code? }`.
   * `empty`: no key yet (nothing saved). `locked`: the key exists but does not open (a wrong or missing KEK, two
   * different keys); `code` is the error code. `unchecked`: the key is in the OS keychain, which Loop does not ask
   * from a probe. Never gives a key, a key id or a path; reads only, and changes no file.
   */
  async keyHealth() {
    if (this._key) return { state: 'open' };
    if (this.keystore === 'keychain' && !this._kek) return { state: 'unchecked' };
    try {
      if (this._kekError) throw this._kekError;
      const envelope = await readEnvelope(this.dir);
      if (envelope) {
        if (!this._kek) throw Object.assign(new Error('sealed'), { code: 'VAULT_SEALED' });
        unwrapDek(this._kek, envelope);
        return { state: 'open' };
      }
      const plain = await stat(this.keyFile).then(() => true, (err) => {
        if (err?.code === 'ENOENT') return false;
        throw err;
      });
      return { state: plain ? 'open' : 'empty' };
    } catch (err) {
      return { state: 'locked', code: typeof err?.code === 'string' ? err.code : 'VAULT_UNAVAILABLE' };
    }
  }

  // A Vault with an envelope (vault.dek) opens only with its KEK.
  async _refuseSealedWithoutKek() {
    if (await readEnvelope(this.dir)) {
      throw Object.assign(
        new Error('This Vault is sealed with a key-encryption key. Set LOOP_VAULT_KEK (or LOOP_VAULT_KEK_FILE) for this server.'),
        { code: 'VAULT_SEALED' },
      );
    }
  }

  // The data key of a Vault with a KEK. A plain vault.key is sealed at its first use; an empty Vault
  // gets a new data key that exists only in the envelope.
  async _loadSealedKey({ create }) {
    if (this.keystore === 'keychain') {
      throw Object.assign(
        new Error('Use LOOP_VAULT_KEYSTORE=keychain or a key-encryption key (LOOP_VAULT_KEK), not both.'),
        { code: 'KEYSTORE_CONFLICT' },
      );
    }
    const envelope = await readEnvelope(this.dir);
    if (envelope) {
      const dek = unwrapDek(this._kek, envelope);
      await this._dropPlainKey(dek);
      return dek;
    }
    let plain = null;
    try {
      plain = await readFile(this.keyFile);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    if (plain) {
      if (plain.length !== KEY_BYTES) {
        throw new Error(`Invalid vault key in ${this.keyFile} (expected ${KEY_BYTES} bytes).`);
      }
      await this._seal(plain);
      return plain;
    }
    // Another process can seal the key between the two reads above: look for its envelope again.
    const sealedMeanwhile = await readEnvelope(this.dir);
    if (sealedMeanwhile) return unwrapDek(this._kek, sealedMeanwhile);
    const existingEntries = await this._readRaw();
    if (Object.keys(existingEntries).length > 0) {
      throw new Error('The Vault key is missing (no vault.dek and no vault.key) while vault.json contains encrypted secrets. Restore vault.dek from a backup.');
    }
    if (!create) throw Object.assign(new Error('Vault key not found.'), { code: 'ENOENT' });
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const dek = randomBytes(KEY_BYTES);
    try {
      await writeEnvelope(this.dir, wrapDek(this._kek, dek), { exclusive: true });
      return dek;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      return unwrapDek(this._kek, await readEnvelope(this.dir)); // another process made it first
    }
  }

  // Seals a plain data key: write the envelope, read it back, then remove vault.key. A stop between
  // the steps leaves both files with the same key, and the next open removes vault.key.
  async _seal(plain) {
    await writeEnvelope(this.dir, wrapDek(this._kek, plain));
    const check = unwrapDek(this._kek, await readEnvelope(this.dir));
    if (!check.equals(plain)) {
      throw new Error('The Vault key envelope did not give back the same key. vault.key was kept.');
    }
    await unlink(this.keyFile).catch((err) => {
      if (err?.code !== 'ENOENT') throw err;
    });
  }

  // A vault.key next to an envelope: a seal that stopped before its last step. Loop removes it only
  // when it holds the same key. Two different keys need the owner, and Loop changes nothing.
  async _dropPlainKey(dek) {
    let plain;
    try {
      plain = await readFile(this.keyFile);
    } catch (err) {
      if (err?.code === 'ENOENT') return;
      throw err;
    }
    if (!plain.equals(dek)) {
      throw Object.assign(
        new Error('vault.key and vault.dek hold different keys. Loop changed nothing. Keep the one that opens vault.json and move the other away.'),
        { code: 'VAULT_KEY_CONFLICT' },
      );
    }
    await unlink(this.keyFile).catch(() => {});
  }

  /**
   * The parsed vault.json. Before, each read of one item read and parsed the whole file, so a call that
   * needed the items of all agents cost (agents x agents) (arch-v2 step 1.9). Now the parsed document
   * stays in memory while the file keeps its time, size and inode: the stat comes before the read, so
   * a change by another process always gives a new read. A write by this process drops the cache. The
   * entries are frozen: a method that changes an item must make a new object (they all do).
   */
  async _loadDocument() {
    let st = null;
    try {
      st = await stat(this.file);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    const cached = this._doc;
    if (st && cached && sameFileVersion(cached.stat, st)) return cached;
    this._doc = null;
    const { data: parsed, missing, recoveredFromBackup } = await readJsonWithBackup(this.file, {
      validate: validateVaultPayload,
      fallbackToBackup: true,
    });
    const entries = Object.create(null);
    if (missing || !parsed) return { entries: Object.freeze(entries), versions: Object.freeze({}), redactor: null };
    for (const [k, v] of Object.entries(parsed.entries)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) entries[k] = deepFreeze(v);
    }
    const doc = {
      stat: st,
      entries: Object.freeze(entries),
      versions: Object.freeze(Object.assign(Object.create(null), parsed.syncVersions || {})),
      redactor: null,
    };
    if (st && !recoveredFromBackup) this._doc = doc;
    return doc;
  }

  // A copy that the caller can change (add or remove keys); the entries stay frozen and shared.
  async _readDocument() {
    const doc = await this._loadDocument();
    return { entries: Object.assign(Object.create(null), doc.entries), versions: doc.versions };
  }

  async _readRaw() {
    return (await this._readDocument()).entries;
  }

  async _writeRaw(entries, accepted, previous) {
    const prior = previous || await this._readDocument();
    const userEntries = (items) => new Map(Object.entries(items).filter(([key, entry]) => !isInternalVaultKey(key) && !entry.source));
    const syncVersions = updatedRevisions(userEntries(prior.entries), userEntries(entries), prior.versions, accepted);
    const payload = JSON.stringify({ version: 1, entries, syncVersions }, null, 2) + '\n';
    try {
      await atomicWriteFile(this.file, payload, { mode: 0o600, backup: true });
    } finally {
      this._doc = null;
    }
    this.writeGeneration++;
    try { this.onWrite?.(prior.entries, entries); } catch { /* A notification cannot undo the stored change. */ }
  }

  _continuationSubkeys(masterKey) {
    const hmacKey = Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0), 'loop:continuation:hmac:v1', KEY_BYTES));
    const encKey = Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0), 'loop:continuation:enc:v1', KEY_BYTES));
    return { hmacKey, encKey };
  }

  _continuationFingerprint(hmacKey, scope, payload) {
    const scopeBuf = Buffer.from(String(scope ?? ''), 'utf8');
    const payloadBuf = Buffer.from(String(payload ?? ''), 'utf8');
    const lenBuf = Buffer.allocUnsafe(8);
    lenBuf.writeUInt32BE(scopeBuf.byteLength, 0);
    lenBuf.writeUInt32BE(payloadBuf.byteLength, 4);
    return createHmac('sha256', hmacKey)
      .update(lenBuf)
      .update(scopeBuf)
      .update(payloadBuf)
      .digest('hex');
  }

  async sealContinuation(payload, scope) {
    const key = await this._loadOrCreateKey();
    const { hmacKey, encKey } = this._continuationSubkeys(key);
    const fingerprint = this._continuationFingerprint(hmacKey, scope, payload);
    return { fingerprint, envelope: this._encrypt(encKey, payload, `continuation:${scope}:${fingerprint}`, 3) };
  }

  async openContinuation({ envelope, fingerprint }, scope) {
    if (envelope?.aadVersion === 3) {
      const { encKey } = this._continuationSubkeys(await this._loadKeyOnly());
      return JSON.parse(this._decrypt(encKey, envelope, `continuation:${scope}:${fingerprint}`));
    }
    if (envelope?.aadVersion === 2) {
      return JSON.parse(this._decrypt(await this._loadKeyOnly(), envelope, `continuation:${scope}:${fingerprint}`));
    }
    throw new Error('Invalid continuation envelope.');
  }

  _encrypt(key, plaintext, keyName = '', aadVersion = 2) {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(AES_ALGO, key, iv);
    if (keyName) {
      cipher.setAAD(Buffer.from(`${VAULT_AAD_PREFIX}${keyName}`, 'utf8'));
    }
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: encrypted.toString('base64'),
      ...(keyName ? { aadVersion } : {}),
    };
  }

  _decrypt(key, record, keyName = '') {
    const iv = Buffer.from(record.iv, 'base64');
    const tag = Buffer.from(record.tag, 'base64');
    const data = Buffer.from(record.data, 'base64');
    const decipher = createDecipheriv(AES_ALGO, key, iv);
    if (record.aadVersion === 2 || record.aadVersion === 3) {
      decipher.setAAD(Buffer.from(`${VAULT_AAD_PREFIX}${keyName}`, 'utf8'));
    }
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  }

  async list({ includeInternal = false, profile = 'all' } = {}) {
    const entries = await this._readRaw();
    const items = [];
    for (const [key, entry] of Object.entries(entries)) {
      if (!includeInternal && isInternalVaultKey(key)) continue;
      const meta = entryToMeta(key, entry);
      if (profile && profile !== 'all' && !itemMatchesProfile(meta, profile)) continue;
      items.push(meta);
    }
    items.sort((a, b) => a.key.localeCompare(b.key));
    return items;
  }

  async syncRecords() {
    const { entries, versions } = await this._readDocument();
    const records = [];
    for (const key of new Set([...Object.keys(entries), ...Object.keys(versions)])) {
      const entry = entries[key];
      if (isInternalVaultKey(key) || entry?.source) continue; // what another program keeps works on this computer only
      const revision = currentRevision(versions, key, entry);
      if (!entry) records.push({ key, deleted: true, revision });
      // `credential` is always there (null: a Workspace credential), so a change back to the default reaches the other side.
      else {
        const encKey = await this._loadKeyOnly();
        records.push({
          ...entryToMeta(key, entry),
          credential: storedCredential(entry),
          value: this._decrypt(encKey, entry, key),
          ...(entry.otp ? { otp: this._decrypt(encKey, entry.otp, otpName(key)) } : entry.otpRemoved ? { otp: '' } : {}),
          ...(entry.type === 'payment' ? { dayLimit: entry.dayLimit || null } : {}),
          revision,
        });
      }
    }
    return records;
  }

  async applySyncRecord(record) {
    const { key, revision } = record || {};
    if (typeof key !== 'string' || !VAULT_KEY_PATTERN.test(key) || isInternalVaultKey(key)) {
      throw badRequest('Invalid synced Vault key.');
    }
    validateRevision(revision, record.deleted === true);
    if (record.deleted === true) return this.delete(key, revision);
    return Boolean(await this.set(key, record.value, {
      description: record.description || '', username: record.username || '', category: record.category || '',
      profiles: record.profiles, allowedSinks: record.allowedSinks || [], type: record.type, approval: record.approval,
      ...(record.kind !== undefined ? { kind: record.kind } : {}),
      ...(record.argBindings !== undefined ? { argBindings: record.argBindings } : {}),
      // Who may use the item. A record of an older Loop has no mode: the item here keeps its own.
      ...(record.credential !== undefined ? { credential: record.credential } : {}),
      ...(record.otp !== undefined ? { otp: record.otp } : {}),
      ...(record.dayLimit !== undefined ? { dayLimit: record.dayLimit } : {}),
    }, revision));
  }

  async getMeta(key) {
    if (typeof key !== 'string' || !key) return null;
    const entries = await this._readRaw();
    if (!Object.hasOwn(entries, key)) return null;
    return entryToMeta(key, entries[key]);
  }

  async updateMeta(key, patch = {}) {
    if (typeof key !== 'string' || !key) return null;
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw badRequest('Vault metadata patch must be an object.');
    }
    if (
      Object.hasOwn(patch, 'description') &&
      patch.description !== undefined &&
      patch.description !== null &&
      typeof patch.description !== 'string'
    ) {
      throw badRequest('Vault secret description must be a string.');
    }
    if (
      Object.hasOwn(patch, 'allowedSinks') &&
      patch.allowedSinks !== undefined &&
      !Array.isArray(patch.allowedSinks)
    ) {
      throw badRequest('Vault allowedSinks must be an array.');
    }
    const patchCategory = Object.hasOwn(patch, 'category') && patch.category !== undefined
      ? normalizeVaultCategory(patch.category)
      : undefined;
    const patchUsername = Object.hasOwn(patch, 'username') && patch.username !== undefined
      ? normalizeVaultUsername(patch.username)
      : undefined;
    const patchProfiles = Object.hasOwn(patch, 'profiles') && patch.profiles !== undefined
      ? validateVaultProfiles(patch.profiles)
      : undefined;
    const patchKind = Object.hasOwn(patch, 'kind') && patch.kind !== undefined ? normalizeSecretKind(patch.kind) : undefined;
    const patchBindings = Object.hasOwn(patch, 'argBindings') && patch.argBindings !== undefined
      ? normalizeArgBindings(patch.argBindings)
      : undefined;
    const patchCredential = Object.hasOwn(patch, 'credential') && patch.credential !== undefined
      ? normalizeCredential(patch.credential)
      : undefined;
    if (Object.hasOwn(patch, 'approvedSinks') && patch.approvedSinks !== undefined && !Array.isArray(patch.approvedSinks)) {
      throw badRequest('Vault approvedSinks must be an array.');
    }
    const patchApprovedSinks = Array.isArray(patch.approvedSinks) ? normalizeAllowedSinks(patch.approvedSinks) : undefined;
    const patchGeneratedFor = Object.hasOwn(patch, 'generatedFor') && patch.generatedFor !== undefined
      ? normalizeGeneratedFor(patch.generatedFor)
      : undefined;
    const patchOtp = otpOfSave(patch.otp);
    const patchDayLimit = dayLimitOfSave(patch.dayLimit);

    return this._withLock(async () => {
      const entries = await this._readRaw();
      if (!Object.hasOwn(entries, key)) return null;

      const existing = entries[key];
      const currentType = normalizeVaultType(existing.type, 'api_key');
      const currentApproval = normalizeApprovalMode(existing.approval, 'inherit');
      const currentAllowedSinks = Array.isArray(existing.allowedSinks)
        ? normalizeAllowedSinks(existing.allowedSinks)
        : [];
      const description =
        Object.hasOwn(patch, 'description') && patch.description !== undefined
          ? String(patch.description ?? '').trim()
          : typeof existing.description === 'string'
            ? existing.description
            : '';
      const type =
        Object.hasOwn(patch, 'type') && patch.type !== undefined
          ? normalizeVaultType(patch.type, currentType)
          : currentType;
      const approval =
        Object.hasOwn(patch, 'approval') && patch.approval !== undefined
          ? normalizeApprovalMode(patch.approval, currentApproval)
          : currentApproval;
      const allowedSinks =
        Object.hasOwn(patch, 'allowedSinks') && patch.allowedSinks !== undefined
          ? normalizeAllowedSinks(patch.allowedSinks)
          : currentAllowedSinks;
      const updatedAt = new Date().toISOString();

      const category = patchCategory !== undefined
        ? patchCategory
        : typeof existing.category === 'string' ? existing.category : '';
      const profiles = patchProfiles !== undefined
        ? patchProfiles
        : normalizeItemProfiles(existing.profiles);
      const nextEntry = withProfiles(
        withCategory({
          ...existing,
          description,
          type,
          approval,
          updatedAt,
          masked: existing.masked === '' ? '' : '••••',
        }, category),
        profiles,
      );
      if (allowedSinks.length > 0) {
        nextEntry.allowedSinks = allowedSinks;
      } else {
        delete nextEntry.allowedSinks;
      }
      const username = type === 'login'
        ? (patchUsername !== undefined ? patchUsername : (typeof existing.username === 'string' ? existing.username : ''))
        : '';
      if (username) nextEntry.username = username;
      else delete nextEntry.username;
      applyKind(nextEntry, kindAndBindings(
        patchKind !== undefined ? patchKind : storedKind(existing),
        patchBindings !== undefined ? patchBindings : storedArgBindings(existing),
        { refuse: patchBindings !== undefined },
      ));
      if (patchCredential !== undefined) applyCredential(nextEntry, patchCredential);
      applyApprovalFields(nextEntry, { approvedSinks: patchApprovedSinks, generatedFor: patchGeneratedFor });
      if (patchOtp) {
        if (type !== 'login') throw otpWithoutLogin();
        nextEntry.otp = this._encrypt(await this._loadKeyOnly(), patchOtp, otpName(key));
        delete nextEntry.otpRemoved;
      } else if (patchOtp === '') {
        if (nextEntry.otp) nextEntry.otpRemoved = true;
        delete nextEntry.otp;
      }
      if (type !== 'payment' || patchDayLimit === null) delete nextEntry.dayLimit;
      else if (patchDayLimit) nextEntry.dayLimit = patchDayLimit;

      entries[key] = nextEntry;
      await this._writeRaw(entries);
      return entryToMeta(key, entries[key]);
    });
  }

  /**
   * Adds argument bindings to one or more items as ONE change: `additions` is [{ key, bindings }].
   * Loop checks every item against what the Vault holds now, under one lock, and writes one time. When one item
   * cannot take its bindings, no item changes:
   *   { ok: false, reason: 'missing' | 'not_eligible' | 'invalid' | 'limit', key }
   * `eligible(meta)` can refuse an item (for example the sign-in of an app). An item that takes bindings becomes an
   * item for tool arguments (kind "explicit_arg_secret"), as with updateMeta. → { ok: true, metas } after the write.
   * A write that fails throws, and the file keeps what it had (the write is atomic).
   */
  async addArgBindings(additions, { eligible = null, prune = false } = {}) {
    if (!Array.isArray(additions)) throw badRequest('Argument bindings must be a list of items.');
    const wanted = new Map(); // key → the bindings to add, in the order of the request
    for (const item of additions) {
      const key = typeof item?.key === 'string' ? item.key : '';
      if (!key) throw badRequest('Each item needs a Vault key.');
      if (!Array.isArray(item.bindings)) throw badRequest('Argument bindings must be a list.');
      wanted.set(key, [...(wanted.get(key) || []), ...item.bindings]);
    }
    if (wanted.size === 0) return { ok: true, metas: [] };

    return this._withLock(async () => {
      const entries = await this._readRaw();
      const updatedAt = new Date().toISOString();
      const next = new Map(); // key → the new entry; nothing is in `entries` before every item passed
      let changed = false;
      for (const [key, bindings] of wanted) {
        if (!Object.hasOwn(entries, key)) return { ok: false, reason: 'missing', key };
        const existing = entries[key];
        if (typeof eligible === 'function' && !eligible(entryToMeta(key, existing))) return { ok: false, reason: 'not_eligible', key };
        const current = storedArgBindings(existing);
        let added;
        try {
          added = bindings.flatMap((binding) => normalizeArgBindings([binding]));
        } catch {
          return { ok: false, reason: 'invalid', key };
        }
        let merged;
        try {
          merged = normalizeArgBindings([...current, ...added]); // only the limit can refuse this
        } catch {
          if (!prune) return { ok: false, reason: 'limit', key };
          // Opt-in LRU pruning keeps the newest MAX_ARG_BINDINGS entries instead of hitting a dead end.
          merged = normalizeArgBindings([...current, ...added].slice(-MAX_ARG_BINDINGS));
        }
        if (storedKind(existing) === 'explicit_arg_secret' && merged.length === current.length) {
          next.set(key, existing); // it has these places already
          continue;
        }
        changed = true;
        next.set(key, applyKind(
          { ...existing, updatedAt, masked: existing.masked === '' ? '' : '••••' },
          { kind: 'explicit_arg_secret', argBindings: merged },
        ));
      }
      if (changed) {
        for (const [key, entry] of next) entries[key] = entry;
        await this._writeRaw(entries);
      }
      return { ok: true, metas: [...next].map(([key, entry]) => entryToMeta(key, entry)) };
    });
  }

  // Remembers that the owner said yes to this item at this destination (a sink key of lib/sink.mjs).
  async addApprovedSink(key, sinkEntry) {
    if (typeof key !== 'string' || !key) return null;
    const normalized = normalizeAllowedSinkEntry(typeof sinkEntry === 'string' ? sinkEntry : sinkKey(sinkEntry));
    if (!normalized) throw badRequest('Invalid approved sink entry.');
    return this._withLock(async () => {
      const entries = await this._readRaw();
      if (!Object.hasOwn(entries, key)) return null;
      const existing = entries[key];
      const current = storedApprovedSinks(existing);
      if (current.includes(normalized)) return entryToMeta(key, existing);
      entries[key] = { ...existing, approvedSinks: [...current, normalized].slice(-64) };
      await this._writeRaw(entries);
      return entryToMeta(key, entries[key]);
    });
  }

  async addAllowedSink(key, sinkEntry) {
    if (typeof key !== 'string' || !key) return null;
    const isConnObj = Boolean(
      sinkEntry &&
      typeof sinkEntry === 'object' &&
      !Array.isArray(sinkEntry) &&
      !Object.hasOwn(sinkEntry, 'sink'),
    );
    const rawEntry =
      typeof sinkEntry === 'string'
        ? sinkEntry
        : isConnObj
          ? sinkKey(sinkEntry)
          : sinkEntry;
    const normalized = normalizeAllowedSinkEntry(rawEntry);
    if (!normalized) {
      throw badRequest('Invalid allowed sink entry.');
    }

    return this._withLock(async () => {
      const entries = await this._readRaw();
      if (!Object.hasOwn(entries, key)) return null;

      const existing = entries[key];
      const current = Array.isArray(existing.allowedSinks)
        ? normalizeAllowedSinks(existing.allowedSinks)
        : [];
      const merged = mergeAllowedSinks(current, [normalized], isConnObj ? sinkEntry : null);
      if (merged.length === current.length) {
        return entryToMeta(key, existing);
      }

      entries[key] = {
        ...existing,
        allowedSinks: merged,
        updatedAt: new Date().toISOString(),
        masked: existing.masked === '' ? '' : '••••',
      };
      await this._writeRaw(entries);
      return entryToMeta(key, entries[key]);
    });
  }

  async get(key) {
    if (typeof key !== 'string' || !key) return null;
    const entries = await this._readRaw();
    if (!Object.hasOwn(entries, key)) return null;
    return this._open(key, entries[key]);
  }

  async _open(key, entry) {
    const plain = this._decrypt(await this._loadKeyOnly(), entry, key);
    return entry.source ? (await this._fromSource(entry.source, plain)).value : plain;
  }

  async _fromSource(source, ref) {
    if (!this.sources) throw sourceError('elsewhere');
    const where = JSON.parse(ref);
    const before = this.sources.known(source, where);
    const got = await this.sources.read(source, where);
    if ((got.value !== before || got.otp) && this._doc) this._doc.redactor = null; // the next redactor masks this value, too
    return got;
  }

  /** The value of an item, to mask it. One that another program keeps is there only while it is in memory. */
  async known(key) {
    const entry = (await this._loadDocument()).entries[key];
    if (!entry) return null;
    const plain = this._decrypt(await this._loadKeyOnly(), entry, key);
    return entry.source ? this.sources?.known(entry.source, JSON.parse(plain)) ?? null : plain;
  }

  /** The items that another program keeps, and where: [{ key, ref }]. */
  async linked(source) {
    const { entries } = await this._loadDocument();
    const keys = Object.keys(entries).filter((key) => entries[key].source === source);
    const encKey = keys.length ? await this._loadKeyOnly() : null;
    return keys.map((key) => ({ key, ref: JSON.parse(this._decrypt(encKey, entries[key], key)) }));
  }

  async getInternal(key) {
    return this.get(key);
  }

  /** The one-time code of a login now, { code, secondsLeft }, or null when it has none. */
  async code(key) {
    const entry = (await this._loadDocument()).entries[key];
    if (entry?.source) {
      const { otp } = await this._fromSource(entry.source, this._decrypt(await this._loadKeyOnly(), entry, key));
      return otp ? codeOf(codeAddress(otp)) : null;
    }
    if (!entry?.otp) return null;
    return codeOf(this._decrypt(await this._loadKeyOnly(), entry.otp, otpName(key)));
  }

  /**
   * A redactor ({ redact, hasSecrets }, lib/secret-refs.mjs) that masks the value of every item, Loop's
   * internal items too, for traces and logs. Loop builds it once for each version of vault.json, not
   * for each call. It holds plain values in memory as long as that version is current; the process
   * holds the data key anyway, so this adds no new exposure. An item that does not open is left out.
   */
  async redactorForAllItems() {
    const doc = await this._loadDocument();
    if (doc.redactor) return doc.redactor;
    const keys = Object.keys(doc.entries);
    const values = [];
    if (keys.length > 0) {
      const encKey = await this._loadKeyOnly();
      for (const key of keys) {
        try {
          const entry = doc.entries[key];
          const plain = this._decrypt(encKey, entry, key);
          const value = entry.source ? this.sources?.known(entry.source, JSON.parse(plain)) : plain;
          if (typeof value === 'string' && value.length >= 8) values.push(value);
          if (entry.otp) values.push(keyOf(this._decrypt(encKey, entry.otp, otpName(key))));
        } catch {
          // An item that does not open cannot be in a reply either.
        }
      }
    }
    const redactor = createRedactor(values);
    if (doc === this._doc) doc.redactor = redactor;
    return redactor;
  }

  /**
   * The value of an item for a Connection setting (a header, an environment value, the URL). An item
   * for tool arguments (kind "explicit_arg_secret") never goes there (lib/secret-kinds.mjs).
   */
  async getForConnection(key) {
    if (typeof key !== 'string' || !key) return null;
    const entries = await this._readRaw();
    if (!Object.hasOwn(entries, key)) return null;
    if (storedKind(entries[key]) === 'explicit_arg_secret') throw argOnlyError(key);
    return this._open(key, entries[key]);
  }

  openCaptureForm(options, opts = {}) {
    const id = this.intake.open(options, opts);
    // The id of a form that already has the key of its item, in this process only: an agent that uses the key too
    // early gets the link again (pendingCaptureForm). The database keeps only a hash of the id.
    if (options?.key && CAPTURE_KEY_RE.test(options.key)) {
      if (!this._formIdsByKey) this._formIdsByKey = new Map();
      this._formIdsByKey.delete(options.key);
      this._formIdsByKey.set(options.key, id);
      while (this._formIdsByKey.size > 256) this._formIdsByKey.delete(this._formIdsByKey.keys().next().value);
    }
    this._captureFormsChanged();
    return id;
  }

  /** Calls `fn` when a capture form opens or closes (the "Needs you" list of the Loop page). Returns an unsubscribe. */
  onCaptureFormsChange(fn) {
    if (typeof fn !== 'function') return () => {};
    if (!this._captureListeners) this._captureListeners = new Set();
    this._captureListeners.add(fn);
    return () => this._captureListeners?.delete(fn);
  }

  _captureFormsChanged() {
    for (const fn of [...(this._captureListeners || [])]) {
      try { fn(); } catch { /* a listener error does not stop the Vault */ }
    }
  }

  /** The open capture forms for the owner, newest first (lib/vault-intake.mjs listOpen). */
  listCaptureRequests(opts = {}) {
    return this.intake.listOpen(opts);
  }

  /** A new form id for the open form `ref`, for the owner on the Loop page, or null. */
  reopenCaptureRequest(ref, opts = {}) {
    return this.intake.reopen(ref, opts);
  }

  /** The owner says no to the open form `ref`. */
  dismissCaptureRequest(ref) {
    const form = this.intake.listOpen({ limit: 500 }).find((f) => f.ref === ref);
    const removed = this.intake.dismiss(ref);
    if (removed) {
      if (form && !form.setup) this.intake.dismissSame(form);
      this._captureFormsChanged();
    }
    return removed;
  }

  /**
   * The open capture form that will make the item `key`: { label, type, expiresAt, agentId?, formId? }, or null when
   * no form waits for it. `formId` is there while this process knows it.
   */
  pendingCaptureForm(key, opts = {}) {
    const form = this.intake.openForKey(key, opts);
    if (!form) {
      this._formIdsByKey?.delete(key);
      return null;
    }
    const formId = this._formIdsByKey?.get(key);
    return formId && this.intake.get(formId, opts) ? { ...form, formId } : form;
  }

  captureForm(id, opts = {}) {
    return this.intake.get(id, opts);
  }

  takeCaptureForm(id, opts = {}) {
    return this.intake.take(id, opts);
  }

  giveBackCaptureForm(id) {
    return this.intake.giveBack(id);
  }

  finishCaptureForm(id) {
    const out = this.intake.finish(id);
    this._captureFormsChanged();
    return out;
  }

  async submitCaptureForm(id, value, { now = Date.now(), label = null, allowedSinks = null, credential = undefined, kind = undefined, username = undefined } = {}) {
    // Check the value before the form is used, so a bad value does not use up the form.
    if (typeof value !== 'string' || !value.length || value.length > 65536) {
      throw badRequest('Capture requires a non-empty credential of at most 65536 characters.');
    }
    if (allowedSinks !== null && allowedSinks !== undefined && !Array.isArray(allowedSinks)) {
      throw badRequest('Vault allowedSinks must be an array.');
    }
    const cleanLabel = typeof label === 'string' ? label.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 120) : '';
    // Who may use it and its kind are checked before the form is used, as the value is.
    const access = captureAccessOf({ credential, kind });
    // The user name of a login, too: its rule, and the type of the form that it goes with.
    const open = username === undefined ? null : this.intake.get(id, { now });
    if (open) captureUsernameOf(username, open.type);
    const form = this.intake.take(id, { now }); // only one submit gets the form
    if (!form) {
      throw Object.assign(new Error('Capture form is expired or unavailable.'), { status: 410, code: 'CAPTURE_FORM_GONE' });
    }
    let receipt;
    try {
      receipt = await this.capture(value, {
        ...form,
        ...(cleanLabel ? { label: cleanLabel } : {}),
        ...(Array.isArray(allowedSinks) ? { allowedSinks } : {}),
        ...access,
        username, // never from the form: the owner types it
      });
    } catch (err) {
      this.intake.giveBack(id);
      throw err;
    }
    this.intake.finish(id);
    if (!form.connectionDraft) this.intake.dismissSame(form);
    this._captureFormsChanged();
    return receipt;
  }

  /**
   * A new key for a captured item. A form of an Agent gets it when it opens (lib/vault-intake.mjs). With a label the
   * key reads as it ("Acme API" -> capture_acme_api_<16 hex>), so an agent finds it by name; the random part keeps it
   * Loop-made, and the create-only write of capture() still refuses a key that exists or was used before.
   */
  newCaptureKey(label = '') {
    const slug = captureKeySlug(label);
    return slug ? `capture_${slug}_${randomBytes(8).toString('hex')}` : 'capture_' + randomBytes(16).toString('hex');
  }

  async capture(value, { label, description: rawDescription = '', purpose = '', type, profile, key: formKey = '', allowedSinks = [], credential = undefined, kind = undefined, username = undefined }) {
    if (!VAULT_TYPES.includes(type) || typeof value !== 'string' || !value.length || value.length > 65536) {
      throw badRequest('Capture requires a non-empty credential of at most 65536 characters.');
    }
    const access = captureAccessOf({ credential, kind });
    // A login can come with its user name: both are saved by the one create-only write below.
    const cleanUsername = captureUsernameOf(username, type);
    // Never reuse a caller-selected key: stale grants and placeholders can outlive deletion. A form key is new:
    // Loop made it when the form opened, and the create-only write below refuses a key that was used before.
    const key = CAPTURE_KEY_RE.test(formKey) ? formKey : this.newCaptureKey(label);
    const cleanDesc = typeof rawDescription === 'string' ? rawDescription.trim().slice(0, 500) : '';
    // The purpose that the agent gave when it asked for the key (the form shows it): kept with the label, so the owner
    // and the agents that may use the item still know what it is for.
    const cleanPurpose = typeof purpose === 'string' ? purpose.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 300) : '';
    const labelled = cleanPurpose
      ? (label && label.trim().toLowerCase() !== cleanPurpose.toLowerCase() ? `${label.trim()}: ${cleanPurpose}` : cleanPurpose).slice(0, 500)
      : '';
    const candidateDesc = cleanDesc || labelled || label;
    const description =
      candidateDesc && !candidateDesc.includes(value)
        ? candidateDesc
        : label && !label.includes(value)
          ? label
          : 'Credential';
    const normalizedSinks = Array.isArray(allowedSinks) ? normalizeAllowedSinks(allowedSinks) : [];
    await this._set(
      key,
      value,
      {
        description,
        type,
        profiles: [profile],
        approval: 'inherit',
        ...(normalizedSinks.length > 0 ? { allowedSinks: normalizedSinks } : {}),
        ...access,
        ...(cleanUsername ? { username: cleanUsername } : {}),
      },
      null,
      true,
    );
    return {
      saved: true,
      key,
      type,
      grantsAdded: false,
      ...(normalizedSinks.length > 0 ? { allowedSinks: normalizedSinks } : {}),
      ...(access.credential ? { credential: access.credential } : {}),
      ...(access.kind ? { kind: access.kind } : {}),
    };
  }

  async set(key, value, descriptionOrOpts, revision = null) {
    return this._set(key, value, descriptionOrOpts, revision, false);
  }

  /**
   * A new item that another program keeps (lib/one-password.mjs). `ref` says where it is; its value never comes here.
   * Only this method makes one: `source` in the options of `set` does nothing.
   */
  async link(key, source, ref, { hasCode = false, ...opts } = {}) {
    return this._set(key, JSON.stringify(ref), { ...opts, createOnly: true }, null, false, { source, ...(hasCode ? { sourceCode: true } : {}) });
  }

  async _set(key, value, descriptionOrOpts, revision, createOnly, link = null) {
    if (typeof key !== 'string' || !VAULT_KEY_PATTERN.test(key)) {
      throw badRequest(
        'Vault key must be 1–100 characters matching letters, numbers, "_", ".", or "-".',
      );
    }

    if (typeof value !== 'string') {
      throw badRequest('Vault secret value must be a string.');
    }
    if (value.length > 65_536) {
      throw badRequest('Vault secret value cannot exceed 65,536 characters.');
    }

    const isOptsObject =
      descriptionOrOpts !== null &&
      typeof descriptionOrOpts === 'object' &&
      !Array.isArray(descriptionOrOpts);

    if (
      !isOptsObject &&
      descriptionOrOpts !== undefined &&
      descriptionOrOpts !== null &&
      typeof descriptionOrOpts !== 'string'
    ) {
      throw badRequest('Vault secret description must be a string.');
    }

    if (isOptsObject) {
      if (
        descriptionOrOpts.description !== undefined &&
        descriptionOrOpts.description !== null &&
        typeof descriptionOrOpts.description !== 'string'
      ) {
        throw badRequest('Vault secret description must be a string.');
      }
      if (
        descriptionOrOpts.allowedSinks !== undefined &&
        !Array.isArray(descriptionOrOpts.allowedSinks)
      ) {
        throw badRequest('Vault allowedSinks must be an array.');
      }
    }

    const plaintext = value;
    const optsCategory = isOptsObject && descriptionOrOpts.category !== undefined
      ? normalizeVaultCategory(descriptionOrOpts.category)
      : undefined;
    // A login's username is not secret: it is kept beside the encrypted password, in the clear.
    let optsUsername;
    if (isOptsObject && descriptionOrOpts.username !== undefined) {
      optsUsername = normalizeVaultUsername(descriptionOrOpts.username);
    }
    const optsProfiles = isOptsObject && descriptionOrOpts.profiles !== undefined
      ? validateVaultProfiles(descriptionOrOpts.profiles)
      : undefined;
    const optsKind = isOptsObject && descriptionOrOpts.kind !== undefined ? normalizeSecretKind(descriptionOrOpts.kind) : undefined;
    const optsBindings = isOptsObject && descriptionOrOpts.argBindings !== undefined
      ? normalizeArgBindings(descriptionOrOpts.argBindings)
      : undefined;
    const optsCredential = isOptsObject && descriptionOrOpts.credential !== undefined
      ? credentialOfSet(descriptionOrOpts.credential)
      : undefined;
    if (isOptsObject && descriptionOrOpts.approvedSinks !== undefined && !Array.isArray(descriptionOrOpts.approvedSinks)) {
      throw badRequest('Vault approvedSinks must be an array.');
    }
    const optsApprovedSinks = isOptsObject && Array.isArray(descriptionOrOpts.approvedSinks)
      ? normalizeAllowedSinks(descriptionOrOpts.approvedSinks)
      : undefined;
    const optsGeneratedFor = isOptsObject && descriptionOrOpts.generatedFor !== undefined
      ? normalizeGeneratedFor(descriptionOrOpts.generatedFor)
      : undefined;
    const optsOtp = isOptsObject ? otpOfSave(descriptionOrOpts.otp) : undefined;
    const optsDayLimit = isOptsObject ? dayLimitOfSave(descriptionOrOpts.dayLimit) : undefined;

    return this._withLock(async () => {
      const prior = await this._readDocument();
      const entries = Object.assign(Object.create(null), prior.entries);
      const existing = entries[key];
      if (!existing && !key.startsWith('__')) {
        const userSecretCount = Object.keys(entries).filter((k) => !k.startsWith('__')).length;
        if (userSecretCount >= 500) {
          throw Object.assign(new Error('Vault limit (500 secrets) reached. Delete unused secrets first.'), {
            status: 409,
            code: 'VAULT_CAPACITY',
          });
        }
      }
      if (createOnly && (Object.hasOwn(entries, key) || Object.hasOwn(prior.versions, key))) {
        throw badRequest('Vault capture key unavailable.');
      }
      if (isOptsObject && descriptionOrOpts.createOnly === true && Object.hasOwn(entries, key)) {
        throw Object.assign(new Error(`Vault item "${key}" already exists.`), {
          status: 409,
          code: 'VAULT_EXISTS',
          existing: entryToMeta(key, existing),
        });
      }
      if (revision && (existing?.source || revision <= currentRevision(prior.versions, key, existing))) return null;
      const encKey = await this._loadOrCreateKey();
      const encrypted = this._encrypt(encKey, plaintext, key);
      const updatedAt = new Date().toISOString();
      const masked = maskSecret(plaintext);

      const existingDesc =
        existing && typeof existing.description === 'string' ? existing.description : '';
      const existingType = existing ? normalizeVaultType(existing.type, 'api_key') : 'api_key';
      const existingApproval = existing
        ? normalizeApprovalMode(existing.approval, 'inherit')
        : 'inherit';
      const existingAllowedSinks =
        existing && Array.isArray(existing.allowedSinks)
          ? normalizeAllowedSinks(existing.allowedSinks)
          : [];

      let cleanDesc;
      let type;
      let approval;
      let allowedSinks;

      if (isOptsObject) {
        cleanDesc =
          descriptionOrOpts.description !== undefined
            ? String(descriptionOrOpts.description ?? '').trim()
            : existingDesc;
        type =
          descriptionOrOpts.type !== undefined
            ? normalizeVaultType(descriptionOrOpts.type, existingType)
            : existingType;
        approval =
          descriptionOrOpts.approval !== undefined
            ? normalizeApprovalMode(descriptionOrOpts.approval, existingApproval)
            : existingApproval;
        allowedSinks =
          descriptionOrOpts.allowedSinks !== undefined
            ? normalizeAllowedSinks(descriptionOrOpts.allowedSinks)
            : existingAllowedSinks;
      } else {
        cleanDesc =
          descriptionOrOpts !== undefined ? String(descriptionOrOpts ?? '').trim() : existingDesc;
        type = existingType;
        approval = existingApproval;
        allowedSinks = existingAllowedSinks;
      }

      const existingCategory = existing && typeof existing.category === 'string' ? existing.category : '';
      const profiles = optsProfiles !== undefined
        ? optsProfiles
        : normalizeItemProfiles(existing?.profiles);
      const nextEntry = withProfiles(
        withCategory({
          ...encrypted,
          description: cleanDesc,
          type,
          approval,
          updatedAt,
          masked,
        }, optsCategory !== undefined ? optsCategory : existingCategory),
        profiles,
      );
      if (allowedSinks.length > 0) {
        nextEntry.allowedSinks = allowedSinks;
      }
      const username = type === 'login'
        ? (optsUsername !== undefined ? optsUsername : (typeof existing?.username === 'string' ? existing.username : ''))
        : '';
      if (username) nextEntry.username = username;
      if (link) Object.assign(nextEntry, link);
      const dayLimit = optsDayLimit === undefined ? existing?.dayLimit : optsDayLimit;
      if (type === 'payment' && dayLimit) nextEntry.dayLimit = dayLimit;
      if (optsOtp && type !== 'login') throw otpWithoutLogin();
      if (optsOtp) nextEntry.otp = this._encrypt(encKey, optsOtp, otpName(key));
      else if (optsOtp === undefined && type === 'login' && existing?.otp) nextEntry.otp = existing.otp;
      // A code that was removed says so to the other computers of the owner; one that was never there says nothing.
      else if (type === 'login' && (existing?.otpRemoved || (optsOtp === '' && existing?.otp))) nextEntry.otpRemoved = true;
      // A new value keeps the kind and the bindings of the item unless the caller sets them.
      applyKind(nextEntry, kindAndBindings(
        optsKind !== undefined ? optsKind : storedKind(existing),
        optsBindings !== undefined ? optsBindings : storedArgBindings(existing),
        { refuse: optsBindings !== undefined },
      ));
      // A new value keeps the mode of the item (who may use it) unless the caller sets it.
      let credential = optsCredential !== undefined ? optsCredential : (existing?.credential || null);
      if (credential === UNREADABLE_MODE) credential = existing?.credential || { mode: 'unknown', holder: '' };
      applyCredential(nextEntry, credential);
      // A new value keeps the remembered approvals and the maker of the item unless the caller sets them.
      applyApprovalFields(nextEntry, {
        approvedSinks: optsApprovedSinks !== undefined ? optsApprovedSinks : storedApprovedSinks(existing),
        generatedFor: optsGeneratedFor !== undefined
          ? optsGeneratedFor
          : (typeof existing?.generatedFor === 'string' ? existing.generatedFor : null),
      });

      entries[key] = nextEntry;
      await this._writeRaw(entries, revision ? new Map([[key, revision]]) : undefined, prior);
      return entryToMeta(key, entries[key]);
    });
  }

  async stripProfile(profileId) {
    const cleanId = normalizeProfileTag(profileId);
    if (!cleanId || cleanId === 'all') return { updated: 0 };

    return this._withLock(async () => {
      const entries = await this._readRaw();
      let updated = 0;
      const now = new Date().toISOString();
      for (const [key, entry] of Object.entries(entries)) {
        if (isInternalVaultKey(key)) continue;
        if (!Array.isArray(entry.profiles)) continue;
        const current = normalizeItemProfiles(entry.profiles);
        if (isAllProfiles(current)) continue;
        const next = stripProfileFromItemProfiles(current, cleanId);
        if (profilesEqual(current, next)) continue;
        entries[key] = withProfiles(
          {
            ...entry,
            updatedAt: now,
            masked: entry.masked === '' ? '' : '••••',
          },
          next,
        );
        updated += 1;
      }
      if (updated > 0) {
        await this._writeRaw(entries);
      }
      return { updated };
    });
  }

  async delete(key, revision = null, opts = {}) {
    if (typeof key !== 'string' || !key) return false;
    let rev = revision;
    let options = opts;
    if (rev && typeof rev === 'object' && !Array.isArray(rev)) {
      options = rev;
      rev = null;
    }
    const { expectedValue } = options || {};
    return this._withLock(async () => {
      const prior = await this._readDocument();
      if (rev && (prior.entries[key]?.source || rev <= currentRevision(prior.versions, key, prior.entries[key]))) return false;
      if (!rev && !Object.hasOwn(prior.entries, key)) return false;
      if (expectedValue !== undefined && (!prior.entries[key] ||
          this._decrypt(await this._loadKeyOnly(), prior.entries[key], key) !== expectedValue)) return false;
      const entries = Object.assign(Object.create(null), prior.entries);
      delete entries[key];
      await this._writeRaw(entries, rev ? new Map([[key, rev]]) : undefined, prior);
      return true;
    });
  }

  /** Items as the Vault sealed them, { key: record }, to keep them when they are removed (lib/undo.mjs). For no answer and no log. */
  async sealed(keys) {
    const entries = await this._readRaw();
    return Object.fromEntries(keys.filter((key) => Object.hasOwn(entries, key)).map((key) => [key, entries[key]]));
  }

  /** What may be shown of sealed items. */
  metaOfSealed(sealed) {
    return Object.entries(sealed).map(([key, entry]) => entryToMeta(key, entry));
  }

  /**
   * Brings sealed items back, all or none. An item that is there now is never replaced (the same record is back
   * already), and a record that this Vault cannot open does not come back.
   */
  async putBack(sealed) {
    return this._withLock(async () => {
      const prior = await this._readDocument();
      const entries = Object.assign(Object.create(null), prior.entries);
      const encKey = await this._loadKeyOnly();
      for (const [key, entry] of Object.entries(sealed)) {
        if (Object.hasOwn(entries, key)) {
          if (JSON.stringify(entries[key]) === JSON.stringify(entry)) continue;
          throw Object.assign(new Error(`There is another "${key}" in the Vault now. Remove that one first.`), { status: 409, code: 'VAULT_EXISTS' });
        }
        try {
          this._decrypt(encKey, entry, key);
        } catch {
          throw Object.assign(new Error('The key of the Vault changed, so Loop cannot open that secret any more.'), { status: 409, code: 'VAULT_SEALED' });
        }
        entries[key] = entry;
      }
      if (Object.keys(entries).filter((key) => !isInternalVaultKey(key)).length > 500) {
        throw Object.assign(new Error('Vault limit (500 secrets) reached. Delete unused secrets first.'), { status: 409, code: 'VAULT_CAPACITY' });
      }
      await this._writeRaw(entries, undefined, prior);
    });
  }

  async resolveString(str) {
    if (typeof str !== 'string' || !str.includes('{{vault:')) return str;
    const matches = [...str.matchAll(new RegExp(PLACEHOLDER_RE.source, 'g'))];
    if (matches.length === 0) return str;

    for (const match of matches) {
      if (isInternalVaultKey(match[1])) {
        throw new Error('Vault secret references cannot access internal Loop credentials.');
      }
    }

    const resolved = new Map();
    for (const match of matches) {
      const key = match[1];
      if (resolved.has(key)) continue;
      const val = await this.getForConnection(key);
      if (val === null) {
        throw new Error(`Vault secret "${key}" not found.`);
      }
      resolved.set(key, val);
    }

    return str.replace(new RegExp(PLACEHOLDER_RE.source, 'g'), (_, key) => resolved.get(key));
  }

  async resolveRecord(record) {
    if (!record || typeof record !== 'object') return {};
    const out = {};
    for (const [k, v] of Object.entries(record)) {
      out[k] = typeof v === 'string' ? await this.resolveString(v) : v;
    }
    return out;
  }
}
