// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local encrypted secret vault backed by AES-256-GCM with an owner-only 0600 key file.
// Preserves full on-disk compatibility with Loop v1/v2 `vault.json` and `vault.key` (`loop:vault:v2:<key>` AAD).

import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { chmod, mkdir, open, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { defaultDataDir } from '../base/data-dir.mjs';
import { atomicWriteFile, readJsonWithBackup } from '../base/json-file-store.mjs';
import { VAULT_KEY_PATTERN, createRedactor, isInternalVaultKey } from './secret-refs.mjs';

const AES_ALGO = 'aes-256-gcm';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const VAULT_AAD_PREFIX = 'loop:vault:v2:';

function sameFileVersion(a, b) {
  return Boolean(a && b) && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs;
}

function validateVaultPayload(parsed) {
  return Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed)
    && parsed.entries && typeof parsed.entries === 'object' && !Array.isArray(parsed.entries));
}

function entryToMeta(key, entry) {
  return {
    key,
    description: typeof entry?.description === 'string' ? entry.description : '',
    createdAt: entry?.createdAt || null,
    updatedAt: entry?.updatedAt || null,
  };
}

export class Vault {
  constructor(dataDir = defaultDataDir()) {
    this.dir = path.resolve(dataDir);
    this.file = path.join(this.dir, 'vault.json');
    this.keyFile = path.join(this.dir, 'vault.key');
    this.sealedDekFile = path.join(this.dir, 'vault.dek');
    this._key = null;
    this._doc = null;
  }

  async _refuseSealedVault() {
    const exists = await stat(this.sealedDekFile).then(() => true, () => false);
    if (exists) {
      throw Object.assign(
        new Error('This vault is sealed with vault.dek (Loop Cloud format). Loop Core opens plain local vault.key vaults only.'),
        { code: 'VAULT_SEALED' },
      );
    }
  }

  async _loadKeyOnly() {
    if (this._key) return this._key;
    await this._refuseSealedVault();
    const key = await readFile(this.keyFile);
    if (key.length !== KEY_BYTES) {
      throw new Error(`Invalid vault key in ${this.keyFile} (expected ${KEY_BYTES} bytes).`);
    }
    this._key = key;
    return key;
  }

  async _loadOrCreateKey() {
    if (this._key) return this._key;
    await this._refuseSealedVault();
    try {
      return await this._loadKeyOnly();
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    const existingEntries = await this._readRaw();
    if (Object.keys(existingEntries).length > 0) {
      throw new Error(`Vault key missing (${this.keyFile}) while vault.json contains encrypted secrets.`);
    }
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const fresh = randomBytes(KEY_BYTES);
    try {
      const fh = await open(this.keyFile, 'wx', 0o600);
      try {
        await fh.writeFile(fresh);
        await fh.sync().catch(() => {});
      } finally {
        await fh.close();
      }
      await chmod(this.keyFile, 0o600).catch(() => {});
      this._key = fresh;
      return fresh;
    } catch (err) {
      if (err?.code === 'EEXIST') return this._loadKeyOnly();
      throw err;
    }
  }

  async _loadDocument() {
    let st = null;
    try {
      st = await stat(this.file);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    if (st && this._doc && sameFileVersion(this._doc.stat, st)) return this._doc;
    this._doc = null;
    const { data: parsed, missing, recoveredFromBackup } = await readJsonWithBackup(this.file, {
      validate: validateVaultPayload,
      fallbackToBackup: true,
    });
    const entries = Object.create(null);
    if (missing || !parsed) return { entries, redactor: null };
    for (const [k, v] of Object.entries(parsed.entries)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) entries[k] = v;
    }
    const doc = { stat: st, entries, redactor: null };
    if (st && !recoveredFromBackup) this._doc = doc;
    return doc;
  }

  async _readRaw() {
    const doc = await this._loadDocument();
    return Object.assign(Object.create(null), doc.entries);
  }

  async _writeRaw(entries) {
    const payload = `${JSON.stringify({ version: 1, entries }, null, 2)}\n`;
    try {
      await atomicWriteFile(this.file, payload, { mode: 0o600, backup: true });
    } finally {
      this._doc = null;
    }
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

  async list({ includeInternal = false } = {}) {
    const entries = await this._readRaw();
    const items = [];
    for (const [key, entry] of Object.entries(entries)) {
      if (!includeInternal && isInternalVaultKey(key)) continue;
      items.push(entryToMeta(key, entry));
    }
    items.sort((a, b) => a.key.localeCompare(b.key));
    return items;
  }

  async listMeta(opts = {}) {
    return this.list(opts);
  }

  async getMeta(key) {
    if (typeof key !== 'string' || !key) return null;
    const entries = await this._readRaw();
    if (!Object.hasOwn(entries, key)) return null;
    return entryToMeta(key, entries[key]);
  }

  async get(key) {
    if (typeof key !== 'string' || !key) return null;
    const entries = await this._readRaw();
    if (!Object.hasOwn(entries, key)) return null;
    const encKey = await this._loadKeyOnly();
    return this._decrypt(encKey, entries[key], key);
  }

  async set(key, value, descriptionOrOpts = '') {
    const cleanKey = String(key || '').trim();
    if (!cleanKey || (!VAULT_KEY_PATTERN.test(cleanKey) && !isInternalVaultKey(cleanKey))) {
      throw Object.assign(
        new Error('Vault key must start with a letter or digit (or "__" for internal keys) and use only letters, digits, ".", "_", or "-".'),
        { status: 400 },
      );
    }
    const plain = String(value ?? '');
    if (!plain) throw Object.assign(new Error('Vault secret value cannot be empty.'), { status: 400 });
    const opts = typeof descriptionOrOpts === 'string'
      ? { description: descriptionOrOpts }
      : (descriptionOrOpts && typeof descriptionOrOpts === 'object' ? descriptionOrOpts : {});
    const description = typeof opts.description === 'string' ? opts.description.trim().slice(0, 300) : '';

    const encKey = await this._loadOrCreateKey();
    const entries = await this._readRaw();
    const now = new Date().toISOString();
    const prev = Object.hasOwn(entries, cleanKey) ? entries[cleanKey] : null;
    const sealed = this._encrypt(encKey, plain, cleanKey, 2);
    entries[cleanKey] = {
      ...sealed,
      description: description || prev?.description || '',
      createdAt: prev?.createdAt || now,
      updatedAt: now,
    };
    await this._writeRaw(entries);
    return entryToMeta(cleanKey, entries[cleanKey]);
  }

  async delete(key) {
    if (typeof key !== 'string' || !key) return false;
    const entries = await this._readRaw();
    if (!Object.hasOwn(entries, key)) return false;
    delete entries[key];
    await this._writeRaw(entries);
    return true;
  }

  async redactorForAllItems() {
    const doc = await this._loadDocument();
    if (doc.redactor) return doc.redactor;
    const keys = Object.keys(doc.entries);
    const values = [];
    if (keys.length > 0) {
      const encKey = await this._loadKeyOnly();
      for (const key of keys) {
        try {
          const plain = this._decrypt(encKey, doc.entries[key], key);
          if (typeof plain === 'string' && plain.length >= 8) values.push(plain);
        } catch {
          // Skip unreadable entries.
        }
      }
    }
    const redactor = createRedactor(values);
    if (doc === this._doc) doc.redactor = redactor;
    return redactor;
  }
}
