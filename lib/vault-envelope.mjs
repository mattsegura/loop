// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The key envelope of the Vault (docs/arch-v2/PLAN.md, step 1.7).
//
// The data key (DEK) encrypts the Vault entries. Without an envelope it is the file `vault.key`, next
// to `vault.json`, so a copy of the data folder holds everything needed to read the secrets. With a
// key-encryption key (KEK) set for the server (LOOP_VAULT_KEK, or LOOP_VAULT_KEK_FILE), the DEK is
// kept only wrapped by the KEK, in `vault.dek`. The KEK stays outside the data folder (in the service
// environment or a secrets file), so a backup or a copy of the data folder alone opens nothing.
//
// The DEK does not change when the envelope starts: the entries are not encrypted again. To change
// the KEK, Loop wraps the same DEK again. Tools: scripts/vault-kek.mjs (check, seal, rotate, unseal).
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { readFile, rename, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const DEK_FILENAME = 'vault.dek';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const AAD_PREFIX = 'loop:vault:dek:v1:';

function envelopeError(message, code) {
  return Object.assign(new Error(message), { code });
}

/** A short public id of a KEK (a hash), to say which key sealed a Vault. It reveals nothing of the key. */
export function kekId(kek) {
  return createHash('sha256').update(kek).digest('hex').slice(0, 16);
}

function parseKey(text, source) {
  const raw = String(text || '').trim();
  const fromBase64 = /^[A-Za-z0-9+/]+={0,2}$/.test(raw) ? Buffer.from(raw, 'base64') : null;
  if (fromBase64?.length === KEY_BYTES) return fromBase64;
  const fromHex = /^[0-9a-fA-F]{64}$/.test(raw) ? Buffer.from(raw, 'hex') : null;
  if (fromHex) return fromHex;
  throw envelopeError(`${source} must hold a 32-byte key in base64 or hex.`, 'VAULT_KEK_INVALID');
}

/**
 * The KEK of this server, or null when none is set. LOOP_VAULT_KEK holds the key itself;
 * LOOP_VAULT_KEK_FILE names a file that holds it (32 raw bytes, or base64 or hex text).
 */
export function kekFromEnv(env = process.env) {
  const inline = typeof env.LOOP_VAULT_KEK === 'string' ? env.LOOP_VAULT_KEK.trim() : '';
  const file = typeof env.LOOP_VAULT_KEK_FILE === 'string' ? env.LOOP_VAULT_KEK_FILE.trim() : '';
  if (inline && file) throw envelopeError('Set LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE, not both.', 'VAULT_KEK_INVALID');
  if (inline) return parseKey(inline, 'LOOP_VAULT_KEK');
  if (!file) return null;
  let bytes;
  try {
    bytes = readFileSync(file);
  } catch {
    throw envelopeError('LOOP_VAULT_KEK_FILE names a file that Loop cannot read.', 'VAULT_KEK_INVALID');
  }
  return bytes.length === KEY_BYTES ? bytes : parseKey(bytes.toString('utf8'), 'LOOP_VAULT_KEK_FILE');
}

/** True when `value` looks like a KEK-wrapped v1 envelope object produced by wrapDek(). */
export function isDekEnvelope(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      value.version === 1 &&
      typeof value.kek === 'string' &&
      typeof value.iv === 'string' &&
      typeof value.tag === 'string' &&
      typeof value.data === 'string',
  );
}

/** Wraps a DEK with a KEK: { version, kek (its id), iv, tag, data }. */
export function wrapDek(kek, dek) {
  if (!Buffer.isBuffer(kek) || kek.length !== KEY_BYTES) throw envelopeError('The KEK must be 32 bytes.', 'VAULT_KEK_INVALID');
  if (!Buffer.isBuffer(dek) || dek.length !== KEY_BYTES) throw envelopeError('The data key must be 32 bytes.', 'VAULT_DEK_INVALID');
  const id = kekId(kek);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', kek, iv);
  cipher.setAAD(Buffer.from(`${AAD_PREFIX}${id}`, 'utf8'));
  const data = Buffer.concat([cipher.update(dek), cipher.final()]);
  return {
    version: 1,
    kek: id,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

/** The DEK in an envelope. A KEK other than the one that sealed it gets VAULT_KEK_MISMATCH. */
export function unwrapDek(kek, envelope) {
  if (!envelope || envelope.version !== 1 || typeof envelope.kek !== 'string') {
    throw envelopeError(`The Vault key envelope (${DEK_FILENAME}) is damaged.`, 'VAULT_DEK_INVALID');
  }
  if (!Buffer.isBuffer(kek) || kek.length !== KEY_BYTES) throw envelopeError('The KEK must be 32 bytes.', 'VAULT_KEK_INVALID');
  if (kekId(kek) !== envelope.kek) {
    throw envelopeError(
      `This Vault is sealed with another key (id ${envelope.kek}). Set LOOP_VAULT_KEK to that key.`,
      'VAULT_KEK_MISMATCH',
    );
  }
  try {
    const decipher = createDecipheriv('aes-256-gcm', kek, Buffer.from(envelope.iv, 'base64'));
    decipher.setAAD(Buffer.from(`${AAD_PREFIX}${envelope.kek}`, 'utf8'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const dek = Buffer.concat([decipher.update(Buffer.from(envelope.data, 'base64')), decipher.final()]);
    if (dek.length !== KEY_BYTES) throw new Error('length');
    return dek;
  } catch {
    throw envelopeError(`The Vault key envelope (${DEK_FILENAME}) is damaged or does not belong to this key.`, 'VAULT_DEK_INVALID');
  }
}

export function envelopePath(dir) {
  return path.join(dir, DEK_FILENAME);
}

/** The envelope of a Vault folder, or null when it has none. */
export async function readEnvelope(dir) {
  let text;
  try {
    text = await readFile(envelopePath(dir), 'utf8');
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
  try {
    return JSON.parse(text);
  } catch {
    throw envelopeError(`The Vault key envelope (${DEK_FILENAME}) is damaged.`, 'VAULT_DEK_INVALID');
  }
}

/**
 * Writes an envelope with owner-only access. `exclusive`: fail with EEXIST when one is there (two
 * processes that make a new Vault at the same time). Otherwise the write replaces it atomically.
 */
export async function writeEnvelope(dir, envelope, { exclusive = false } = {}) {
  const target = envelopePath(dir);
  const text = `${JSON.stringify(envelope, null, 2)}\n`;
  if (exclusive) {
    await writeFile(target, text, { mode: 0o600, flag: 'wx' });
    return;
  }
  const temp = `${target}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  await writeFile(temp, text, { mode: 0o600, flag: 'wx' });
  try {
    await rename(temp, target);
  } catch (err) {
    await unlink(temp).catch(() => {});
    throw err;
  }
}
