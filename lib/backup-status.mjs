// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Backup metadata reader/writer for Loop health diagnostics (`/health?detail=1`).
// `deploy/backup.sh` updates `backup-status.json` atomically after each backup attempt so
// operators and probes can inspect backup age, encryption, and R2 upload status without exposing
// secrets, keys, or private URLs.
import { chmod, mkdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import path from 'node:path';

export const BACKUP_STATUS_FILENAME = 'backup-status.json';
export const DEFAULT_BACKUP_MAX_AGE_SEC = 36 * 60 * 60; // 36 hours for nightly backups
const MAX_STATUS_BYTES = 64 * 1024;

function parsePositiveInt(raw, fallback) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return fallback;
  const num = Number(String(raw).trim());
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return Math.floor(num);
}

function parseIsoMs(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : null;
}

function cleanShortString(raw, max = 160) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

export function resolveBackupStatusPath(dataDir, env = process.env, explicitPath = null) {
  const custom = explicitPath || String(env?.LOOP_BACKUP_STATUS_FILE ?? '').trim();
  if (custom) return path.resolve(custom);
  return path.join(path.resolve(dataDir), BACKUP_STATUS_FILENAME);
}

export function isBackupExpected(env = process.env) {
  return Boolean(
    String(env?.LOOP_BACKUP_MAX_AGE_SEC ?? '').trim() ||
      String(env?.LOOP_BACKUP_STATUS_FILE ?? '').trim() ||
      String(env?.LOOP_BACKUP_R2_BUCKET ?? '').trim() ||
      String(env?.LOOP_BACKUP_HEALTHCHECK_URL ?? '').trim() ||
      String(env?.LITESTREAM_S3_BUCKET ?? '').trim(),
  );
}

/**
 * Reads the latest backup status metadata and computes backup age and staleness.
 * Never throws: missing or corrupt metadata yields a safe, structured status object.
 */
export async function readBackupStatus({
  dataDir,
  env = process.env,
  filePath = null,
  nowMs = Date.now(),
  maxAgeSec = undefined,
} = {}) {
  const effectiveMaxAgeSec =
    maxAgeSec !== undefined
      ? parsePositiveInt(maxAgeSec, DEFAULT_BACKUP_MAX_AGE_SEC)
      : parsePositiveInt(env?.LOOP_BACKUP_MAX_AGE_SEC, DEFAULT_BACKUP_MAX_AGE_SEC);
  const expected = isBackupExpected(env);
  const target = resolveBackupStatusPath(dataDir, env, filePath);

  let info;
  try {
    info = await stat(target);
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return {
        configured: expected,
        status: expected ? 'missing' : 'none',
        lastSuccessAt: null,
        ageSec: null,
        maxAgeSec: effectiveMaxAgeSec,
        stale: expected ? true : null,
      };
    }
    return {
      configured: true,
      status: 'unreadable',
      lastSuccessAt: null,
      ageSec: null,
      maxAgeSec: effectiveMaxAgeSec,
      stale: true,
    };
  }

  if (!info.isFile() || info.size === 0 || info.size > MAX_STATUS_BYTES) {
    return {
      configured: true,
      status: 'invalid',
      lastSuccessAt: null,
      ageSec: null,
      maxAgeSec: effectiveMaxAgeSec,
      stale: true,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(await readFile(target, 'utf8'));
  } catch {
    return {
      configured: true,
      status: 'invalid',
      lastSuccessAt: null,
      ageSec: null,
      maxAgeSec: effectiveMaxAgeSec,
      stale: true,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      configured: true,
      status: 'invalid',
      lastSuccessAt: null,
      ageSec: null,
      maxAgeSec: effectiveMaxAgeSec,
      stale: true,
    };
  }

  const lastSuccessRaw =
    typeof parsed.lastSuccessAt === 'string' && parsed.lastSuccessAt.trim()
      ? parsed.lastSuccessAt.trim()
      : (parsed.status === 'ok' && typeof parsed.completedAt === 'string' ? parsed.completedAt.trim() : '');
  const lastSuccessMs = parseIsoMs(lastSuccessRaw);
  const lastAttemptRaw =
    typeof parsed.lastAttemptAt === 'string' && parsed.lastAttemptAt.trim()
      ? parsed.lastAttemptAt.trim()
      : (typeof parsed.completedAt === 'string' ? parsed.completedAt.trim() : '');
  const lastAttemptAt = parseIsoMs(lastAttemptRaw) !== null ? new Date(parseIsoMs(lastAttemptRaw)).toISOString() : null;
  const lastSuccessAt = lastSuccessMs !== null ? new Date(lastSuccessMs).toISOString() : null;
  const ageSec = lastSuccessMs !== null ? Math.max(0, Math.floor((nowMs - lastSuccessMs) / 1000)) : null;
  const stale = ageSec === null ? true : ageSec > effectiveMaxAgeSec;
  const failedLast = parsed.status === 'failed';
  const status = ageSec === null
    ? (failedLast ? 'failed' : 'invalid')
    : stale
      ? 'stale'
      : failedLast
        ? 'degraded'
        : 'ok';

  const archive = cleanShortString(path.basename(String(parsed.archive || '')), 120);
  const mode = cleanShortString(parsed.mode, 32);
  const lastError = failedLast ? cleanShortString(parsed.lastError, 200) : '';
  const bytes = Number.isFinite(Number(parsed.bytes)) && Number(parsed.bytes) >= 0 ? Math.floor(Number(parsed.bytes)) : null;
  const durationMs =
    Number.isFinite(Number(parsed.durationMs)) && Number(parsed.durationMs) >= 0 ? Math.floor(Number(parsed.durationMs)) : null;

  return {
    configured: true,
    status,
    lastSuccessAt,
    ageSec,
    maxAgeSec: effectiveMaxAgeSec,
    stale,
    ...(mode ? { mode } : {}),
    encrypted: Boolean(parsed.encrypted),
    uploadedToR2: Boolean(parsed.uploadedToR2),
    ...(archive ? { archive } : {}),
    ...(bytes !== null ? { bytes } : {}),
    ...(durationMs !== null ? { durationMs } : {}),
    ...(lastAttemptAt ? { lastAttemptAt } : {}),
    ...(lastError ? { lastError } : {}),
  };
}

/**
 * Atomically writes backup metadata to `filePath` with 0600 permissions.
 * When recording a failed attempt, preserves the previous `lastSuccessAt` so backup age keeps
 * measuring time since the last good backup.
 */
export async function writeBackupStatus(filePath, record) {
  const target = path.resolve(filePath);
  await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
  let previous = null;
  try {
    const raw = JSON.parse(await readFile(target, 'utf8'));
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) previous = raw;
  } catch {
    previous = null;
  }

  const next = {
    version: 1,
    ...(record && typeof record === 'object' ? record : {}),
  };
  if (next.status === 'failed' && !next.lastSuccessAt) {
    const priorSuccess = previous?.lastSuccessAt || (previous?.status === 'ok' ? previous?.completedAt : null);
    if (priorSuccess) next.lastSuccessAt = priorSuccess;
    if (next.encrypted === undefined && previous?.encrypted !== undefined) next.encrypted = Boolean(previous.encrypted);
    if (next.uploadedToR2 === undefined && previous?.uploadedToR2 !== undefined) next.uploadedToR2 = Boolean(previous.uploadedToR2);
  }
  if (next.status === 'ok' && !next.lastSuccessAt && next.completedAt) {
    next.lastSuccessAt = next.completedAt;
  }

  const tmp = `${target}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  await writeFile(tmp, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  try {
    await chmod(tmp, 0o600).catch(() => {});
    await rename(tmp, target);
  } catch (err) {
    await unlink(tmp).catch(() => {});
    throw err;
  }
  return next;
}
