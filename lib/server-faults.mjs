// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Faults of this server, not of the request: the data folder cannot be written (read-only, full, no permission),
// or the Vault is locked (its key-encryption key is wrong or missing). This is the one place that turns them into
// the answer of a page or an agent: a stable code, a status that is not a client error, whether a retry can help,
// and a plain message that says what to do next. The message never holds a path, a key or a key id.
//
// The HTTP error handler (lib/http/transport.mjs formatErrorResponse) and the MCP write tool (lib/mcp/handlers/save.mjs)
// use serverFaultOf(). A route that answers its own errors calls rethrowServerFault(err) first, so a fault reaches them.

// Node file-system codes of a data folder that cannot take a write.
const STORAGE_ERRNO_CODES = new Set(['EACCES', 'EPERM', 'EROFS', 'ENOSPC', 'EDQUOT']);
// SQLite primary result codes of the same faults (node:sqlite gives them as `errcode`): READONLY, IOERR, FULL, CANTOPEN.
const STORAGE_SQLITE_CODES = new Set([8, 10, 13, 14]);
const STORAGE_SQLITE_NAMES = /^SQLITE_(READONLY|IOERR|FULL|CANTOPEN)/;

export const STORAGE_UNAVAILABLE = 'STORAGE_UNAVAILABLE';

const STORAGE_FAULT = Object.freeze({
  status: 503,
  code: STORAGE_UNAVAILABLE,
  retryable: true,
  message: 'Loop cannot use its data folder right now: the disk is full or read-only, or Loop has no permission to write there. Nothing was saved. Free up disk space or give Loop write access to its data folder, then try again.',
});

// The Vault opens only with the key that sealed it. Loop changes nothing until the owner gives that key back.
const VAULT_FAULTS = Object.freeze({
  VAULT_KEK_MISMATCH: 'The Vault is locked: this Loop runs with a different Vault key (LOOP_VAULT_KEK) than the one that sealed it. Nothing was read or saved. Restore the LOOP_VAULT_KEK that sealed this Vault (or LOOP_VAULT_KEK_FILE), then restart Loop.',
  VAULT_SEALED: 'The Vault is locked: it is sealed with a Vault key, and this Loop runs without one. Nothing was read or saved. Set LOOP_VAULT_KEK (or LOOP_VAULT_KEK_FILE) to the key that sealed this Vault, then restart Loop.',
  VAULT_KEK_INVALID: 'The Vault is locked: LOOP_VAULT_KEK (or LOOP_VAULT_KEK_FILE) does not hold a valid 32-byte key. Nothing was read or saved. Set it to the key that sealed this Vault, then restart Loop.',
  VAULT_KEY_CONFLICT: 'The Vault is locked: its data folder holds two different Vault keys (vault.key and vault.dek). Nothing was changed. Keep the key that opens vault.json, move the other one away, then restart Loop.',
  VAULT_DEK_INVALID: 'The Vault is locked: its key file (vault.dek) is damaged. Nothing was read or saved. Restore vault.dek from a backup, then restart Loop.',
});

function causesOf(err) {
  const out = [];
  for (let e = err, depth = 0; e && typeof e === 'object' && depth < 4; e = e.cause, depth += 1) out.push(e);
  return out;
}

function isStorageCause(e) {
  if (typeof e.code === 'string' && STORAGE_ERRNO_CODES.has(e.code)) return true;
  if (typeof e.code === 'string' && STORAGE_SQLITE_NAMES.test(e.code)) return true;
  if (e.code === 'ERR_SQLITE_ERROR' && Number.isInteger(e.errcode) && STORAGE_SQLITE_CODES.has(e.errcode & 0xff)) return true;
  return false;
}

/**
 * The public answer of a server fault: `{ status, code, retryable, message }`, or null when `err` is not one.
 * A fault that this module made already (code STORAGE_UNAVAILABLE) is recognised too, and so is a fault in the
 * `cause` of an error that has no status of its own.
 */
export function serverFaultOf(err) {
  if (!err || typeof err !== 'object') return null;
  for (const e of causesOf(err)) {
    if (e.code === STORAGE_UNAVAILABLE) return { ...STORAGE_FAULT };
    if (typeof e.code === 'string' && Object.hasOwn(VAULT_FAULTS, e.code)) {
      return { status: 503, code: e.code, retryable: false, message: VAULT_FAULTS[e.code], vaultLocked: true };
    }
    if (isStorageCause(e)) return { ...STORAGE_FAULT };
    // An error with its own status was answered by the code that threw it; its cause stays its own business.
    if (Number.isInteger(e.status)) return null;
  }
  return null;
}

export function isServerFault(err) {
  return serverFaultOf(err) !== null;
}

/** For a route that answers its own errors: a server fault goes on to the error handler, which answers it. */
export function rethrowServerFault(err) {
  if (isServerFault(err)) throw err;
}

/** The JSON body of a server fault, as pages and agents get it. */
export function serverFaultBody(fault) {
  return { error: fault.message, code: fault.code, retryable: fault.retryable };
}

/** What an agent does next after a server fault (the `recovery` of a structured MCP error, lib/mcp-errors.mjs). */
export function serverFaultRecovery(fault) {
  if (fault.code === STORAGE_UNAVAILABLE) {
    return {
      action: 'tell_user_then_retry',
      instructions: 'Nothing was saved. Tell the user that Loop cannot write its data folder (the disk is full or read-only, or Loop has no permission). Retry the same call once they have fixed it.',
    };
  }
  return {
    action: 'tell_user',
    instructions: 'Nothing was read or saved. Tell the user that the Loop Vault is locked and what the error says to do (the owner restores the Vault key and restarts Loop). Do not retry until then.',
  };
}
