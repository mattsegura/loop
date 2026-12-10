// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 5 — Exit Scanner: single authoritative secret-redaction boundary for MCP outputs.
//
// Combines two layers without losing either:
// 1. Call-active secrets (connection auth, per-call injected `extra`, short PIN/CVV/TOTP values,
//    inline OAuth tokens) — masked with whole-token short-value matching.
// 2. Workspace-wide ambient Vault floor (`vault.redactorForAllItems()`, cached per Vault generation,
//    all items >= 8 chars including internal Loop tokens and OTP seeds).
//
// Preserves all non-enumerable own Symbol markers (`APPROVAL_STATE`, `LOOP_PAUSE_STATE`,
// `RUN_CONTINUATION`, `DEFERRED_SPILL`, HTTP status symbols) across redacted object clones.

import { createRedactor, MASK, readSecrets } from '../secret-refs.mjs';

function copyOwnSymbols(source, target) {
  if (!source || typeof source !== 'object' || !target || typeof target !== 'object' || source === target) {
    return target;
  }
  for (const sym of Object.getOwnPropertySymbols(source)) {
    if (Object.getOwnPropertyDescriptor(target, sym)) continue;
    const desc = Object.getOwnPropertyDescriptor(source, sym);
    if (desc) {
      try {
        Object.defineProperty(target, sym, desc);
      } catch {
        // Frozen or non-configurable target; skip.
      }
    }
  }
  return target;
}

/**
 * Returns the cached workspace-wide Vault redactor `{ redact, hasSecrets }` (all items >= 8 chars,
 * including internal items), or null when the Vault is absent or unreadable.
 */
export async function getVaultFloorRedactor(vault) {
  if (!vault) return null;
  if (typeof vault.redactorForAllItems === 'function') {
    try {
      const redactor = await vault.redactorForAllItems();
      return redactor?.hasSecrets ? redactor : null;
    } catch {
      return null;
    }
  }
  // Fallback for minimal mock vaults in tests that only expose list() + get().
  if (typeof vault.list === 'function') {
    try {
      const meta = await vault.list({ includeInternal: true });
      const keys = (Array.isArray(meta) ? meta : []).map((m) => m?.key).filter(Boolean);
      if (keys.length === 0) return null;
      const map = await readSecrets(vault, keys, { allowInternal: true, known: true });
      const values = [...map.values()].filter((v) => typeof v === 'string' && v.length >= 8);
      if (values.length === 0) return null;
      const redactor = createRedactor(values);
      return redactor.hasSecrets ? redactor : null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Runs active-secret masking (if provided) followed by the workspace-wide Vault floor redactor,
 * preserving all own Symbol properties on the root object.
 */
export async function redactWithVaultFloor(vault, value, activeSecrets = null) {
  let out = value;
  const activeList = Array.isArray(activeSecrets)
    ? activeSecrets
    : activeSecrets instanceof Set
      ? [...activeSecrets]
      : activeSecrets instanceof Map
        ? [...activeSecrets.values()]
        : [];
  if (activeList.length > 0) {
    const activeRedactor = createRedactor(activeList);
    if (activeRedactor.hasSecrets) {
      const masked = activeRedactor.redact(out);
      out = copyOwnSymbols(out, masked);
    }
  }
  const floor = await getVaultFloorRedactor(vault);
  if (floor) {
    const masked = floor.redact(out);
    out = copyOwnSymbols(out, masked);
  }
  return out;
}

/**
 * Redacts an outbound JSON-RPC MCP reply (`reply.result` and `reply.error`) with the workspace-wide
 * Vault floor redactor, preserving all own Symbols on both `reply` and `reply.result`.
 */
export async function redactMcpReply(vault, reply) {
  if (!reply || typeof reply !== 'object') return reply;
  const floor = await getVaultFloorRedactor(vault);
  if (!floor) return reply;
  const next = { ...reply };
  if (Object.hasOwn(reply, 'result') && reply.result !== undefined) {
    const maskedResult = floor.redact(reply.result);
    next.result = copyOwnSymbols(reply.result, maskedResult);
  }
  if (Object.hasOwn(reply, 'error') && reply.error !== undefined) {
    const maskedError = floor.redact(reply.error);
    next.error = copyOwnSymbols(reply.error, maskedError);
  }
  return copyOwnSymbols(reply, next);
}

/**
 * Text cover function `(text) => string` backed by the cached workspace-wide Vault floor redactor.
 * Replaces `MASK` with `[secret]` for human-readable exports/reports while staying O(1) cached.
 */
export async function cachedVaultCover(vault) {
  if (!vault) return undefined;
  const floor = await getVaultFloorRedactor(vault);
  if (!floor) return (text) => (typeof text === 'string' ? text : '');
  return (text) => {
    if (typeof text !== 'string' || !text) return text;
    return floor.redact(text).replaceAll(MASK, '[secret]');
  };
}
