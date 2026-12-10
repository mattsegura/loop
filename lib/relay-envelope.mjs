// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 4 — Sealed Courier (Signed Relay Operation Envelopes):
// Cryptographically binds relay authority decisions (`connId`, `toolName`, `effectiveAccess`,
// `ownerApproved`, `sameDevice`, `caller`, `profile`, `idempotencyKey`, `exp`, single-use `jti`)
// inside a per-device HMAC-SHA256 envelope derived from `(cloudSigningSecret, deviceId, tokenHash)`.
//
// Security properties:
// - Compromising one device never exposes the cloud signing secret or any other device's key.
// - Re-pairing rotates `tokenHash`, automatically invalidating all prior envelopes.
// - Multi-replica Cloud instances derive the exact same per-device key statelessly.
// - Local Loop verifies the envelope and consumes only signed claims instead of unsigned JSON fields.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const CONNECT_ENVELOPE_KEY_VAULT_KEY = '__loop_connect_envelope_key';
export const DEFAULT_ENVELOPE_TTL_MS = 120_000;
const MAX_CONSUMED_JTIS = 8192;

/**
 * Derives a domain-separated per-device envelope signing key from the Cloud signing secret,
 * device id, and device token hash. Stateless across replicas; rotates whenever the device re-pairs.
 */
export function deriveDeviceEnvelopeKey(serverSigningSecret, deviceId, tokenHash) {
  if (typeof serverSigningSecret !== 'string' || !serverSigningSecret) return null;
  if (typeof deviceId !== 'string' || !deviceId) return null;
  if (typeof tokenHash !== 'string' || !tokenHash) return null;
  return createHmac('sha256', serverSigningSecret)
    .update(`loop-relay-envelope-v2:${deviceId}:${tokenHash}`, 'utf8')
    .digest('base64url');
}

/**
 * Signs a single-use relay operation envelope carrying authoritative execution claims.
 */
export function signRelayEnvelope(
  deviceEnvelopeKey,
  {
    kind = 'tool_call',
    callId = null,
    deviceId,
    connId,
    toolName,
    profile = 'all',
    effectiveAccess = null,
    ownerApproved = false,
    sameDevice = false,
    caller = null,
    idempotencyKey = null,
    ttlMs = DEFAULT_ENVELOPE_TTL_MS,
  },
) {
  if (typeof deviceEnvelopeKey !== 'string' || !deviceEnvelopeKey) return null;
  const now = Date.now();
  const payload = {
    v: 2,
    jti: `env_${randomBytes(12).toString('hex')}`,
    kind,
    ...(callId ? { callId } : {}),
    deviceId,
    connId,
    toolName,
    profile: typeof profile === 'string' && profile ? profile : 'all',
    ...(effectiveAccess ? { effectiveAccess } : {}),
    ownerApproved: Boolean(ownerApproved),
    sameDevice: Boolean(sameDevice),
    ...(caller && typeof caller === 'object' ? { caller } : {}),
    ...(idempotencyKey ? { idempotencyKey } : {}),
    iat: now,
    exp: now + Math.max(1000, Number(ttlMs) || DEFAULT_ENVELOPE_TTL_MS),
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = createHmac('sha256', deviceEnvelopeKey).update(encoded, 'utf8').digest('base64url');
  return `${encoded}.${sig}`;
}

function envelopeError(message, code = 'INVALID_ENVELOPE', status = 403) {
  return Object.assign(new Error(message), { code, status });
}

/**
 * Creates a bounded single-use replay-protected verifier for signed relay envelopes.
 */
export function createRelayEnvelopeVerifier() {
  const consumed = new Map(); // jti -> expMs

  function prune(now = Date.now()) {
    for (const [jti, exp] of consumed) {
      if (exp <= now) consumed.delete(jti);
    }
    while (consumed.size > MAX_CONSUMED_JTIS) {
      const oldest = consumed.keys().next().value;
      if (oldest === undefined) break;
      consumed.delete(oldest);
    }
  }

  function verify(
    envelope,
    deviceEnvelopeKey,
    {
      expectedKind = 'tool_call',
      expectedDeviceId = null,
      expectedConnId = null,
      expectedToolName = null,
      consume = true,
      now = Date.now(),
    } = {},
  ) {
    prune(now);
    if (typeof deviceEnvelopeKey !== 'string' || !deviceEnvelopeKey) {
      throw envelopeError('Missing device envelope verification key.', 'ENVELOPE_KEY_MISSING', 500);
    }
    if (typeof envelope !== 'string' || !envelope.includes('.')) {
      throw envelopeError('Missing or malformed signed relay envelope.', 'ENVELOPE_INVALID', 403);
    }
    const parts = envelope.split('.');
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      throw envelopeError('Malformed signed relay envelope.', 'ENVELOPE_INVALID', 403);
    }
    const [encoded, sig] = parts;
    const expectedSig = createHmac('sha256', deviceEnvelopeKey).update(encoded, 'utf8').digest('base64url');
    const a = Buffer.from(sig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      throw envelopeError('Relay envelope signature is invalid.', 'ENVELOPE_SIGNATURE_INVALID', 403);
    }
    let payload;
    try {
      payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    } catch {
      throw envelopeError('Relay envelope payload is unreadable.', 'ENVELOPE_INVALID', 403);
    }
    if (!payload || typeof payload !== 'object' || payload.v !== 2 || !payload.jti || !Number.isFinite(payload.exp)) {
      throw envelopeError('Relay envelope payload is incomplete.', 'ENVELOPE_INVALID', 403);
    }
    if (payload.exp <= now) {
      throw envelopeError('Relay envelope has expired.', 'ENVELOPE_EXPIRED', 401);
    }
    if (consumed.has(payload.jti)) {
      throw envelopeError('Relay envelope has already been used.', 'ENVELOPE_REPLAYED', 409);
    }
    if (expectedKind && payload.kind !== expectedKind) {
      throw envelopeError('Relay envelope kind mismatch.', 'ENVELOPE_MISMATCH', 403);
    }
    if (expectedDeviceId && payload.deviceId !== expectedDeviceId) {
      throw envelopeError('Relay envelope is bound to a different computer.', 'ENVELOPE_MISMATCH', 403);
    }
    if (expectedConnId && payload.connId !== expectedConnId) {
      throw envelopeError('Relay envelope is bound to a different connection.', 'ENVELOPE_MISMATCH', 403);
    }
    if (expectedToolName && payload.toolName !== expectedToolName) {
      throw envelopeError('Relay envelope is bound to a different tool.', 'ENVELOPE_MISMATCH', 403);
    }
    if (consume) {
      consumed.set(payload.jti, payload.exp);
    }
    return payload;
  }

  return { verify, prune };
}
