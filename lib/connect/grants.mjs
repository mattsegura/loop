// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Generalized Cryptographic Capability Grants (v3) for Loop Layer 0.
//
// Unlike legacy tool_call-only envelopes, a SignedGrant authorizes any named service,
// capability, and scope across machines (`peer://<deviceId>/<serviceId>`), verified
// offline via Ed25519 and supporting offline monotonic task-scoped attenuation
// (narrowing a grant without a control-plane roundtrip, never widening it).

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { matchesCapabilityPattern } from './scopes.mjs';

export const GRANT_VERSION = 3;
export const DEFAULT_GRANT_TTL_MS = 5 * 60 * 1000;
export const MAX_GRANT_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_ATTENUATION_DEPTH = 8;
const MAX_REPLAY_JTIS = 16_384;

export const REMOTE_ACCESS_MODES = Object.freeze(['local_only', 'ask_approval', 'remote_auto']);
const REMOTE_ACCESS_SET = new Set(REMOTE_ACCESS_MODES);

export class GrantError extends Error {
  constructor(message, code = 'INVALID_GRANT', status = 403) {
    super(message);
    this.name = 'GrantError';
    this.code = code;
    this.status = status;
  }
}

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** Builds an Ed25519 keypair + deterministic deviceId + raw 64-hex public key (=== iroh EndpointId) from a 32-byte seed. */
export function ed25519FromSeed(seedBuf) {
  const seed = Buffer.isBuffer(seedBuf) ? seedBuf : Buffer.from(seedBuf, 'hex');
  if (seed.length !== 32) {
    throw new GrantError('Ed25519 seed must be exactly 32 bytes.', 'INVALID_KEY', 400);
  }
  const privObj = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubObj = createPublicKey(privObj);
  const publicKey = pubObj.export({ type: 'spki', format: 'pem' });
  const privateKey = privObj.export({ type: 'pkcs8', format: 'pem' });
  const rawPublicKeyHex = extractEd25519RawPublicKeyHex(publicKey);
  return {
    seed,
    publicKey,
    privateKey,
    rawPublicKeyHex,
    deviceId: deriveDeviceId(publicKey),
    fingerprint: publicKeyFingerprint(publicKey),
  };
}

/** Generates a fresh Ed25519 keypair backed by a 32-byte seed (shared with iroh). */
export function generateDeviceKeyPair() {
  return ed25519FromSeed(randomBytes(32));
}

/** Extracts the raw 32-byte Ed25519 seed from a PKCS#8 PEM private key. */
export function extractEd25519Seed(privateKeyPem) {
  const der = createPrivateKey(privateKeyPem).export({ type: 'pkcs8', format: 'der' });
  if (der.length !== 48 || !der.subarray(0, 16).equals(ED25519_PKCS8_PREFIX)) {
    throw new GrantError('Unexpected Ed25519 PKCS#8 key encoding.', 'INVALID_KEY', 400);
  }
  return Buffer.from(der.subarray(16));
}

/** Extracts the raw 32-byte Ed25519 public key as 64 lowercase hex chars (identical to iroh::EndpointId). */
export function extractEd25519RawPublicKeyHex(publicKeyPem) {
  const der = publicKeySpkiDer(publicKeyPem);
  if (der.length !== 44 || !der.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw new GrantError('Unexpected Ed25519 SPKI key encoding.', 'INVALID_KEY', 400);
  }
  return der.subarray(12).toString('hex');
}

/** Reconstructs an Ed25519 SPKI PEM public key directly from a 64-hex raw key (e.g. iroh::EndpointId). */
export function ed25519PublicKeyFromHex(rawHex) {
  const clean = String(rawHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new GrantError('Invalid 32-byte hex Ed25519 public key.', 'INVALID_KEY', 400);
  }
  const raw = Buffer.from(clean, 'hex');
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  }).export({ type: 'spki', format: 'pem' });
}

/** Returns canonical DER bytes for an Ed25519 public key PEM. */
export function publicKeySpkiDer(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || !publicKeyPem.trim()) {
    throw new GrantError('Missing Ed25519 public key.', 'INVALID_KEY', 400);
  }
  const keyObj = createPublicKey(publicKeyPem);
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new GrantError('Only Ed25519 public keys are supported.', 'INVALID_KEY', 400);
  }
  return keyObj.export({ type: 'spki', format: 'der' });
}

/** Deterministic device ID derived from the Ed25519 public key (`dev_<16 hex>`). */
export function deriveDeviceId(publicKeyPem) {
  const digest = createHash('sha256').update(publicKeySpkiDer(publicKeyPem)).digest('hex');
  return `dev_${digest.slice(0, 16)}`;
}

/** Short SHA-256 fingerprint of an Ed25519 public key. */
export function publicKeyFingerprint(publicKeyPem) {
  return createHash('sha256').update(publicKeySpkiDer(publicKeyPem)).digest('base64url').slice(0, 32);
}

/** Signs arbitrary UTF-8 text or Buffer with an Ed25519 private key PEM, returning base64url. */
export function ed25519Sign(privateKeyPem, data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  return cryptoSign(null, buf, createPrivateKey(privateKeyPem)).toString('base64url');
}

/** Verifies a base64url Ed25519 signature over UTF-8 text or Buffer. Fail-closed on error. */
export function ed25519Verify(publicKeyPem, data, signatureB64u) {
  if (typeof signatureB64u !== 'string' || !signatureB64u) return false;
  try {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
    const sig = Buffer.from(signatureB64u, 'base64url');
    return cryptoVerify(null, buf, createPublicKey(publicKeyPem), sig);
  } catch {
    return false;
  }
}

function normalizeScopeList(scope) {
  if (scope === undefined || scope === null || scope === '*') return '*';
  const raw = Array.isArray(scope) ? scope : [scope];
  const clean = [...new Set(raw.map((s) => String(s ?? '').trim()).filter(Boolean))];
  return clean.length ? clean : '*';
}

function normalizePattern(val, fallback = '*') {
  if (val === undefined || val === null || val === '') return fallback;
  const s = String(val).trim();
  if (!s || /[\x00-\x1f\x7f]/.test(s)) {
    throw new GrantError('Grant pattern contains invalid characters.', 'INVALID_GRANT', 400);
  }
  return s;
}

/** Checks if `requested` is covered by `allowed` (`*`, exact match, or `prefix.*`). */
export function patternAllows(allowed, requested) {
  if (allowed === '*') return true;
  if (!requested || typeof requested !== 'string') return false;
  if (allowed === requested) return true;
  if (allowed.endsWith('.*')) {
    const prefix = allowed.slice(0, -1); // keeps trailing '.'
    return requested.startsWith(prefix);
  }
  if (allowed.endsWith('/*')) {
    const prefix = allowed.slice(0, -1); // keeps trailing '/'
    return requested.startsWith(prefix);
  }
  return false;
}

/** True iff `narrower` is strictly equal to or narrower than `broader`. */
export function isPatternNarrowerOrEqual(broader, narrower) {
  if (broader === '*') return true;
  if (narrower === '*') return false;
  if (broader === narrower) return true;
  if (broader.endsWith('.*')) {
    const prefix = broader.slice(0, -1);
    return narrower.startsWith(prefix);
  }
  if (broader.endsWith('/*')) {
    const prefix = broader.slice(0, -1);
    return narrower.startsWith(prefix);
  }
  return false;
}

function intersectScopes(broader, narrower) {
  if (narrower === undefined || narrower === null) return broader;
  const n = normalizeScopeList(narrower);
  if (broader === '*') return n;
  if (n === '*') {
    throw new GrantError('Attenuation cannot widen scope back to "*".', 'GRANT_WIDENING', 403);
  }
  const allowedSet = new Set(broader);
  for (const s of n) {
    if (!allowedSet.has(s)) {
      throw new GrantError(`Attenuation cannot add ungranted scope "${s}".`, 'GRANT_WIDENING', 403);
    }
  }
  return n;
}

/**
 * Mints an Ed25519-signed capability grant bound to a caller device and target device/service.
 * Verified offline by the target machine using the control plane's Ed25519 public key.
 */
export function signGrant(
  issuerPrivateKeyPem,
  {
    issuer = null,
    callerDeviceId,
    callerPublicKey = null,
    targetDeviceId,
    serviceId = '*',
    capability = '*',
    allowedCapabilities = null,
    scope = '*',
    remoteAccess = 'ask_approval',
    ownerApproved = false,
    caller = null,
    ttlMs = DEFAULT_GRANT_TTL_MS,
    now = Date.now(),
  },
) {
  if (!issuerPrivateKeyPem) throw new GrantError('Missing issuer private key.', 'MISSING_KEY', 500);
  if (!callerDeviceId || typeof callerDeviceId !== 'string') {
    throw new GrantError('callerDeviceId is required.', 'INVALID_GRANT', 400);
  }
  if (!targetDeviceId || typeof targetDeviceId !== 'string') {
    throw new GrantError('targetDeviceId is required.', 'INVALID_GRANT', 400);
  }
  if (callerPublicKey && deriveDeviceId(callerPublicKey) !== callerDeviceId) {
    throw new GrantError('callerPublicKey does not match callerDeviceId.', 'KEY_MISMATCH', 400);
  }
  const access = REMOTE_ACCESS_SET.has(remoteAccess) ? remoteAccess : 'ask_approval';
  const clampedTtl = Math.max(1000, Math.min(MAX_GRANT_TTL_MS, Number(ttlMs) || DEFAULT_GRANT_TTL_MS));
  const issuerPub = createPublicKey(createPrivateKey(issuerPrivateKeyPem)).export({ type: 'spki', format: 'pem' });
  const normalizedAllowedCaps = Array.isArray(allowedCapabilities)
    ? [...new Set(allowedCapabilities.map((s) => String(s || '').trim()).filter(Boolean))]
    : null;
  const payload = {
    v: GRANT_VERSION,
    jti: `grt_${randomBytes(12).toString('hex')}`,
    issuer: issuer || publicKeyFingerprint(issuerPub),
    callerDeviceId,
    ...(callerPublicKey ? { callerPublicKey } : {}),
    targetDeviceId,
    serviceId: normalizePattern(serviceId, '*'),
    capability: normalizePattern(capability, '*'),
    ...(normalizedAllowedCaps && normalizedAllowedCaps.length > 0 && !normalizedAllowedCaps.includes('*')
      ? { allowedCapabilities: normalizedAllowedCaps }
      : {}),
    scope: normalizeScopeList(scope),
    remoteAccess: access,
    ownerApproved: Boolean(ownerApproved),
    ...(caller && typeof caller === 'object' ? { caller } : {}),
    iat: now,
    exp: now + clampedTtl,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = ed25519Sign(issuerPrivateKeyPem, `loop-grant-v3:${encoded}`);
  return `${encoded}.${sig}`;
}

/**
 * Offline task-scoped attenuation: narrows an existing grant without contacting the control plane.
 * Signed by the caller device's Ed25519 key over the entire prior token chain so blocks cannot be
 * stripped or reordered.
 */
export function attenuateGrant(
  token,
  holderPrivateKeyPem,
  { targetDeviceId = null, serviceId = null, capability = null, scope = null, maxTtlMs = null, exp = null, now = Date.now() } = {},
) {
  if (typeof token !== 'string' || !token) {
    throw new GrantError('Missing base grant token to attenuate.', 'INVALID_GRANT', 400);
  }
  const segments = token.split('~');
  if (segments.length > MAX_ATTENUATION_DEPTH) {
    throw new GrantError('Maximum grant attenuation depth reached.', 'GRANT_DEPTH', 400);
  }
  const block = {
    v: GRANT_VERSION,
    ...(targetDeviceId !== null ? { targetDeviceId: normalizePattern(targetDeviceId) } : {}),
    ...(serviceId !== null ? { serviceId: normalizePattern(serviceId) } : {}),
    ...(capability !== null ? { capability: normalizePattern(capability) } : {}),
    ...(scope !== null ? { scope: normalizeScopeList(scope) } : {}),
    ...(exp !== null ? { exp: Number(exp) } : maxTtlMs !== null ? { exp: now + Math.max(1000, Number(maxTtlMs)) } : {}),
    iat: now,
  };
  const encoded = Buffer.from(JSON.stringify(block), 'utf8').toString('base64url');
  const chainHash = createHash('sha256').update(token, 'utf8').digest('base64url');
  const sig = ed25519Sign(holderPrivateKeyPem, `loop-grant-att-v3:${chainHash}:${encoded}`);
  return `${token}~${encoded}.${sig}`;
}

/** Bounded single-use JTI replay cache (optional, for one-shot grants). */
export function createGrantReplayCache(maxEntries = MAX_REPLAY_JTIS) {
  const seen = new Map();
  return {
    consume(jti, exp, now = Date.now()) {
      for (const [k, expiry] of seen) {
        if (expiry <= now) seen.delete(k);
        else break;
      }
      if (seen.has(jti)) return false;
      if (seen.size >= maxEntries) {
        const oldest = seen.keys().next().value;
        if (oldest !== undefined) seen.delete(oldest);
      }
      seen.set(jti, exp);
      return true;
    },
    size: () => seen.size,
  };
}

/**
 * Verifies a SignedGrant (and every appended attenuation block) offline.
 * Enforces issuer signature, monotonic attenuation, peer channel binding, target binding,
 * service/capability/scope matching, expiration, and optional single-use replay protection.
 */
export function verifyGrant(
  token,
  {
    issuerPublicKey = null,
    issuerPublicKeys = null,
    expectedTargetDeviceId = null,
    expectedCallerDeviceId = null,
    expectedCallerPublicKey = null,
    serviceId = null,
    capability = null,
    requiredScope = null,
    now = Date.now(),
    replayCache = null,
  } = {},
) {
  if (typeof token !== 'string' || !token.trim()) {
    throw new GrantError('Missing capability grant.', 'MISSING_GRANT', 401);
  }
  const candidateKeys = [
    ...(Array.isArray(issuerPublicKeys) ? issuerPublicKeys : []),
    ...(issuerPublicKey ? [issuerPublicKey] : []),
  ].filter((k) => typeof k === 'string' && k.trim());
  if (candidateKeys.length === 0) {
    throw new GrantError('Missing issuer public key for grant verification.', 'MISSING_KEY', 500);
  }
  const segments = token.trim().split('~');
  if (segments.length > MAX_ATTENUATION_DEPTH + 1) {
    throw new GrantError('Grant exceeds maximum attenuation depth.', 'GRANT_DEPTH', 403);
  }

  // 1. Verify root authority block against any currently trusted issuer key (supports zero-downtime key rotation).
  const [rootEncoded, rootSig, ...rootExtra] = segments[0].split('.');
  if (!rootEncoded || !rootSig || rootExtra.length > 0) {
    throw new GrantError('Malformed capability grant.', 'INVALID_GRANT', 403);
  }
  const verifiedRoot = candidateKeys.some((key) => ed25519Verify(key, `loop-grant-v3:${rootEncoded}`, rootSig));
  if (!verifiedRoot) {
    throw new GrantError('Grant signature failed verification.', 'BAD_SIGNATURE', 403);
  }

  let root;
  try {
    root = JSON.parse(Buffer.from(rootEncoded, 'base64url').toString('utf8'));
  } catch {
    throw new GrantError('Malformed grant payload.', 'INVALID_GRANT', 403);
  }
  if (!root || typeof root !== 'object' || root.v !== GRANT_VERSION) {
    throw new GrantError('Unsupported grant version.', 'INVALID_GRANT', 403);
  }
  if (!root.jti || typeof root.exp !== 'number' || typeof root.iat !== 'number') {
    throw new GrantError('Grant is missing required timing or ID fields.', 'INVALID_GRANT', 403);
  }

  // Effective claims start at root and can only narrow across attenuation blocks.
  const effective = {
    v: root.v,
    jti: root.jti,
    issuer: root.issuer,
    callerDeviceId: root.callerDeviceId,
    callerPublicKey: root.callerPublicKey || null,
    targetDeviceId: root.targetDeviceId,
    serviceId: normalizePattern(root.serviceId, '*'),
    capability: normalizePattern(root.capability, '*'),
    scope: normalizeScopeList(root.scope),
    remoteAccess: REMOTE_ACCESS_SET.has(root.remoteAccess) ? root.remoteAccess : 'ask_approval',
    ownerApproved: Boolean(root.ownerApproved),
    caller: root.caller || null,
    iat: root.iat,
    exp: root.exp,
    attenuationCount: segments.length - 1,
  };

  // Channel binding: verify caller identity against authenticated peer connection.
  if (expectedCallerDeviceId && effective.callerDeviceId !== expectedCallerDeviceId) {
    throw new GrantError(
      `Grant caller "${effective.callerDeviceId}" does not match authenticated peer "${expectedCallerDeviceId}".`,
      'CALLER_MISMATCH',
      403,
    );
  }
  const bindingKey = expectedCallerPublicKey || effective.callerPublicKey;
  if (expectedCallerPublicKey) {
    const expectedId = deriveDeviceId(expectedCallerPublicKey);
    if (effective.callerDeviceId !== expectedId) {
      throw new GrantError('Grant is not bound to this peer channel key.', 'CHANNEL_BINDING_FAILED', 403);
    }
    if (effective.callerPublicKey && publicKeyFingerprint(effective.callerPublicKey) !== publicKeyFingerprint(expectedCallerPublicKey)) {
      throw new GrantError('Grant public key does not match peer channel key.', 'CHANNEL_BINDING_FAILED', 403);
    }
  }

  // 2. Verify each appended attenuation block (strict monotonic narrowing).
  let prefix = segments[0];
  for (let i = 1; i < segments.length; i += 1) {
    if (!bindingKey) {
      throw new GrantError('Cannot verify attenuated grant without caller public key.', 'MISSING_KEY', 403);
    }
    const [attEncoded, attSig, ...attExtra] = segments[i].split('.');
    if (!attEncoded || !attSig || attExtra.length > 0) {
      throw new GrantError('Malformed grant attenuation block.', 'INVALID_GRANT', 403);
    }
    const chainHash = createHash('sha256').update(prefix, 'utf8').digest('base64url');
    if (!ed25519Verify(bindingKey, `loop-grant-att-v3:${chainHash}:${attEncoded}`, attSig)) {
      throw new GrantError(`Attenuation block ${i} signature failed verification.`, 'BAD_SIGNATURE', 403);
    }
    let att;
    try {
      att = JSON.parse(Buffer.from(attEncoded, 'base64url').toString('utf8'));
    } catch {
      throw new GrantError('Malformed grant attenuation payload.', 'INVALID_GRANT', 403);
    }
    if (!att || typeof att !== 'object' || att.v !== GRANT_VERSION) {
      throw new GrantError('Unsupported attenuation version.', 'INVALID_GRANT', 403);
    }
    if (att.targetDeviceId !== undefined) {
      const nextTarget = normalizePattern(att.targetDeviceId);
      if (effective.targetDeviceId !== '*' && effective.targetDeviceId !== nextTarget) {
        throw new GrantError('Attenuation cannot widen or switch targetDeviceId.', 'GRANT_WIDENING', 403);
      }
      if (nextTarget === '*' && effective.targetDeviceId !== '*') {
        throw new GrantError('Attenuation cannot widen targetDeviceId back to "*".', 'GRANT_WIDENING', 403);
      }
      effective.targetDeviceId = nextTarget;
    }
    if (att.serviceId !== undefined) {
      const nextSvc = normalizePattern(att.serviceId);
      if (!isPatternNarrowerOrEqual(effective.serviceId, nextSvc)) {
        throw new GrantError('Attenuation cannot widen serviceId.', 'GRANT_WIDENING', 403);
      }
      effective.serviceId = nextSvc;
    }
    if (att.capability !== undefined) {
      const nextCap = normalizePattern(att.capability);
      if (!isPatternNarrowerOrEqual(effective.capability, nextCap)) {
        throw new GrantError('Attenuation cannot widen capability.', 'GRANT_WIDENING', 403);
      }
      effective.capability = nextCap;
    }
    if (att.scope !== undefined) {
      effective.scope = intersectScopes(effective.scope, att.scope);
    }
    if (att.exp !== undefined) {
      const nextExp = Number(att.exp);
      if (!Number.isFinite(nextExp) || nextExp > effective.exp) {
        throw new GrantError('Attenuation cannot extend grant expiry.', 'GRANT_WIDENING', 403);
      }
      effective.exp = nextExp;
    }
    prefix = `${prefix}~${segments[i]}`;
  }

  // 3. Enforce expiration, target binding, service/capability/scope, and replay protection.
  if (now > effective.exp) {
    throw new GrantError('Capability grant has expired.', 'GRANT_EXPIRED', 401);
  }
  if (effective.iat > now + 60_000) {
    throw new GrantError('Capability grant issued-at timestamp is in the future.', 'INVALID_GRANT', 401);
  }
  if (expectedTargetDeviceId && effective.targetDeviceId !== '*' && effective.targetDeviceId !== expectedTargetDeviceId) {
    throw new GrantError(
      `Grant target "${effective.targetDeviceId}" does not match this device "${expectedTargetDeviceId}".`,
      'TARGET_MISMATCH',
      403,
    );
  }
  if (serviceId && !patternAllows(effective.serviceId, serviceId)) {
    throw new GrantError(`Grant does not cover service "${serviceId}".`, 'SERVICE_DENIED', 403);
  }
  if (capability && !patternAllows(effective.capability, capability)) {
    throw new GrantError(`Grant does not cover capability "${capability}".`, 'CAPABILITY_DENIED', 403);
  }
  if (
    capability
    && capability !== '*'
    && Array.isArray(effective.allowedCapabilities)
    && effective.allowedCapabilities.length > 0
    && !effective.allowedCapabilities.some((pat) => matchesCapabilityPattern(pat, { target: capability, capabilityId: capability, serviceId: serviceId || '' }))
  ) {
    throw new GrantError(`Grant capability allowlist does not cover "${capability}".`, 'CAPABILITY_DENIED', 403);
  }
  if (requiredScope) {
    const needed = Array.isArray(requiredScope) ? requiredScope : [requiredScope];
    if (effective.scope !== '*') {
      const granted = new Set(effective.scope);
      for (const s of needed) {
        if (!granted.has(s)) {
          throw new GrantError(`Grant is missing required scope "${s}".`, 'SCOPE_DENIED', 403);
        }
      }
    }
  }
  if (replayCache && !replayCache.consume(effective.jti, effective.exp, now)) {
    throw new GrantError('Capability grant has already been used.', 'GRANT_REPLAYED', 403);
  }

  return effective;
}
