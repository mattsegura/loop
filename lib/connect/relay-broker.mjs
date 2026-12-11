// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop Layer 0 Control Plane (Identity, Allow/Revoke, Live Service Directory, Ed25519 Grants)
// paired with a Stateless Zero-Knowledge Relay (`/net/relay`).
//
// Security properties:
// - Control plane is the single source of truth for membership ("Allow / Revoke") and live
//   service presence — instant updates pushed to all allowed peers (zero DHT lag).
// - Grants are Ed25519-signed and verified offline by target peers.
// - Relay forwards ONLY opaque E2E-encrypted bytes between allowed peers and never sees
//   session keys, prompts, tool calls, or Vault secrets.

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { chmod, mkdir, readFile } from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { atomicWriteFile, createWriteQueue } from '../base/json-file-store.mjs';
import { FrameDecoder } from './crypto-channel.mjs';
import {
  DEFAULT_GRANT_TTL_MS,
  GrantError,
  deriveDeviceId,
  ed25519Verify,
  extractEd25519RawPublicKeyHex,
  generateDeviceKeyPair,
  publicKeyFingerprint,
  signGrant,
} from './grants.mjs';
import { matchesCapabilityPattern } from './scopes.mjs';

export const STANDING_GRANT_TTL_MS = 10 * 60 * 1000; // 10 min standing membership grant (attenuated offline per call)
const MIN_STANDING_GRANT_TTL_MS = 5_000;
const MAX_STANDING_GRANT_TTL_MS = 24 * 60 * 60 * 1000;
export const CONTROL_PLANE_MODES = Object.freeze(['combined', 'control-only', 'relay-only']);
const CONTROL_PLANE_MODE_SET = new Set(CONTROL_PLANE_MODES);

export const RELAY_UPGRADE_PROTOCOL = 'loop-relay-v1';
export const CONTROL_PLANE_STATE_FILE = 'control-plane.json';
export const FRAME_KIND_CONTROL = 0x01;
export const FRAME_KIND_TUNNEL = 0x02;

const INVITE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const DEFAULT_INVITE_TTL_MS = 24 * 60 * 60 * 1000;
const CHALLENGE_WINDOW_MS = 5 * 60 * 1000;
const MAX_BODY_BYTES = 1024 * 1024;
const HEARTBEAT_MS = 25_000;
const KEY_ROTATION_OVERLAP_MS = 2 * 60 * 60 * 1000; // Keep previous issuer key valid for 2h overlap
const JOIN_RATE_WINDOW_MS = 10 * 60 * 1000;
const JOIN_RATE_MAX_PER_IP = 20;
const RELAY_UPGRADE_WINDOW_MS = 60 * 1000;
const RELAY_UPGRADE_MAX_PER_IP = 30;
const MAX_RATE_TRACKED_IPS = 10_000;
const MAX_CONNECTED_PEERS = 2_000;
const MAX_INVITE_FAILURES = 10;

function createIpRateLimiter(windowMs, maxHits) {
  const hits = new Map(); // ip -> number[]
  return {
    check(ip, now = Date.now()) {
      const key = String(ip || 'unknown');
      const prev = (hits.get(key) || []).filter((t) => now - t < windowMs);
      if (prev.length >= maxHits) {
        hits.set(key, prev);
        const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - prev[0])) / 1000));
        return { allowed: false, retryAfterSec };
      }
      prev.push(now);
      if (hits.size >= MAX_RATE_TRACKED_IPS && !hits.has(key)) {
        const oldest = hits.keys().next().value;
        if (oldest !== undefined) hits.delete(oldest);
      }
      hits.set(key, prev);
      return { allowed: true, retryAfterSec: 0 };
    },
  };
}

function clientIpOf(req) {
  return String(req.socket?.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}

function sha256Hex(str) {
  return createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function makeInviteCode() {
  const bytes = randomBytes(8);
  let out = '';
  for (let i = 0; i < 8; i += 1) {
    out += INVITE_CHARS[bytes[i] % INVITE_CHARS.length];
    if (i === 3) out += '-';
  }
  return `LOOP-${out}`;
}

export function encodeWireFrame(kind, payloadBuf) {
  const body = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const frame = Buffer.allocUnsafe(4 + 1 + body.length);
  frame.writeUInt32BE(1 + body.length, 0);
  frame.writeUInt8(kind, 4);
  body.copy(frame, 5);
  return frame;
}

export function encodeControlFrame(msg) {
  return encodeWireFrame(FRAME_KIND_CONTROL, Buffer.from(JSON.stringify(msg), 'utf8'));
}

export function encodeTunnelFrame(sessionId, peerDeviceId, opaqueBytes) {
  const sidBuf = Buffer.from(String(sessionId), 'utf8');
  const peerBuf = Buffer.from(String(peerDeviceId), 'utf8');
  const data = Buffer.isBuffer(opaqueBytes) ? opaqueBytes : Buffer.from(opaqueBytes);
  const body = Buffer.allocUnsafe(2 + sidBuf.length + 2 + peerBuf.length + data.length);
  let off = 0;
  body.writeUInt16BE(sidBuf.length, off);
  off += 2;
  sidBuf.copy(body, off);
  off += sidBuf.length;
  body.writeUInt16BE(peerBuf.length, off);
  off += 2;
  peerBuf.copy(body, off);
  off += peerBuf.length;
  data.copy(body, off);
  return encodeWireFrame(FRAME_KIND_TUNNEL, body);
}

export function decodeTunnelPayload(body) {
  if (!Buffer.isBuffer(body) || body.length < 4) return null;
  let off = 0;
  const sidLen = body.readUInt16BE(off);
  off += 2;
  if (off + sidLen + 2 > body.length) return null;
  const sessionId = body.subarray(off, off + sidLen).toString('utf8');
  off += sidLen;
  const peerLen = body.readUInt16BE(off);
  off += 2;
  if (off + peerLen > body.length) return null;
  const peerDeviceId = body.subarray(off, off + peerLen).toString('utf8');
  off += peerLen;
  const data = body.subarray(off);
  return { sessionId, peerDeviceId, data };
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (chunk) => {
      len += chunk.length;
      if (len > MAX_BODY_BYTES) {
        req.destroy();
        reject(Object.assign(new Error('Request body too large.'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body.'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, data, status = 200) {
  const body = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
    'cache-control': 'no-store',
  });
  res.end(body);
}

function extractBearer(req) {
  const raw = String(req.headers.authorization || '').trim();
  if (!raw.toLowerCase().startsWith('bearer ')) return '';
  return raw.slice(7).trim();
}

function safePathname(rawUrl) {
  try {
    return new URL(rawUrl || '/', 'http://127.0.0.1').pathname;
  } catch {
    return '/';
  }
}

/**
 * Self-contained Loop Layer 0 Control Plane + Stateless E2E Relay Server.
 */
export class LoopControlPlane {
  constructor({
    dataDir,
    autoAllow = false,
    maxPeers = MAX_CONNECTED_PEERS,
    joinRateMax = JOIN_RATE_MAX_PER_IP,
    standingGrantTtlMs = STANDING_GRANT_TTL_MS,
    relayUrl = null,
    mode = 'combined',
  } = {}) {
    const normalizedMode = String(mode || 'combined').trim().toLowerCase();
    if (!CONTROL_PLANE_MODE_SET.has(normalizedMode)) {
      throw new Error(`Invalid LoopControlPlane mode "${mode}". Expected one of: ${CONTROL_PLANE_MODES.join(', ')}.`);
    }
    const cleanRelayUrl = typeof relayUrl === 'string' && relayUrl.trim()
      ? relayUrl.trim().replace(/\/+$/, '')
      : null;
    if (cleanRelayUrl) {
      let parsedRelay;
      try {
        parsedRelay = new URL(cleanRelayUrl);
      } catch {
        throw new Error(`Invalid relayUrl "${relayUrl}".`);
      }
      if (parsedRelay.protocol !== 'https:' && parsedRelay.protocol !== 'http:' && parsedRelay.protocol !== 'iroh:') {
        throw new Error(`relayUrl must use https://, http://, or iroh://, got "${parsedRelay.protocol}".`);
      }
    }
    const parsedTtl = standingGrantTtlMs === undefined || standingGrantTtlMs === null
      ? STANDING_GRANT_TTL_MS
      : Number(standingGrantTtlMs);
    this._standingGrantTtlMs = Number.isFinite(parsedTtl)
      ? Math.max(MIN_STANDING_GRANT_TTL_MS, Math.min(MAX_STANDING_GRANT_TTL_MS, parsedTtl))
      : STANDING_GRANT_TTL_MS;

    this.dataDir = dataDir;
    this.autoAllow = Boolean(autoAllow);
    this.mode = normalizedMode;
    this.relayUrl = cleanRelayUrl;
    this._maxPeers = maxPeers;
    this._statePath = path.join(dataDir, CONTROL_PLANE_STATE_FILE);
    this._stateStatKey = null;
    this._writeQueue = createWriteQueue();
    this._state = null;
    this._sockets = new Map(); // deviceId -> { socket, decoder, lastSeen }
    this._server = null;
    this._attachedServer = null;
    this._detachAttachedServer = null;
    this._heartbeatTimer = null;
    this._joinLimiter = createIpRateLimiter(JOIN_RATE_WINDOW_MS, joinRateMax);
    this._relayLimiter = createIpRateLimiter(RELAY_UPGRADE_WINDOW_MS, RELAY_UPGRADE_MAX_PER_IP);
    this._metrics = {
      joinsAccepted: 0,
      joinsRefused: 0,
      rateLimited: 0,
      relayUpgrades: 0,
      relayFramesForwarded: 0,
      relayBytesForwarded: 0,
      keyRotations: 0,
    };
    this.port = 0;
    this.host = '127.0.0.1';
  }

  get standingGrantTtlMs() {
    return this._standingGrantTtlMs;
  }

  _recordStateStat() {
    try {
      const st = statSync(this._statePath);
      this._stateStatKey = `${st.ino}:${st.mtimeMs}:${st.size}`;
    } catch {
      this._stateStatKey = null;
    }
  }

  _syncRelayStateFromDisk() {
    if (this.mode !== 'relay-only' || !this._statePath) return;
    try {
      const st = statSync(this._statePath);
      const nextKey = `${st.ino}:${st.mtimeMs}:${st.size}`;
      if (nextKey === this._stateStatKey && this._state) return;
      const raw = JSON.parse(readFileSync(this._statePath, 'utf8'));
      if (raw && typeof raw === 'object') {
        if (!raw.acl || typeof raw.acl !== 'object' || Array.isArray(raw.acl)) {
          raw.acl = {};
        }
        this._state = raw;
        this._stateStatKey = nextKey;
      }
    } catch {
      // Keep last known valid state if file is temporarily unavailable
    }
  }

  async init() {
    await mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    if (existsSync(this._statePath)) {
      const raw = JSON.parse(await readFile(this._statePath, 'utf8'));
      this._state = raw;
      if (!this._state.acl || typeof this._state.acl !== 'object' || Array.isArray(this._state.acl)) {
        this._state.acl = {};
      }
      this._recordStateStat();
    } else {
      const issuerKeys = generateDeviceKeyPair();
      const adminToken = `lca_${randomBytes(24).toString('base64url')}`;
      this._state = {
        v: 1,
        issuerPublicKey: issuerKeys.publicKey,
        issuerPrivateKey: issuerKeys.privateKey,
        issuerFingerprint: issuerKeys.fingerprint,
        previousIssuerKeys: [], // Array<{ publicKey, fingerprint, expiresAt }>
        adminTokenHash: sha256Hex(adminToken),
        adminToken, // Stored in 0600 local control-plane state so local CLI can manage it.
        invites: [],
        peers: {}, // deviceId -> peer record
        acl: {}, // callerDeviceId -> '*' | string[]
      };
      await this._persist();
    }
    return this;
  }

  async _persist() {
    const snapshot = JSON.stringify(this._state, null, 2);
    await this._writeQueue(async () => {
      await atomicWriteFile(this._statePath, `${snapshot}\n`, { mode: 0o600 });
      try {
        await chmod(this._statePath, 0o600);
      } catch {
        // Best-effort permissions on non-POSIX filesystems
      }
      this._recordStateStat();
    });
  }

  get issuerPublicKey() {
    return this._state.issuerPublicKey;
  }

  /** All currently trusted issuer Ed25519 public keys: [current, ...unexpiredPrevious]. */
  get issuerPublicKeys() {
    const now = Date.now();
    const prev = (Array.isArray(this._state.previousIssuerKeys) ? this._state.previousIssuerKeys : [])
      .filter((k) => k && typeof k.publicKey === 'string' && Date.parse(k.expiresAt) > now)
      .map((k) => k.publicKey);
    return [this._state.issuerPublicKey, ...prev];
  }

  get issuerFingerprint() {
    return this._state.issuerFingerprint;
  }

  /**
   * Zero-downtime Ed25519 issuer key rotation: keeps the previous public key trusted during
   * the overlap window while immediately pushing the new keyset + fresh standing grants to
   * every connected allowed peer.
   */
  async rotateIssuerKey({ overlapMs = KEY_ROTATION_OVERLAP_MS } = {}) {
    const now = Date.now();
    const next = generateDeviceKeyPair();
    const prevList = (Array.isArray(this._state.previousIssuerKeys) ? this._state.previousIssuerKeys : [])
      .filter((k) => k && Date.parse(k.expiresAt) > now);
    prevList.unshift({
      publicKey: this._state.issuerPublicKey,
      fingerprint: this._state.issuerFingerprint,
      expiresAt: new Date(now + Math.max(60_000, Number(overlapMs) || KEY_ROTATION_OVERLAP_MS)).toISOString(),
    });
    this._state.previousIssuerKeys = prevList.slice(0, 4);
    this._state.issuerPublicKey = next.publicKey;
    this._state.issuerPrivateKey = next.privateKey;
    this._state.issuerFingerprint = next.fingerprint;
    this._metrics.keyRotations += 1;
    await this._persist();

    const keys = this.issuerPublicKeys;
    for (const [deviceId, conn] of this._sockets) {
      const peer = this._state.peers[deviceId];
      if (!peer || peer.status !== 'allowed') continue;
      try {
        conn.socket.write(
          encodeControlFrame({
            type: 'keys_rotated',
            issuerPublicKey: this._state.issuerPublicKey,
            issuerPublicKeys: keys,
            issuerFingerprint: this._state.issuerFingerprint,
            standingGrant: this.issueStandingGrant(peer),
          }),
        );
      } catch {
        // Ignore broken sockets
      }
    }
    return {
      issuerPublicKey: this._state.issuerPublicKey,
      issuerPublicKeys: keys,
      issuerFingerprint: this._state.issuerFingerprint,
      activeKeys: keys.length,
    };
  }

  getMetrics() {
    const all = Object.values(this._state.peers);
    return {
      ...this._metrics,
      connectedPeers: this._sockets.size,
      allowedPeers: all.filter((p) => p.status === 'allowed').length,
      pendingPeers: all.filter((p) => p.status === 'pending').length,
      revokedPeers: all.filter((p) => p.status === 'revoked').length,
      trustedIssuerKeys: this.issuerPublicKeys.length,
    };
  }

  /** Returns true when any non-revoked remote machine (other than `localDeviceId`) is enrolled. */
  hasRemotePeers(localDeviceId = null) {
    const all = Object.values(this._state?.peers || {});
    return all.some((p) => p && p.status !== 'revoked' && (!localDeviceId || p.deviceId !== localDeviceId));
  }

  get adminToken() {
    return this._state.adminToken;
  }

  _isAdmin(req) {
    const header = String(req.headers['x-loop-admin-token'] || extractBearer(req) || '').trim();
    if (!header) return false;
    return safeEqualHex(sha256Hex(header), this._state.adminTokenHash);
  }

  _authenticatePeer(req) {
    const token = extractBearer(req);
    if (!token) return null;
    const hash = sha256Hex(token);
    for (const peer of Object.values(this._state.peers)) {
      if (peer.tokenHash && safeEqualHex(peer.tokenHash, hash)) {
        return peer;
      }
    }
    return null;
  }

  /** Creates a single-use or multi-use invite code for pairing another computer. */
  async createInvite({ ttlMs = DEFAULT_INVITE_TTL_MS, maxUses = 1, autoAllow = this.autoAllow, label = '' } = {}) {
    const code = makeInviteCode();
    const now = Date.now();
    const rec = {
      codeHash: sha256Hex(code.toUpperCase()),
      hint: `${code.slice(0, 9)}...`,
      label: String(label || '').trim().slice(0, 80),
      autoAllow: Boolean(autoAllow),
      maxUses: Math.max(1, Math.min(100, Number(maxUses) || 1)),
      uses: 0,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + Math.max(60_000, Number(ttlMs) || DEFAULT_INVITE_TTL_MS)).toISOString(),
    };
    this._state.invites = this._state.invites.filter((inv) => Date.parse(inv.expiresAt) > now && inv.uses < inv.maxUses);
    this._state.invites.push(rec);
    await this._persist();
    return { code, ...rec };
  }

  /** Enrolls a device with proof-of-possession over its Ed25519 public key. */
  async enrollPeer({ code, deviceName = '', publicKey, signature, challengeMs, directAddrs = [], irohEndpointId = null }) {
    const now = Date.now();
    if (typeof code !== 'string' || !code.trim()) {
      throw Object.assign(new Error('Invite code is required.'), { status: 400 });
    }
    const cleanCode = code.trim().toUpperCase();
    const codeHash = sha256Hex(cleanCode);
    const invite = this._state.invites.find((inv) => safeEqualHex(inv.codeHash, codeHash));
    if (!invite) {
      this._metrics.joinsRefused += 1;
      throw Object.assign(new Error('Invalid invite code.'), { status: 403 });
    }
    if ((invite.failures || 0) >= MAX_INVITE_FAILURES) {
      this._metrics.joinsRefused += 1;
      throw Object.assign(new Error('Invite code locked after too many failed attempts.'), { status: 403 });
    }
    if (Date.parse(invite.expiresAt) <= now) {
      this._metrics.joinsRefused += 1;
      throw Object.assign(new Error('Invite code has expired.'), { status: 403 });
    }
    if (invite.uses >= invite.maxUses) {
      this._metrics.joinsRefused += 1;
      throw Object.assign(new Error('Invite code has already been used.'), { status: 403 });
    }

    const deviceId = deriveDeviceId(publicKey);
    const ts = Number(challengeMs);
    if (!Number.isFinite(ts) || Math.abs(now - ts) > CHALLENGE_WINDOW_MS) {
      invite.failures = (invite.failures || 0) + 1;
      this._metrics.joinsRefused += 1;
      await this._persist();
      throw Object.assign(new Error('Join challenge timestamp is outside the 5-minute freshness window.'), { status: 403 });
    }
    const challenge = `loop-net-join:${deviceId}:${cleanCode}:${ts}`;
    if (!ed25519Verify(publicKey, challenge, signature)) {
      invite.failures = (invite.failures || 0) + 1;
      this._metrics.joinsRefused += 1;
      await this._persist();
      throw Object.assign(new Error('Device key proof-of-possession signature failed.'), { status: 403 });
    }

    invite.uses += 1;
    this._metrics.joinsAccepted += 1;
    const peerToken = `lcp_${randomBytes(28).toString('base64url')}`;
    const existing = this._state.peers[deviceId];
    const status = invite.autoAllow || existing?.status === 'allowed' ? 'allowed' : 'pending';
    const cleanName = String(deviceName || existing?.name || deviceId).trim().slice(0, 80);

    this._state.peers[deviceId] = {
      deviceId,
      name: cleanName,
      publicKey,
      fingerprint: publicKeyFingerprint(publicKey),
      status,
      tokenHash: sha256Hex(peerToken),
      directAddrs: Array.isArray(directAddrs) ? directAddrs.filter((a) => typeof a === 'string').slice(0, 8) : [],
      irohEndpointId: extractEd25519RawPublicKeyHex(publicKey),
      services: existing?.services || [],
      joinedAt: existing?.joinedAt || new Date(now).toISOString(),
      updatedAt: new Date(now).toISOString(),
    };
    await this._persist();

    const standingGrant = status === 'allowed' ? this.issueStandingGrant(this._state.peers[deviceId]) : null;
    this._broadcastDirectory({ event: status === 'allowed' ? 'peer_allowed' : 'peer_pending', deviceId });
    return {
      deviceId,
      name: cleanName,
      status,
      peerToken,
      ...(standingGrant ? { standingGrant } : {}),
      ...(this.relayUrl ? { relayUrl: this.relayUrl } : {}),
      issuerPublicKey: this._state.issuerPublicKey,
      issuerPublicKeys: this.issuerPublicKeys,
      issuerFingerprint: this._state.issuerFingerprint,
    };
  }

  /** Mints a short-lived standing Membership Grant for an allowed peer (attenuated offline per call). */
  issueStandingGrant(peer, ttlMs = this._standingGrantTtlMs) {
    if (!peer || peer.status !== 'allowed') {
      throw new GrantError('Peer is not allowed in this Loop.', 'PEER_NOT_ALLOWED', 403);
    }
    return signGrant(this._state.issuerPrivateKey, {
      issuer: this._state.issuerFingerprint,
      callerDeviceId: peer.deviceId,
      callerPublicKey: peer.publicKey,
      targetDeviceId: '*',
      serviceId: '*',
      capability: '*',
      ...(Array.isArray(peer.allowedCapabilities) && peer.allowedCapabilities.length > 0
        ? { allowedCapabilities: peer.allowedCapabilities }
        : {}),
      scope: '*',
      remoteAccess: 'ask_approval',
      ownerApproved: false,
      ttlMs,
    });
  }

  /** Returns the ACL target rule for a peer: '*' (all allowed peers) or a shallow copy of allowed target deviceIds. */
  getPeerAcl(deviceId) {
    const rule = this._state?.acl?.[deviceId];
    if (rule === undefined || rule === null || rule === '*') return '*';
    if (Array.isArray(rule)) return [...rule];
    return [];
  }

  /** Sets the ACL target rule for a peer ('*' or an array of allowed target deviceIds) and pushes updated directories. */
  async setPeerAcl(deviceId, allowedTargets) {
    const peer = this._state.peers[deviceId];
    if (!peer) throw Object.assign(new Error(`Unknown peer "${deviceId}".`), { status: 404 });
    if (!this._state.acl || typeof this._state.acl !== 'object' || Array.isArray(this._state.acl)) {
      this._state.acl = {};
    }

    let normalized;
    if (typeof allowedTargets === 'string' && allowedTargets.trim() === '*') {
      normalized = '*';
    } else if (Array.isArray(allowedTargets)) {
      for (const item of allowedTargets) {
        if (typeof item !== 'string') {
          throw Object.assign(new Error('ACL targets array must contain only device ID strings.'), { status: 400 });
        }
      }
      const clean = [...new Set(allowedTargets.map((s) => s.trim()).filter(Boolean))];
      normalized = clean.includes('*') ? '*' : clean;
    } else {
      throw Object.assign(new Error('ACL targets must be "*" or an array of device IDs.'), { status: 400 });
    }

    this._state.acl[deviceId] = normalized;
    peer.updatedAt = new Date().toISOString();
    await this._persist();
    this._broadcastDirectory({ event: 'acl_updated', deviceId });
    return this.getPeerAcl(deviceId);
  }

  /** Checks whether `callerDeviceId` is permitted by ACL to see and call `targetDeviceId`. */
  _canPeerAccess(callerDeviceId, targetDeviceId) {
    if (!callerDeviceId || !targetDeviceId) return false;
    if (callerDeviceId === targetDeviceId) return true;
    const rule = this._state?.acl?.[callerDeviceId];
    if (rule === undefined || rule === null || rule === '*') return true;
    if (Array.isArray(rule)) return rule.includes(targetDeviceId);
    return false;
  }

  /** Instant Owner Allow — immediately admits (or updates restrictions on) a peer, pushes its standing grant, and notifies everyone. */
  async allowPeer(deviceId, { allowedCapabilities = undefined, allowedPeers = undefined } = {}) {
    const peer = this._state.peers[deviceId];
    if (!peer) throw Object.assign(new Error(`Unknown peer "${deviceId}".`), { status: 404 });
    peer.status = 'allowed';
    if (allowedCapabilities !== undefined) {
      if (allowedCapabilities === null || allowedCapabilities === '*') {
        peer.allowedCapabilities = null;
      } else {
        const list = Array.isArray(allowedCapabilities)
          ? allowedCapabilities
          : String(allowedCapabilities).split(',');
        const clean = [...new Set(list.map((s) => String(s || '').trim()).filter(Boolean))];
        peer.allowedCapabilities = clean.length === 0 || clean.includes('*') ? null : clean;
      }
    }
    if (allowedPeers !== undefined) {
      if (!this._state.acl || typeof this._state.acl !== 'object' || Array.isArray(this._state.acl)) {
        this._state.acl = {};
      }
      if (allowedPeers === null || allowedPeers === '*') {
        this._state.acl[deviceId] = '*';
      } else {
        const list = Array.isArray(allowedPeers) ? allowedPeers : String(allowedPeers).split(',');
        const clean = [...new Set(list.map((s) => String(s || '').trim()).filter(Boolean))];
        this._state.acl[deviceId] = clean.includes('*') ? '*' : clean;
      }
    }
    peer.updatedAt = new Date().toISOString();
    await this._persist();

    // Push a fresh standing grant directly to the newly allowed peer if connected.
    const conn = this._sockets.get(deviceId);
    if (conn) {
      try {
        conn.socket.write(
          encodeControlFrame({
            type: 'grant_update',
            deviceId,
            status: 'allowed',
            standingGrant: this.issueStandingGrant(peer),
          }),
        );
      } catch {
        // Ignore broken sockets
      }
    }
    this._broadcastDirectory({ event: 'peer_allowed', deviceId });
    return this._publicPeer(peer);
  }

  /** Instant Owner Revoke — immediately disconnects the peer and broadcasts removal. */
  async revokePeer(deviceId) {
    const peer = this._state.peers[deviceId];
    if (!peer) throw Object.assign(new Error(`Unknown peer "${deviceId}".`), { status: 404 });
    peer.status = 'revoked';
    peer.services = [];
    peer.updatedAt = new Date().toISOString();
    await this._persist();

    const conn = this._sockets.get(deviceId);
    if (conn) {
      try {
        conn.socket.write(encodeControlFrame({ type: 'revoked', reason: 'Peer access revoked by owner.' }));
      } catch {
        // Ignore write errors
      }
      conn.socket.destroy();
      this._sockets.delete(deviceId);
    }
    this._broadcastDirectory({ event: 'peer_revoked', deviceId });
    return this._publicPeer(peer);
  }

  /** Updates a peer's live exposed services & direct endpoints and pushes to all allowed peers. */
  async publishPeerServices(deviceId, { services = [], directAddrs = null, irohEndpointId = undefined }) {
    const peer = this._state.peers[deviceId];
    if (!peer || peer.status !== 'allowed') {
      throw Object.assign(new Error('Peer is not allowed to publish services.'), { status: 403 });
    }
    peer.services = Array.isArray(services)
      ? services.slice(0, 200).map((s) => ({
        id: String(s.id || '').trim(),
        addonId: String(s.addonId || '').trim(),
        protocol: String(s.protocol || 'http').trim(),
        description: String(s.description || '').slice(0, 240),
        remoteAccess: String(s.remoteAccess || 'ask_approval'),
        status: String(s.status || 'ready'),
        capabilities: Array.isArray(s.capabilities) ? s.capabilities.slice(0, 200) : [],
      })).filter((s) => s.id)
      : [];
    if (Array.isArray(directAddrs)) {
      peer.directAddrs = directAddrs.filter((a) => typeof a === 'string').slice(0, 8);
    }
    if (irohEndpointId !== undefined) {
      peer.irohEndpointId = typeof irohEndpointId === 'string' && irohEndpointId.trim() ? irohEndpointId.trim() : null;
    }
    peer.updatedAt = new Date().toISOString();
    await this._persist();
    this._broadcastDirectory({ event: 'services_updated', deviceId });
    return peer.services;
  }

  /** Issues an Ed25519-signed capability grant for `callerDeviceId` to access `targetDeviceId/serviceId`. */
  issueGrantForPeer(callerPeer, { targetDeviceId, serviceId = '*', capability = '*', scope = '*', ownerApproved = false, caller = null, ttlMs = DEFAULT_GRANT_TTL_MS }) {
    if (!callerPeer || callerPeer.status !== 'allowed') {
      throw Object.assign(new Error('Calling peer is not allowed in this Loop.'), { status: 403 });
    }
    if (!this._canPeerAccess(callerPeer.deviceId, targetDeviceId)) {
      throw new GrantError(
        `Peer "${callerPeer.deviceId}" is denied access to "${targetDeviceId}" by ACL.`,
        'ACL_DENIED',
        403,
      );
    }
    const target = this._state.peers[targetDeviceId];
    if (!target || target.status !== 'allowed') {
      throw Object.assign(new Error(`Target peer "${targetDeviceId}" is not available in this Loop.`), { status: 404 });
    }
    const svc = target.services.find((s) => s.id === serviceId)
      || (capability && capability !== '*'
        ? target.services.find((s) => Array.isArray(s.capabilities) && s.capabilities.some((c) => c.id === capability))
        : null);
    const capEntry = svc && capability && capability !== '*'
      ? (svc.capabilities || []).find((c) => c.id === capability)
      : null;
    const remoteAccess = capEntry?.remoteAccess || svc?.remoteAccess || 'ask_approval';
    if (svc && remoteAccess === 'local_only' && callerPeer.deviceId !== targetDeviceId) {
      throw new GrantError(`Service "${svc.id}" on "${target.name}" is local_only.`, 'LOCAL_ONLY', 403);
    }
    if (
      callerPeer.deviceId !== targetDeviceId
      && capability
      && capability !== '*'
      && Array.isArray(callerPeer.allowedCapabilities)
      && callerPeer.allowedCapabilities.length > 0
      && !callerPeer.allowedCapabilities.some((pat) => matchesCapabilityPattern(pat, { target: capability, capabilityId: capability, serviceId: svc?.id || serviceId }))
    ) {
      throw new GrantError(
        `Peer "${callerPeer.deviceId}" is not authorized for capability "${capability}".`,
        'CAPABILITY_DENIED',
        403,
      );
    }
    const grant = signGrant(this._state.issuerPrivateKey, {
      issuer: this._state.issuerFingerprint,
      callerDeviceId: callerPeer.deviceId,
      callerPublicKey: callerPeer.publicKey,
      targetDeviceId,
      serviceId,
      capability,
      ...(Array.isArray(callerPeer.allowedCapabilities) && callerPeer.allowedCapabilities.length > 0
        ? { allowedCapabilities: callerPeer.allowedCapabilities }
        : {}),
      scope,
      remoteAccess,
      ownerApproved: Boolean(ownerApproved || remoteAccess === 'remote_auto'),
      caller,
      ttlMs,
    });
    return { grant, targetDeviceId, serviceId, remoteAccess };
  }

  _publicPeer(peer) {
    return {
      deviceId: peer.deviceId,
      name: peer.name,
      publicKey: peer.publicKey,
      fingerprint: peer.fingerprint,
      status: peer.status,
      online: this._sockets.has(peer.deviceId),
      directAddrs: peer.directAddrs || [],
      irohEndpointId: peer.irohEndpointId || null,
      services: peer.services || [],
      allowedCapabilities: Array.isArray(peer.allowedCapabilities) && peer.allowedCapabilities.length > 0
        ? [...peer.allowedCapabilities]
        : null,
      acl: this.getPeerAcl(peer.deviceId),
      joinedAt: peer.joinedAt,
      updatedAt: peer.updatedAt,
    };
  }

  listPeers({ includeAll = false, forDeviceId = null } = {}) {
    return Object.values(this._state.peers)
      .filter((p) => {
        if (!includeAll && p.status !== 'allowed') return false;
        if (!includeAll && forDeviceId && !this._canPeerAccess(forDeviceId, p.deviceId)) return false;
        return true;
      })
      .map((p) => this._publicPeer(p));
  }

  buildDirectory({ forDeviceId = null } = {}) {
    const peers = this.listPeers({ includeAll: false, forDeviceId });
    const recipient = forDeviceId ? this._state?.peers?.[forDeviceId] : null;
    const capFilter = Array.isArray(recipient?.allowedCapabilities) && recipient.allowedCapabilities.length > 0
      ? recipient.allowedCapabilities
      : null;

    const services = [];
    for (const p of peers) {
      for (const svc of p.services) {
        if (svc.remoteAccess === 'local_only') continue;
        if (capFilter && p.deviceId !== forDeviceId) {
          const allowedCaps = (svc.capabilities || []).filter((c) =>
            capFilter.some((pat) => matchesCapabilityPattern(pat, { target: `${p.name}/${c.id}`, capabilityId: c.id, serviceId: svc.id })),
          );
          if (allowedCaps.length === 0) continue;
          services.push({
            ...svc,
            capabilities: allowedCaps,
            deviceId: p.deviceId,
            deviceName: p.name,
            online: p.online,
          });
          continue;
        }
        services.push({
          ...svc,
          deviceId: p.deviceId,
          deviceName: p.name,
          online: p.online,
        });
      }
    }
    return { peers, services, updatedAt: new Date().toISOString() };
  }

  _broadcastDirectory(meta = {}) {
    for (const [deviceId, conn] of this._sockets) {
      const peer = this._state.peers[deviceId];
      if (!peer || peer.status !== 'allowed') continue;
      if (
        meta.deviceId
        && meta.deviceId !== deviceId
        && !this._canPeerAccess(deviceId, meta.deviceId)
        && meta.event !== 'acl_updated'
      ) {
        continue;
      }
      const dir = this.buildDirectory({ forDeviceId: deviceId });
      const frame = encodeControlFrame({
        type: 'directory_update',
        ...meta,
        ...dir,
      });
      try {
        conn.socket.write(frame);
      } catch {
        // Ignore broken sockets; close handler cleans up
      }
    }
  }

  _handleRelayUpgrade(req, socket, head) {
    if (this.mode === 'control-only') {
      const msg = 'Relay disabled on control-only node; use relayUrl from /net/info.';
      socket.write(
        `HTTP/1.1 404 Not Found\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ${Buffer.byteLength(msg)}\r\nconnection: close\r\n\r\n${msg}`,
      );
      socket.destroy();
      return;
    }
    if (!this._state) {
      socket.write('HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    this._syncRelayStateFromDisk();
    const ip = clientIpOf(req);
    const rate = this._relayLimiter.check(ip);
    if (!rate.allowed) {
      this._metrics.rateLimited += 1;
      socket.write(`HTTP/1.1 429 Too Many Requests\r\nretry-after: ${rate.retryAfterSec}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n`);
      socket.destroy();
      return;
    }
    const peer = this._authenticatePeer(req);
    if (!peer || peer.status === 'revoked') {
      socket.write('HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    if (!this._sockets.has(peer.deviceId) && this._sockets.size >= this._maxPeers) {
      socket.write('HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    this._metrics.relayUpgrades += 1;

    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ${RELAY_UPGRADE_PROTOCOL}\r\n\r\n`,
    );
    socket.setNoDelay(true);

    // Replace any stale socket for this deviceId.
    const prev = this._sockets.get(peer.deviceId);
    if (prev && prev.socket !== socket) {
      prev.socket.destroy();
    }

    const entry = {
      socket,
      lastSeen: Date.now(),
      decoder: new FrameDecoder(
        (frame) => this._onPeerWireFrame(peer.deviceId, frame),
        () => socket.destroy(),
      ),
    };
    this._sockets.set(peer.deviceId, entry);

    // Send initial welcome + standing membership grant (when allowed) + ACL-filtered live directory snapshot.
    const dir = peer.status === 'allowed'
      ? this.buildDirectory({ forDeviceId: peer.deviceId })
      : { peers: [], services: [], updatedAt: new Date().toISOString() };
    const standingGrant = peer.status === 'allowed' ? this.issueStandingGrant(peer) : null;
    socket.write(
      encodeControlFrame({
        type: 'welcome',
        deviceId: peer.deviceId,
        status: peer.status,
        ...(standingGrant ? { standingGrant } : {}),
        issuerPublicKey: this._state.issuerPublicKey,
        issuerPublicKeys: this.issuerPublicKeys,
        ...dir,
      }),
    );

    if (peer.status === 'allowed') {
      this._broadcastDirectory({ event: 'peer_online', deviceId: peer.deviceId });
    }

    if (head && head.length > 0) entry.decoder.push(head);
    socket.on('data', (chunk) => {
      entry.lastSeen = Date.now();
      entry.decoder.push(chunk);
    });
    const cleanup = () => {
      if (this._sockets.get(peer.deviceId)?.socket === socket) {
        this._sockets.delete(peer.deviceId);
        if (this._state.peers[peer.deviceId]?.status === 'allowed') {
          this._broadcastDirectory({ event: 'peer_offline', deviceId: peer.deviceId });
        }
      }
    };
    socket.once('close', cleanup);
    socket.once('error', cleanup);
  }

  _onPeerWireFrame(senderDeviceId, frame) {
    if (!frame || frame.length < 1) return;
    this._syncRelayStateFromDisk();
    const sender = this._state.peers[senderDeviceId];
    if (!sender || sender.status !== 'allowed') return;

    const kind = frame.readUInt8(0);
    const body = frame.subarray(1);

    if (kind === FRAME_KIND_CONTROL) {
      let msg;
      try {
        msg = JSON.parse(body.toString('utf8'));
      } catch {
        return;
      }
      if (msg.type === 'pong') return;
      if (msg.type === 'tunnel_open' && msg.toDeviceId && msg.sessionId) {
        if (!this._canPeerAccess(senderDeviceId, msg.toDeviceId)) {
          this._sockets.get(senderDeviceId)?.socket.write(
            encodeControlFrame({
              type: 'tunnel_error',
              sessionId: msg.sessionId,
              code: 'ACL_DENIED',
              error: 'Peer access denied by ACL.',
              reason: 'Peer access denied by ACL.',
            }),
          );
          return;
        }
        const target = this._state.peers[msg.toDeviceId];
        const targetConn = this._sockets.get(msg.toDeviceId);
        if (!target || target.status !== 'allowed' || !targetConn) {
          this._sockets.get(senderDeviceId)?.socket.write(
            encodeControlFrame({
              type: 'tunnel_close',
              sessionId: msg.sessionId,
              reason: `Target peer "${msg.toDeviceId}" is offline or not allowed.`,
            }),
          );
          return;
        }
        targetConn.socket.write(
          encodeControlFrame({
            type: 'tunnel_open',
            sessionId: msg.sessionId,
            fromDeviceId: senderDeviceId,
            fromPublicKey: sender.publicKey,
          }),
        );
        return;
      }
      if (msg.type === 'tunnel_close' && msg.toDeviceId && msg.sessionId) {
        const targetConn = this._sockets.get(msg.toDeviceId);
        if (targetConn) {
          targetConn.socket.write(
            encodeControlFrame({
              type: 'tunnel_close',
              sessionId: msg.sessionId,
              fromDeviceId: senderDeviceId,
              reason: msg.reason || 'Peer closed tunnel.',
            }),
          );
        }
      }
      return;
    }

    // Zero-knowledge opaque ciphertext forwarding!
    if (kind === FRAME_KIND_TUNNEL) {
      const parsed = decodeTunnelPayload(body);
      if (!parsed) return;
      if (!this._canPeerAccess(senderDeviceId, parsed.peerDeviceId)) return;
      const target = this._state.peers[parsed.peerDeviceId];
      const targetConn = this._sockets.get(parsed.peerDeviceId);
      if (!target || target.status !== 'allowed' || !targetConn) return;
      this._metrics.relayFramesForwarded += 1;
      this._metrics.relayBytesForwarded += parsed.data.length;
      targetConn.socket.write(encodeTunnelFrame(parsed.sessionId, senderDeviceId, parsed.data));
    }
  }

  async _handleHttp(req, res) {
    const pathname = safePathname(req.url);
    const method = req.method || 'GET';

    try {
      if (!this._state) await this.init();
      this._syncRelayStateFromDisk();

      if (pathname === '/net/healthz' && method === 'GET') {
        return sendJson(res, { ok: true, status: 'ready', mode: this.mode });
      }

      if (pathname === '/net/metrics' && method === 'GET') {
        if (!this._isAdmin(req)) return sendJson(res, { ok: false, error: 'Owner admin token required.' }, 401);
        return sendJson(res, { ok: true, metrics: this.getMetrics() });
      }

      if (pathname === '/net/info' && method === 'GET') {
        return sendJson(res, {
          ok: true,
          version: 1,
          mode: this.mode,
          relayUrl: this.relayUrl,
          standingGrantTtlMs: this._standingGrantTtlMs,
          issuerPublicKey: this._state.issuerPublicKey,
          issuerPublicKeys: this.issuerPublicKeys,
          issuerFingerprint: this._state.issuerFingerprint,
          relayPath: '/net/relay',
          relayProtocol: RELAY_UPGRADE_PROTOCOL,
        });
      }

      if (this.mode === 'relay-only') {
        return sendJson(
          res,
          { ok: false, error: `Control plane endpoint disabled on relay-only node: ${method} ${pathname}` },
          404,
        );
      }

      if (pathname === '/net/join' && method === 'POST') {
        const rate = this._joinLimiter.check(clientIpOf(req));
        if (!rate.allowed) {
          this._metrics.rateLimited += 1;
          res.setHeader('retry-after', String(rate.retryAfterSec));
          return sendJson(res, { ok: false, code: 'RATE_LIMITED', error: `Too many join attempts. Retry after ${rate.retryAfterSec}s.` }, 429);
        }
        const body = await readJson(req);
        const enrolled = await this.enrollPeer(body);
        return sendJson(res, { ok: true, ...enrolled }, 201);
      }

      // Admin-only control plane endpoints (owner Allow / Revoke / ACL / Invite / Rotate Key / List All)
      if (pathname === '/net/rotate-key' && method === 'POST') {
        if (!this._isAdmin(req)) return sendJson(res, { ok: false, error: 'Owner admin token required.' }, 401);
        const body = await readJson(req);
        const rotated = await this.rotateIssuerKey(body);
        return sendJson(res, { ok: true, ...rotated });
      }

      if (pathname === '/net/invite' && method === 'POST') {
        if (!this._isAdmin(req)) return sendJson(res, { ok: false, error: 'Owner admin token required.' }, 401);
        const body = await readJson(req);
        const invite = await this.createInvite(body);
        return sendJson(res, { ok: true, ...invite }, 201);
      }

      const allowMatch = /^\/net\/peers\/([^/]+)\/(allow|revoke)$/.exec(pathname);
      if (allowMatch && method === 'POST') {
        if (!this._isAdmin(req)) return sendJson(res, { ok: false, error: 'Owner admin token required.' }, 401);
        const targetId = decodeURIComponent(allowMatch[1]);
        const body = await readBody(req).catch(() => ({}));
        const peer = allowMatch[2] === 'allow'
          ? await this.allowPeer(targetId, {
            allowedCapabilities: body.only !== undefined ? body.only : body.allowedCapabilities,
            allowedPeers: body.peers !== undefined ? body.peers : body.allowedPeers,
          })
          : await this.revokePeer(targetId);
        return sendJson(res, { ok: true, peer });
      }

      const aclMatch = /^\/net\/peers\/([^/]+)\/acl$/.exec(pathname);
      if (aclMatch && (method === 'GET' || method === 'POST')) {
        if (!this._isAdmin(req)) return sendJson(res, { ok: false, error: 'Owner admin token required.' }, 401);
        const targetId = decodeURIComponent(aclMatch[1]);
        if (method === 'GET') {
          if (!this._state.peers[targetId]) {
            return sendJson(res, { ok: false, error: `Unknown peer "${targetId}".` }, 404);
          }
          return sendJson(res, { ok: true, deviceId: targetId, acl: this.getPeerAcl(targetId) });
        }
        const body = await readJson(req);
        const rawTargets = body.allow !== undefined ? body.allow : body.targets;
        const acl = await this.setPeerAcl(targetId, rawTargets);
        return sendJson(res, { ok: true, deviceId: targetId, acl });
      }

      if (pathname === '/net/peers' && method === 'GET') {
        if (this._isAdmin(req)) {
          return sendJson(res, { ok: true, peers: this.listPeers({ includeAll: true }) });
        }
        const peer = this._authenticatePeer(req);
        if (!peer || peer.status !== 'allowed') {
          return sendJson(res, { ok: false, error: 'Allowed peer or owner token required.' }, 403);
        }
        return sendJson(res, { ok: true, peers: this.listPeers({ includeAll: false, forDeviceId: peer.deviceId }) });
      }

      // Peer-authenticated endpoints
      if (pathname === '/net/directory' && method === 'GET') {
        const peer = this._authenticatePeer(req);
        if (!peer || peer.status !== 'allowed') {
          return sendJson(res, { ok: false, error: 'Allowed peer token required.' }, 403);
        }
        return sendJson(res, { ok: true, ...this.buildDirectory({ forDeviceId: peer.deviceId }) });
      }

      if (pathname === '/net/services' && method === 'POST') {
        const peer = this._authenticatePeer(req);
        if (!peer || peer.status !== 'allowed') {
          return sendJson(res, { ok: false, error: 'Allowed peer token required.' }, 403);
        }
        const body = await readJson(req);
        const services = await this.publishPeerServices(peer.deviceId, body);
        return sendJson(res, { ok: true, services });
      }

      if (pathname === '/net/refresh-grant' && method === 'POST') {
        const peer = this._authenticatePeer(req);
        if (!peer || peer.status !== 'allowed') {
          return sendJson(res, { ok: false, error: 'Allowed peer token required.' }, 403);
        }
        const standingGrant = this.issueStandingGrant(peer);
        return sendJson(res, { ok: true, standingGrant });
      }

      if (pathname === '/net/grant' && method === 'POST') {
        const peer = this._authenticatePeer(req);
        if (!peer || peer.status !== 'allowed') {
          return sendJson(res, { ok: false, error: 'Allowed peer token required.' }, 403);
        }
        const body = await readJson(req);
        const granted = this.issueGrantForPeer(peer, body);
        return sendJson(res, { ok: true, ...granted });
      }

      return sendJson(res, { ok: false, error: `Not found: ${method} ${pathname}` }, 404);
    } catch (err) {
      return sendJson(
        res,
        { ok: false, ...(err?.code ? { code: err.code } : {}), error: String(err?.message || err) },
        Number(err?.status) || 500,
      );
    }
  }

  _startHeartbeat() {
    if (this._heartbeatTimer || this.mode === 'control-only') return;
    this._heartbeatTimer = setInterval(() => {
      if (this.mode === 'relay-only') {
        this._syncRelayStateFromDisk();
      }
      const ping = encodeControlFrame({ type: 'ping', ts: Date.now() });
      for (const [deviceId, conn] of this._sockets) {
        if (this.mode === 'relay-only' && this._state?.peers?.[deviceId]?.status === 'revoked') {
          try {
            conn.socket.write(encodeControlFrame({ type: 'revoked', reason: 'Peer access revoked by owner.' }));
          } catch {
            // Ignore write errors
          }
          conn.socket.destroy();
          this._sockets.delete(deviceId);
          continue;
        }
        try {
          conn.socket.write(ping);
        } catch {
          conn.socket.destroy();
        }
      }
    }, HEARTBEAT_MS);
    this._heartbeatTimer.unref?.();
  }

  _stopHeartbeat() {
    if (this._heartbeatTimer) {
      clearInterval(this._heartbeatTimer);
      this._heartbeatTimer = null;
    }
  }

  /**
   * Mounts `/net/*` HTTP routes and `/net/relay` upgrades onto an existing `http.Server`
   * or `https.Server` without creating a separate internal server. Returns a `detach()` cleanup fn.
   */
  attachToHttpServer(httpServer) {
    if (!httpServer || typeof httpServer.on !== 'function') {
      throw new Error('attachToHttpServer requires an http.Server or https.Server instance.');
    }
    if (this._attachedServer === httpServer && this._detachAttachedServer) {
      return this._detachAttachedServer;
    }
    if (this._detachAttachedServer) {
      this._detachAttachedServer();
    }

    const onRequest = (req, res) => {
      if (res.writableEnded || res.headersSent) return;
      const pathname = safePathname(req.url);
      if (pathname.startsWith('/net/')) {
        this._handleHttp(req, res);
        return;
      }
      if (httpServer.listenerCount('request') <= 1) {
        sendJson(res, { ok: false, error: `Not found: ${req.method || 'GET'} ${pathname}` }, 404);
      }
    };

    const onUpgrade = (req, socket, head) => {
      const pathname = safePathname(req.url);
      if (pathname === '/net/relay') {
        if (String(req.headers.upgrade || '').toLowerCase() === RELAY_UPGRADE_PROTOCOL) {
          this._handleRelayUpgrade(req, socket, head);
        } else {
          socket.write('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n');
          socket.destroy();
        }
        return;
      }
      if (httpServer.listenerCount('upgrade') <= 1) {
        socket.write('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n');
        socket.destroy();
      }
    };

    httpServer.on('request', onRequest);
    httpServer.on('upgrade', onUpgrade);
    this._attachedServer = httpServer;
    this._startHeartbeat();

    const detach = () => {
      httpServer.off('request', onRequest);
      httpServer.off('upgrade', onUpgrade);
      if (this._attachedServer === httpServer) {
        this._attachedServer = null;
        this._detachAttachedServer = null;
        if (!this._server) {
          this._stopHeartbeat();
        }
      }
    };
    this._detachAttachedServer = detach;
    return detach;
  }

  async listen({ port = 0, host = '127.0.0.1', allowFallbackPort = false, localDeviceId = null } = {}) {
    if (!this._state) await this.init();
    this.host = host;
    this._server = http.createServer();
    this.attachToHttpServer(this._server);

    const tryBind = (targetPort) => new Promise((resolve, reject) => {
      const onError = (err) => reject(err);
      this._server.once('error', onError);
      this._server.listen(targetPort, host, () => {
        this._server.off('error', onError);
        resolve();
      });
    });

    let fallbackUsed = false;
    const requestedPort = port;
    try {
      await tryBind(port);
    } catch (err) {
      if (err?.code === 'EADDRINUSE' && allowFallbackPort && port !== 0 && !this.hasRemotePeers(localDeviceId)) {
        fallbackUsed = true;
        await tryBind(0);
      } else {
        this._stopHeartbeat();
        this._detachAttachedServer?.();
        this._server.close();
        this._server = null;
        throw err;
      }
    }

    const addr = this._server.address();
    this.port = typeof addr === 'object' && addr ? addr.port : port;
    this.fallbackUsed = fallbackUsed;
    this.requestedPort = requestedPort;
    this._startHeartbeat();

    return {
      url: `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${this.port}`,
      host,
      port: this.port,
      requestedPort,
      fallbackUsed,
      mode: this.mode,
      relayUrl: this.relayUrl,
      adminToken: this._state.adminToken,
      issuerPublicKey: this._state.issuerPublicKey,
    };
  }

  async close() {
    this._stopHeartbeat();
    for (const [, conn] of this._sockets) {
      conn.socket.destroy();
    }
    this._sockets.clear();
    if (this._detachAttachedServer) {
      this._detachAttachedServer();
    }
    if (this._server) {
      await new Promise((resolve) => this._server.close(() => resolve()));
      this._server = null;
    }
  }
}

export async function startLoopControlPlane(opts = {}) {
  const cp = new LoopControlPlane(opts);
  await cp.init();
  const info = await cp.listen(opts);
  return { controlPlane: cp, ...info };
}
