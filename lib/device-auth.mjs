// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// RFC 8628-style Device Authorization Grant server for Loop.
// Lets a CLI (`scripts/connect-agents.mjs` / `curl .../connect.mjs | node`) connect one or many
// local agents to Local Loop or Hosted Loop (`useloop.sh`) with zero localhost callback server
// and zero browser-to-localhost redirects: both CLI and browser talk outbound to Loop.

import { MEMORY_ACCESS, isMemoryAccess, normalizeMemoryAccess } from './memory.mjs';
import { modulesRefusal, mountsRefusal, storedModules, storedMounts } from './access-fields.mjs';
import { createHash, randomBytes } from 'node:crypto';
import { INSTALLABLE_HARNESSES } from './agent-installer.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from './profiles.mjs';

const USER_CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const DEVICE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const DEFAULT_POLL_INTERVAL_SEC = 2;
const MIN_POLL_SPACING_MS = 900;
const MAX_PENDING_DEVICES = 2000;
const MAX_AGENTS_PER_DEVICE = 20;
const MAX_START_PER_IP = 20;
const MAX_LOOKUP_PER_IP = 60;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const MAX_RATE_LIMIT_IPS = 10_000;
const WORKSPACE_ID_RE = /^[0-9a-f]{64}$/;
const ALLOWED_AGENT_IDS = new Set([...INSTALLABLE_HARNESSES, 'other']);
const TOO_MANY_REQUESTS_MSG = 'Too many device sign-in requests. Try again shortly.';

function deviceError(status, error, errorDescription, extra = {}) {
  return Object.assign(new Error(errorDescription || error), {
    status,
    oauthError: error,
    oauthDescription: errorDescription || error,
    ...extra,
  });
}

function generateUserCode() {
  const bytes = randomBytes(8);
  let raw = '';
  for (let i = 0; i < 8; i += 1) {
    raw += USER_CODE_CHARS[bytes[i] % USER_CODE_CHARS.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
}

export function normalizeUserCode(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  if (cleaned.length !== 8) return null;
  for (const ch of cleaned) {
    if (!USER_CODE_CHARS.includes(ch)) return null;
  }
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4, 8)}`;
}

function cleanLabel(raw, fallback = 'Loop CLI', max = 80) {
  const clean = String(raw ?? '')
    .replace(/[\u0000-\u001f\u007f<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
  return clean || fallback;
}

function normalizeRequestedAgents(rawAgents, clientName) {
  if (rawAgents === undefined || rawAgents === null) {
    return [{ id: 'other', name: clientName }];
  }
  if (!Array.isArray(rawAgents) || rawAgents.length === 0 || rawAgents.length > MAX_AGENTS_PER_DEVICE) {
    throw deviceError(400, 'invalid_request', `agents must be a list of 1 to ${MAX_AGENTS_PER_DEVICE} items.`);
  }
  const out = [];
  const seen = new Set();
  for (const item of rawAgents) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw deviceError(400, 'invalid_request', 'Each requested agent must be an object.');
    }
    const rawId = String(item.id || 'other').trim().toLowerCase();
    const id = ALLOWED_AGENT_IDS.has(rawId) ? rawId : 'other';
    const name = cleanLabel(item.name || item.id, 'MCP Client', 80);
    const key = id === 'other' ? `other:${name.toLowerCase()}` : id;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ id, name });
  }
  if (out.length === 0) {
    return [{ id: 'other', name: clientName }];
  }
  return out;
}

const ALLOWED_ACCESS_GRANT_KEYS = new Set([
  'allowedConnections',
  'allowedSkills',
  'toolGrants',
  'toolMode',
  'memoryAccess',
  'modules',
  'mounts',
  'canManage',
  'secrets',
  'accessSet',
  'approvalMode',
  'accountChoice',
]);

function validateAccessGrant(access) {
  if (access === undefined || access === null) return null;
  if (typeof access !== 'object' || Array.isArray(access)) {
    throw deviceError(400, 'invalid_request', 'Access configuration must be an object.');
  }
  for (const key of Object.keys(access)) {
    if (!ALLOWED_ACCESS_GRANT_KEYS.has(key)) {
      throw deviceError(400, 'invalid_request', `Unsupported access field "${key}".`);
    }
  }
  const nextAccess = {};
  const normalizeIdArray = (val, label) => {
    if (val === null) return null;
    if (!Array.isArray(val)) throw deviceError(400, 'invalid_request', `${label} must be an array or null.`);
    if (val.length > 1000) throw deviceError(400, 'invalid_request', `${label} has too many items.`);
    const out = [];
    const seen = new Set();
    for (const item of val) {
      if (typeof item !== 'string' || !item.trim() || item.length > 120 || /[\x00-\x1f\x7f]/.test(item)) {
        throw deviceError(400, 'invalid_request', `Invalid entry in ${label}.`);
      }
      const clean = item.trim();
      if (!seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    }
    return out;
  };
  if (access.allowedConnections !== undefined) {
    nextAccess.allowedConnections = normalizeIdArray(access.allowedConnections, 'allowedConnections');
  }
  if (access.allowedSkills !== undefined) {
    nextAccess.allowedSkills = normalizeIdArray(access.allowedSkills, 'allowedSkills');
  }
  if (access.toolGrants !== undefined) {
    const grants = access.toolGrants;
    if (!grants || typeof grants !== 'object' || Array.isArray(grants)) {
      throw deviceError(400, 'invalid_request', 'toolGrants must be an object.');
    }
    const grantKeys = Object.keys(grants);
    if (!grantKeys.length || grantKeys.length > 50 || grantKeys.some((k) => !/^[a-z0-9_]{1,80}$/.test(k))) {
      throw deviceError(400, 'invalid_request', 'Invalid connection id in toolGrants.');
    }
    const normalizedGrants = {};
    for (const connId of grantKeys) {
      const names = normalizeIdArray(grants[connId], 'toolGrants');
      if (!names?.length) throw deviceError(400, 'invalid_request', 'Select at least one action.');
      normalizedGrants[connId] = names;
    }
    nextAccess.toolGrants = normalizedGrants;
  }
  if (access.toolMode !== undefined) {
    if (!['gateway', 'direct', 'hybrid'].includes(access.toolMode)) {
      throw deviceError(400, 'invalid_request', 'toolMode must be "gateway", "direct", or "hybrid".');
    }
    nextAccess.toolMode = access.toolMode;
  }
  if (access.memoryAccess !== undefined) {
    if (!isMemoryAccess(access.memoryAccess)) {
      throw deviceError(400, 'invalid_request', `memoryAccess must be ${MEMORY_ACCESS.map((v) => `"${v}"`).join(', ')}.`);
    }
    nextAccess.memoryAccess = normalizeMemoryAccess(access.memoryAccess);
  }
  // The parts of Loop and the mounts that the consent page shows (lib/access-fields.mjs).
  if (access.modules !== undefined) {
    const refusal = modulesRefusal(access.modules);
    if (refusal) throw deviceError(400, 'invalid_request', refusal);
    nextAccess.modules = storedModules(access.modules);
  }
  if (access.mounts !== undefined) {
    const refusal = mountsRefusal(access.mounts);
    if (refusal) throw deviceError(400, 'invalid_request', refusal);
    nextAccess.mounts = storedMounts(access.mounts);
  }
  if (access.canManage !== undefined) {
    if (typeof access.canManage !== 'boolean') {
      throw deviceError(400, 'invalid_request', 'canManage must be true or false.');
    }
    nextAccess.canManage = access.canManage;
  }
  if (access.secrets !== undefined) {
    if (!Array.isArray(access.secrets)) throw deviceError(400, 'invalid_request', 'secrets must be an array.');
    if (access.secrets.length > 500) throw deviceError(400, 'invalid_request', 'Too many secrets selected.');
    const out = [];
    const seen = new Set();
    for (const s of access.secrets) {
      if (typeof s !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(s) || s.startsWith('__')) {
        throw deviceError(400, 'invalid_request', 'Invalid secret key in access grant.');
      }
      if (!seen.has(s)) {
        seen.add(s);
        out.push(s);
      }
    }
    nextAccess.secrets = out;
  }
  if (access.accessSet !== undefined) {
    if (access.accessSet !== null && (typeof access.accessSet !== 'string' || access.accessSet.length > 64)) {
      throw deviceError(400, 'invalid_request', 'Invalid accessSet value.');
    }
    nextAccess.accessSet = access.accessSet ? access.accessSet.trim().toLowerCase() : null;
  }
  if (access.approvalMode !== undefined) {
    if (access.approvalMode !== null && !['ask', 'allow', 'guard'].includes(access.approvalMode)) {
      throw deviceError(400, 'invalid_request', 'approvalMode must be "ask", "allow", "guard", or null.');
    }
    nextAccess.approvalMode = access.approvalMode;
  }
  if (access.accountChoice !== undefined) {
    if (access.accountChoice !== null && (typeof access.accountChoice !== 'object' || Array.isArray(access.accountChoice))) {
      throw deviceError(400, 'invalid_request', 'accountChoice must be an object.');
    }
    nextAccess.accountChoice = access.accountChoice || {};
  }
  return Object.keys(nextAccess).length > 0 ? nextAccess : null;
}

export class DeviceAuthServer {
  constructor({
    hostedRoot = false,
    ttlMs = DEVICE_TTL_MS,
    pollIntervalSec = DEFAULT_POLL_INTERVAL_SEC,
    minPollSpacingMs = MIN_POLL_SPACING_MS,
    coordinator = null,
  } = {}) {
    this.hostedRoot = hostedRoot === true;
    this.ttlMs = Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : DEVICE_TTL_MS;
    this.pollIntervalSec = Number.isInteger(pollIntervalSec) && pollIntervalSec > 0 ? pollIntervalSec : DEFAULT_POLL_INTERVAL_SEC;
    this.minPollSpacingMs = Number.isFinite(minPollSpacingMs) && minPollSpacingMs >= 0 ? minPollSpacingMs : MIN_POLL_SPACING_MS;
    this._coordinator = coordinator && typeof coordinator === 'object' ? coordinator : null;
    this.byDeviceCode = new Map();
    this.byUserCode = new Map();
    this._startHits = new Map();
    this._lookupHits = new Map();
  }

  _deviceKey(deviceCode) {
    return `device-auth:device:${deviceCode}`;
  }

  _userKey(userCode) {
    return `device-auth:user:${userCode}`;
  }

  _pollKey(deviceCode) {
    const hash = createHash('sha256').update(String(deviceCode || ''), 'utf8').digest('hex');
    return `device-auth:poll:${hash}`;
  }

  async _coordGet(key) {
    if (!this._coordinator) return null;
    if (typeof this._coordinator.getJson === 'function') {
      return this._coordinator.getJson(key);
    }
    if (typeof this._coordinator.get === 'function') {
      return this._coordinator.get(key);
    }
    return null;
  }

  async _coordSet(key, value, ttlMs) {
    if (!this._coordinator) return false;
    const opts = { ttlMs: Math.max(1, Math.ceil(ttlMs)) };
    if (typeof this._coordinator.setJson === 'function') {
      return this._coordinator.setJson(key, value, opts);
    }
    if (typeof this._coordinator.set === 'function') {
      return this._coordinator.set(key, value, opts);
    }
    return false;
  }

  async _coordDel(key) {
    if (!this._coordinator || typeof this._coordinator.del !== 'function') return false;
    return this._coordinator.del(key);
  }

  async _coordGetDel(key) {
    if (!this._coordinator) return null;
    if (typeof this._coordinator.getDel === 'function') {
      return this._coordinator.getDel(key);
    }
    const existing = await this._coordGet(key);
    if (existing !== null && existing !== undefined) {
      await this._coordDel(key);
    }
    return existing;
  }

  async _consumeIpRateLimitCoord(kind, bucket, clientIp, maxHits, now = Date.now()) {
    if (typeof clientIp !== 'string' || !clientIp.trim()) return true;
    const ip = clientIp.trim();
    if (this._coordinator && typeof this._coordinator.incrWindow === 'function') {
      try {
        const { count } = await this._coordinator.incrWindow(
          `ratelimit:device-auth:${kind}:${ip}`,
          RATE_LIMIT_WINDOW_MS,
        );
        return count <= maxHits;
      } catch {
        // Fall back to process-local rate limiting if coordinator is temporarily unavailable.
      }
    }
    return this._consumeIpRateLimit(bucket, ip, maxHits, now);
  }

  async _loadRecordByUserCode(userCode) {
    if (!userCode) return null;
    try {
      const mapping = await this._coordGet(this._userKey(userCode));
      const deviceCode = typeof mapping === 'string'
        ? mapping
        : (mapping && typeof mapping === 'object' && typeof mapping.deviceCode === 'string' ? mapping.deviceCode : null);
      if (!deviceCode) {
        this.byUserCode.delete(userCode);
        return null;
      }
      const rec = await this._coordGet(this._deviceKey(deviceCode));
      if (!rec || typeof rec !== 'object') {
        this.byUserCode.delete(userCode);
        this.byDeviceCode.delete(deviceCode);
        return null;
      }
      this.byDeviceCode.set(rec.deviceCode, rec);
      if (rec.status === 'pending') this.byUserCode.set(rec.userCode, rec);
      else this.byUserCode.delete(rec.userCode);
      return rec;
    } catch {
      return this.byUserCode.get(userCode) || null;
    }
  }

  async _loadRecordByDeviceCode(deviceCode) {
    if (!deviceCode) return null;
    try {
      const rec = await this._coordGet(this._deviceKey(deviceCode));
      if (!rec || typeof rec !== 'object') {
        const local = this.byDeviceCode.get(deviceCode);
        if (local) {
          this.byDeviceCode.delete(deviceCode);
          this.byUserCode.delete(local.userCode);
        }
        return null;
      }
      this.byDeviceCode.set(deviceCode, rec);
      if (rec.status === 'pending') this.byUserCode.set(rec.userCode, rec);
      else this.byUserCode.delete(rec.userCode);
      return rec;
    } catch {
      return this.byDeviceCode.get(deviceCode) || null;
    }
  }

  _prepareStartPayload(body, { defaultWorkspaceId = null } = {}) {
    if (body !== undefined && body !== null && (typeof body !== 'object' || Array.isArray(body))) {
      throw deviceError(400, 'invalid_request', 'Device sign-in payload must be a JSON object.');
    }
    const payload = body || {};
    const scopedWs =
      typeof defaultWorkspaceId === 'string' && WORKSPACE_ID_RE.test(defaultWorkspaceId)
        ? defaultWorkspaceId
        : null;
    if (defaultWorkspaceId !== null && defaultWorkspaceId !== undefined && !scopedWs) {
      throw deviceError(400, 'invalid_target', 'Requested MCP workspace is not valid.');
    }
    if (this.byDeviceCode.size >= MAX_PENDING_DEVICES) {
      throw deviceError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }
    const clientName = cleanLabel(payload.client_name || payload.clientName, 'Loop CLI', 80);
    const agents = normalizeRequestedAgents(payload.agents, clientName);
    let requestedProfile = '';
    if (typeof payload.profile === 'string' && payload.profile.trim()) {
      if (PROFILE_CONTROL_RE.test(payload.profile)) {
        throw deviceError(400, 'invalid_request', 'Profile must be a valid string without control characters.');
      }
      const clean = normalizeProfileTag(payload.profile);
      if (clean && clean !== 'all') requestedProfile = clean;
    }
    return { scopedWs, clientName, agents, requestedProfile };
  }

  _buildRecord({ deviceCode, userCode, clientName, agents, requestedProfile, scopedWs, pairedDevice, now }) {
    return {
      deviceCode,
      userCode,
      clientName,
      agents,
      requestedProfile,
      targetWorkspaceId: scopedWs,
      pairedDevice,
      status: 'pending', // 'pending' | 'approved' | 'denied'
      approvedWorkspaceId: null,
      approvedUserId: null,
      approvedProfile: 'all',
      approvedAccess: null,
      approvedAgents: null,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      lastPollAt: 0,
      intervalSec: this.pollIntervalSec,
    };
  }

  _formatStartResponse(record, origin) {
    const cleanOrigin = String(origin || '').replace(/\/+$/, '');
    return {
      device_code: record.deviceCode,
      user_code: record.userCode,
      verification_uri: `${cleanOrigin}/?loop-device=1`,
      verification_uri_complete: `${cleanOrigin}/?loop-device=${encodeURIComponent(record.userCode)}`,
      expires_in: Math.floor(this.ttlMs / 1000),
      interval: this.pollIntervalSec,
    };
  }

  _formatPending(rec) {
    return {
      userCode: rec.userCode,
      clientName: rec.clientName,
      agents: rec.agents.map((a) => ({ id: a.id, name: a.name })),
      ...(rec.requestedProfile ? { requestedProfile: rec.requestedProfile } : {}),
      targetWorkspaceId: rec.targetWorkspaceId,
      expiresAt: rec.expiresAt,
    };
  }

  _applyApproval(rec, { workspaceId = null, userId = 'local', profile = 'all', access = null, selectedAgentIds = null } = {}) {
    let approvedProfile = 'all';
    if (profile !== undefined && profile !== null && profile !== '') {
      if (typeof profile !== 'string' || PROFILE_CONTROL_RE.test(profile)) {
        throw deviceError(400, 'invalid_request', 'Profile must be a valid string without control characters.');
      }
      approvedProfile = normalizeProfileTag(profile) || 'all';
    }

    const approvedAccess = validateAccessGrant(access);

    let approvedAgents = rec.agents;
    if (Array.isArray(selectedAgentIds)) {
      const wanted = new Set(selectedAgentIds.map((id) => String(id || '').trim().toLowerCase()));
      approvedAgents = rec.agents.filter((a) => wanted.has(a.id));
      if (approvedAgents.length === 0) {
        throw deviceError(400, 'invalid_request', 'Select at least one agent to connect.');
      }
    }

    rec.status = 'approved';
    rec.approvedWorkspaceId = workspaceId ?? null;
    rec.approvedUserId = userId;
    rec.approvedProfile = approvedProfile;
    rec.approvedAccess = approvedAccess;
    rec.approvedAgents = approvedAgents.map((a) => ({ id: a.id, name: a.name }));
    return {
      approved: true,
      userCode: rec.userCode,
      clientName: rec.clientName,
      agents: rec.approvedAgents,
    };
  }

  _formatGrant(rec) {
    return {
      clientName: rec.clientName,
      pairedDevice: rec.pairedDevice,
      workspaceId: rec.approvedWorkspaceId,
      userId: rec.approvedUserId,
      profile: rec.approvedProfile,
      access: rec.approvedAccess,
      agents: rec.approvedAgents || rec.agents,
    };
  }

  _consumeIpRateLimit(bucket, clientIp, maxHits, now = Date.now()) {
    if (typeof clientIp !== 'string' || !clientIp.trim()) return true;
    const ip = clientIp.trim();
    const cutoff = now - RATE_LIMIT_WINDOW_MS;
    const existing = bucket.get(ip);
    const hits = existing ? existing.filter((ts) => ts > cutoff) : [];
    if (hits.length >= maxHits) {
      bucket.set(ip, hits);
      return false;
    }
    if (!bucket.has(ip) && bucket.size >= MAX_RATE_LIMIT_IPS) {
      const oldestKey = bucket.keys().next().value;
      if (oldestKey !== undefined) bucket.delete(oldestKey);
    }
    hits.push(now);
    bucket.set(ip, hits);
    return true;
  }

  _prune(now = Date.now()) {
    for (const [deviceCode, rec] of this.byDeviceCode) {
      if (rec.expiresAt <= now) {
        this.byDeviceCode.delete(deviceCode);
        this.byUserCode.delete(rec.userCode);
      }
    }
  }

  _workspaceAllowed(rec, workspaceId) {
    if (rec.targetWorkspaceId === null) {
      if (workspaceId === null) return true;
      if (this.hostedRoot && typeof workspaceId === 'string' && WORKSPACE_ID_RE.test(workspaceId)) return true;
      return false;
    }
    return typeof workspaceId === 'string' && workspaceId === rec.targetWorkspaceId;
  }

  startDeviceAuth(body, origin, { defaultWorkspaceId = null, clientIp = null, pairedDevice = null } = {}) {
    if (this._coordinator) {
      return this._startDeviceAuthCoordinated(body, origin, { defaultWorkspaceId, clientIp, pairedDevice });
    }
    const now = Date.now();
    this._prune(now);
    if (!this._consumeIpRateLimit(this._startHits, clientIp, MAX_START_PER_IP, now)) {
      throw deviceError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }
    const { scopedWs, clientName, agents, requestedProfile } = this._prepareStartPayload(body, { defaultWorkspaceId });

    let userCode = '';
    for (let attempt = 0; attempt < 16; attempt += 1) {
      const candidate = generateUserCode();
      if (!this.byUserCode.has(candidate)) {
        userCode = candidate;
        break;
      }
    }
    if (!userCode) {
      throw deviceError(503, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }

    const deviceCode = randomBytes(32).toString('base64url');
    const record = this._buildRecord({
      deviceCode,
      userCode,
      clientName,
      agents,
      requestedProfile,
      scopedWs,
      pairedDevice,
      now,
    });

    this.byDeviceCode.set(deviceCode, record);
    this.byUserCode.set(userCode, record);

    return this._formatStartResponse(record, origin);
  }

  async _startDeviceAuthCoordinated(body, origin, { defaultWorkspaceId = null, clientIp = null, pairedDevice = null } = {}) {
    const now = Date.now();
    this._prune(now);
    if (!(await this._consumeIpRateLimitCoord('start', this._startHits, clientIp, MAX_START_PER_IP, now))) {
      throw deviceError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }
    const { scopedWs, clientName, agents, requestedProfile } = this._prepareStartPayload(body, { defaultWorkspaceId });

    const deviceCode = randomBytes(32).toString('base64url');
    const hasAcquireLock = typeof this._coordinator?.acquireLock === 'function';
    let userCode = '';
    let reservedViaLock = false;
    for (let attempt = 0; attempt < 16; attempt += 1) {
      const candidate = generateUserCode();
      if (this.byUserCode.has(candidate)) continue;
      if (hasAcquireLock) {
        let reserved;
        try {
          reserved = await this._coordinator.acquireLock(this._userKey(candidate), this.ttlMs, {
            token: JSON.stringify({ deviceCode }),
          });
        } catch {
          throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
        }
        if (reserved?.acquired) {
          userCode = candidate;
          reservedViaLock = true;
          break;
        }
      } else {
        let existing;
        try {
          existing = await this._coordGet(this._userKey(candidate));
        } catch {
          throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
        }
        if (!existing) {
          userCode = candidate;
          break;
        }
      }
    }
    if (!userCode) {
      throw deviceError(503, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }

    const record = this._buildRecord({
      deviceCode,
      userCode,
      clientName,
      agents,
      requestedProfile,
      scopedWs,
      pairedDevice,
      now,
    });

    try {
      const wroteDevice = await this._coordSet(this._deviceKey(deviceCode), record, this.ttlMs);
      if (wroteDevice === false) {
        throw new Error('Coordinator rejected device record write.');
      }
      if (!reservedViaLock) {
        const wroteUser = await this._coordSet(this._userKey(userCode), { deviceCode }, this.ttlMs);
        if (wroteUser === false) {
          throw new Error('Coordinator rejected user code write.');
        }
      }
    } catch {
      await Promise.all([
        this._coordDel(this._deviceKey(deviceCode)),
        this._coordDel(this._userKey(userCode)),
      ]).catch(() => {});
      throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
    }

    this.byDeviceCode.set(deviceCode, record);
    this.byUserCode.set(userCode, record);

    return this._formatStartResponse(record, origin);
  }

  getPendingByUserCode(rawUserCode, { workspaceId = null, clientIp = null } = {}) {
    if (this._coordinator) {
      return this._getPendingByUserCodeCoordinated(rawUserCode, { workspaceId, clientIp });
    }
    const now = Date.now();
    this._prune(now);
    if (!this._consumeIpRateLimit(this._lookupHits, clientIp, MAX_LOOKUP_PER_IP, now)) {
      throw deviceError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }
    const userCode = normalizeUserCode(rawUserCode);
    if (!userCode) return null;
    const rec = this.byUserCode.get(userCode);
    if (!rec || rec.status !== 'pending') return null;
    if (!this._workspaceAllowed(rec, workspaceId)) return null;
    return this._formatPending(rec);
  }

  async _getPendingByUserCodeCoordinated(rawUserCode, { workspaceId = null, clientIp = null } = {}) {
    const now = Date.now();
    this._prune(now);
    if (!(await this._consumeIpRateLimitCoord('lookup', this._lookupHits, clientIp, MAX_LOOKUP_PER_IP, now))) {
      throw deviceError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }
    const userCode = normalizeUserCode(rawUserCode);
    if (!userCode) return null;
    const rec = await this._loadRecordByUserCode(userCode);
    if (!rec || rec.expiresAt <= now || rec.status !== 'pending') return null;
    if (!this._workspaceAllowed(rec, workspaceId)) return null;
    return this._formatPending(rec);
  }

  approveByUserCode(
    rawUserCode,
    { workspaceId = null, userId = 'local', profile = 'all', access = null, selectedAgentIds = null } = {},
  ) {
    if (this._coordinator) {
      return this._approveByUserCodeCoordinated(rawUserCode, {
        workspaceId,
        userId,
        profile,
        access,
        selectedAgentIds,
      });
    }
    this._prune();
    const userCode = normalizeUserCode(rawUserCode);
    const rec = userCode ? this.byUserCode.get(userCode) : null;
    if (!rec || rec.status !== 'pending' || !this._workspaceAllowed(rec, workspaceId)) {
      throw deviceError(404, 'invalid_request', 'This device code is invalid or expired. Start connect again in your terminal.');
    }

    const result = this._applyApproval(rec, { workspaceId, userId, profile, access, selectedAgentIds });
    // Prevent re-lookup or double-approval by userCode once decided.
    this.byUserCode.delete(rec.userCode);

    return result;
  }

  async _approveByUserCodeCoordinated(
    rawUserCode,
    { workspaceId = null, userId = 'local', profile = 'all', access = null, selectedAgentIds = null } = {},
  ) {
    const now = Date.now();
    this._prune(now);
    const userCode = normalizeUserCode(rawUserCode);
    const rec = userCode ? await this._loadRecordByUserCode(userCode) : null;
    if (!rec || rec.expiresAt <= now || rec.status !== 'pending' || !this._workspaceAllowed(rec, workspaceId)) {
      throw deviceError(404, 'invalid_request', 'This device code is invalid or expired. Start connect again in your terminal.');
    }

    const result = this._applyApproval(rec, { workspaceId, userId, profile, access, selectedAgentIds });
    const remainingMs = Math.max(1000, rec.expiresAt - now);
    try {
      const wrote = await this._coordSet(this._deviceKey(rec.deviceCode), rec, remainingMs);
      if (wrote === false) throw new Error('Coordinator rejected approval write.');
    } catch {
      throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
    }
    // Prevent re-lookup or double-approval by userCode once decided.
    this.byUserCode.delete(rec.userCode);
    this.byDeviceCode.set(rec.deviceCode, rec);
    await this._coordDel(this._userKey(rec.userCode)).catch(() => {});

    return result;
  }

  denyByUserCode(rawUserCode, { workspaceId = null } = {}) {
    if (this._coordinator) {
      return this._denyByUserCodeCoordinated(rawUserCode, { workspaceId });
    }
    this._prune();
    const userCode = normalizeUserCode(rawUserCode);
    const rec = userCode ? this.byUserCode.get(userCode) : null;
    if (!rec || rec.status !== 'pending' || !this._workspaceAllowed(rec, workspaceId)) {
      throw deviceError(404, 'invalid_request', 'This device code is invalid or expired.');
    }
    rec.status = 'denied';
    this.byUserCode.delete(rec.userCode);
    return { denied: true };
  }

  async _denyByUserCodeCoordinated(rawUserCode, { workspaceId = null } = {}) {
    const now = Date.now();
    this._prune(now);
    const userCode = normalizeUserCode(rawUserCode);
    const rec = userCode ? await this._loadRecordByUserCode(userCode) : null;
    if (!rec || rec.expiresAt <= now || rec.status !== 'pending' || !this._workspaceAllowed(rec, workspaceId)) {
      throw deviceError(404, 'invalid_request', 'This device code is invalid or expired.');
    }
    rec.status = 'denied';
    const remainingMs = Math.max(1000, rec.expiresAt - now);
    try {
      const wrote = await this._coordSet(this._deviceKey(rec.deviceCode), rec, remainingMs);
      if (wrote === false) throw new Error('Coordinator rejected denial write.');
    } catch {
      throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
    }
    this.byUserCode.delete(rec.userCode);
    this.byDeviceCode.set(rec.deviceCode, rec);
    await this._coordDel(this._userKey(rec.userCode)).catch(() => {});
    return { denied: true };
  }

  pollDeviceToken(params, { expectedWorkspaceId = null } = {}) {
    if (this._coordinator) {
      return this._pollDeviceTokenCoordinated(params, { expectedWorkspaceId });
    }
    const now = Date.now();
    this._prune(now);
    const grantType = String(params?.grant_type || '');
    if (grantType !== 'urn:ietf:params:oauth:grant-type:device_code') {
      throw deviceError(
        400,
        'unsupported_grant_type',
        'Only grant_type=urn:ietf:params:oauth:grant-type:device_code is supported.',
      );
    }
    const deviceCode = String(params?.device_code || '').trim();
    if (!deviceCode) {
      throw deviceError(400, 'invalid_request', 'device_code is required.');
    }
    const rec = this.byDeviceCode.get(deviceCode);
    if (!rec || rec.expiresAt <= now) {
      if (rec) {
        this.byDeviceCode.delete(deviceCode);
        this.byUserCode.delete(rec.userCode);
      }
      throw deviceError(400, 'expired_token', 'Device code has expired. Start connect again.');
    }
    if (expectedWorkspaceId !== null && rec.targetWorkspaceId !== null && rec.targetWorkspaceId !== expectedWorkspaceId) {
      throw deviceError(400, 'invalid_grant', 'Device code does not match this workspace.');
    }
    if (rec.status === 'denied') {
      this.byDeviceCode.delete(deviceCode);
      this.byUserCode.delete(rec.userCode);
      throw deviceError(400, 'access_denied', 'The user declined the device connection request.');
    }
    if (rec.status === 'pending') {
      if (rec.lastPollAt > 0 && now - rec.lastPollAt < this.minPollSpacingMs) {
        rec.intervalSec = Math.min(rec.intervalSec + 2, 15);
        rec.lastPollAt = now;
        throw deviceError(400, 'slow_down', 'Polling too quickly; wait before retrying.', {
          interval: rec.intervalSec,
        });
      }
      rec.lastPollAt = now;
      throw deviceError(400, 'authorization_pending', 'Waiting for owner approval in Loop.');
    }
    if (expectedWorkspaceId !== null && rec.approvedWorkspaceId !== expectedWorkspaceId) {
      this.byDeviceCode.delete(deviceCode);
      throw deviceError(400, 'invalid_grant', 'Device code does not match this workspace.');
    }

    // Consume atomically (single-use).
    this.byDeviceCode.delete(deviceCode);
    this.byUserCode.delete(rec.userCode);

    return this._formatGrant(rec);
  }

  async _pollDeviceTokenCoordinated(params, { expectedWorkspaceId = null } = {}) {
    const now = Date.now();
    this._prune(now);
    const grantType = String(params?.grant_type || '');
    if (grantType !== 'urn:ietf:params:oauth:grant-type:device_code') {
      throw deviceError(
        400,
        'unsupported_grant_type',
        'Only grant_type=urn:ietf:params:oauth:grant-type:device_code is supported.',
      );
    }
    const deviceCode = String(params?.device_code || '').trim();
    if (!deviceCode) {
      throw deviceError(400, 'invalid_request', 'device_code is required.');
    }
    const rec = await this._loadRecordByDeviceCode(deviceCode);
    if (!rec || rec.expiresAt <= now) {
      if (rec) {
        this.byDeviceCode.delete(deviceCode);
        this.byUserCode.delete(rec.userCode);
        await Promise.all([
          this._coordDel(this._deviceKey(deviceCode)),
          this._coordDel(this._userKey(rec.userCode)),
          this._coordDel(this._pollKey(deviceCode)),
        ]).catch(() => {});
      }
      throw deviceError(400, 'expired_token', 'Device code has expired. Start connect again.');
    }
    if (expectedWorkspaceId !== null && rec.targetWorkspaceId !== null && rec.targetWorkspaceId !== expectedWorkspaceId) {
      throw deviceError(400, 'invalid_grant', 'Device code does not match this workspace.');
    }
    if (rec.status === 'denied') {
      this.byDeviceCode.delete(deviceCode);
      this.byUserCode.delete(rec.userCode);
      await Promise.all([
        this._coordDel(this._deviceKey(deviceCode)),
        this._coordDel(this._userKey(rec.userCode)),
        this._coordDel(this._pollKey(deviceCode)),
      ]).catch(() => {});
      throw deviceError(400, 'access_denied', 'The user declined the device connection request.');
    }
    if (rec.status === 'pending') {
      // Track poll spacing in a separate coordinator key so polling NEVER overwrites deviceKey
      // (which could otherwise clobber a concurrent approved/denied transition on another replica).
      const remainingMs = Math.max(1000, rec.expiresAt - now);
      const pollKey = this._pollKey(deviceCode);
      let pollState = null;
      try {
        pollState = await this._coordGet(pollKey);
      } catch {
        pollState = null;
      }
      const prevLastPollAt = Number(pollState?.lastPollAt) || rec.lastPollAt || 0;
      const prevIntervalSec = Number(pollState?.intervalSec) || rec.intervalSec || this.pollIntervalSec;
      if (prevLastPollAt > 0 && now - prevLastPollAt < this.minPollSpacingMs) {
        const nextIntervalSec = Math.min(prevIntervalSec + 2, 15);
        rec.intervalSec = nextIntervalSec;
        rec.lastPollAt = now;
        await this._coordSet(pollKey, { lastPollAt: now, intervalSec: nextIntervalSec }, remainingMs).catch(() => {});
        throw deviceError(400, 'slow_down', 'Polling too quickly; wait before retrying.', {
          interval: nextIntervalSec,
        });
      }
      rec.lastPollAt = now;
      rec.intervalSec = prevIntervalSec;
      await this._coordSet(pollKey, { lastPollAt: now, intervalSec: prevIntervalSec }, remainingMs).catch(() => {});
      throw deviceError(400, 'authorization_pending', 'Waiting for owner approval in Loop.');
    }
    if (expectedWorkspaceId !== null && rec.approvedWorkspaceId !== expectedWorkspaceId) {
      this.byDeviceCode.delete(deviceCode);
      await Promise.all([
        this._coordDel(this._deviceKey(deviceCode)),
        this._coordDel(this._pollKey(deviceCode)),
      ]).catch(() => {});
      throw deviceError(400, 'invalid_grant', 'Device code does not match this workspace.');
    }

    // Consume atomically across replicas (single-use via getDel). Fail closed on coordinator error.
    let consumed = null;
    try {
      consumed = await this._coordGetDel(this._deviceKey(deviceCode));
    } catch {
      throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
    }
    this.byDeviceCode.delete(deviceCode);
    this.byUserCode.delete(rec.userCode);
    await Promise.all([
      this._coordDel(this._userKey(rec.userCode)),
      this._coordDel(this._pollKey(deviceCode)),
    ]).catch(() => {});

    if (!consumed || typeof consumed !== 'object' || consumed.status !== 'approved') {
      throw deviceError(400, 'expired_token', 'Device code has expired. Start connect again.');
    }
    if (expectedWorkspaceId !== null && consumed.approvedWorkspaceId !== expectedWorkspaceId) {
      throw deviceError(400, 'invalid_grant', 'Device code does not match this workspace.');
    }

    return this._formatGrant(consumed);
  }
}
