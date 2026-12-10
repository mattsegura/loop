// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// RFC 8628-style Device Authorization Grant server for Loop.
// Lets a CLI (`scripts/connect-agents.mjs` / `curl .../connect.mjs | node`) connect one or many
// local agents to Local Loop or Hosted Loop (`useloop.sh`) with zero localhost callback server
// and zero browser-to-localhost redirects: both CLI and browser talk outbound to Loop.

import { MEMORY_ACCESS, isMemoryAccess, normalizeMemoryAccess } from './memory.mjs';
import { modulesRefusal, mountsRefusal, storedModules, storedMounts } from './access-fields.mjs';
import { createHash, randomBytes } from 'node:crypto';
import { INSTALLABLE_HARNESSES } from './agent-installer.mjs';
import {
  MAX_ALLOW_CHARS,
  MAX_CLI_ALLOW,
  MAX_NAME_CHARS,
  MAX_PROGRAM_CHARS,
  MAX_TIMEOUT_S,
  SHARE_REMOTE_ACCESS,
  SHARE_WHITESPACE_RE,
  UNSAFE_SHARE_TEXT,
  isBlockedCliProgram,
  isWindowsUncPath,
  withinSharePermissions,
} from './cli-tool.mjs';
import { fingerprintPublicKey } from './loop-connect.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from './profiles.mjs';

// The `confirmedDeviceId` of a computer that Loop does not have: it replaces none.
export const JOIN_AS_NEW_DEVICE = Symbol('join-as-new-device');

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

// A command-line program that a computer asks to share (`share_cli`, from `loop share <cli>`). The owner
// reads the program and its file on the sign-in screen, so each text must show as it is: no control
// character, and no character that hides or turns text (zero width, direction marks).
export { SHARE_REMOTE_ACCESS };
const DEFAULT_SHARE_REMOTE_ACCESS = 'ask_approval';
const MAX_SHARE_ALLOW = MAX_CLI_ALLOW;
const SHARE_CLI_KEYS = new Set([
  'program',
  'resolvedPath',
  'resolved_path',
  'name',
  'allow',
  'remoteAccess',
  'remote_access',
  'description',
  'timeoutS',
  'timeout_s',
  'timeout',
]);

function shareText(raw, label, { max, required = false } = {}) {
  if (raw === undefined || raw === null) {
    if (required) throw deviceError(400, 'invalid_request', `share_cli.${label} is required.`);
    return '';
  }
  if (typeof raw !== 'string') {
    throw deviceError(400, 'invalid_request', `share_cli.${label} must be a string.`);
  }
  if (UNSAFE_SHARE_TEXT.test(raw)) throw deviceError(400, 'invalid_request', `share_cli.${label} has a control character.`);
  const clean = raw.trim();
  if (!clean) {
    if (required) throw deviceError(400, 'invalid_request', `share_cli.${label} is required.`);
    return '';
  }
  if (clean.length > max) {
    throw deviceError(400, 'invalid_request', `share_cli.${label} must be ${max} characters or fewer.`);
  }
  return clean;
}

function normalizeShareRemoteAccess(raw, fallback, label = 'share_cli.remoteAccess') {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== 'string' || !SHARE_REMOTE_ACCESS.includes(raw)) {
    throw deviceError(400, 'invalid_request', `${label} must be ${SHARE_REMOTE_ACCESS.map((v) => `"${v}"`).join(', ')}.`);
  }
  return raw;
}

function normalizeShareAllow(raw, label = 'share_cli.allow') {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw deviceError(400, 'invalid_request', `${label} must be a list of strings.`);
  if (raw.length > MAX_SHARE_ALLOW) {
    throw deviceError(400, 'invalid_request', `${label} can have ${MAX_SHARE_ALLOW} items at most.`);
  }
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (typeof item !== 'string') throw deviceError(400, 'invalid_request', `Invalid entry in ${label}.`);
    const clean = item.trim().replace(SHARE_WHITESPACE_RE, ' ');
    if (!clean || clean.length > MAX_ALLOW_CHARS || UNSAFE_SHARE_TEXT.test(item) || clean.includes('{{') || clean.includes('}}')) {
      throw deviceError(400, 'invalid_request', `Invalid entry in ${label}.`);
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

/** The `share_cli` of a request, checked and in one form, or null when the request has none. */
function normalizeShareCli(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw deviceError(400, 'invalid_request', 'share_cli must be an object.');
  }
  for (const key of Object.keys(raw)) {
    if (!SHARE_CLI_KEYS.has(key)) throw deviceError(400, 'invalid_request', `Unsupported share_cli field "${key}".`);
  }
  const program = shareText(raw.program, 'program', { max: MAX_PROGRAM_CHARS, required: true });
  const resolvedPath = shareText(raw.resolvedPath ?? raw.resolved_path, 'resolvedPath', { max: MAX_PROGRAM_CHARS, required: true });
  if (program.includes('{{') || program.includes('}}') || resolvedPath.includes('{{') || resolvedPath.includes('}}')) {
    throw deviceError(400, 'invalid_request', 'share_cli program and resolvedPath cannot contain template markers.');
  }
  if (isWindowsUncPath(program) || isWindowsUncPath(resolvedPath)) {
    throw deviceError(400, 'invalid_request', 'share_cli paths cannot use Windows UNC paths.');
  }
  // Fail closed: a shell or an interpreter as the program gives an agent any command (lib/cli-tool.mjs).
  // The name and the file are checked apart, so that "git" with the file /bin/bash does not pass.
  for (const candidate of [program, resolvedPath]) {
    if (isBlockedCliProgram(candidate)) {
      const shown = (candidate.split(/[\\/]/).pop() || candidate).slice(0, 60);
      throw deviceError(
        400,
        'blocked_cli_program',
        `"${shown}" is a shell or a script interpreter. Loop does not share it: it would let an agent run any command on that computer.`,
      );
    }
  }
  // The requesting computer can run a different OS from the approval server.
  const windowsPath = /^[A-Za-z]:[\\/]/.test(resolvedPath);
  if (!resolvedPath.startsWith('/') && !windowsPath) throw deviceError(400, 'invalid_request', 'share_cli.resolvedPath must be absolute.');
  if (/[\\/]/.test(program) && program !== resolvedPath) throw deviceError(400, 'invalid_request', 'share_cli.program must be a name or the resolved path.');
  const parts = resolvedPath.split(windowsPath ? /[\\/]/ : '/');
  const file = parts.at(-1);
  if (!file || parts.includes('.') || parts.includes('..')) throw deviceError(400, 'invalid_request', 'share_cli.resolvedPath must name a file without traversal.');
  const matches = windowsPath
    ? [program, `${program}.exe`, `${program}.com`].some((name) => name.toLowerCase() === file.toLowerCase())
    : file === program;
  if (!matches && program !== resolvedPath) throw deviceError(400, 'invalid_request', 'share_cli.program must match the executable name.');
  const name = shareText(raw.name, 'name', { max: MAX_NAME_CHARS }) || program.slice(0, MAX_NAME_CHARS);
  const allow = normalizeShareAllow(raw.allow);
  const remoteAccess = normalizeShareRemoteAccess(raw.remoteAccess ?? raw.remote_access, DEFAULT_SHARE_REMOTE_ACCESS);
  const description = shareText(raw.description, 'description', { max: 300 });
  const rawTimeout = raw.timeoutS ?? raw.timeout_s ?? raw.timeout;
  let timeoutS = null;
  if (rawTimeout !== undefined && rawTimeout !== null) {
    if (!Number.isInteger(rawTimeout) || rawTimeout < 1 || rawTimeout > MAX_TIMEOUT_S) {
      throw deviceError(400, 'invalid_request', `share_cli.timeoutS must be a whole number of seconds from 1 to ${MAX_TIMEOUT_S}.`);
    }
    timeoutS = rawTimeout;
  }
  return { program, resolvedPath, name, allow, remoteAccess, description, ...(timeoutS ? { timeoutS } : {}) };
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
    if (typeof this._coordinator.getDel !== 'function') {
      throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
    }
    return this._coordinator.getDel(key);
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

  _prepareStartPayload(body, { defaultWorkspaceId = null, pairedDevice = null } = {}) {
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
    const shareCli = normalizeShareCli(payload.share_cli ?? payload.shareCli);
    // CLI share requests never issue agent tokens in the same consent step (prevents consent-phishing).
    let agents;
    if (shareCli) {
      const noAgents = payload.agents === undefined || payload.agents === null
        || (Array.isArray(payload.agents) && payload.agents.length === 0);
      if (!noAgents) {
        throw deviceError(400, 'invalid_request', 'CLI share requests cannot also request agent tokens.');
      }
      agents = [];
    } else {
      agents = normalizeRequestedAgents(payload.agents, clientName);
    }
    let requestedProfile = '';
    if (typeof payload.profile === 'string' && payload.profile.trim()) {
      if (PROFILE_CONTROL_RE.test(payload.profile)) {
        throw deviceError(400, 'invalid_request', 'Profile must be a valid string without control characters.');
      }
      const clean = normalizeProfileTag(payload.profile);
      if (clean && clean !== 'all') requestedProfile = clean;
    }
    // Pairing intent must be declared upfront so the owner sees and approves it on the sign-in screen.
    let pairRequest = null;
    if (!pairedDevice && payload.pair_computer === true) {
      const deviceName = cleanLabel(payload.device_name || payload.deviceName || clientName, 'This Computer', 80);
      const platform = typeof payload.device_platform === 'string' && payload.device_platform.trim()
        ? cleanLabel(payload.device_platform, '', 40)
        : '';
      let publicKeyPem = null;
      if (typeof payload.device_public_key === 'string' && payload.device_public_key.trim()) {
        const trimmedKey = payload.device_public_key.trim();
        if (!trimmedKey.includes('BEGIN PUBLIC KEY') || trimmedKey.length > 2048) {
          throw deviceError(400, 'invalid_request', 'Invalid device_public_key.');
        }
        publicKeyPem = trimmedKey;
      }
      const rawDevId = typeof payload.device_id === 'string' ? payload.device_id.trim() : '';
      const existingDeviceId = /^dev_[0-9a-f]{16}$/.test(rawDevId) ? rawDevId : null;
      pairRequest = { deviceName, platform, publicKeyPem, existingDeviceId };
    }
    return { scopedWs, clientName, agents, requestedProfile, pairRequest, shareCli };
  }

  _buildRecord({ deviceCode, userCode, clientName, agents, requestedProfile, scopedWs, pairedDevice, pairRequest = null, shareCli = null, now }) {
    return {
      deviceCode,
      userCode,
      clientName,
      agents,
      requestedProfile,
      targetWorkspaceId: scopedWs,
      pairedDevice,
      pairRequest: pairRequest || null,
      pairApproved: false,
      shareCli: shareCli || null,
      shareApproved: null,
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
      // What the owner must see before a computer joins: its name and system, its key, and the computer it takes the
      // place of.
      ...(rec.pairRequest
        ? {
            pairRequest: {
              deviceName: rec.pairRequest.deviceName,
              platform: rec.pairRequest.platform || '',
              keyFingerprint: fingerprintPublicKey(rec.pairRequest.publicKeyPem),
              existingDeviceId: rec.pairRequest.existingDeviceId || null,
            },
          }
        : {}),
      // With a program to share, the page also says which paired computer asks.
      ...(rec.shareCli
        ? {
            shareCli: { ...rec.shareCli, allow: [...rec.shareCli.allow] },
            ...(rec.pairedDevice ? { pairedDevice: rec.pairedDevice } : {}),
          }
        : {}),
      targetWorkspaceId: rec.targetWorkspaceId,
      expiresAt: rec.expiresAt,
    };
  }

  _applyApproval(rec, {
    workspaceId = null,
    userId = 'local',
    profile = 'all',
    access = null,
    selectedAgentIds = null,
    approvePair = false,
    confirmedDeviceId = null,
    approveShareCli = false,
    shareRemoteAccess = undefined,
    shareAllow = undefined,
  } = {}) {
    let approvedProfile = 'all';
    if (profile !== undefined && profile !== null && profile !== '') {
      if (typeof profile !== 'string' || PROFILE_CONTROL_RE.test(profile)) {
        throw deviceError(400, 'invalid_request', 'Profile must be a valid string without control characters.');
      }
      approvedProfile = normalizeProfileTag(profile) || 'all';
    }

    let approvedAccess = validateAccessGrant(access);

    // Fail closed: a request that shares a program needs the owner's own yes to that share. The owner
    // can change who can run it and which commands; without a change, the request's values stay.
    let shareApproved = null;
    if (rec.shareCli) {
      if (approveShareCli !== true) {
        throw deviceError(400, 'invalid_request', 'This request shares a program. It needs your approval of that share (approveShareCli).');
      }
      if (!rec.pairedDevice && rec.pairRequest && approvePair !== true) {
        throw deviceError(400, 'invalid_request', 'Sharing a program from an unpaired computer also requires approving computer pairing.');
      }
      const remoteAccess = normalizeShareRemoteAccess(shareRemoteAccess, rec.shareCli.remoteAccess, 'shareRemoteAccess');
      const allow = shareAllow === undefined || shareAllow === null
        ? [...rec.shareCli.allow]
        : normalizeShareAllow(shareAllow, 'shareAllow');
      if (!withinSharePermissions(rec.shareCli, { remoteAccess, allow })) {
        throw deviceError(400, 'invalid_request', 'The requested changes exceed the permissions offered by the computer.');
      }
      shareApproved = {
        approved: true,
        program: rec.shareCli.program,
        resolvedPath: rec.shareCli.resolvedPath,
        name: rec.shareCli.name,
        allow,
        remoteAccess,
        description: rec.shareCli.description,
        ...(rec.shareCli.timeoutS ? { timeoutS: rec.shareCli.timeoutS } : {}),
      };
    }
    // A share with no agent issues no key, so no Profile and no limits apply to it. That also keeps
    // the pairing of the computer possible in the same step (pairing needs all of the Loop).
    const shareOnly = Boolean(rec.shareCli) && rec.agents.length === 0;
    if (shareOnly) {
      approvedProfile = 'all';
      approvedAccess = null;
    }

    let approvedAgents = rec.agents;
    if (Array.isArray(selectedAgentIds) && !shareOnly) {
      const wanted = new Set(selectedAgentIds.map((id) => String(id || '').trim().toLowerCase()));
      approvedAgents = rec.agents.filter((a) => wanted.has(a.id));
      if (approvedAgents.length === 0) {
        throw deviceError(400, 'invalid_request', 'Select at least one agent to connect.');
      }
    }

    const pairApproved = Boolean(rec.pairRequest && !rec.pairedDevice && approvePair === true);
    // Fail closed: this computer takes the place of one that Loop has already, so the owner names that computer.
    // JOIN_AS_NEW_DEVICE (from the route, never from the page): Loop does not have that computer, so this one
    // joins as a new one.
    const replacedDeviceId = pairApproved ? rec.pairRequest.existingDeviceId || null : null;
    if (replacedDeviceId && confirmedDeviceId !== JOIN_AS_NEW_DEVICE && confirmedDeviceId !== replacedDeviceId) {
      throw deviceError(409, 'invalid_request', 'This sign-in replaces a computer that Loop has already. Confirm that computer, or connect without it.', { code: 'CONFIRM_DEVICE_REPLACE' });
    }
    if (replacedDeviceId && confirmedDeviceId === JOIN_AS_NEW_DEVICE) rec.pairRequest = { ...rec.pairRequest, existingDeviceId: null };

    rec.status = 'approved';
    rec.approvedWorkspaceId = workspaceId ?? null;
    rec.approvedUserId = userId;
    rec.approvedProfile = approvedProfile;
    rec.approvedAccess = approvedAccess;
    rec.approvedAgents = approvedAgents.map((a) => ({ id: a.id, name: a.name }));
    rec.pairApproved = pairApproved;
    rec.shareApproved = shareApproved;
    return {
      approved: true,
      userCode: rec.userCode,
      clientName: rec.clientName,
      agents: rec.approvedAgents,
      pairApproved: rec.pairApproved,
      ...(shareApproved ? { shareApproved: { ...shareApproved, allow: [...shareApproved.allow] } } : {}),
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
      pairApproved: Boolean(rec.pairApproved),
      ...(rec.pairApproved && rec.pairRequest ? { pairRequest: rec.pairRequest } : {}),
      ...(rec.shareApproved?.approved === true ? { shareApproved: rec.shareApproved, shareUserCode: rec.userCode } : {}),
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
    const { scopedWs, clientName, agents, requestedProfile, pairRequest, shareCli } = this._prepareStartPayload(body, { defaultWorkspaceId, pairedDevice });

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
      pairRequest,
      shareCli,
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
    const { scopedWs, clientName, agents, requestedProfile, pairRequest, shareCli } = this._prepareStartPayload(body, { defaultWorkspaceId, pairedDevice });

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
      pairRequest,
      shareCli,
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
    {
      workspaceId = null,
      userId = 'local',
      profile = 'all',
      access = null,
      selectedAgentIds = null,
      approvePair = false,
      confirmedDeviceId = null,
      approveShareCli = false,
      shareRemoteAccess = undefined,
      shareAllow = undefined,
    } = {},
  ) {
    if (this._coordinator) {
      return this._approveByUserCodeCoordinated(rawUserCode, {
        workspaceId,
        userId,
        profile,
        access,
        selectedAgentIds,
        approvePair,
        confirmedDeviceId,
        approveShareCli,
        shareRemoteAccess,
        shareAllow,
      });
    }
    this._prune();
    const userCode = normalizeUserCode(rawUserCode);
    const rec = userCode ? this.byUserCode.get(userCode) : null;
    if (!rec || rec.status !== 'pending' || !this._workspaceAllowed(rec, workspaceId)) {
      throw deviceError(404, 'invalid_request', 'This device code is invalid or expired. Start connect again in your terminal.');
    }

    const result = this._applyApproval(rec, {
      workspaceId,
      userId,
      profile,
      access,
      selectedAgentIds,
      approvePair,
      confirmedDeviceId,
      approveShareCli,
      shareRemoteAccess,
      shareAllow,
    });
    // Prevent re-lookup or double-approval by userCode once decided.
    this.byUserCode.delete(rec.userCode);

    return result;
  }

  async _approveByUserCodeCoordinated(
    rawUserCode,
    {
      workspaceId = null,
      userId = 'local',
      profile = 'all',
      access = null,
      selectedAgentIds = null,
      approvePair = false,
      confirmedDeviceId = null,
      approveShareCli = false,
      shareRemoteAccess = undefined,
      shareAllow = undefined,
    } = {},
  ) {
    const now = Date.now();
    this._prune(now);
    const userCode = normalizeUserCode(rawUserCode);
    const rec = userCode ? await this._loadRecordByUserCode(userCode) : null;
    if (!rec || rec.expiresAt <= now || rec.status !== 'pending' || !this._workspaceAllowed(rec, workspaceId)) {
      throw deviceError(404, 'invalid_request', 'This device code is invalid or expired. Start connect again in your terminal.');
    }

    const next = { ...rec };
    const result = this._applyApproval(next, {
      workspaceId,
      userId,
      profile,
      access,
      selectedAgentIds,
      approvePair,
      confirmedDeviceId,
      approveShareCli,
      shareRemoteAccess,
      shareAllow,
    });
    await this._saveCoordinatedDecision(next);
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
    await this._saveCoordinatedDecision({ ...rec, status: 'denied' });
    return { denied: true };
  }

  async _saveCoordinatedDecision(next) {
    let wrote;
    try {
      wrote = await this._coordinator.setJsonIf(this._deviceKey(next.deviceCode), 'status', 'pending', next, {
        deleteKey: this._userKey(next.userCode),
      });
      if (typeof wrote !== 'boolean') throw new Error('Invalid coordinator response.');
    } catch {
      throw deviceError(503, 'temporarily_unavailable', 'Device sign-in service is temporarily unavailable. Try again shortly.');
    }
    if (!wrote) throw deviceError(409, 'invalid_request', 'This device code has already been decided or expired.');
    this.byUserCode.delete(next.userCode);
    this.byDeviceCode.set(next.deviceCode, next);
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
