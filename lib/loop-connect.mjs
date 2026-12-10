// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop Connect local client and shared relay protocol helpers.
// Hosted relay broker (`LoopConnectServer`) lives in the private `cloud/loop-connect-server.mjs` module.
//
// Free Local Loop never loads a token or starts any background network activity until the owner
// explicitly pairs the device with Loop Connect.

import { PolicyStore } from './policies.mjs';
import { isApiTransport, transportInfo } from './transports.mjs';
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import { readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { atomicWriteFile, createWriteQueue } from './json-file-store.mjs';
import { isLoopbackHostname } from './outbound-policy.mjs';
import { assertPersonalConnection } from './personal-upstreams.mjs';
import { connectionMatchesProfile, normalizeItemProfiles, normalizeProfileTag } from './profiles.mjs';
import { memoryPinnedBy } from './context-names.mjs';
import { unsharedFrom } from './memory.mjs';
import { connectionSecretKeys, maskSecrets } from './secret-refs.mjs';
import { isValidSlug } from './skills.mjs';
import { checkCredentialUse, credentialsOfConnectionCall, normalizeCredential } from './credential-modes.mjs';
import { isSharedConnection } from './shared-connection.mjs';
import { isToolEnabled } from './tool-enabled.mjs';
import {
  CONNECT_ENVELOPE_KEY_VAULT_KEY,
  createRelayEnvelopeVerifier,
} from './relay-envelope.mjs';
import {
  LocalInstallStore,
  ToolSetupError,
  ToolSetupStore,
  analyzeStdioPortability,
  defaultRemoteAccessFor,
  normalizeInstallSpec,
  slugifySetupId,
  validateDeviceNetworkConfig,
  validateRemoteAccess,
} from './tool-setups.mjs';

export const CONNECT_TOKEN_VAULT_KEY = '__loop_connect_token';
// What the `loop` command on this computer can do with its key file in place of an owner session
// (LoopConnectClient.handleCliHttp): pair this computer, read if it is paired, and start a sign-in of agents.
const LOCAL_CLI_ROUTES = new Set([
  'POST /api/local/connect/device-grant',
  'POST /api/local/connect/link',
  'POST /api/local/connect/complete-link',
  'GET /api/local/connect/pair-info',
  'GET /api/local/connect/status',
  'GET /api/local/connect',
]);
// The jobs that Loop can ask a paired computer to do for its owner (LoopConnectClient.runComputerJob).
export const COMPUTER_JOB_KINDS = new Set(['agents_scan', 'agents_install', 'import_scan', 'import_apply', 'copy_to_loop']);
// A file in the data folder that only the user of this computer can read. The `loop` command reads it to prove
// to the Loop on this computer that it runs on this computer (scripts/connect-agents.mjs).
export const LOCAL_CLI_KEY_FILE = 'local-cli.key';
export const DEVICE_PRIV_VAULT_KEY = '__loop_device_ed25519_priv';
export const DEVICE_PUB_VAULT_KEY = '__loop_device_ed25519_pub';
export const RELAY_URL_PREFIX = 'https://relay.useloop.sh/d/';
export const CLOUD_ROUTE_URL_PREFIX = 'https://cloud.useloop.sh/c/';
const RELAY_URL_RE = /^https:\/\/relay\.useloop\.sh\/d\/(dev_[0-9a-f]{16})\/([a-z0-9][a-z0-9_]*)$/i;
const CLOUD_ROUTE_URL_RE = /^https:\/\/cloud\.useloop\.sh\/c\/([a-z0-9][a-z0-9_]*)$/i;
const DEVICE_SIG_WINDOW_MS = 5 * 60 * 1000;

// least every 15 s, and it knows the time in memory (`_devicePulse`), not only from the disk.
export const RELAY_HEARTBEAT_MS = 15_000;

// The paired computer (LoopConnectClient). Its poll gets an answer within the wait time: much later than
// that, the connection is dead. After a sleep the clock shows more time than a timer counts.
const RELAY_POLL_SLACK_MS = 8_000;
const RELAY_WAKE_CHECK_MS = 5_000;
const RELAY_WAKE_GAP_MS = 15_000;
const RELAY_REQUEST_TIMEOUT_MS = 15_000;

export const ALLOWED_IMPORT_TRANSPORTS = new Set(['http', 'sse', 'rest', 'openapi']);
export const MAX_IMPORT_SKILL_BYTES = 512 * 1024;
const MAX_IMPORT_SKILLS_TOTAL_BYTES = 4 * 1024 * 1024;

// Old row rules (removed in the revamp) still mark a connection that stays closed to guests: it never leaves this Loop.
export function hasRowRules(conn) {
  return conn?.rowRules !== undefined && conn?.rowRules !== null;
}

export function isSafeSkillRelPath(relPath) {
  if (typeof relPath !== 'string' || !relPath || relPath.length > 512) return false;
  if (relPath.includes('\0') || relPath.includes('\\') || relPath.startsWith('/')) return false;
  const segments = relPath.split('/');
  return !segments.some((seg) => !seg || seg === '.' || seg === '..');
}

export function isGuestHeldCredential() {
  return false;
}

export const executionComputer = new AsyncLocalStorage();

export function withAgentComputer(options, run) {
  const bound = options.agent?.oauthClientId?.match(/^paired:(dev_[a-f0-9]{16}):/)?.[1] || null;
  return executionComputer.run({ bound, target: bound || options.executionDevice || null }, run);
}

export function isAgentsComputer(conn) {
  const id = parseRelayUrl(conn?.url)?.deviceId;
  return Boolean(id && executionComputer.getStore()?.bound === id);
}

// The computer that the agent of this call signed in from (a device id), or null: an agent with no computer
// (the web, a phone, a sign-in that Loop could not tie to a computer) counts as a different computer.
export function agentsComputerId() {
  return executionComputer.getStore()?.bound || null;
}

// The levels of "Other computers", from the most open to the most closed.
const ACCESS_RANK = Object.freeze({ remote_auto: 0, ask_approval: 1, local_only: 2 });

// The stricter of two levels. A level that is missing or not known does not count.
export function stricterRemoteAccess(a, b) {
  const ra = Object.hasOwn(ACCESS_RANK, a) ? ACCESS_RANK[a] : -1;
  const rb = Object.hasOwn(ACCESS_RANK, b) ? ACCESS_RANK[b] : -1;
  if (ra < 0 && rb < 0) return null;
  return ra >= rb ? a : b;
}

// Which accounts of this computer go to Loop (the device catalog) and take calls that come through Loop: each
// account that runs here, with a key that stays here. Not a relay record or a cloud route (they do not run
// here), not an account that somebody lends, not a friend's account (only the agents that the owner chose use
// it) and not the credential of a guest.
export function runsThroughLoop(conn) {
  if (!conn || typeof conn !== 'object') return false;
  if (parseRelayUrl(conn.url) || parseCloudRouteUrl(conn.url) || conn.home === 'cloud') return false;
  if (isSharedConnection(conn) || conn.explicitAgentsOnly === true || isGuestHeldCredential(conn.credential)) return false;
  const transport = String(conn.transport || (conn.command ? 'stdio' : 'http')).toLowerCase();
  return Boolean(transportInfo(transport));
}

// Who made a call that came through Loop, as the credential rules of this computer read it
// (lib/credential-modes.mjs). Loop sends only the kind: an agent id or a member id of Loop means nothing in the
// Vault of this computer, so an Agent credential and a Guest credential never pass. A call with no kind (an
// older Loop) is "unknown": it uses only Workspace credentials.
const RELAY_CALLER_KINDS = new Set(['owner_session', 'owners_agent', 'owner_click', 'loop', 'guests_agent', 'other_person']);

export function relayCallerOf(raw) {
  const kind = raw && typeof raw === 'object' && typeof raw.kind === 'string' && RELAY_CALLER_KINDS.has(raw.kind) ? raw.kind : 'unknown';
  return { kind, agentId: null, ...(raw && typeof raw === 'object' && raw.lowTrust === true ? { lowTrust: true } : {}) };
}

// The refusal for a call through Loop that may not use a credential of this computer, or null when it may.
async function relayCredentialRefusal(vault, conn, args, rawCaller) {
  const use = checkCredentialUse(relayCallerOf(rawCaller), await credentialsOfConnectionCall(vault, conn, args || {}));
  if (!use.ok) return use.message;
  if (use.stepUp) return `${use.stepUp} needs the yes of the owner on this computer for each use. A call that comes through Loop cannot give it.`;
  return null;
}

// The address of an account for the owner's page: the host only. Some servers keep a key in the path or in the
// query of their address, so a path, a query, a fragment, a user name and a password never leave this computer.
export function displayAddressOf(conn) {
  const raw = typeof conn?.url === 'string' ? conn.url.trim() : '';
  if (!raw) return '';
  try {
    const u = new URL(raw.replace(/\{\{[^}]*\}\}/g, 'x'));
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return `${u.protocol}//${u.host}`.slice(0, 200);
  } catch {
    return '';
  }
}

export class LoopConnectError extends Error {
  constructor(message, status = 400, code = 'LOOP_CONNECT_ERROR', extra = {}) {
    super(message);
    this.name = 'LoopConnectError';
    this.status = status;
    this.code = code;
    this.publicMessage = message;
    Object.assign(this, extra);
  }
}

export function buildRelayUrl(deviceId, connId) {
  return `${RELAY_URL_PREFIX}${deviceId}/${connId}`;
}

export function parseRelayUrl(url) {
  if (typeof url !== 'string') return null;
  const m = RELAY_URL_RE.exec(url.trim());
  if (!m) return null;
  return { deviceId: m[1].toLowerCase(), connId: m[2] };
}

export function isRelayConnection(conn) {
  if (!conn || typeof conn !== 'object') return false;
  const transport = conn.transport ?? conn.type ?? 'http';
  if (transport !== 'http') return false;
  return parseRelayUrl(conn.url) !== null;
}

export function buildCloudRouteUrl(cloudConnId) {
  return `${CLOUD_ROUTE_URL_PREFIX}${cloudConnId}`;
}

export function parseCloudRouteUrl(url) {
  if (typeof url !== 'string') return null;
  const m = CLOUD_ROUTE_URL_RE.exec(url.trim());
  if (!m) return null;
  return { cloudConnId: m[1].toLowerCase() };
}

export function isCloudRouteConnection(conn) {
  if (!conn || typeof conn !== 'object') return false;
  return conn.home === 'cloud' && parseCloudRouteUrl(conn.url) !== null;
}

// The id a Loop store gives a new connection of this name (slugify in lib/store.mjs: at most 40 characters).
function connectionSlugOfName(name) {
  const collapsed = String(name || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');
  return collapsed.slice(0, 40).replace(/^_+|_+$/g, '');
}

// The name of the Loop copy of a connection: "<name> (Loop)", short enough that its id keeps the "_loop" end.
// Loop Cloud gives a new connection the id of its name (also a Loop Cloud that does not honour a requested
// id), so that id must never be one of this computer's: when it is the start of any id here, a short random
// part goes in. Returns { name, id } or null.
function copyNameFor(name, takenIds) {
  const base = String(name || '').replace(/\s+/g, ' ').trim() || 'Connection';
  const clashes = (slug) => !slug || slug === 'loop' || [...takenIds].some((id) => typeof id === 'string' && id.startsWith(slug));
  const plain = `${base.slice(0, 28).trim()} (Loop)`;
  const plainId = connectionSlugOfName(plain);
  if (plainId.endsWith('_loop') && !clashes(plainId)) return { name: plain, id: plainId };
  for (let i = 0; i < 6; i += 1) {
    const withPart = `${base.slice(0, 22).trim()} (Loop ${randomBytes(3).toString('hex')})`;
    const partId = connectionSlugOfName(withPart);
    if (/_loop_[0-9a-f]{6}$/.test(partId) && !clashes(partId)) return { name: withPart, id: partId };
  }
  return null;
}

// Why Copy on Loop (LoopConnectClient.copyToCloud) cannot run for this connection, found without any network
// call: { status, code, message }, or null when it can. The page shows "Copy on Loop" only for null (with a
// Loop on a computer that is linked to Loop Cloud). Only the transports whose address Loop Cloud's dry run
// can check for an account it already has (ALLOWED_IMPORT_TRANSPORTS); a program (stdio) or an app of a hub
// never.
export function copyToLoopRefusal(conn) {
  if (!conn || typeof conn !== 'object') return { status: 404, code: 'NOT_FOUND', message: 'Connection not found.' };
  const transport = String(conn.transport ?? conn.type ?? (conn.command ? 'stdio' : 'http')).toLowerCase();
  if (transport === 'stdio' || transport === 'hub' || typeof conn.url !== 'string' || !conn.url.trim()) {
    return {
      status: 400,
      code: 'NOT_CLOUD_CAPABLE',
      message: 'This runs on this computer, and Loop Cloud cannot start it. It stays here; add an account with a web address to use it from Loop Cloud.',
    };
  }
  if (!ALLOWED_IMPORT_TRANSPORTS.has(transport)) {
    return { status: 400, code: 'NOT_CLOUD_CAPABLE', message: 'Loop Cloud cannot copy this kind of connection yet. It stays here.' };
  }
  // Somebody else lends it to this Loop (lib/shared-connection.mjs): it is not this Loop's to copy.
  if (isSharedConnection(conn)) {
    return { status: 400, code: 'LENT_CONNECTION', message: 'Somebody lends this account to you. Only its owner can put it on Loop Cloud.' };
  }
  // A friend's account (Connect Link): only the agents that the owner selected use it, on this Loop. A copy would
  // be a new account with none of that (runsThroughLoop keeps it out of the calls through Loop for the same reason).
  if (conn.explicitAgentsOnly === true) {
    return { status: 400, code: 'LINK_ACCOUNT', message: 'A person connected this account through a link. It stays on this Loop; Loop Cloud takes no copy of it.' };
  }
  // A sign-in (OAuth) is kept on this computer only, and a copy never takes it along: the copy could not work.
  if (conn.oauth && typeof conn.oauth === 'object') {
    return {
      status: 400,
      code: 'SIGN_IN_STAYS_HERE',
      message: 'This account signs in on this computer, and that sign-in cannot go to Loop Cloud. Add the account in Loop Cloud and sign in there.',
    };
  }
  if (parseRelayUrl(conn.url) || parseCloudRouteUrl(conn.url)) {
    return { status: 400, code: 'NOT_CLOUD_CAPABLE', message: 'This connection already goes through Loop Cloud.' };
  }
  let host = '';
  try {
    host = new URL(conn.url.trim()).hostname;
  } catch {
    return { status: 400, code: 'NOT_CLOUD_CAPABLE', message: 'This connection has no valid web address.' };
  }
  if (!host || isLoopbackHostname(host)) {
    return {
      status: 400,
      code: 'NOT_CLOUD_CAPABLE',
      message: 'This address is on this computer, and Loop Cloud cannot reach it. The connection stays here.',
    };
  }
  if (hasRowRules(conn)) {
    return {
      status: 409,
      code: 'ROW_RULES_UNSUPPORTED',
      message: 'This connection has row rules, and Loop Cloud cannot keep row rules yet. Nothing was copied.',
    };
  }
  if (isGuestHeldCredential(conn.credential)) {
    return { status: 400, code: 'BAD_CREDENTIAL_MODE', message: 'A credential of a guest stays in its shared Loop. It cannot go to Loop Cloud.' };
  }
  return null;
}

export function hashConnectToken(token) {
  return createHash('sha256').update(String(token || ''), 'utf8').digest('hex');
}

export function fingerprintPublicKey(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || !publicKeyPem.trim()) return null;
  const digest = createHash('sha256').update(publicKeyPem.trim(), 'utf8').digest('hex').slice(0, 12);
  return `ed25519:${digest}`;
}

export function signDeviceRequest(privateKeyPem, method, pathAndQuery, timestampMs) {
  const payload = Buffer.from(`${String(method || 'GET').toUpperCase()}\n${String(pathAndQuery || '/')}\n${String(timestampMs)}`, 'utf8');
  return cryptoSign(null, payload, privateKeyPem).toString('base64url');
}

export function verifyDeviceSignature(publicKeyPem, method, pathAndQuery, timestampMs, signature, now = Date.now()) {
  if (!publicKeyPem || !signature) return false;
  const ts = Number(timestampMs);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > DEVICE_SIG_WINDOW_MS) return false;
  try {
    const payload = Buffer.from(`${String(method || 'GET').toUpperCase()}\n${String(pathAndQuery || '/')}\n${String(ts)}`, 'utf8');
    const sigBuf = Buffer.from(String(signature), 'base64url');
    return cryptoVerify(null, payload, publicKeyPem, sigBuf);
  } catch {
    return false;
  }
}

export function cleanText(value, max = 80, fallback = '') {
  const out = String(value ?? '')
    .replace(/[\u0000-\u001f\u007f<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
  return out || fallback;
}

export function validateCloudOrigin(rawUrl, { allowLoopbackHttp = false } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new LoopConnectError('Loop Cloud URL is required.', 400, 'INVALID_CLOUD_URL');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new LoopConnectError('Invalid Loop Cloud URL.', 400, 'INVALID_CLOUD_URL');
  }
  if (parsed.username || parsed.password) {
    throw new LoopConnectError('Loop Cloud URL must not contain credentials.', 400, 'INVALID_CLOUD_URL');
  }
  if (parsed.protocol === 'https:') {
    return parsed.origin;
  }
  if (parsed.protocol === 'http:' && allowLoopbackHttp && isLoopbackHostname(parsed.hostname)) {
    return parsed.origin;
  }
  throw new LoopConnectError('Loop Cloud URL must use https://.', 400, 'INSECURE_CLOUD_URL');
}

function publishedTools(conn) {
  return (conn.tools || []).filter((tool) => isToolEnabled(conn, tool.name));
}

function permitsRelayTool(conn, name, sameDevice = false) {
  if (!conn || conn.enabled === false) return false;
  if (!sameDevice && defaultRemoteAccessFor(conn) === 'local_only') return false;
  return isToolEnabled(conn, name) && conn.tools?.some((tool) => tool.name === name);
}

export function projectRelay(conn, entry, sameDevice = false) {
  if (!entry || !Array.isArray(entry.tools) || !Array.isArray(entry.profiles) || !conn.enabled) return null;
  // The level that Loop keeps and the level that the computer reports can differ for a short time (a change
  // made while the computer was offline). The stricter one counts until they agree again.
  const level = stricterRemoteAccess(conn.remoteAccess, entry.remoteAccess);
  if (!sameDevice && level === 'local_only') return null;
  const names = new Set(entry.tools);
  const tools = publishedTools(conn).filter((tool) => names.has(tool.name));
  return {
    ...conn,
    ...(level ? { remoteAccess: level } : {}),
    tools,
    toolNames: tools.map((tool) => tool.name),
    profiles: (conn.profiles || []).filter((profile) => entry.profiles.includes(profile)),
  };
}

function cloudRouteToVirtualConn(route) {
  const tools = Array.isArray(route.tools) ? route.tools : [];
  return {
    id: route.id,
    name: route.name || route.id,
    description: route.description || '',
    transport: 'http',
    url: buildCloudRouteUrl(route.cloudConnId || route.id),
    home: 'cloud',
    cloudConnId: route.cloudConnId || route.id,
    headers: {},
    command: null,
    args: [],
    env: {},
    cwd: null,
    profiles: normalizeItemProfiles(route.profiles),
    enabled: route.enabled !== false,
    disabledTools: Array.isArray(route.disabledTools) ? route.disabledTools : [],
    allowedTools: null,
    pinnedTools: [],
    pinsCustomized: false,
    tools,
    toolNames: tools.map((t) => t.name),
    resources: [],
    prompts: [],
    authRequired: false,
    lastSyncAt: route.movedAt || new Date().toISOString(),
    lastError: null,
  };
}

// Request-local catalog view:
// - Filters relayed connections through the live source device catalog (hiding offline & local_only tools).
// - Merges Cloud-homed tools (`cloudRoutes`) into the single local Loop bridge without keeping duplicate local copies.
export function relayCatalogView(store, dispatcher) {
  if (!dispatcher?.catalogFor && !dispatcher?.listCloudRoutes) return store;
  const catalogs = new Map();
  const sharing = new Map();
  const onlineStates = new Map();
  // The computers that did not answer the question for their accounts in this request.
  const unanswered = new Set();
  async function deviceOnline(deviceId) {
    if (typeof dispatcher?.isOnline !== 'function') return null;
    if (!onlineStates.has(deviceId)) {
      onlineStates.set(deviceId, Promise.resolve(dispatcher.isOnline(deviceId)).catch(() => false));
    }
    return Boolean(await onlineStates.get(deviceId));
  }
  // Does this computer let agents on other computers use its accounts (its switch in Settings)?
  async function shares(deviceId) {
    if (typeof dispatcher?.sharesAccounts !== 'function') return true;
    if (!sharing.has(deviceId)) sharing.set(deviceId, Promise.resolve(dispatcher.sharesAccounts(deviceId)).catch(() => true));
    return (await sharing.get(deviceId)) !== false;
  }
  // The links of the accounts of a computer to their copies on Loop: { <account id>: <copy id> }.
  const twinLinks = new Map();
  async function twins(deviceId) {
    if (typeof dispatcher?.twinsFor !== 'function') return {};
    if (!twinLinks.has(deviceId)) twinLinks.set(deviceId, Promise.resolve(dispatcher.twinsFor(deviceId)).catch(() => ({})));
    return (await twinLinks.get(deviceId)) || {};
  }
  async function visible(conn) {
    const relay = parseRelayUrl(conn?.url);
    if (!relay) return conn;
    const device = executionComputer.getStore();
    // An agent with no computer of its own that asks for one computer (?device=) gets only that computer.
    if (device?.target && !device.bound && device.target !== relay.deviceId) return null;
    const sameDevice = device?.bound === relay.deviceId;
    // An agent on a different computer: only when the computer of the account lets other computers in.
    if (!sameDevice && !(await shares(relay.deviceId))) return null;
    if (!dispatcher?.catalogFor) return conn;
    if (!catalogs.has(relay.deviceId)) {
      catalogs.set(relay.deviceId, Promise.resolve(dispatcher.catalogFor(relay.deviceId)).catch(() => {
        unanswered.add(relay.deviceId);
        return {};
      }));
    }
    const catalog = await catalogs.get(relay.deviceId);
    const liveOnline = await deviceOnline(relay.deviceId);
    const twinId = (await twins(relay.deviceId))[relay.connId];
    const shown = projectRelay(conn, catalog?.[relay.connId], sameDevice);
    if (!shown) {
      // Never hide a permitted relay connection merely because its paired computer is offline or
      // timed out on a catalog poll: keep it visible with truthful `relayOnline: false` so agents
      // see its offline status and next step instead of creating duplicates. If the account has a
      // live Cloud twin (`twinId`), return `null` so `twinFor` routes cleanly to the twin.
      const deviceIsOffline = liveOnline === false || unanswered.has(relay.deviceId);
      const allowedRemotely = sameDevice || conn.remoteAccess !== 'local_only';
      if (deviceIsOffline && allowedRemotely && conn.enabled !== false && !twinId) {
        return { ...conn, relayOnline: false, deviceOnline: false };
      }
      return null;
    }
    // One account in two places: the id of its copy on Loop, if the owner made one, and if the agent of this
    // call is on the computer of the account (lib/mcp/surface-compiler.mjs withoutAccountsBehindCopies shows
    // one of the two places).
    const presence = { relayOnline: liveOnline !== false, deviceOnline: liveOnline !== false };
    return twinId
      ? { ...shown, ...presence, copyOnLoop: twinId, ...(sameDevice ? { onOwnComputer: true } : {}) }
      : { ...shown, ...presence };
  }
  // The copy on Loop of an account of a computer that this view hides from the agent of this call (Off for
  // other computers, or the computer is offline): the connection of the copy, or null. A call by the name of
  // the hidden place runs at the other place. `allowed(conn)`: may this agent use this connection?
  async function twinFor(id, allowed = null) {
    if (typeof dispatcher?.twinsFor !== 'function') return null;
    const found = await store.get(id).catch(() => null);
    const relay = found && found.enabled !== false ? parseRelayUrl(found.url) : null;
    if (!relay) return null;
    if (typeof allowed === 'function' && !allowed(found)) return null;
    const vis = await visible(found);
    if (vis && vis.relayOnline !== false) return null;
    const twinId = (await twins(relay.deviceId))[relay.connId];
    if (!twinId) return null;
    const twin = await store.get(twinId).catch(() => null);
    if (!twin || twin.enabled === false || parseRelayUrl(twin.url)) return null;
    if (typeof allowed === 'function' && !allowed(twin)) return null;
    return twin;
  }
  // A tool that is installed on the agent's own computer and on a different one: the agent gets the one on
  // its own computer, never both.
  function withoutCopiesOnOtherComputers(list) {
    const bound = executionComputer.getStore()?.bound;
    if (!bound) return list;
    const own = new Set();
    for (const c of list) {
      if (c?.toolSetupId && parseRelayUrl(c.url)?.deviceId === bound) own.add(c.toolSetupId);
    }
    if (!own.size) return list;
    return list.filter((c) => {
      const relay = parseRelayUrl(c?.url);
      return !relay || relay.deviceId === bound || !c.toolSetupId || !own.has(c.toolSetupId);
    });
  }
  async function loadCloudRoutes() {
    if (typeof dispatcher?.listCloudRoutes !== 'function') return [];
    const routes = await dispatcher.listCloudRoutes().catch(() => []);
    return (Array.isArray(routes) ? routes : []).filter((r) => r && r.enabled !== false).map(cloudRouteToVirtualConn);
  }
  // Why this view hides an account of a computer from the agent of this call: a text with the reason and the
  // next step (lib/loop-connect.mjs relayOffText, relayOfflineText), or null when it is not hidden or Loop has
  // no reason to give. `allowed(conn)`: may this agent know the account at all (its own access rules)?
  async function hiddenReason(id, allowed = null) {
    const found = await store.get(id).catch(() => null);
    if (!found || found.enabled === false || !parseRelayUrl(found.url)) return null;
    if (typeof allowed === 'function' && !allowed(found)) return null;
    const vis = await visible(found);
    if (vis && vis.relayOnline !== false) return null;
    if (typeof dispatcher?.describeRelay !== 'function') return null;
    const place = await Promise.resolve(dispatcher.describeRelay(found)).catch(() => null);
    if (!place) return null;
    if (!place.sameDevice && (found.remoteAccess === 'local_only' || place.shares === false)) return relayOffText(place);
    // Loop did not hear from the computer for some time, or the computer did not answer now.
    if (!place.online || unanswered.has(parseRelayUrl(found.url).deviceId)) return relayOfflineText(place);
    return null;
  }
  // The same reason, for a search by words: each hidden account of a computer whose name or id is in the
  // words (or holds them). At most 3 lines, so a search stays short.
  async function hiddenMatches(query, allowed = null) {
    const words = String(query || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    if (words.length < 3) return [];
    const lines = [];
    for (const conn of await store.list({ clone: false }).catch(() => [])) {
      if (lines.length >= 3) break;
      if (!conn || conn.enabled === false || !parseRelayUrl(conn.url)) continue;
      const names = [relayAccountName(conn), conn.id].map((n) => String(n || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim());
      if (!names.some((n) => n.length >= 3 && (n.includes(words) || ` ${words} `.includes(` ${n} `)))) continue;
      const reason = await hiddenReason(conn.id, allowed).catch(() => null);
      if (reason && !lines.includes(reason)) lines.push(reason);
    }
    return lines;
  }
  return new Proxy(store, {
    get(target, key) {
      if (key === 'relayHiddenReason') return hiddenReason;
      if (key === 'relayHiddenMatches') return hiddenMatches;
      if (key === 'relayTwinFor') return twinFor;
      if (key === 'list') {
        return async (...args) => {
          const [rawList, cloudConns] = await Promise.all([target.list(...args), loadCloudRoutes()]);
          const resolved = withoutCopiesOnOtherComputers((await Promise.all(rawList.map(visible))).filter(Boolean));
          const existingIds = new Set(resolved.map((c) => c.id));
          for (const cc of cloudConns) {
            if (!existingIds.has(cc.id)) resolved.push(cc);
          }
          return resolved;
        };
      }
      if (key === 'get') {
        return async (id) => {
          const found = await target.get(id);
          if (found) {
            const shown = await visible(found);
            const bound = executionComputer.getStore()?.bound;
            const relay = shown ? parseRelayUrl(shown.url) : null;
            if (!shown || !bound || !relay || relay.deviceId === bound || !shown.toolSetupId) return shown;
            // The same tool is on the agent's own computer: that one is the agent's, not this one.
            const all = await target.list({ clone: false }).catch(() => []);
            const own = (Array.isArray(all) ? all : []).filter((c) => c.toolSetupId === shown.toolSetupId && parseRelayUrl(c.url)?.deviceId === bound);
            for (const c of own) {
              if (await visible(c)) return null;
            }
            return shown;
          }
          const cloudConns = await loadCloudRoutes();
          return cloudConns.find((c) => c.id === id) || null;
        };
      }
      const value = target[key];
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

export function getToolSetupStore(wsCtx) {
  if (wsCtx?.toolSetupStore) return wsCtx.toolSetupStore;
  return new ToolSetupStore(wsCtx.dataDir);
}

function getLocalInstallStore(wsCtx) {
  if (wsCtx?.localInstallStore) return wsCtx.localInstallStore;
  return new LocalInstallStore(wsCtx.dataDir);
}

// The kind of an account in the device catalog: a program on the computer, an MCP server at a web address, a
// web API, or an app of a hub.
export const DEVICE_ACCOUNT_KINDS = new Set(['program', 'mcp', 'api', 'app']);

function deviceAccountKind(conn) {
  const transport = String(conn?.transport || (conn?.command ? 'stdio' : 'http')).toLowerCase();
  if (transport === 'stdio') return 'program';
  if (transport === 'hub') return 'app';
  return isApiTransport(transport) ? 'api' : 'mcp';
}

// One account of this computer, as Loop gets it. It carries no key: the tools, the level of "Other computers"
// and what the owner's page shows (kind, host of the address, account label, where Loop found it).
function deviceCatalogRow(conn) {
  const { id, name, description, profiles, enabled, command, args, env, cwd, installSpec } = conn;
  const kind = deviceAccountKind(conn);
  const portable = kind === 'program'
    ? analyzeStdioPortability({ name, command, args, env, cwd, installSpec })
    : { installSpec: null, reason: '' };
  const tools = publishedTools(conn);
  // An MCP server is ready after a good sync. A web API or an app of a hub has no sync of its own: it is ready
  // when it has tools and no error.
  const synced = Boolean(conn.lastSyncAt && !conn.lastError);
  const ready = !conn.authRequired && (kind === 'program' || kind === 'mcp' ? synced : !conn.lastError && tools.length > 0);
  const address = kind === 'program' ? '' : displayAddressOf(conn);
  const source = conn.source && typeof conn.source === 'object' && typeof conn.source.agent === 'string' && conn.source.agent
    ? { agent: conn.source.agent, ...(typeof conn.source.path === 'string' && conn.source.path ? { path: conn.source.path } : {}) }
    : null;
  return {
    id, setupId: slugifySetupId(conn.toolSetupId || id), name, description,
    profiles: normalizeItemProfiles(profiles), enabled: enabled !== false,
    remoteAccess: defaultRemoteAccessFor(conn), tools,
    ready, installSpec: portable.installSpec,
    reason: portable.reason,
    kind,
    ...(address ? { address } : {}),
    ...(typeof conn.accountLabel === 'string' && conn.accountLabel.trim() ? { accountLabel: conn.accountLabel.trim().slice(0, 80) } : {}),
    ...(source ? { source } : {}),
  };
}


// The name of an account of a computer without the name of its computer: "supabase (MacBook Pro)" -> "supabase".
export function relayAccountName(conn) {
  const name = String(conn?.name || conn?.id || 'This account').trim();
  return name.replace(/\s*\([^()]{1,80}\)\s*$/, '').trim() || name;
}

// The name of the computer of an account, from the name of its record ("supabase (MacBook Pro)"), for a text
// that has no dispatcher to ask. "its computer" when the record has none.
export function relayComputerName(conn) {
  const m = /\(([^()]{1,80})\)\s*$/.exec(String(conn?.name || ''));
  return m ? m[1].trim() : 'its computer';
}

// What an agent reads for an account that is Off for other computers, when only the record is at hand.
export function relayOffTextOf(conn) {
  return relayOffText({ account: relayAccountName(conn), computer: relayComputerName(conn), agentComputer: null });
}

// "2 h ago", "5 min ago", "3 days ago": when Loop last heard from a computer. '' when Loop never did.
function seenAgoText(iso, now = Date.now()) {
  const at = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(at)) return '';
  const min = Math.max(1, Math.round((now - at) / 60000));
  if (min < 60) return `${min} min ago`;
  const hours = Math.round(min / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} days ago`;
}

// What an agent reads when it cannot use an account of a computer now. Each text gives the reason and the next
// step. `place` comes from the dispatcher (describeRelay): { account, computer, agentComputer, seenAt, twin }.
export function relayOffText(place) {
  const where = place?.agentComputer ? `You are on ${place.agentComputer}.` : 'You are not on that computer.';
  return `${place.account} is on ${place.computer} only. ${where} The owner can change this: Home → ${place.account} → Other computers.`;
}

export function relayOfflineText(place) {
  const seen = seenAgoText(place?.seenAt);
  const next = place?.twin
    ? `${place.twin.name} is on Loop and works now. Use account "${place.twin.id}".`
    : `It works again when Loop runs on ${place.computer}.`;
  return `${place.account} is on ${place.computer}. ${place.computer} is offline${seen ? `, seen ${seen}` : ''}. ${next}`;
}

export function relayAskText(place) {
  const where = place?.agentComputer ? `The agent is on ${place.agentComputer}, and` : 'The agent is not on that computer, and';
  return `This call waits for the owner. ${place.account} is on ${place.computer}. ${where} Other computers is Ask.`;
}

// Local Loop Connect Client (lives inside Local Loop on `127.0.0.1:8799`; completely inert unless linked).
export class LoopConnectClient {
  constructor(
    wsCtx,
    {
      fetchImpl = fetch,
      allowLoopbackHttp = false,
      relayPollWaitMs = 10_000,
      resolveArtifactBytes = null,
      checkOsPermission = null,
      verifyCallToken = null,
      env = process.env,
    } = {},
  ) {
    this.wsCtx = wsCtx;
    this.agentRequests = new Map();
    this.file = path.join(wsCtx.dataDir, 'loop-connect.json');
    this.localInstallStore = getLocalInstallStore(wsCtx);
    this.fetchImpl = fetchImpl;
    this.allowLoopbackHttp = allowLoopbackHttp;
    this.relayPollWaitMs = relayPollWaitMs;
    this.resolveArtifactBytes = typeof resolveArtifactBytes === 'function' ? resolveArtifactBytes : null;
    this.checkOsPermission = typeof checkOsPermission === 'function' ? checkOsPermission : null;
    this.verifyCallToken = typeof verifyCallToken === 'function' ? verifyCallToken : null;
    this._envelopeVerifier = createRelayEnvelopeVerifier();
    this.env = env || process.env;
    this._withLock = createWriteQueue();
    this._closed = false;
    this._relayGeneration = 0;
    this._relayAbort = null;
    this._relayLoopPromise = null;
  }

  async pairing() {
    if (this.pairState === undefined) this.pairState = await this._readState();
    if (!this.pairState) return null;
    const token = await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null);
    if (!token) return null;
    return this.pairState;
  }

  scheduleCatalog() {
    if (this._closed || !this.pairState || this.catalogTimer) return;
    this.catalogTimer = setTimeout(() => {
      this.catalogTimer = null;
      this.syncNow({ force: false }).catch(err => console.warn('[loop-connect] Device tools could not be published:', err.code || err.name));
    }, 150);
    this.catalogTimer.unref?.();
  }

  async beginAgents(agents, profile = 'all', serverName) {
    const state = await this.pairing();
    const token = state && await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY);
    if (!token) throw new LoopConnectError('Pair this computer again.', 401);
    const normalizedProfile = profile ? (normalizeProfileTag(profile) || 'all') : 'all';
    const url = state.cloudUrl + '/oauth/device/code';
    const res = await this.fetchImpl(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
      headers: await this._signedDeviceHeaders(token, 'POST', url, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ agents, ...(normalizedProfile ? { profile: normalizedProfile } : {}), client_name: state.deviceName }) });
    const auth = await res.json();
    if (!res.ok) throw new LoopConnectError(auth.error_description || 'Cloud sign-in failed.', res.status);
    const verification = new URL(auth.verification_uri_complete);
    if (verification.origin !== state.cloudUrl) throw new LoopConnectError('Unexpected cloud sign-in address.', 502);
    const now = Date.now();
    for (const [id, v] of this.agentRequests) if (v.expires <= now) this.agentRequests.delete(id);
    if (this.agentRequests.size >= 32) throw new LoopConnectError('Finish an existing agent sign-in first.', 429);
    const requestId = randomBytes(18).toString('hex');
    this.agentRequests.set(requestId, { code: auth.device_code, deviceId: state.deviceId, cloudUrl: state.cloudUrl,
      agents: agents.map(a => a.id), profile: normalizedProfile, serverName, expires: now + Math.min(600, Number(auth.expires_in) || 600) * 1000 });
    return { requestId, verificationUrl: verification.href, userCode: auth.user_code, interval: auth.interval || 2 };
  }

  async finishAgents(id) {
    const pending = this.agentRequests.get(id);
    const state = await this.pairing();
    if (!pending || pending.expires <= Date.now() || !state || pending.deviceId !== state.deviceId || pending.cloudUrl !== state.cloudUrl) {
      this.agentRequests.delete(id);
      throw new LoopConnectError('Start agent sign-in again.', 410);
    }
    if (pending.working) return { pending: true };
    pending.working = true;
    try {
      if (!pending.grant) {
        const res = await this.fetchImpl(state.cloudUrl + '/oauth/device/token', { method: 'POST', redirect: 'error',
          signal: AbortSignal.timeout(10000), headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: pending.code }) });
        const json = await res.json();
        if (['authorization_pending', 'slow_down'].includes(json.error)) return { pending: true, interval: json.interval || 2 };
        if (!res.ok) throw new LoopConnectError(json.error_description || 'Cloud sign-in failed.', res.status);
        pending.grant = json;
      }
      const results = [];
      const installedTargets = [];
      for (const grant of pending.grant.agents || []) {
        if (!pending.agents.includes(grant.id) || !grant.access_token) continue;
        try {
          await this.wsCtx.installAgent(grant.id, { url: pending.grant.mcp_url || (state.cloudUrl + '/mcp'), token: grant.access_token, serverName: pending.serverName });
          results.push({ id: grant.id, ok: true });
          installedTargets.push(grant.id);
        } catch (err) { results.push({ id: grant.id, ok: false, error: err.message }); }
      }
      if (results.every(r => r.ok)) this.agentRequests.delete(id);
      return { results, installedTargets };
    } finally { pending.working = false; }
  }

  async _readState() {
    try {
      const parsed = JSON.parse(await readFile(this.file, 'utf8'));
      if (parsed && typeof parsed === 'object' && typeof parsed.cloudUrl === 'string') {
        return parsed;
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
    }
    return null;
  }

  async _writeState(state) {
    await atomicWriteFile(this.file, JSON.stringify(state, null, 2) + '\n', { mode: 0o600, backup: true });
    this.pairState = state;
  }

  async _ensureDeviceKeypair() {
    let priv = await this.wsCtx.vault.getInternal(DEVICE_PRIV_VAULT_KEY).catch(() => null);
    let pub = await this.wsCtx.vault.getInternal(DEVICE_PUB_VAULT_KEY).catch(() => null);
    if (!priv || !pub) {
      const pair = generateKeyPairSync('ed25519', {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });
      priv = pair.privateKey;
      pub = pair.publicKey;
      await this.wsCtx.vault.set(DEVICE_PRIV_VAULT_KEY, priv, {
        description: 'Loop device Ed25519 signing private key (managed by Loop)',
      });
      await this.wsCtx.vault.set(DEVICE_PUB_VAULT_KEY, pub, {
        description: 'Loop device Ed25519 public key (managed by Loop)',
      });
    }
    return { privateKeyPem: priv, publicKeyPem: pub, keyFingerprint: fingerprintPublicKey(pub) };
  }

  async _signedDeviceHeaders(token, method, fullUrl, extra = {}) {
    const headers = {
      Authorization: `Bearer ${token}`,
      ...extra,
    };
    const priv = await this.wsCtx.vault.getInternal(DEVICE_PRIV_VAULT_KEY).catch(() => null);
    if (priv) {
      const parsed = new URL(fullUrl);
      const pathAndQuery = `${parsed.pathname}${parsed.search}`;
      const ts = String(Date.now());
      headers['X-Loop-Device-Ts'] = ts;
      headers['X-Loop-Device-Sig'] = signDeviceRequest(priv, method, pathAndQuery, ts);
    }
    return headers;
  }

  async getStatus() {
    const state = await this._readState();
    if (!state) {
      return {
        linked: false,
        defaultDeviceName: os.hostname() || 'This Computer',
      };
    }
    const token = await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null);
    if (!token) {
      return {
        linked: false,
        defaultDeviceName: os.hostname() || 'This Computer',
      };
    }
    return {
      linked: true,
      cloudUrl: state.cloudUrl,
      mcpUrl: state.mcpUrl || `${state.cloudUrl}/mcp`,
      deviceId: state.deviceId,
      deviceName: state.deviceName,
      keyFingerprint: state.keyFingerprint || null,
      transportMode: state.transportMode || 'loop_relay',
      tunnelEndpoint: state.tunnelEndpoint || null,
      requirePrivateTunnel: Boolean(state.requirePrivateTunnel),
      relayLocalTools: state.relayLocalTools !== false,
      linkedAt: state.linkedAt,
      lastSyncAt: state.lastSyncAt || null,
      lastError: state.lastError || null,
    };
  }

  // A job that Loop asks this computer to do for its owner, who is signed in on the page of Loop:
  //   agents_scan     which agents are installed here, and which of them use this Loop
  //   agents_install  write the key of each agent (issued by Loop for this computer) into its settings
  //   import_scan     which accounts the agents of this computer have in their own settings
  //   import_apply    add the chosen ones to the Loop on this computer (they stay on this computer)
  async runComputerJob(kind, payload = {}) {
    const state = await this.pairing();
    if (!state) throw new Error('This computer is not paired with Loop.');
    if (kind === 'agents_scan') {
      if (typeof this.wsCtx.detectAgents !== 'function') throw new Error('Update Loop on this computer to do this.');
      const found = await this.wsCtx.detectAgents({ endpoint: `${state.cloudUrl}/mcp` });
      return {
        agents: (Array.isArray(found) ? found : [])
          .filter((agent) => agent && (agent.installed || agent.connected || agent.oauthConfigured))
          .slice(0, 64)
          .map((agent) => ({
            id: cleanText(agent.id, 64, ''),
            name: cleanText(agent.name, 80, agent.id),
            connected: Boolean(agent.connected || agent.oauthConfigured),
            // Its settings name a different Loop address under the same name.
            elsewhere: Boolean(agent.endpointMismatch),
            ...(agent.configPath ? { configPath: cleanText(agent.configPath, 200, '') } : {}),
          }))
          .filter((agent) => agent.id),
      };
    }
    if (kind === 'agents_install') {
      let origin = '';
      try { origin = new URL(String(payload.mcpUrl || '')).origin; } catch { origin = ''; }
      // This computer writes only the address of the Loop that it is paired with.
      if (!origin || origin !== state.cloudUrl) throw new Error('Unexpected Loop address.');
      const serverName = typeof payload.serverName === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(payload.serverName) ? payload.serverName : 'loop';
      const results = [];
      for (const item of (Array.isArray(payload.agents) ? payload.agents : []).slice(0, 32)) {
        const id = cleanText(item?.id, 64, '');
        if (!id || typeof item?.token !== 'string' || !item.token) continue;
        try {
          await this.wsCtx.installAgent(id, { url: String(payload.mcpUrl), token: item.token, serverName });
          results.push({ id, ok: true });
        } catch (err) {
          results.push({ id, ok: false, error: cleanText(err?.message, 200, 'Loop could not write the settings of this agent.') });
        }
      }
      return { results };
    }
    // Copy on Loop, started by the owner on the page of Loop. A refusal is an answer, not a failure of the job:
    // { ok: false, code, error }.
    if (kind === 'copy_to_loop') {
      const connId = cleanText(payload?.connId, 100, '');
      try {
        return await this.copyToCloud(connId, { signInOnLoop: true });
      } catch (err) {
        if (!(err instanceof LoopConnectError)) throw err;
        return { ok: false, code: err.code || 'COPY_FAILED', status: err.status || 400, error: cleanText(err.message, 400, 'Loop could not copy this account.') };
      }
    }
    if (kind === 'import_scan' || kind === 'import_apply') {
      const run = this.wsCtx.importFromAgents?.[kind === 'import_scan' ? 'scan' : 'apply'];
      if (typeof run !== 'function') throw new Error('Update Loop on this computer to do this.');
      const out = await run(payload);
      if (kind === 'import_apply') this.scheduleCatalog();
      return out;
    }
    throw new Error('Update Loop on this computer to do this.');
  }

  // The key of the `loop` command on this computer (LOCAL_CLI_KEY_FILE). Loop makes it one time.
  async localCliKey() {
    const file = path.join(path.dirname(this.file), LOCAL_CLI_KEY_FILE);
    try {
      const have = (await readFile(file, 'utf8')).trim();
      if (/^lcl_[A-Za-z0-9_-]{43}$/.test(have)) return have;
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    const key = `lcl_${randomBytes(32).toString('base64url')}`;
    await atomicWriteFile(file, `${key}\n`, { mode: 0o600 });
    return key;
  }

  // Starts a sign-in of agents on this computer at Loop, signed as this computer. So Loop knows which
  // computer each of these agents is on (`paired:<computer>:<agent>`), and gives them its accounts as "the same
  // computer". The owner still says yes in the browser; the caller gets the code to wait with.
  //
  // `share_cli` (from `loop share <cli>`) asks the owner to share a program of this computer in the same
  // step. Such a request can name no agent. Loop checks each field of it (lib/device-auth.mjs); the token of
  // the computer and its signature never leave this process.
  async startDeviceGrant({ agents, profile, client_name: clientName, serverName, share_cli: shareCliSnake, shareCli: shareCliCamel } = {}) {
    const state = await this.pairing();
    const token = state && await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY);
    if (!token) throw new LoopConnectError('This computer is not paired with Loop.', 409, 'NOT_PAIRED');
    const list = (Array.isArray(agents) ? agents : []).slice(0, 32)
      .map((agent) => ({ id: cleanText(agent?.id, 64, ''), name: cleanText(agent?.name, 80, '') }))
      .filter((agent) => agent.id);
    const rawShare = shareCliSnake ?? shareCliCamel;
    if (rawShare !== undefined && rawShare !== null && (typeof rawShare !== 'object' || Array.isArray(rawShare))) {
      throw new LoopConnectError('share_cli must be an object.', 400, 'INVALID_SHARE_CLI');
    }
    const shareCli = rawShare || null;
    if (list.length === 0 && !shareCli) throw new LoopConnectError('Give one agent or more.', 400, 'NO_AGENTS');
    const normalizedProfile = profile ? (normalizeProfileTag(profile) || 'all') : '';
    const url = `${state.cloudUrl}/oauth/device/code`;
    const res = await this.fetchImpl(url, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
      headers: await this._signedDeviceHeaders(token, 'POST', url, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        agents: list,
        ...(normalizedProfile ? { profile: normalizedProfile } : {}),
        client_name: cleanText(clientName, 80, state.deviceName),
        ...(typeof serverName === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(serverName) && serverName !== 'loop' ? { serverName } : {}),
        ...(shareCli ? { share_cli: shareCli } : {}),
      }),
    });
    const auth = await res.json().catch(() => ({}));
    if (!res.ok || !auth.device_code || !auth.user_code) {
      throw new LoopConnectError(
        auth.error_description || 'Loop did not start the sign-in.',
        res.ok ? 502 : res.status,
        // `blocked_cli_program` and `invalid_request` say why Loop refused a program to share.
        ...(shareCli && typeof auth.error === 'string' && /^[a-z_]{1,40}$/.test(auth.error) ? [auth.error.toUpperCase()] : []),
      );
    }
    if (new URL(auth.verification_uri_complete || auth.verification_uri).origin !== state.cloudUrl) {
      throw new LoopConnectError('Unexpected sign-in address.', 502);
    }
    return {
      cloudUrl: state.cloudUrl,
      deviceName: state.deviceName,
      device_code: auth.device_code,
      user_code: auth.user_code,
      verification_uri: auth.verification_uri,
      verification_uri_complete: auth.verification_uri_complete,
      expires_in: auth.expires_in,
      interval: auth.interval,
    };
  }

  // Routes for the `loop` command on this computer. The caller proves that it is on this computer with the
  // key file, not with an owner session. server.mjs calls this only for a request that this computer sent
  // straight to itself. A request with no key, or a wrong one, is not handled here.
  async handleCliHttp({ req, res, pathname, method, readJsonBody, sendJson }) {
    const route = `${method} ${pathname}`;
    if (!LOCAL_CLI_ROUTES.has(route)) return false;
    const given = Buffer.from(String(req.headers['x-loop-local-key'] || ''), 'utf8');
    if (given.length === 0) return false;
    const key = Buffer.from(await this.localCliKey().catch(() => ''), 'utf8');
    if (key.length === 0 || given.length !== key.length || !timingSafeEqual(given, key)) return false;
    try {
      if (route === 'POST /api/local/connect/device-grant') {
        sendJson(res, 200, await this.startDeviceGrant(await readJsonBody(req)));
      } else if (route === 'POST /api/local/connect/link') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await this.link({ cloudUrl: body?.cloudUrl, code: body?.code, deviceName: body?.deviceName }));
      } else if (route === 'POST /api/local/connect/complete-link') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await this.completeLink(body));
      } else if (route === 'GET /api/local/connect/pair-info') {
        sendJson(res, 200, await this.getPairInfo());
      } else {
        sendJson(res, 200, await this.getStatus());
      }
    } catch (err) {
      sendJson(res, err instanceof LoopConnectError ? err.status : 502, {
        error: err instanceof LoopConnectError ? err.message : 'Loop did not start the sign-in.',
        ...(err?.code ? { code: err.code } : {}),
      });
    }
    return true;
  }

  async startIfLinked() {
    if (this._closed) return;
    await this.pairing();
    const status = await this.getStatus();
    if (status.linked) this.localCliKey().catch(() => {});
    if (status.linked) this.scheduleCatalog();
    if (status.linked && status.relayLocalTools) {
      this._startRelayLoop();
    }
  }

  // Returns the public identity of this unpaired computer so `loop connect` can pair it directly on consent.
  async getPairInfo() {
    const cur = await this.getStatus();
    if (cur.linked) return { linked: true };
    const prior = await this._readState();
    const { publicKeyPem, keyFingerprint } = await this._ensureDeviceKeypair();
    return {
      linked: false,
      defaultDeviceName: os.hostname() || 'This Computer',
      platform: `${process.platform}-${process.arch}`,
      publicKeyPem,
      keyFingerprint,
      ...(prior?.deviceId ? { deviceId: prior.deviceId } : {}),
    };
  }

  async _finalizeLink({ origin, token, callEnvelopeKey = null, device, mcpUrl = '', pendingSetupId = null, deviceName, keyFingerprint, relayLocalTools = true }) {
    const endpoint = new URL(mcpUrl || `${origin}/mcp`);
    if (endpoint.origin !== origin || endpoint.username || endpoint.password) {
      throw new LoopConnectError('Unexpected MCP address in the pairing response.', 400, 'INVALID_DEVICE_RECORD');
    }
    // Stop and invalidate any active relay loop from a prior Loop Cloud pairing BEFORE
    // overwriting credentials/state so a stale 401/402 cannot clobber the new loop-connect.json.
    this._stopRelayLoop();
    const name = cleanText(deviceName, 80, os.hostname() || 'My Computer');
    await this.wsCtx.vault.set(CONNECT_TOKEN_VAULT_KEY, token, {
      description: 'Loop Connect device token (managed by Loop)',
    });
    if (typeof callEnvelopeKey === 'string' && callEnvelopeKey) {
      await this.wsCtx.vault.set(CONNECT_ENVELOPE_KEY_VAULT_KEY, callEnvelopeKey, {
        description: 'Loop Connect signed envelope key (managed by Loop)',
      });
    }
    const nowIso = new Date().toISOString();
    const nextState = {
      version: 2,
      cloudUrl: origin,
      mcpUrl: mcpUrl || `${origin}/mcp`,
      deviceId: device.id,
      deviceName: device.name || name,
      keyFingerprint,
      transportMode: device.transportMode || 'loop_relay',
      tunnelEndpoint: device.tunnelEndpoint || null,
      requirePrivateTunnel: Boolean(device.requirePrivateTunnel),
      relayLocalTools: Boolean(relayLocalTools),
      linkedAt: nowIso,
      lastSyncAt: null,
      lastError: null,
    };
    await this._writeState(nextState);
    await this.localCliKey().catch(() => {});
    let syncError = null;
    try {
      await this.syncNow();
    } catch (err) {
      if (err instanceof LoopConnectError && err.code === 'INVALID_DEVICE_SIGNATURE') {
        const hint = "Check that this computer's system clock is accurate.";
        const message = err.message.includes(hint) ? err.message : `${err.message} ${hint}`;
        throw new LoopConnectError(message, err.status, err.code);
      }
      // Credentials and loop-connect.json are already committed: do not leave the daemon linked-but-offline
      // on a transient network error; record syncError and let the relay loop + scheduled catalog retry.
      if (err instanceof LoopConnectError && (err.code === 'NETWORK_ERROR' || (err.status >= 500 && err.status < 600))) {
        syncError = err.publicMessage || err.message;
      } else {
        throw err;
      }
    } finally {
      if (nextState.relayLocalTools) this._startRelayLoop();
      else this._stopRelayLoop();
      this.scheduleCatalog();
    }
    // If pairing originated from a pending tool install ("Install Loop" flow), resume it automatically!
    if (pendingSetupId) {
      await this.installLocalSetup(pendingSetupId).catch(() => {});
    }
    const status = await this.getStatus();
    return syncError ? { ...status, syncError } : status;
  }

  // Completes pairing for a computer that Loop Cloud already registered during an approved device sign-in.
  async completeLink({ cloudUrl, token, callEnvelopeKey = null, device, mcpUrl = '', deviceName, pendingSetupId = null, relayLocalTools = true } = {}) {
    const cur = await this.getStatus();
    if (cur.linked) {
      throw new LoopConnectError('This computer is already paired with Loop.', 409, 'ALREADY_LINKED');
    }
    const allowLoopback = this.allowLoopbackHttp || process.env.LOOP_ALLOW_INSECURE_CONNECT === '1';
    const origin = validateCloudOrigin(cloudUrl || 'https://useloop.sh', { allowLoopbackHttp: allowLoopback });
    if (typeof token !== 'string' || !token.startsWith('lpc_')) {
      throw new LoopConnectError('Invalid device token.', 400, 'INVALID_DEVICE_TOKEN');
    }
    if (!device || typeof device.id !== 'string' || !/^dev_[0-9a-f]{16}$/.test(device.id)) {
      throw new LoopConnectError('Invalid device record.', 400, 'INVALID_DEVICE_RECORD');
    }
    const { keyFingerprint } = await this._ensureDeviceKeypair();
    return this._finalizeLink({
      origin,
      token,
      callEnvelopeKey,
      device,
      mcpUrl,
      pendingSetupId,
      deviceName,
      keyFingerprint,
      relayLocalTools,
    });
  }

  async link({ cloudUrl, code, deviceName, relayLocalTools = true }) {
    const allowLoopback = this.allowLoopbackHttp || process.env.LOOP_ALLOW_INSECURE_CONNECT === '1';
    const origin = validateCloudOrigin(cloudUrl || 'https://useloop.sh', { allowLoopbackHttp: allowLoopback });
    const name = cleanText(deviceName, 80, os.hostname() || 'My Computer');
    const platform = `${process.platform}-${process.arch}`;
    const prior = await this._readState();
    const { publicKeyPem, keyFingerprint } = await this._ensureDeviceKeypair();

    let res;
    try {
      res = await this.fetchImpl(`${origin}/api/connect/redeem`, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(20_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code,
          name,
          platform,
          publicKeyPem,
          ...(prior?.deviceId ? { deviceId: prior.deviceId } : {}),
        }),
      });
    } catch {
      throw new LoopConnectError(`Could not reach ${origin}. Check your connection and try again.`, 502, 'NETWORK_ERROR');
    }
    const json = await res.json().catch(() => ({}));
    if (!res.ok || !json?.token || !json?.device?.id) {
      throw new LoopConnectError(
        json?.error || `Failed to link device (${res.status}).`,
        res.status >= 400 && res.status < 600 ? res.status : 400,
        json?.code || 'REDEEM_FAILED',
      );
    }

    return this._finalizeLink({
      origin,
      token: json.token,
      callEnvelopeKey: typeof json.callEnvelopeKey === 'string' ? json.callEnvelopeKey : null,
      device: json.device,
      mcpUrl: json.mcpUrl || `${origin}/mcp`,
      pendingSetupId: json.pendingSetupId || null,
      deviceName: name,
      keyFingerprint,
      relayLocalTools,
    });
  }

  // Sends the accounts of this computer to Loop. `force`: also when nothing changed since the last time.
  async syncNow({ force = true } = {}) {
    return this._withLock(async () => {
      const state = await this._readState();
      const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY) : null;
      if (!state || !token) {
        throw new LoopConnectError('This computer is not linked to Loop Connect yet.', 400, 'NOT_LINKED');
      }
      const localAll = state.relayLocalTools ? (await this.wsCtx.store.list()).filter(runsThroughLoop) : [];
      const tools = localAll.map(deviceCatalogRow);
      const presentIds = localAll.map((c) => c.id);
      const agentRunners = [];
      const syncUrl = state.cloudUrl + '/api/connect/device-catalog';
      // Each background sync of an account asks for a publish. A catalog that is the same as the last one that
      // Loop took, less than 10 minutes ago, is not sent again.
      const catalogMark = createHash('sha256').update(JSON.stringify({ tools, presentIds, agentRunners, to: `${state.cloudUrl}\0${state.deviceId}` })).digest('hex');
      if (!force && this._catalogSent?.mark === catalogMark && Date.now() - this._catalogSent.at < 10 * 60 * 1000) {
        return this.getStatus();
      }
      let res;
      try {
        res = await this.fetchImpl(syncUrl, {
          method: 'POST',
          headers: await this._signedDeviceHeaders(token, 'POST', syncUrl, { 'Content-Type': 'application/json' }),
          body: JSON.stringify({ tools, catalogComplete: true, presentIds }),
        });
      } catch (err) {
        state.lastError = 'Could not reach Loop Cloud.';
        await this._writeState(state);
        throw new LoopConnectError(`Could not reach ${state.cloudUrl}: ${err.message}`, 502, 'NETWORK_ERROR');
      }
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = json?.error || `Sync failed (${res.status}).`;
        state.lastError = msg;
        await this._writeState(state);
        throw new LoopConnectError(msg, res.status, json?.code || 'SYNC_FAILED');
      }
      state.lastSyncAt = new Date().toISOString();
      state.lastError = null;
      await this._writeState(state);
      this._catalogSent = { mark: catalogMark, at: Date.now() };
      return this.getStatus();
    });
  }

  async updateNetworkConfig(networkInput) {
    const validated = validateDeviceNetworkConfig(networkInput, {
      allowLoopbackHttp: this.allowLoopbackHttp || process.env.LOOP_ALLOW_INSECURE_CONNECT === '1',
    });
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (state && token) {
      const url = `${state.cloudUrl}/api/connect/device/network`;
      const res = await this.fetchImpl(url, {
        method: 'PATCH',
        headers: await this._signedDeviceHeaders(token, 'PATCH', url, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(validated),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new LoopConnectError(json?.error || `Could not update network settings (${res.status}).`, res.status);
      }
      state.transportMode = validated.transportMode;
      state.tunnelEndpoint = validated.tunnelEndpoint;
      state.requirePrivateTunnel = validated.requirePrivateTunnel;
      await this._writeState(state);
    }
    return this.getStatus();
  }

  // One active home per tool: moves a cloud-capable local connection to Loop Cloud.
  // Verifies in Loop Cloud FIRST; deletes local copy ONLY AFTER Cloud marks it Ready!
  promoteToCloud(connId) {
    return this._withLock(() => this._promoteToCloud(connId));
  }

  async _promoteToCloud(connId) {
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (!state || !token) {
      throw new LoopConnectError('Connect this computer to Loop Connect before moving tools to Loop Cloud.', 400, 'NOT_LINKED');
    }
    const conn = await this.wsCtx.store.get(connId);
    if (!conn) {
      throw new LoopConnectError('Connection not found.', 404, 'NOT_FOUND');
    }
    if (conn.transport === 'stdio') {
      throw new LoopConnectError(
        'Local command tools need this computer and cannot move to Loop Cloud. Make it portable to install on other computers instead.',
        400,
        'NOT_CLOUD_CAPABLE',
      );
    }
    // Loop Cloud cannot keep row rules yet (lib/row-rules.mjs): the connection stays here, with its rules.
    if (hasRowRules(conn)) {
      throw new LoopConnectError(
        'This connection has row rules, and Loop Cloud cannot keep row rules yet. The connection stays on this computer.',
        409,
        'ROW_RULES_UNSUPPORTED',
      );
    }

    if (slugifySetupId(conn.id) !== conn.id) {
      throw new LoopConnectError('Loop Cloud cannot preserve this connection ID in a local route.', 409, 'ROUTE_ID_UNSUPPORTED');
    }
    const { url, usesCredentialModes, body } = await this._cloudPromoteRequest(conn, state);
    const res = await this.fetchImpl(url, {
      method: 'POST',
      headers: await this._signedDeviceHeaders(token, 'POST', url, { 'Content-Type': 'application/json' }),
      body: JSON.stringify(body),
    });
    const json = await res.json().catch(() => ({}));
    if (usesCredentialModes && (res.status === 404 || res.status === 405 || (res.ok && json?.credentialModes !== 1))) {
      throw new LoopConnectError(
        'Loop Cloud needs an update before it can keep who may use this account. The connection stays on this computer.',
        409,
        'CREDENTIAL_MODES_UNSUPPORTED',
      );
    }
    if (!res.ok || !json?.ok || !json?.ready) {
      // Cloud verification failed — DO NOT delete the local copy!
      throw new LoopConnectError(
        json?.error || 'Loop Cloud could not verify this connection. Your local copy was kept unchanged.',
        res.status >= 400 ? res.status : 422,
        json?.code || 'CLOUD_VERIFY_FAILED',
      );
    }

    if (body.policies && json.policiesApplied !== true) {
      throw new LoopConnectError('Loop Cloud did not confirm the approval rules.', 409, 'POLICIES_UNSUPPORTED');
    }
    // The catalog and lookup both prefer the local connection while the route shares its id.
    const previousRoute = await this.localInstallStore.getCloudRoute(conn.id);
    const route = await this.localInstallStore.setCloudRoute({
      id: conn.id,
      cloudConnId: json.cloudConnId || conn.id,
      name: json.connection?.name || conn.name,
      description: json.connection?.description || conn.description || '',
      url: json.connection?.url || conn.url,
      transport: json.connection?.transport || conn.transport,
      headers: conn.headers || {},
      ...(conn.specUrl ? { specUrl: conn.specUrl } : {}),
      ...(conn.apiOperations ? { apiOperations: conn.apiOperations } : {}),
      profiles: json.connection?.profiles || conn.profiles || ['all'],
      enabled: true,
      disabledTools: Array.isArray(conn.disabledTools) ? conn.disabledTools : [],
      ...(Array.isArray(conn.allowedTools) ? { allowedTools: conn.allowedTools } : {}),
      ...(Array.isArray(conn.pinnedTools) ? { pinnedTools: conn.pinnedTools } : {}),
      ...(typeof conn.pinsCustomized === 'boolean' ? { pinsCustomized: conn.pinsCustomized } : {}),
      ...(conn.accountLabel ? { accountLabel: conn.accountLabel } : {}),
      ...(conn.agentNote ? { agentNote: conn.agentNote } : {}),
      ...(conn.websiteUrl ? { websiteUrl: conn.websiteUrl } : {}),
      ...(conn.partnerSkillsEnabled !== undefined ? { partnerSkillsEnabled: Boolean(conn.partnerSkillsEnabled) } : {}),
      tools: json.connection?.tools || conn.tools || [],
      ...(conn.credential?.mode ? { credential: conn.credential } : {}),
    });
    try {
      await this.wsCtx.pool.invalidate(conn.id);
      await this.wsCtx.store.remove(conn.id);
    } catch (err) {
      if (previousRoute) await this.localInstallStore.setCloudRoute(previousRoute);
      else await this.localInstallStore.removeCloudRoute(route.id);
      throw err;
    }
    this.wsCtx.broadcast?.('connections');
    return { ok: true, movedToCloud: true, deletedLocalCopy: true, cloudRoute: route, setup: json.setup || null };
  }

  // The request that Loop Cloud's move (POST /api/connect/promote) takes, for one connection: the same body
  // promoteToCloud sends. Used by copyToCloud.
  async _cloudPromoteRequest(conn, state) {
    const neededKeys = new Set(connectionSecretKeys(conn));
    const allVaultSync = await this.wsCtx.vault.syncRecords().catch(() => {
      throw new LoopConnectError('Could not read the local Vault.', 503, 'VAULT_READ_FAILED');
    });
    const relevantSecrets = allVaultSync.filter((r) => neededKeys.has(r.key));
    const policyStore = this.wsCtx.policyStore || new PolicyStore(this.wsCtx.dataDir);
    const policiesDoc = await policyStore.get().catch(() => {
      throw new LoopConnectError('Could not read the local approval rules.', 503, 'POLICY_READ_FAILED');
    });
    if (policiesDoc?.recovered === true) {
      throw new LoopConnectError(
        'Save the recovered local approval rules before moving or copying connections to Loop Cloud.',
        409,
        'POLICY_RECOVERY_REQUIRED',
      );
    }
    if (policiesDoc.argRules?.some(({ tool }) => tool === '*' || tool.startsWith(`${conn.id}__`) ||
        conn.tools?.some(t => t.name === tool))) {
      throw new LoopConnectError('Loop Cloud cannot keep these argument rules.', 409, 'ARG_RULES_UNSUPPORTED');
    }
    const connPolicy = policiesDoc.connections?.[conn.id] ||
      (['always_ask', 'guard'].includes(policiesDoc.default) ? policiesDoc.default : null);
    const toolPolicies = Object.create(null);
    for (const [k, v] of Object.entries(policiesDoc?.tools || {})) {
      if (k.startsWith(`${conn.id}__`)) toolPolicies[k.slice(conn.id.length + 2)] = v;
    }
    const policiesPayload = (connPolicy || Object.keys(toolPolicies).length > 0)
      ? { ...(connPolicy ? { connection: connPolicy } : {}), ...(Object.keys(toolPolicies).length > 0 ? { tools: toolPolicies } : {}) }
      : null;
    const usesCredentialModes = Boolean(conn.credential?.mode) || relevantSecrets.some((r) => r.credential?.mode);
    return {
      url: `${state.cloudUrl}/api/connect/promote${usesCredentialModes ? '/v2' : ''}`,
      usesCredentialModes,
      body: {
        connection: {
          id: conn.id,
          name: conn.name,
          description: conn.description || '',
          transport: conn.transport,
          url: conn.url,
          headers: conn.headers || {},
          profiles: conn.profiles || ['all'],
          disabledTools: Array.isArray(conn.disabledTools) ? conn.disabledTools : [],
          ...(Array.isArray(conn.allowedTools) ? { allowedTools: conn.allowedTools } : conn.allowedTools === null ? { allowedTools: null } : {}),
          ...(Array.isArray(conn.pinnedTools) ? { pinnedTools: conn.pinnedTools } : {}),
          ...(typeof conn.pinsCustomized === 'boolean' ? { pinsCustomized: conn.pinsCustomized } : {}),
          ...(conn.accountLabel ? { accountLabel: conn.accountLabel } : {}),
          ...(conn.agentNote ? { agentNote: conn.agentNote } : {}),
          ...(conn.websiteUrl ? { websiteUrl: conn.websiteUrl } : {}),
          ...(conn.partnerSkillsEnabled !== undefined ? { partnerSkillsEnabled: Boolean(conn.partnerSkillsEnabled) } : {}),
          ...(conn.credential?.mode ? { credential: conn.credential } : {}),
          ...(isApiTransport(conn.transport) && conn.specUrl ? { specUrl: conn.specUrl } : {}),
          ...(isApiTransport(conn.transport) && conn.apiOperations ? { apiOperations: conn.apiOperations } : {}),
          ...(transportInfo(conn.transport)?.hasSpec && Array.isArray(conn.tools) ? { tools: conn.tools } : {}),
        },
        ...(policiesPayload ? { policies: policiesPayload } : {}),
        secrets: relevantSecrets,
      },
    };
  }

  // Is this computer linked to Loop Cloud, so that copyToCloud can run? Reads the saved link and the Vault
  // only; never calls the network. Never throws.
  async canCopyToCloud() {
    try {
      const state = await this._readState();
      if (!state) return false;
      return Boolean(await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null));
    } catch {
      return false;
    }
  }

  // Every id on this computer that a Loop Cloud id must never equal: connection ids, their tool setup ids, and the
  // tool setups, installs and cloud routes Loop keeps here. Read from disk only; no network call.
  async _localIdsForCopy() {
    const [conns, cached, installs, routes, setups] = await Promise.all([
      this.wsCtx.store.list().catch(() => []),
      this.localInstallStore.listCachedSetups().catch(() => []),
      this.localInstallStore.listInstalls().catch(() => ({})),
      this.localInstallStore.listCloudRoutes().catch(() => []),
      getToolSetupStore(this.wsCtx).list().catch(() => []),
    ]);
    const ids = new Set();
    for (const c of Array.isArray(conns) ? conns : []) {
      if (c?.id) ids.add(c.id);
      if (c?.toolSetupId) ids.add(slugifySetupId(c.toolSetupId));
    }
    for (const s of [...(Array.isArray(cached) ? cached : []), ...(Array.isArray(setups) ? setups : []), ...(Array.isArray(routes) ? routes : [])]) {
      if (s?.id) ids.add(String(s.id));
    }
    for (const key of Object.keys(installs && typeof installs === 'object' ? installs : {})) ids.add(key);
    return ids;
  }

  // Copy on Loop: adds a copy of this connection that runs in Loop Cloud, and keeps this one exactly as it
  // is (enabled, same home). Both copies stay active. Unlike promoteToCloud, nothing here is removed or
  // disabled, and no cloud route is saved. Loop Cloud's move updates a connection that it already has at the
  // same address, so Loop asks first (a dry run of the import, which never writes) and stops if there is one.
  // A program on this computer (stdio) or a loopback address cannot run in Loop Cloud: refused.
  // `signInOnLoop`: an account that signs in on this computer gets a copy on Loop with no sign-in, and the owner
  // signs in on Loop one time (the answer has `signInNeeded`). Without it Loop refuses such an account.
  async copyToCloud(connId, { signInOnLoop = false } = {}) {
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (!state || !token) {
      throw new LoopConnectError('Connect this computer to Loop Connect before you copy a connection to Loop Cloud.', 400, 'NOT_LINKED');
    }
    const conn = await this.wsCtx.store.get(connId);
    // The same checks that decide `canCopyToLoop` on the page (copyToLoopRefusal).
    const refusal = copyToLoopRefusal(conn);
    const signInCopy = refusal?.code === 'SIGN_IN_STAYS_HERE' && signInOnLoop === true;
    if (refusal && !signInCopy) throw new LoopConnectError(refusal.message, refusal.status, refusal.code);
    const transport = String(conn.transport ?? conn.type ?? 'http').toLowerCase();

    // The Loop copy has a name and an id of its own. Loop Cloud names the connection and its tool setup after
    // them, and policy_sync matches this computer's connections by id: with an id of this computer, a change
    // to the Loop copy could turn this computer's account off. So the id of the copy is never an id here.
    const takenIds = await this._localIdsForCopy();
    const copy = copyNameFor(conn.name, takenIds);
    if (!copy) {
      throw new LoopConnectError('Loop could not make a name for the copy. Give this account a different name, then copy again.', 409, 'COPY_NAME');
    }
    const copyId = copy.id;

    // 1. Look first: a dry run of the import never writes, and names an account at the same address.
    const checkUrl = `${state.cloudUrl}/api/connect/import-local`;
    let check;
    try {
      const checkRes = await this.fetchImpl(checkUrl, {
        method: 'POST',
        headers: await this._signedDeviceHeaders(token, 'POST', checkUrl, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          dryRun: true,
          httpConnections: [{ id: copyId, name: copy.name, transport, url: conn.url.trim(), headers: {}, profiles: conn.profiles || ['all'] }],
        }),
        signal: AbortSignal.timeout(15_000),
      });
      check = await checkRes.json().catch(() => null);
      if (!checkRes.ok || !check?.ok) {
        throw new LoopConnectError(check?.error || 'Loop could not check Loop Cloud first. Nothing was copied.', 502, 'CLOUD_CHECK_FAILED');
      }
    } catch (err) {
      if (err instanceof LoopConnectError) throw err;
      throw new LoopConnectError(`Could not reach ${state.cloudUrl}. Nothing was copied.`, 502, 'NETWORK_ERROR');
    }
    const blocking = (Array.isArray(check.collisions) ? check.collisions : [])
      .find((c) => c?.kind === 'httpConnection' && ['duplicate_url', 'duplicate_id', 'not_cloud_reachable', 'invalid_url'].includes(c.reason));
    if (blocking?.reason === 'duplicate_url' || blocking?.reason === 'duplicate_id') {
      throw new LoopConnectError(
        'Loop Cloud already has an account at this address. Nothing was copied, and that account was not changed.',
        409,
        'ALREADY_IN_CLOUD',
      );
    }
    if (blocking) {
      throw new LoopConnectError('Loop Cloud cannot reach this address. Nothing was copied.', 400, 'NOT_CLOUD_CAPABLE');
    }

    // 2. The same checked add that a move uses (Loop Cloud reaches the server before it says Ready).
    const request = await this._cloudPromoteRequest(conn, state);
    request.body.connection.id = copyId;
    request.body.connection.name = copy.name;
    // Loop keeps the link: this account on this computer and its copy on Loop are one account in two places.
    request.body.copyOf = conn.id;
    if (signInCopy) request.body.signInOnLoop = true;
    let res;
    let json;
    try {
      res = await this.fetchImpl(request.url, {
        method: 'POST',
        headers: await this._signedDeviceHeaders(token, 'POST', request.url, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(request.body),
        signal: AbortSignal.timeout(60_000),
      });
      json = await res.json().catch(() => ({}));
    } catch {
      throw new LoopConnectError(
        `${state.cloudUrl} did not answer. Look in Loop for "${copy.name}" before you copy again: the copy can be there.`,
        502,
        'NETWORK_ERROR',
      );
    }
    if (request.usesCredentialModes && (res.status === 404 || res.status === 405 || (res.ok && json?.credentialModes !== 1))) {
      throw new LoopConnectError(
        'Loop Cloud needs an update before it can keep who may use this account. Nothing was copied.',
        409,
        'CREDENTIAL_MODES_UNSUPPORTED',
      );
    }
    const signInNeeded = Boolean(signInCopy && res.ok && json?.ok && json?.signInNeeded === true);
    if (signInCopy && !signInNeeded && !(res.ok && json?.ok && json?.ready)) {
      // A Loop that cannot keep a copy with no sign-in yet: the account stays here only.
      throw new LoopConnectError(refusal.message, refusal.status, refusal.code);
    }
    if (!signInNeeded && (!res.ok || !json?.ok || !json?.ready)) {
      throw new LoopConnectError(
        json?.error || 'Loop Cloud could not check this connection. The connection on this computer was not changed.',
        res.status >= 400 ? res.status : 422,
        json?.code || 'CLOUD_VERIFY_FAILED',
      );
    }
    if (request.body.policies && json.policiesApplied !== true) {
      throw new LoopConnectError('Loop Cloud did not confirm the approval rules.', 409, 'POLICIES_UNSUPPORTED');
    }
    const cloudId = json.cloudConnId || json.connection?.id || null;
    // A Loop Cloud that gives the copy an id of this computer (it should not): say so, because that copy could
    // change the account here.
    if (cloudId && takenIds.has(cloudId)) {
      throw new LoopConnectError(
        `Loop gave the copy the id "${cloudId}", which an account on this computer also has. Remove "${copy.name}" in Loop, give this account a different name, then copy again.`,
        409,
        'COPY_ID_CLASH',
      );
    }
    // This computer's connection stays exactly as it is: no removal, no cloud route, no change of home.
    this.wsCtx.broadcast?.('connections');
    this.scheduleCatalog();
    return { ok: true, connectionId: cloudId, name: copy.name, keptLocalCopy: true, ...(signInNeeded ? { signInNeeded: true } : {}) };
  }

  // Explicit switch back from Loop Cloud to local execution (never both active at once).
  async demoteToLocal(routeId) {
    const route = await this.localInstallStore.getCloudRoute(routeId);
    if (!route || !route.url) {
      throw new LoopConnectError('Cloud-routed connection not found.', 404, 'NOT_FOUND');
    }
    const transport = route.transport || 'http';
    const created = await this.wsCtx.store.add({
      id: route.id,
      name: route.name,
      description: route.description || '',
      transport,
      url: route.url,
      headers: route.headers && typeof route.headers === 'object' ? { ...route.headers } : {},
      ...(route.specUrl ? { specUrl: route.specUrl } : {}),
      ...(route.apiOperations && typeof route.apiOperations === 'object' ? { apiOperations: route.apiOperations } : {}),
      ...(transportInfo(transport)?.hasSpec && Array.isArray(route.tools) && route.tools.length ? { tools: route.tools } : {}),
      profiles: route.profiles || ['all'],
      enabled: true,
      disabledTools: Array.isArray(route.disabledTools) ? route.disabledTools : [],
      ...(Array.isArray(route.allowedTools) ? { allowedTools: route.allowedTools } : {}),
      ...(Array.isArray(route.pinnedTools) ? { pinnedTools: route.pinnedTools } : {}),
      ...(typeof route.pinsCustomized === 'boolean' ? { pinsCustomized: route.pinsCustomized } : {}),
      ...(route.accountLabel ? { accountLabel: route.accountLabel } : {}),
      ...(route.agentNote ? { agentNote: route.agentNote } : {}),
      ...(route.websiteUrl ? { websiteUrl: route.websiteUrl } : {}),
      ...(route.partnerSkillsEnabled !== undefined ? { partnerSkillsEnabled: Boolean(route.partnerSkillsEnabled) } : {}),
      home: 'local',
      ...(route.credential ? { credential: route.credential } : {}),
    });
    await this.localInstallStore.removeCloudRoute(route.id);
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (state && token) {
      const targetSetupId = route.cloudConnId || route.id;
      const patchUrl = `${state.cloudUrl}/api/connect/tool-setups/${encodeURIComponent(targetSetupId)}`;
      await this.fetchImpl(patchUrl, {
        method: 'PATCH',
        headers: await this._signedDeviceHeaders(token, 'PATCH', patchUrl, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ home: 'local' }),
      }).catch(() => {});
    }
    this.wsCtx.broadcast?.('connections');
    return { ok: true, home: 'local', connection: created };
  }

  // Save a portable install recipe onto an existing local stdio connection (and push to Cloud ToolSetupStore).
  async makeLocalToolPortable(connId, installSpecInput) {
    const conn = await this.wsCtx.store.get(connId);
    if (!conn || conn.transport !== 'stdio') {
      throw new LoopConnectError('Local stdio connection not found.', 404, 'NOT_FOUND');
    }
    const normalizedSpec = normalizeInstallSpec(installSpecInput, { rejectRawSecrets: true });
    const setupId = slugifySetupId(conn.toolSetupId || conn.id);
    const updated = await this.wsCtx.store.update(conn.id, {
      installSpec: normalizedSpec,
      toolSetupId: setupId,
    });
    const setupPayload = {
      id: setupId,
      name: updated.name,
      description: updated.description || '',
      profiles: updated.profiles || ['all'],
      home: 'local',
      enabled: updated.enabled !== false,
      remoteAccess: defaultRemoteAccessFor(updated),
      portable: true,
      nonPortableReason: null,
      installSpec: normalizedSpec,
      sharedSettings: normalizedSpec.sharedSettings || {},
    };
    await getToolSetupStore(this.wsCtx).upsert(setupPayload);

    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (state && token) {
      const url = `${state.cloudUrl}/api/connect/tool-setups`;
      await this.fetchImpl(url, {
        method: 'POST',
        headers: await this._signedDeviceHeaders(token, 'POST', url, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(setupPayload),
      }).catch(() => {});
    }
    this.wsCtx.broadcast?.('connections');
    return { ok: true, connection: updated, setup: setupPayload };
  }

  async setLocalRemoteAccess(connId, remoteAccess) {
    const level = validateRemoteAccess(remoteAccess);
    const conn = await this.wsCtx.store.get(connId);
    if (!conn) throw new LoopConnectError('Connection not found.', 404, 'NOT_FOUND');
    const updated = await this.wsCtx.store.update(conn.id, { remoteAccess: level });
    const setupId = slugifySetupId(conn.toolSetupId || conn.id);
    await getToolSetupStore(this.wsCtx).update(setupId, { remoteAccess: level }).catch(() => null);
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (state && token) {
      // Loop keeps the level for this account on this computer. A Loop Cloud that does not know that route
      // yet gets the old one, which sets the level of the tool setup.
      const accountUrl = `${state.cloudUrl}/api/connect/device/accounts/${encodeURIComponent(conn.id)}`;
      const saved = await this.fetchImpl(accountUrl, {
        method: 'PATCH',
        headers: await this._signedDeviceHeaders(token, 'PATCH', accountUrl, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ remoteAccess: level }),
        signal: AbortSignal.timeout(10_000),
      }).then((r) => r.ok, () => false);
      if (!saved) {
        const url = `${state.cloudUrl}/api/connect/tool-setups/${encodeURIComponent(setupId)}`;
        await this.fetchImpl(url, {
          method: 'PATCH',
          headers: await this._signedDeviceHeaders(token, 'PATCH', url, { 'Content-Type': 'application/json' }),
          body: JSON.stringify({ remoteAccess: level }),
        }).catch(() => {});
      }
      this.scheduleCatalog();
    }
    this.wsCtx.broadcast?.('connections');
    return { ok: true, connection: updated, remoteAccess: level };
  }

  // Lists saved ToolSetups (live from Cloud when online, or cached when offline) merged with this computer's local status.
  async listToolSetupsForThisComputer() {
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    let setups = [];
    let fetchedCloud = false;
    if (state && token) {
      try {
        const url = `${state.cloudUrl}/api/connect/tool-setups`;
        const res = await this.fetchImpl(url, {
          headers: await this._signedDeviceHeaders(token, 'GET', url),
        });
        if (res.ok) {
          const json = await res.json();
          if (Array.isArray(json?.setups)) {
            setups = json.setups;
            fetchedCloud = true;
            await this.localInstallStore.saveCachedSetups(setups).catch(() => {});
          }
        }
      } catch {
        // Offline fallback to cached setups
      }
    }
    if (!fetchedCloud && setups.length === 0) {
      const [cached, localStoreSetups] = await Promise.all([
        this.localInstallStore.listCachedSetups().catch(() => []),
        state ? Promise.resolve([]) : getToolSetupStore(this.wsCtx).list().catch(() => []),
      ]);
      const byId = new Map();
      for (const s of [...localStoreSetups, ...cached]) byId.set(s.id, s);
      setups = [...byId.values()];
    }

    const [localInstalls, localConns, cloudRoutes] = await Promise.all([
      this.localInstallStore.listInstalls().catch(() => ({})),
      this.wsCtx.store.list().catch(() => []),
      this.localInstallStore.listCloudRoutes().catch(() => []),
    ]);

    const localBySetup = new Map();
    for (const c of localConns) {
      if (c.transport === 'stdio') {
        localBySetup.set(slugifySetupId(c.toolSetupId || c.id), c);
      }
    }
    const routeById = new Map(cloudRoutes.map((r) => [r.id, r]));

    return setups.map((s) => {
      const inst = localInstalls[s.id] || null;
      const localConn = localBySetup.get(s.id) || null;
      const cloudRoute = routeById.get(s.id) || null;
      let localStatus = 'not_installed';
      if (s.home === 'cloud' || cloudRoute) localStatus = 'cloud_ready';
      else if (inst?.status && inst.status !== 'not_installed') localStatus = inst.status;
      else if (localConn && localConn.lastSyncAt && !localConn.lastError) localStatus = 'ready';
      else if (localConn) localStatus = 'needs_attention';

      return {
        ...s,
        localStatus,
        localConnId: localConn?.id || inst?.connId || null,
        localInstall: inst,
      };
    });
  }

  // One-click install directly on this computer (works even while the original Mac is turned off!).
  async installLocalSetup(setupId, { localConfig = {}, idempotencyKey = '', setupOverride = null } = {}) {
    const cleanId = slugifySetupId(setupId);
    let setup = setupOverride;
    if (!setup) {
      const all = await this.listToolSetupsForThisComputer();
      setup = all.find((s) => s.id === cleanId) || null;
    }
    if (!setup) {
      throw new LoopConnectError(`Saved tool setup "${cleanId}" was not found.`, 404, 'SETUP_NOT_FOUND');
    }
    if (setup.enabled === false) {
      throw new LoopConnectError(`"${setup.name}" is disabled in Loop.`, 403, 'TOOL_DISABLED');
    }

    const reportToCloud = async (installRec) => {
      const state = await this._readState();
      const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
      if (!state || !token) return;
      const url = `${state.cloudUrl}/api/connect/tool-setups/${encodeURIComponent(cleanId)}/status`;
      await this.fetchImpl(url, {
        method: 'POST',
        headers: await this._signedDeviceHeaders(token, 'POST', url, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          status: installRec.status,
          step: installRec.step,
          version: installRec.version,
          sha256Verified: installRec.sha256Verified,
          toolCount: installRec.toolCount || 0,
          missingStep: installRec.missingStep || null,
          lastError: installRec.lastError || null,
        }),
      }).catch(() => {});
    };

    const install = await this.localInstallStore.runInstallJob({
      setup,
      store: this.wsCtx.store,
      pool: this.wsCtx.pool,
      localConfig,
      idempotencyKey,
      resolveArtifactBytes: this.resolveArtifactBytes,
      checkOsPermission: this.checkOsPermission,
      onProgress: reportToCloud,
    });
    if (install.status === 'ready' && await this.pairing()) await this.syncNow();
    this.wsCtx.broadcast?.('connections');
    return { ok: install.status === 'ready', install };
  }

  // Distinct from Disable in Loop: removes ONLY this computer's local installation;
  // keeps the saved ToolSetup in Loop Cloud ready to install again!
  async uninstallLocalSetup(setupId) {
    const cleanId = slugifySetupId(setupId);
    const out = await this.localInstallStore.uninstallLocal({
      setupId: cleanId,
      store: this.wsCtx.store,
      pool: this.wsCtx.pool,
    });
    const state = await this.pairing().catch(() => null);
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (state && token) {
      const url = `${state.cloudUrl}/api/connect/tool-setups/${encodeURIComponent(cleanId)}/status`;
      await this.fetchImpl(url, {
        method: 'POST',
        headers: await this._signedDeviceHeaders(token, 'POST', url, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ status: 'uninstalled', step: 'uninstalled', toolCount: 0 }),
      }).catch(() => {});
    }
    this.scheduleCatalog();
    this.wsCtx.broadcast?.('connections');
    return out;
  }

  async importLocalToCloud({ dryRun = false, include = null, excludeQaArtifacts = false } = {}) {
    const state = await this._readState();
    const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
    if (!state || !token) {
      throw new LoopConnectError('Connect this computer to Loop Connect before importing local data to Loop Cloud.', 400, 'NOT_LINKED');
    }

    const wants = (section, alias = null) => {
      if (include == null) return true;
      if (Array.isArray(include)) return include.includes(section) || (alias ? include.includes(alias) : false);
      if (typeof include === 'object') {
        if (Object.hasOwn(include, section)) return Boolean(include[section]);
        if (alias && Object.hasOwn(include, alias)) return Boolean(include[alias]);
        return false;
      }
      return true;
    };

    const payload = { dryRun: Boolean(dryRun) };
    if (wants('httpConnections', 'connections')) {
      const conns = await this.wsCtx.store.list().catch(() => []);
      const httpConnections = [];
      for (const c of conns) {
        if (!c || c.enabled === false) continue;
        const transport = String(c.transport || '').trim().toLowerCase();
        if (!ALLOWED_IMPORT_TRANSPORTS.has(transport)) continue;
        if (typeof c.url !== 'string' || !c.url.trim()) continue;
        if (parseRelayUrl(c.url) || parseCloudRouteUrl(c.url)) continue;
        let parsed;
        try {
          parsed = new URL(c.url.trim());
        } catch {
          continue;
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
        if (isLoopbackHostname(parsed.hostname)) continue;
        if (hasRowRules(c) || isGuestHeldCredential(c.credential)) continue;
        // Not this Loop's to send: an account that somebody lends, and a friend's account (Connect Link).
        if (isSharedConnection(c) || c.explicitAgentsOnly === true) continue;
        httpConnections.push({
          id: c.id,
          name: c.name,
          description: c.description || '',
          transport,
          url: c.url.trim(),
          headers: c.headers && typeof c.headers === 'object' ? { ...c.headers } : {},
          profiles: c.profiles || ['all'],
          enabled: true,
          disabledTools: Array.isArray(c.disabledTools) ? c.disabledTools : [],
          ...(Array.isArray(c.allowedTools) ? { allowedTools: c.allowedTools } : {}),
          ...(Array.isArray(c.pinnedTools) ? { pinnedTools: c.pinnedTools } : {}),
          ...(typeof c.pinsCustomized === 'boolean' ? { pinsCustomized: c.pinsCustomized } : {}),
          ...(c.accountLabel ? { accountLabel: c.accountLabel } : {}),
          ...(c.agentNote ? { agentNote: c.agentNote } : {}),
          ...(c.websiteUrl ? { websiteUrl: c.websiteUrl } : {}),
          ...(c.partnerSkillsEnabled !== undefined ? { partnerSkillsEnabled: Boolean(c.partnerSkillsEnabled) } : {}),
          ...(c.credential?.mode ? { credential: c.credential } : {}),
          ...(isApiTransport(transport) && c.specUrl ? { specUrl: c.specUrl } : {}),
          ...(isApiTransport(transport) && c.apiOperations ? { apiOperations: c.apiOperations } : {}),
          ...(transportInfo(transport)?.hasSpec && Array.isArray(c.tools) && c.tools.length ? { tools: c.tools } : {}),
        });
      }
      payload.httpConnections = httpConnections;
    }

    if (wants('memory')) {
      const mems = await this.wsCtx.memoryStore?.list({ profile: 'all' }).catch(() => []) || [];
      const QA_ARTIFACT_RE = /^(?:qa[-_]|test[-_]qa|smoke[-_]test)/i;
      payload.memory = mems
        .filter((m) => {
          if (!m || typeof m.content !== 'string' || !m.content.trim()) return false;
          if (excludeQaArtifacts) {
            if (typeof m.key === 'string' && QA_ARTIFACT_RE.test(m.key)) return false;
            if (Array.isArray(m.tags) && m.tags.some((t) => QA_ARTIFACT_RE.test(String(t || '')))) return false;
          }
          return true;
        })
        // A note of lib/memory.mjs: `profile` ('' = global) and `title`. `profiles` is the same place in the old
        // format, for a cloud Loop that still runs the old code. The pin and the writer go with it, so that a
        // note of an agent does not arrive as a note and a pin of the owner.
        .map((m) => ({
          id: m.id,
          ...(m.key ? { key: m.key } : {}),
          ...(m.title ? { title: m.title } : {}),
          content: m.content,
          profile: m.profile || '',
          profiles: m.profile ? [m.profile, ...(Array.isArray(m.alsoIn) ? m.alsoIn : [])] : ['all'],
          pinned: Boolean(m.pinned),
          ...(m.pinned ? { pinnedBy: memoryPinnedBy(m) } : {}),
          writtenBy: m.writtenBy || 'Owner',
          ...(m.unshared === true ? { unshared: true } : {}),
          ...(typeof m.validUntil === 'string' ? { validUntil: m.validUntil } : {}),
          ...(typeof m.validFrom === 'string' ? { validFrom: m.validFrom } : {}),
          source: m.source || 'local_import',
        }));
    }

    if (wants('skills')) {
      const allSkills = await this.wsCtx.skillStore?.list().catch(() => []) || [];
      const skills = [];
      let totalSkillBytes = 0;
      for (const s of allSkills) {
        if (!s || s.bundled) continue;
        const manifest = await this.wsCtx.skillStore.listSkillManifestFiles(s.id, {
          maxFiles: 64,
          maxBytes: MAX_IMPORT_SKILL_BYTES,
        }).catch(() => null);
        if (!manifest || !Array.isArray(manifest.files) || manifest.files.length === 0) continue;
        const files = [];
        let skillBytes = 0;
        let hasSkillMd = false;
        for (const f of manifest.files) {
          if (!isSafeSkillRelPath(f.rel)) continue;
          const read = await this.wsCtx.skillStore.readSkillFile(s.id, f.rel, { maxBytes: 256 * 1024 }).catch(() => null);
          if (!read?.ok || !Buffer.isBuffer(read.buffer)) continue;
          if (read.buffer.includes(0)) continue; // Skip binary files
          if (skillBytes + read.buffer.byteLength > MAX_IMPORT_SKILL_BYTES) continue;
          if (totalSkillBytes + skillBytes + read.buffer.byteLength > MAX_IMPORT_SKILLS_TOTAL_BYTES) break;
          skillBytes += read.buffer.byteLength;
          if (f.rel === 'SKILL.md') hasSkillMd = true;
          files.push({ path: f.rel, content: read.buffer.toString('utf8') });
        }
        if (!hasSkillMd || files.length === 0) continue;
        totalSkillBytes += skillBytes;
        skills.push({
          id: s.id,
          name: s.id,
          description: s.description || '',
          profiles: s.profiles || ['all'],
          ...(Array.isArray(s.needs) && s.needs.length ? { needs: s.needs } : {}),
          pinned: Boolean(s.pinned),
          source: s.source || 'Local Import',
          files,
        });
      }
      payload.skills = skills;
    }

    if (wants('vaultRecords', 'vault')) {
      const records = await this.wsCtx.vault?.syncRecords().catch(() => []) || [];
      payload.vaultRecords = records.filter(
        (r) =>
          r &&
          !r.deleted &&
          typeof r.key === 'string' &&
          !r.key.startsWith('__') &&
          typeof r.value === 'string' &&
          !isGuestHeldCredential(r.credential),
      );
    }

    const importUrl = `${state.cloudUrl}/api/connect/import-local`;
    let res;
    try {
      res = await this.fetchImpl(importUrl, {
        method: 'POST',
        headers: await this._signedDeviceHeaders(token, 'POST', importUrl, { 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(30_000),
      });
    } catch (err) {
      throw new LoopConnectError(`Could not reach ${state.cloudUrl}: ${err.message}`, 502, 'NETWORK_ERROR');
    }
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new LoopConnectError(
        json?.error || `Import to Loop Cloud failed (${res.status}).`,
        res.status >= 400 && res.status < 600 ? res.status : 502,
        json?.code || 'IMPORT_FAILED',
      );
    }
    return json;
  }

  async unlink() {
    clearTimeout(this.catalogTimer);
    this.catalogTimer = null;
    this._catalogSent = null;
    this._stopRelayLoop();
    return this._withLock(async () => {
      clearTimeout(this.catalogTimer);
      this.catalogTimer = null;
      this._catalogSent = null;
      this._stopRelayLoop();
      const state = await this._readState().catch(() => null);
      const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
      if (state?.cloudUrl && state?.deviceId && token) {
        const deleteUrl = `${state.cloudUrl}/api/connect/devices/${encodeURIComponent(state.deviceId)}`;
        try {
          await this.fetchImpl(deleteUrl, {
            method: 'DELETE',
            headers: await this._signedDeviceHeaders(token, 'DELETE', deleteUrl),
            signal: AbortSignal.timeout(5000),
          });
        } catch {
          // Best effort: offline unlink must still succeed locally.
        }
      }
      await this.wsCtx.vault.delete(CONNECT_TOKEN_VAULT_KEY).catch(() => {});
      await this.wsCtx.vault.delete(CONNECT_ENVELOPE_KEY_VAULT_KEY).catch(() => {});
      await atomicWriteFile(this.file, '{}\n', { mode: 0o600 });
      this.pairState = null;
      this.agentRequests.clear();
      return { linked: false };
    });
  }

  createLocalRelayDispatcher() {
    return {
      handles: (conn) => isRelayConnection(conn) || isCloudRouteConnection(conn),
      listCloudRoutes: () => this.localInstallStore.listCloudRoutes(),
      catalogFor: async (deviceId) => {
        const state = await this._readState();
        const token = state && await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY);
        if (!token) return {};
        const url = new URL('/api/connect/relay/catalog', state.cloudUrl);
        url.searchParams.set('device', deviceId);
        const response = await this.fetchImpl(url.href, {
          headers: await this._signedDeviceHeaders(token, 'GET', url.href),
          signal: AbortSignal.timeout(3500),
        });
        return response.ok ? (await response.json()).catalog : {};
      },
      callCloudTool: async (conn, toolName, args = {}, { extraSecrets = [], signal = null } = {}) => {
        const state = await this._readState();
        const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY) : null;
        if (!state || !token) {
          throw new Error('Connect this device to Loop Connect to call Loop Cloud tools.');
        }
        const parsed = parseCloudRouteUrl(conn?.url);
        const cloudConnId = conn?.cloudConnId || parsed?.cloudConnId || conn?.id;
        const invokeUrl = `${state.cloudUrl}/api/connect/cloud/invoke`;
        const res = await this.fetchImpl(invokeUrl, {
          method: 'POST',
          headers: await this._signedDeviceHeaders(token, 'POST', invokeUrl, { 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            cloudConnId,
            toolName,
            arguments: args || {},
            extraSecrets,
          }),
          ...(signal ? { signal } : {}),
        });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(maskSecrets(json?.error || `Cloud tool call failed (${res.status}).`, extraSecrets));
        }
        return maskSecrets(json.result, extraSecrets);
      },
      callTool: async (conn, toolName, args = {}, { extraSecrets = [], signal = null, profile = 'all', ownerApproved = false, caller = null } = {}) => {
        if (isCloudRouteConnection(conn)) {
          return this.createLocalRelayDispatcher().callCloudTool(conn, toolName, args, { extraSecrets, signal });
        }
        const state = await this._readState();
        const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY) : null;
        if (!state || !token) {
          throw new Error('Connect this device to Loop Connect to run relayed tools from your other computer.');
        }
        const invokeUrl = `${state.cloudUrl}/api/connect/relay/invoke`;
        const res = await this.fetchImpl(invokeUrl, {
          method: 'POST',
          headers: await this._signedDeviceHeaders(token, 'POST', invokeUrl, { 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            relayUrl: conn.url,
            profile,
            extraSecrets,
            ownerApproved: Boolean(ownerApproved),
            toolName,
            arguments: args || {},
            ...(caller && typeof caller === 'object' && typeof caller.kind === 'string' ? { caller: { kind: caller.kind } } : {}),
          }),
          ...(signal ? { signal } : {}),
        });
        const json = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(maskSecrets(json?.error || `Relayed tool call failed (${res.status}).`, extraSecrets));
        }
        if (!Object.hasOwn(json, 'result')) throw new Error('The device did not confirm a relay result. Check the action before retrying.');
        return maskSecrets(json.result, extraSecrets);
      },
    };
  }

  _startRelayLoop() {
    if (this._closed) return;
    if (this._relayAbort && !this._relayAbort.signal.aborted) return;
    const gen = ++this._relayGeneration;
    const ac = new AbortController();
    this._relayAbort = ac;
    // Ends only the poll that is open now. A laptop that slept has a poll whose connection is dead, and that
    // request can wait for minutes. The clock shows the sleep: more time went by than this timer counted.
    // The loop then sends a new poll at once, so Loop sees the computer online again in seconds.
    let pollAbort = null;
    let lastTick = Date.now();
    const wakeTimer = setInterval(() => {
      const now = Date.now();
      if (now - lastTick > RELAY_WAKE_GAP_MS) pollAbort?.abort();
      lastTick = now;
    }, RELAY_WAKE_CHECK_MS);
    wakeTimer.unref?.();
    const loopPromise = (async () => {
      let backoffMs = 250;
      while (!this._closed && !ac.signal.aborted && gen === this._relayGeneration) {
        const state = await this._readState();
        const token = state ? await this.wsCtx.vault.getInternal(CONNECT_TOKEN_VAULT_KEY).catch(() => null) : null;
        if (!state || !token || state.relayLocalTools === false) break;
        try {
          const pollUrl = `${state.cloudUrl}/api/connect/relay/poll/v2?waitMs=${this.relayPollWaitMs}`;
          pollAbort = new AbortController();
          const pollRes = await this.fetchImpl(pollUrl, {
            headers: await this._signedDeviceHeaders(token, 'GET', pollUrl),
            signal: AbortSignal.any([ac.signal, pollAbort.signal, AbortSignal.timeout(this.relayPollWaitMs + RELAY_POLL_SLACK_MS)]),
          });
          if (gen !== this._relayGeneration || ac.signal.aborted) break;
          if (pollRes.status === 401 || pollRes.status === 402) {
            if (pollRes.status === 401) {
              const errBody = await pollRes.json().catch(() => null);
              if (gen !== this._relayGeneration || ac.signal.aborted) break;
              if (errBody?.code === 'INVALID_DEVICE_SIGNATURE') {
                // Transient clock skew (for example right after wake from sleep): back off and retry.
                await new Promise((r) => setTimeout(r, backoffMs));
                backoffMs = Math.min(5000, backoffMs * 2);
                continue;
              }
            }
            if (gen === this._relayGeneration && !ac.signal.aborted) {
              state.lastError = pollRes.status === 402
                ? 'Loop Connect subscription is inactive.'
                : 'Device token was disconnected.';
              await this._writeState(state).catch(() => {});
            }
            break;
          }
          if (!pollRes.ok) {
            await new Promise((r) => setTimeout(r, backoffMs));
            backoffMs = Math.min(5000, backoffMs * 2);
            continue;
          }
          backoffMs = 250;
          const payload = await pollRes.json().catch(() => ({}));
          const calls = Array.isArray(payload?.calls) ? payload.calls : [];
          // Dispatch delivered relay calls concurrently so slow local stdio tools never
          // head-of-line block fast catalog or policy_sync polls.
          const runRelayCall = async (call) => {
            if (ac.signal.aborted) return;
            let body;
            try {
              const settings = await this.wsCtx.store.getSettings();
              if (settings.paused && call.kind !== 'policy_sync') throw new Error('Device gateway paused.');

              if (call.kind === 'catalog') {
                const catalog = Object.create(null);
                for (const conn of await this.wsCtx.store.list()) {
                  if (!runsThroughLoop(conn) || !conn.enabled) continue;
                  const remoteAccess = defaultRemoteAccessFor(conn);
                  if (remoteAccess === 'local_only' && !call.payload?.sameDevice) continue;
                  catalog[conn.id] = {
                    profiles: normalizeItemProfiles(conn.profiles),
                    remoteAccess,
                    tools: publishedTools(conn).map((t) => t.name),
                  };
                }
                body = { callId: call.callId, result: catalog };
              } else if (call.kind === 'agent_catalog') {
                body = {
                  callId: call.callId,
                  result: {
                    runners: [],
                    deviceId: state.deviceId,
                    platform: `${process.platform}-${process.arch}`,
                    reportedAt: new Date().toISOString(),
                  },
                };
              } else if (call.kind === 'agent_run') {
                throw new Error('Agent runs on a device were removed from Loop.');
              } else if (call.kind === 'install') {
                const installPayload = call.payload || {};
                const outcome = await this.installLocalSetup(installPayload.setup?.id || call.connId, {
                  setupOverride: installPayload.setup,
                  localConfig: installPayload.localConfig || {},
                  idempotencyKey: installPayload.idempotencyKey || '',
                });
                body = { callId: call.callId, result: outcome };
              } else if (call.kind === 'uninstall') {
                const targetId = call.payload?.setupId || call.connId;
                const outcome = await this.uninstallLocalSetup(targetId);
                body = { callId: call.callId, result: outcome };
              } else if (call.kind === 'policy_sync') {
                const p = call.payload || {};
                const targetId = slugifySetupId(p.setupId || call.connId);
                // `connId`: the change is for one account of this computer, not for each computer of a setup.
                const exactId = typeof p.connId === 'string' && p.connId ? p.connId : null;
                const localConns = await this.wsCtx.store.list();
                for (const c of localConns) {
                  if (exactId ? c.id === exactId : (c.id === targetId || c.toolSetupId === targetId)) {
                    const patch = {};
                    if (p.enabled !== undefined) patch.enabled = Boolean(p.enabled);
                    if (p.remoteAccess !== undefined) patch.remoteAccess = p.remoteAccess;
                    if (Object.keys(patch).length) {
                      await this.wsCtx.store.update(c.id, patch).catch(() => {});
                      if (patch.enabled === false) await this.wsCtx.pool.invalidate(c.id).catch(() => {});
                    }
                  }
                }
                const route = await this.localInstallStore.getCloudRoute(targetId).catch(() => null);
                if (route && p.enabled !== undefined) {
                  await this.localInstallStore.setCloudRoute({ ...route, enabled: Boolean(p.enabled) });
                }
                this.wsCtx.broadcast?.('connections');
                body = { callId: call.callId, result: { synced: true } };
              } else if (call.kind === 'publish_catalog') {
                // Loop asks for the accounts of this computer again (the owner put one back in Loop).
                this.syncNow().catch(() => {});
                body = { callId: call.callId, result: { ok: true } };
              } else if (COMPUTER_JOB_KINDS.has(call.kind)) {
                body = { callId: call.callId, result: await this.runComputerJob(call.kind, call.payload || {}) };
              } else if (call.kind) {
                // A job that this Loop does not know (a newer Loop Cloud). It is never a tool call.
                throw new Error('Update Loop on this computer to do this.');
              } else {
                // Gate 4 — Sealed Courier: verify signed relay authority before touching any local tool.
                // When this device holds its paired envelope key, ONLY cryptographically signed claims
                // (`ownerApproved`, `sameDevice`, `caller`, `profile`, `effectiveAccess`) are trusted.
                if (typeof this.verifyCallToken === 'function' && call.callToken) {
                  await this.verifyCallToken(call.callToken, {
                    expectedKind: 'tool_call',
                    expectedDeviceId: state.deviceId,
                    expectedTargetId: `${call.connId}__${call.toolName}`,
                    consume: true,
                  });
                }
                const envelopeKey = await this.wsCtx.vault.getInternal(CONNECT_ENVELOPE_KEY_VAULT_KEY).catch(() => null);
                let signedClaims = null;
                if (envelopeKey) {
                  signedClaims = this._envelopeVerifier.verify(call.envelope, envelopeKey, {
                    expectedKind: 'tool_call',
                    expectedDeviceId: state.deviceId,
                    expectedConnId: call.connId,
                    expectedToolName: call.toolName,
                    consume: true,
                  });
                }
                const effectiveSameDevice = signedClaims ? signedClaims.sameDevice === true : call.payload?.sameDevice === true;
                const effectiveOwnerApproved = signedClaims ? signedClaims.ownerApproved === true : call.ownerApproved === true;
                const effectiveCaller = signedClaims ? (signedClaims.caller || null) : (call.payload?.caller || null);
                const effectiveProfile = signedClaims ? (signedClaims.profile || 'all') : (call.profile || 'all');

                const localConn = await this.wsCtx.store.get(call.connId);
                // A relay call does not say who its caller is, so a connection with row rules takes no relay calls.
                if (hasRowRules(localConn)) {
                  throw new Error(`"${localConn.name}" has row rules, so it takes calls only on this computer.`);
                }
                const localAccessMode = localConn && runsThroughLoop(localConn) ? defaultRemoteAccessFor(localConn) : null;
                const effectiveAccessMode = signedClaims?.effectiveAccess && localAccessMode
                  ? stricterRemoteAccess(localAccessMode, signedClaims.effectiveAccess)
                  : localAccessMode;
                if (!runsThroughLoop(localConn) || !permitsRelayTool(localConn, call.toolName, effectiveSameDevice) || (!effectiveSameDevice && effectiveAccessMode === 'local_only')) {
                  if (effectiveAccessMode === 'local_only') {
                    throw new Error(`"${localConn.name}" is set to "This computer only" and does not allow remote calls.`);
                  }
                  throw new Error('Local tool unavailable.');
                }
                if (effectiveAccessMode === 'ask_approval' && !effectiveOwnerApproved && !effectiveSameDevice) {
                  throw new Error(`"${localConn.name}" requires owner approval (2FA) before running remotely.`);
                }
                // Whose key is it (lib/credential-modes.mjs)? Loop says who calls; the Vault of this computer
                // says who may use the key. Checked before the call is claimed, so nothing has run yet.
                const credentialRefusal = await relayCredentialRefusal(this.wsCtx.vault, localConn, call.arguments, effectiveCaller);
                if (credentialRefusal) throw new Error(credentialRefusal);
                const startUrl = `${state.cloudUrl}/api/connect/relay/start`;
                const claim = await this.fetchImpl(startUrl, {
                  method: 'POST',
                  headers: await this._signedDeviceHeaders(token, 'POST', startUrl, { 'Content-Type': 'application/json' }),
                  body: JSON.stringify({ callId: call.callId }),
                  signal: AbortSignal.any([ac.signal, AbortSignal.timeout(RELAY_REQUEST_TIMEOUT_MS)]),
                });
                if (!claim.ok) return;
                const current = await this.wsCtx.store.get(call.connId);
                if (
                  (await this.wsCtx.store.getSettings()).paused ||
                  hasRowRules(current) ||
                  !runsThroughLoop(current) ||
                  !connectionMatchesProfile(current, effectiveProfile) ||
                  !permitsRelayTool(current, call.toolName, effectiveSameDevice) ||
                  (!effectiveSameDevice && signedClaims?.effectiveAccess && stricterRemoteAccess(defaultRemoteAccessFor(current), signedClaims.effectiveAccess) === 'local_only') ||
                  (await relayCredentialRefusal(this.wsCtx.vault, current, call.arguments, effectiveCaller))
                ) {
                  throw new Error('Local tool unavailable.');
                }
                const result = await this.wsCtx.pool.callTool(localConn.id, call.toolName, call.arguments || {}, {
                  signal: ac.signal,
                  extraSecrets: call.extraSecrets || [],
                });
                body = { callId: call.callId, result: maskSecrets(result, call.extraSecrets || []) };
              }
            } catch (err) {
              const hideSecrets = [
                ...(Array.isArray(call.extraSecrets) ? call.extraSecrets : []),
                ...(typeof call.payload?.runToken === 'string' && call.payload.runToken ? [call.payload.runToken] : []),
              ];
              body = { callId: call.callId, error: maskSecrets(err?.message || 'Local tool execution failed.', hideSecrets) };
            }
            const respondUrl = `${state.cloudUrl}/api/connect/relay/respond`;
            const outcome = JSON.stringify(body);
            // The outcome must reach Loop. Without it the caller hears only "started, not confirmed" and can
            // run the action again. So a network error or a busy server gets two more tries.
            for (const waitMs of [0, 1000, 3000]) {
              if (waitMs) await new Promise((r) => setTimeout(r, waitMs));
              if (ac.signal.aborted) return;
              try {
                const sent = await this.fetchImpl(respondUrl, {
                  method: 'POST',
                  headers: await this._signedDeviceHeaders(token, 'POST', respondUrl, { 'Content-Type': 'application/json' }),
                  body: outcome,
                  signal: AbortSignal.any([ac.signal, AbortSignal.timeout(RELAY_REQUEST_TIMEOUT_MS)]),
                });
                if (sent.ok || (sent.status < 500 && ![401, 408, 425, 429].includes(sent.status))) return;
              } catch {
                // A network error: the next try.
              }
            }
          };
          if (calls.length > 0) {
            for (const call of calls) {
              void runRelayCall(call);
            }
          }
        } catch {
          if (ac.signal.aborted || this._closed || gen !== this._relayGeneration) break;
          // A little random time more: the computers of one network do not all come back at the same moment.
          await new Promise((r) => setTimeout(r, backoffMs + Math.floor(Math.random() * 250)));
          backoffMs = Math.min(5000, backoffMs * 2);
        }
      }
    })().finally(() => {
      clearInterval(wakeTimer);
      if (this._relayAbort === ac) this._relayAbort = null;
      if (this._relayLoopPromise === loopPromise) this._relayLoopPromise = null;
    });
    this._relayLoopPromise = loopPromise;
  }

  _stopRelayLoop() {
    this._relayGeneration += 1;
    if (this._relayAbort) {
      this._relayAbort.abort();
      this._relayAbort = null;
    }
  }

  async close() {
    clearTimeout(this.catalogTimer);
    this.agentRequests.clear();
    this._closed = true;
    this._stopRelayLoop();
    if (this._relayLoopPromise) {
      await this._relayLoopPromise.catch(() => {});
    }
  }

  async handleHttp({ req, res, pathname, method, readJsonBody, sendJson }) {
    const handlesPath =
      pathname === '/api/local/tunnel/invoke' ||
      pathname.startsWith('/api/local/connect') ||
      pathname.startsWith('/api/local/tool-setups') ||
      /^\/api\/local\/mcps\/[a-z0-9_]+\/(?:promote|demote|make-portable|remote-access)$/.test(pathname);
    if (!handlesPath) return false;

    try {
      if (pathname === '/api/local/tunnel/invoke') {
        if (method !== 'POST') {
          sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
          return true;
        }
        const state = await this.pairing();
        if (!state) {
          sendJson(res, 401, { error: 'This computer is not linked to Loop Cloud.', code: 'NOT_LINKED' });
          return true;
        }
        const envelopeKey = await this.wsCtx.vault.getInternal(CONNECT_ENVELOPE_KEY_VAULT_KEY).catch(() => null);
        const callEnvelopeHeader = typeof req?.headers?.['x-loop-call-envelope'] === 'string' ? req.headers['x-loop-call-envelope'].trim() : '';
        if (typeof this.verifyCallToken !== 'function' && !(envelopeKey && callEnvelopeHeader)) {
          sendJson(res, 501, {
            error: 'Private tunnel invocation requires a configured callToken verifier.',
            code: 'TUNNEL_UNSUPPORTED',
          });
          return true;
        }
        const callToken = typeof req?.headers?.['x-loop-call-token'] === 'string' ? req.headers['x-loop-call-token'].trim() : '';
        const deviceIdHeader = typeof req?.headers?.['x-loop-device-id'] === 'string' ? req.headers['x-loop-device-id'].trim() : '';
        if ((!callToken && !callEnvelopeHeader) || !deviceIdHeader || deviceIdHeader !== state.deviceId) {
          sendJson(res, 403, { error: 'Valid signed CallToken and matching device id are required.', code: 'CALL_TOKEN_INVALID' });
          return true;
        }
        const body = await readJsonBody(req);
        const connId = typeof body?.connId === 'string' ? body.connId.trim() : '';
        const toolName = typeof body?.toolName === 'string' ? body.toolName.trim() : '';
        if (!connId || !toolName) {
          sendJson(res, 400, { error: 'connId and toolName are required.' });
          return true;
        }
        if (typeof this.verifyCallToken === 'function') {
          await this.verifyCallToken(callToken, {
            expectedKind: 'tool_call',
            expectedDeviceId: state.deviceId,
            expectedTargetId: `${connId}__${toolName}`,
            consume: true,
          });
        }
        let tunnelSigned = null;
        if (envelopeKey && callEnvelopeHeader) {
          tunnelSigned = this._envelopeVerifier.verify(callEnvelopeHeader, envelopeKey, {
            expectedKind: 'tool_call',
            expectedDeviceId: state.deviceId,
            expectedConnId: connId,
            expectedToolName: toolName,
            consume: true,
          });
        }
        if ((await this.wsCtx.store.getSettings()).paused) {
          sendJson(res, 403, { error: 'Device gateway paused.' });
          return true;
        }
        const localConn = await this.wsCtx.store.get(connId);
        const profile = normalizeProfileTag(tunnelSigned ? tunnelSigned.profile : body?.profile) || 'all';
        if (hasRowRules(localConn)) {
          sendJson(res, 403, { error: `"${localConn.name}" has row rules, so it takes calls only on this computer.` });
          return true;
        }
        const localTunnelAccess = localConn && runsThroughLoop(localConn) ? defaultRemoteAccessFor(localConn) : null;
        const effectiveTunnelAccess = tunnelSigned?.effectiveAccess && localTunnelAccess
          ? stricterRemoteAccess(localTunnelAccess, tunnelSigned.effectiveAccess)
          : localTunnelAccess;
        if (
          !runsThroughLoop(localConn)
          || !connectionMatchesProfile(localConn, profile)
          || !permitsRelayTool(localConn, toolName, false)
          || effectiveTunnelAccess === 'local_only'
        ) {
          sendJson(res, 404, { error: 'Local tool unavailable.' });
          return true;
        }
        const tunnelOwnerApproved = tunnelSigned ? tunnelSigned.ownerApproved === true : body?.ownerApproved === true;
        if (effectiveTunnelAccess === 'ask_approval' && !tunnelOwnerApproved) {
          sendJson(res, 403, { error: `"${localConn.name}" requires owner approval (2FA) before running remotely.` });
          return true;
        }
        // Whose key is it (lib/credential-modes.mjs)? The same check as for a call that comes through the relay.
        const tunnelCaller = tunnelSigned ? (tunnelSigned.caller || null) : (body?.caller || null);
        const tunnelCredentialRefusal = await relayCredentialRefusal(this.wsCtx.vault, localConn, body?.arguments, tunnelCaller);
        if (tunnelCredentialRefusal) {
          sendJson(res, 403, { error: tunnelCredentialRefusal, code: 'CREDENTIAL_NOT_YOURS' });
          return true;
        }
        const extraSecrets = Array.isArray(body?.extraSecrets) ? body.extraSecrets.filter((v) => typeof v === 'string') : [];
        const ac = new AbortController();
        const cancel = () => { if (!res.writableEnded) ac.abort(); };
        res.once('close', cancel);
        try {
          const result = await this.wsCtx.pool.callTool(localConn.id, toolName, body?.arguments || {}, {
            signal: ac.signal,
            extraSecrets,
          });
          if (!res.destroyed) sendJson(res, 200, { ok: true, result: maskSecrets(result, extraSecrets) });
        } finally {
          res.removeListener('close', cancel);
        }
        return true;
      }
      const grantPoll = /^\/api\/local\/connect\/agent-requests\/([a-f0-9]{36})$/.exec(pathname);
      if (grantPoll && method === 'POST') {
        sendJson(res, 200, await this.finishAgents(grantPoll[1]));
        return true;
      }
      if ((pathname === '/api/local/connect' || pathname === '/api/local/connect/status') && method === 'GET') {
        sendJson(res, 200, await this.getStatus());
        return true;
      }
      if (pathname === '/api/local/connect/link' && method === 'POST') {
        const body = await readJsonBody(req);
        const status = await this.link({
          cloudUrl: body?.cloudUrl,
          code: body?.code,
          deviceName: body?.deviceName,
          relayLocalTools: body?.relayLocalTools !== false,
        });
        sendJson(res, 200, status);
        return true;
      }
      if (pathname === '/api/local/connect/sync' && method === 'POST') {
        sendJson(res, 200, await this.syncNow());
        return true;
      }
      if (pathname === '/api/local/connect/import-to-cloud' && method === 'POST') {
        const body = await readJsonBody(req).catch(() => ({}));
        const out = await this.importLocalToCloud({
          dryRun: Boolean(body?.dryRun),
          include: body?.include ?? null,
          excludeQaArtifacts: Boolean(body?.excludeQaArtifacts),
        });
        sendJson(res, 200, out);
        return true;
      }
      if (pathname === '/api/local/connect/network' && method === 'PATCH') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await this.updateNetworkConfig(body));
        return true;
      }
      if (pathname === '/api/local/connect' && method === 'DELETE') {
        sendJson(res, 200, await this.unlink());
        return true;
      }

      // Local ToolSetup catalog + one-click install + distinct uninstall
      if (pathname === '/api/local/tool-setups' && method === 'GET') {
        const [setups, cloudRoutes] = await Promise.all([
          this.listToolSetupsForThisComputer(),
          this.localInstallStore.listCloudRoutes(),
        ]);
        sendJson(res, 200, { setups, cloudRoutes });
        return true;
      }
      const localInstallMatch = pathname.match(/^\/api\/local\/tool-setups\/([a-z0-9_-]+)\/install$/);
      if (localInstallMatch && method === 'POST') {
        const body = await readJsonBody(req);
        const out = await this.installLocalSetup(localInstallMatch[1], {
          localConfig: body?.localConfig || {},
          idempotencyKey: body?.idempotencyKey || '',
        });
        sendJson(res, 200, out);
        return true;
      }
      const localUninstallMatch = pathname.match(/^\/api\/local\/tool-setups\/([a-z0-9_-]+)\/uninstall$/);
      if (localUninstallMatch && method === 'POST') {
        const out = await this.uninstallLocalSetup(localUninstallMatch[1]);
        sendJson(res, 200, out);
        return true;
      }

      // Promote / Demote / Make Portable / Remote Access on local connections
      const promoteMatch = pathname.match(/^\/api\/local\/mcps\/([a-z0-9_]+)\/promote$/);
      if (promoteMatch && method === 'POST') {
        sendJson(res, 200, await this.promoteToCloud(promoteMatch[1]));
        return true;
      }
      const demoteMatch = pathname.match(/^\/api\/local\/mcps\/([a-z0-9_]+)\/demote$/);
      if (demoteMatch && method === 'POST') {
        sendJson(res, 200, await this.demoteToLocal(demoteMatch[1]));
        return true;
      }
      const portableMatch = pathname.match(/^\/api\/local\/mcps\/([a-z0-9_]+)\/make-portable$/);
      if (portableMatch && method === 'POST') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await this.makeLocalToolPortable(portableMatch[1], body?.installSpec || body));
        return true;
      }
      const remoteAccessMatch = pathname.match(/^\/api\/local\/mcps\/([a-z0-9_]+)\/remote-access$/);
      if (remoteAccessMatch && method === 'PATCH') {
        const body = await readJsonBody(req);
        sendJson(res, 200, await this.setLocalRemoteAccess(remoteAccessMatch[1], body?.remoteAccess));
        return true;
      }

      sendJson(res, 404, { error: 'Not found.' });
      return true;
    } catch (err) {
      if (err instanceof LoopConnectError || err instanceof ToolSetupError) {
        sendJson(res, err.status || 400, { error: err.publicMessage || err.message, code: err.code });
        return true;
      }
      throw err;
    }
  }
}

