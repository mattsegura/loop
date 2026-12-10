// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop MCP OAuth 2.1 Authorization Server (RFC 9728 + RFC 8414 + RFC 7591 + PKCE S256).
// Lets MCP clients (Claude Code, Cursor, Codex, Antigravity, VS Code, etc.) click
// "Authenticate", sign in to Loop in the browser, approve access, and receive a real
// workspace agent key (loop_...) without copying tokens by hand.

import { MEMORY_ACCESS, isMemoryAccess, normalizeMemoryAccess } from './memory.mjs';
import { modulesRefusal, mountsRefusal, storedModules, storedMounts } from './access-fields.mjs';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { DEFAULT_LOOP_PORT } from './json-file-store.mjs';
import { limitOf } from './limits.mjs';
import { openWorkspaceDb } from './storage/workspace-db.mjs';
import { OAUTH_STATE_DB_FILENAME, OAuthStateStore } from './storage/oauth-state.mjs';
import { createOutboundPolicy } from './outbound-policy.mjs';
import { PROFILE_CONTROL_RE, normalizeProfileTag } from './profiles.mjs';
import { isTrustedProxyPeer } from './security.mjs';

const REVOCATION_SCHEMA = `CREATE TABLE IF NOT EXISTS oauth_access_revocations (
  workspaceId TEXT NOT NULL, agentId TEXT NOT NULL, clientId TEXT NOT NULL,
  revokedBefore INTEGER NOT NULL, pending INTEGER NOT NULL,
  PRIMARY KEY (workspaceId, agentId, clientId)
)`;

// Hosted agents live in user-workspaces/<id>. Their OAuth families live in the server's root hub.db.
export function workspaceRevocations(dir) {
  const parent = path.dirname(path.resolve(dir));
  const personal = path.basename(parent) === 'user-workspaces' && /^[a-f0-9]{64}$/.test(path.basename(dir));
  const root = personal ? path.dirname(parent) : dir;
  const db = openWorkspaceDb(path.join(root, OAUTH_STATE_DB_FILENAME), { initSql: REVOCATION_SCHEMA });
  const workspaceId = personal ? path.basename(dir) : '';
  return db.prepare('SELECT * FROM oauth_access_revocations WHERE workspaceId = ?').all(workspaceId);
}

export function finishWorkspaceRevocation(dir, marker) {
  const root = marker.workspaceId ? path.resolve(dir, '../..') : dir;
  const db = openWorkspaceDb(path.join(root, OAUTH_STATE_DB_FILENAME), { initSql: REVOCATION_SCHEMA });
  db.prepare(`UPDATE oauth_access_revocations SET pending = 0
    WHERE workspaceId = ? AND agentId = ? AND clientId = ? AND revokedBefore = ?`)
    .run(marker.workspaceId, marker.agentId, marker.clientId, marker.revokedBefore);
}

// Registered OAuth clients are global (one per agent install via Dynamic Client
// Registration). Hosted deployments serve many users, so the default is high and
// operators can tune it with LOOP_MAX_OAUTH_CLIENTS.
const DEFAULT_MAX_CLIENTS = 10_000;
const envMaxClients = Number.parseInt(String(process.env.LOOP_MAX_OAUTH_CLIENTS || ''), 10);
export const MAX_CLIENTS = Number.isInteger(envMaxClients) && envMaxClients > 0 ? envMaxClients : DEFAULT_MAX_CLIENTS;
const MAX_PENDING = 2000;
const MAX_PENDING_PER_CLIENT = 10;
const MAX_PENDING_PER_CLIENT_TOTAL = 500;
const MAX_PENDING_PER_IP = 20;
const MAX_CODES = 200;
const MAX_HANDOFFS = 200;
export const MAX_CODES_PER_WORKSPACE = 50;
export const MAX_REDIRECT_URIS_PER_CLIENT = 10;
export const MAX_REDIRECT_URI_LENGTH = 512;
export const MAX_REGISTRATIONS_PER_IP = 20;
export const MAX_AUTHORIZE_PER_IP = 60;
const MAX_AUTHORIZE_PER_CLIENT = 60;
// A used refresh token stays known this long. If it comes back in this time, Loop ends its whole
// family (replay detection, RFC 9700 4.14.2); later it is only an unknown token.
const USED_REFRESH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const REFRESH_PRUNE_INTERVAL_MS = 60 * 1000;
export const DEFAULT_REFRESH_GRACE_MS = 600_000; // 10 minutes (always longer than the 60s rotated access-token clamp)
const MAX_REFRESH_GRACE_MS = 15 * 60 * 1000; // 15 minutes
const MAX_GRACE_CACHE = 4_096;
const MAX_CIMD_CACHE = 2_000;
const MAX_CIMD_FETCH_PER_IP = 10;
const MAX_CIMD_FAILURES = 500;
const CIMD_FAILURE_TTL_MS = 60 * 1000;
const MAX_CIMD_BYTES = 32 * 1024;
const CIMD_DEFAULT_TTL_MS = 5 * 60 * 1000;
const CIMD_MIN_TTL_MS = 60 * 1000;
const CIMD_MAX_TTL_MS = 60 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
const MAX_RATE_LIMIT_IPS = 10_000;
const CLIENT_PROTECTED_WINDOW_MS = 60 * 60 * 1000; // 1 hour
// An app that registered but whose sign-in nobody approved is dropped after this long, so
// abandoned attempts do not pile up and "sign-in not finished" only reflects recent tries.
// Long on purpose: an app that kept its client_id can still finish a sign-in it started weeks ago.
const UNCONFIRMED_CLIENT_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const PENDING_TTL_MS = 10 * 60 * 1000; // 10 minutes
const CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const HANDOFF_RETAIN_MS = 10 * 60 * 1000; // 10 minutes
const DEFAULT_SCOPE = 'mcp:tools';
const TOO_MANY_REQUESTS_MSG = 'Too many active sign-in requests. Try again shortly.';
export const SUPPORTED_TOKEN_AUTH_METHODS = Object.freeze(['none', 'client_secret_basic', 'client_secret_post']);
const TOKEN_AUTH_METHOD_SET = new Set(SUPPORTED_TOKEN_AUTH_METHODS);

export function hashRefreshToken(token) {
  return createHash('sha256').update(String(token || ''), 'utf8').digest('hex');
}

function hashClientSecret(secret) {
  return createHash('sha256').update(String(secret || ''), 'utf8').digest('hex');
}

function timingSafeHexEqual(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string' || aHex.length === 0 || aHex.length !== bHex.length) {
    return false;
  }
  return timingSafeEqual(Buffer.from(aHex, 'utf8'), Buffer.from(bHex, 'utf8'));
}

export function normalizeRefreshTtlDays(raw) {
  if (raw === null || raw === undefined || raw === '' || raw === 0 || raw === '0' || raw === 'never') {
    return null;
  }
  const num = Number(raw);
  if (!Number.isInteger(num) || num < 1 || num > 3650) {
    return undefined;
  }
  return num;
}

export function resolveEnvRefreshTtlMs(env = process.env) {
  const days = normalizeRefreshTtlDays(env?.LOOP_OAUTH_REFRESH_TTL_DAYS);
  return typeof days === 'number' && days > 0 ? days * 24 * 60 * 60 * 1000 : null;
}

export function parseBasicClientAuth(headerValue) {
  if (typeof headerValue !== 'string') return null;
  const match = headerValue.match(/^Basic\s+([A-Za-z0-9+/=]+)$/i);
  if (!match) return null;
  let decoded;
  try {
    decoded = Buffer.from(match[1], 'base64').toString('utf8');
  } catch {
    return null;
  }
  const idx = decoded.indexOf(':');
  if (idx === -1) return null;
  const decodePart = (part) => {
    try {
      return decodeURIComponent(part.replace(/\+/g, '%20'));
    } catch {
      return part;
    }
  };
  return {
    clientId: decodePart(decoded.slice(0, idx)),
    clientSecret: decodePart(decoded.slice(idx + 1)),
  };
}

export function isCimdClientId(raw, { allowLoopback = false } = {}) {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed !== raw || trimmed.length > MAX_REDIRECT_URI_LENGTH || /[\s#]/.test(trimmed)) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password || parsed.hash) return false;
  if (!parsed.pathname || parsed.pathname === '/') return false;
  if (parsed.protocol === 'https:') return Boolean(parsed.hostname);
  if (allowLoopback && parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname)) return true;
  return false;
}

// Explicit allowlist of known safe desktop MCP client URI schemes (G4a-08).
// Arbitrary OS protocol handlers (ms-msdt:, search-ms:, smb:, cmd:, shell:, etc.) are rejected.
export const ALLOWED_DESKTOP_REDIRECT_SCHEMES = Object.freeze(
  new Set([
    'claude:',
    'cursor:',
    'cursor-nightly:',
    'vscode:',
    'vscode-insiders:',
    'vscodium:',
    'windsurf:',
    'zed:',
    'antigravity:',
    'codex:',
    'opencode:',
    'raycast:',
    'muse:',
    'kimi:',
    'kiro:',
    'trae:',
    'goose:',
    'positron:',
    'openmausbot:',
    'mausbot:',
    'openbot:',
    'grok:',
    'loop:',
  ]),
);

const PKCE_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const WORKSPACE_ID_RE = /^[0-9a-f]{64}$/;
const SCOPED_MCP_RE = /^\/w\/([0-9a-f]{64})\/mcp$/;

export function isLoopbackHost(hostname) {
  const clean = String(hostname || '').toLowerCase();
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1' || clean === '[::1]';
}

export function isValidRedirectUri(raw) {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed !== raw || trimmed.length > MAX_REDIRECT_URI_LENGTH || /[\s#]/.test(trimmed)) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  const proto = parsed.protocol.toLowerCase();
  if (parsed.username || parsed.password || parsed.hash) return false;
  if (proto === 'http:') {
    return isLoopbackHost(parsed.hostname);
  }
  if (proto === 'https:') {
    return Boolean(parsed.hostname);
  }
  return ALLOWED_DESKTOP_REDIRECT_SCHEMES.has(proto);
}

// RFC 8252 section 7.3: a native app listening on loopback picks a free port each time it
// signs in, so a loopback http redirect matches a registered one when everything but the
// port is the same. Every other redirect must match exactly.
export function redirectUriRegistered(registered, requested) {
  if (!Array.isArray(registered) || typeof requested !== 'string' || !requested) return false;
  if (registered.includes(requested)) return true;
  let want;
  try {
    want = new URL(requested);
  } catch {
    return false;
  }
  if (want.protocol !== 'http:' || !isLoopbackHost(want.hostname) || !isValidRedirectUri(requested)) return false;
  return registered.some((uri) => {
    let have;
    try {
      have = new URL(uri);
    } catch {
      return false;
    }
    return (
      have.protocol === 'http:' &&
      have.hostname === want.hostname &&
      have.pathname === want.pathname &&
      have.search === want.search
    );
  });
}

export function inferAgentKind(clientName) {
  const lower = String(clientName || '').trim().toLowerCase();
  if (/^grok[ -]?bot$/.test(lower)) return 'grok-bot';
  if (/^(?:meta muse|muse agent)$/.test(lower)) return 'meta-muse';
  if (lower === 'claude duet') return 'claude-duet';
  if (lower === 'openmausbot' || lower === 'openbot') return lower;
  if (/open[\s_-]?claw/.test(lower)) return 'openclaw';
  if (/\borca\b/.test(lower)) return 'orca';
  if (/claude[\s_-]*code/.test(lower)) return 'claude-code';
  if (/claude/.test(lower)) return 'claude-desktop';
  if (/codex/.test(lower)) return 'codex';
  if (/kimi/.test(lower)) return 'kimi-code';
  if (/hermes/.test(lower)) return 'hermes';
  if (/cursor/.test(lower)) return 'cursor';
  if (/antigravity/.test(lower)) return 'antigravity';
  if (/gemini/.test(lower)) return 'gemini';
  if (/vs[\s_-]*code|visual studio/.test(lower)) return 'vscode';
  if (/opencode/.test(lower)) return 'opencode';
  if (/windsurf/.test(lower)) return 'windsurf';
  if (/zed/.test(lower)) return 'zed';
  if (/prime[\s_-]*agent/.test(lower)) return 'prime-agent';
  if (/\bmuse\b/.test(lower)) return 'muse';
  if (/\bpi\b/.test(lower)) return 'pi';
  return 'other';
}

function parseFirstForwardedElement(headerValue) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    return { proto: null, host: null };
  }
  // Extract the first comma-separated Forwarded element, respecting quoted strings.
  let first = '';
  let inQuotes = false;
  let escaped = false;
  for (let i = 0; i < headerValue.length; i += 1) {
    const ch = headerValue[i];
    if (escaped) {
      first += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && inQuotes) {
      first += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      first += ch;
      continue;
    }
    if (ch === ',' && !inQuotes) break;
    first += ch;
  }

  let proto = null;
  let host = null;
  const parts = first.split(';');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    let val = part.slice(eqIdx + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1).replace(/\\(.)/g, '$1');
    }
    if (key === 'proto' && !proto) {
      const lowerProto = val.toLowerCase();
      if (lowerProto === 'http' || lowerProto === 'https') proto = lowerProto;
    } else if (key === 'host' && !host && val) {
      host = val.trim();
    }
  }
  return { proto, host };
}

function firstCommaToken(raw) {
  if (Array.isArray(raw)) raw = raw[0];
  if (typeof raw !== 'string') return '';
  return raw.split(',')[0].trim();
}

function buildValidatedOrigin(proto, rawHost) {
  if ((proto !== 'http' && proto !== 'https') || typeof rawHost !== 'string') return null;
  const host = rawHost.trim();
  if (!host || host.length > 255 || /[\s/\\?#@]/.test(host)) return null;
  try {
    const u = new URL(`${proto}://${host}`);
    if (
      (u.protocol !== 'http:' && u.protocol !== 'https:') ||
      !u.host ||
      u.username ||
      u.password ||
      u.pathname !== '/' ||
      u.search ||
      u.hash
    ) {
      return null;
    }
    return u.origin.toLowerCase();
  } catch {
    return null;
  }
}

// Resolves Loop's canonical public origin for OAuth metadata & links (G4a-15).

function hostAllowedBySet(origin, allowedHostSet) {
  if (!allowedHostSet) return true;
  try {
    const u = new URL(origin);
    const host = u.host.toLowerCase();
    const hostname = u.hostname.toLowerCase();
    if (allowedHostSet.has(host) || allowedHostSet.has(hostname)) return true;
    const defaultPort = u.protocol === 'https:' ? '443' : '80';
    if (!u.port && allowedHostSet.has(`${hostname}:${defaultPort}`)) return true;
    return false;
  } catch {
    return false;
  }
}

// 1. Always honors a valid LOOP_PUBLIC_ORIGIN environment variable when set.
// 2. Honors RFC 7239 Forwarded or X-Forwarded-Proto / X-Forwarded-Host ONLY when
//    proxy trust is explicitly enabled (LOOP_TRUST_PROXY=1, and peer socket is loopback
//    when a socket is present).
// 3. Validates resolved hosts against allowedHostSet when provided, and falls back to
//    http://127.0.0.1:<fallbackPort>.
export function resolvePublicOrigin(
  req,
  fallbackPort = DEFAULT_LOOP_PORT,
  { trustProxy = null, allowedHostSet = null } = {},
) {
  const configured = String(process.env.LOOP_PUBLIC_ORIGIN || '').trim();
  if (configured) {
    try {
      const u = new URL(configured);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        return u.origin.toLowerCase();
      }
    } catch {
      // Ignore invalid LOOP_PUBLIC_ORIGIN and fall through.
    }
  }

  const port =
    Number.isInteger(Number(fallbackPort)) && Number(fallbackPort) > 0
      ? Number(fallbackPort)
      : DEFAULT_LOOP_PORT;
  const fallback = `http://127.0.0.1:${port}`;
  const headers = req?.headers && typeof req.headers === 'object' ? req.headers : {};

  const peer = req?.socket?.remoteAddress || null;
  const proxyTrusted = trustProxy !== null
    ? Boolean(trustProxy)
    : isTrustedProxyPeer(peer, process.env, { allowNullPeer: true });

  const forwarded = proxyTrusted
    ? parseFirstForwardedElement(
        Array.isArray(headers.forwarded) ? headers.forwarded[0] : headers.forwarded,
      )
    : { proto: null, host: null };
  const rawXProto = proxyTrusted ? firstCommaToken(headers['x-forwarded-proto']).toLowerCase() : '';
  const xProto = rawXProto === 'http' || rawXProto === 'https' ? rawXProto : null;
  const xHost = proxyTrusted ? firstCommaToken(headers['x-forwarded-host']) : '';
  const directHost = firstCommaToken(headers.host);
  const hasTrustedProxy = proxyTrusted && Boolean(
    headers.forwarded !== undefined ||
      headers['x-forwarded-proto'] !== undefined ||
      headers['x-forwarded-host'] !== undefined ||
      headers['x-forwarded-for'] !== undefined,
  );

  const socketProto = req?.socket?.encrypted ? 'https' : 'http';
  const proto = hasTrustedProxy ? (forwarded.proto || xProto || socketProto) : socketProto;
  const hostCandidates = hasTrustedProxy
    ? [forwarded.host, xHost, directHost]
    : [directHost];

  for (const candidate of hostCandidates) {
    if (!candidate) continue;
    const origin = buildValidatedOrigin(proto, candidate);
    if (origin && hostAllowedBySet(origin, allowedHostSet)) return origin;
  }

  return fallback;
}

function normalizeClientName(raw) {
  const clean = String(raw || '').replace(/\s+/g, ' ').trim().slice(0, 80);
  return clean || 'MCP Client';
}

function normalizeScope(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return DEFAULT_SCOPE;
  const clean = raw.replace(/\s+/g, ' ').trim().slice(0, 120);
  return clean || DEFAULT_SCOPE;
}

function parseResourcePath(rawResource, expectedOrigin) {
  if (!rawResource) return '/mcp';
  if (typeof rawResource !== 'string' || rawResource.length > 512) return null;
  let parsed;
  try {
    parsed = new URL(rawResource);
  } catch {
    return null;
  }
  const expected = new URL(expectedOrigin);
  const sameOrigin =
    parsed.origin === expected.origin ||
    (parsed.protocol === expected.protocol &&
      parsed.port === expected.port &&
      isLoopbackHost(parsed.hostname) &&
      isLoopbackHost(expected.hostname));
  if (!sameOrigin) return null;
  const p = parsed.pathname.replace(/\/+$/, '') || '/';
  if (p === '/mcp' || SCOPED_MCP_RE.test(p)) return p;
  return null;
}

function parseResourceProfile(rawResource) {
  if (!rawResource) return '';
  try {
    const parsed = new URL(String(rawResource));
    const raw = parsed.searchParams.get('profile');
    if (!raw || PROFILE_CONTROL_RE.test(raw)) return '';
    const clean = normalizeProfileTag(raw);
    return clean && clean !== 'all' ? clean : '';
  } catch {
    return '';
  }
}

function targetWorkspaceIdForPath(resourcePath) {
  const match = SCOPED_MCP_RE.exec(resourcePath || '');
  return match ? match[1] : null;
}

function verifyPkceS256(verifier, challenge) {
  if (typeof verifier !== 'string' || !PKCE_RE.test(verifier)) return false;
  if (typeof challenge !== 'string' || !PKCE_RE.test(challenge)) return false;
  const computed = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  const a = Buffer.from(computed, 'utf8');
  const b = Buffer.from(challenge, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function appendQuery(baseUri, params) {
  const url = new URL(baseUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
  }
  return url.toString();
}

function oauthError(status, error, errorDescription) {
  return Object.assign(new Error(errorDescription || error), {
    status,
    oauthError: error,
    oauthDescription: errorDescription || error,
  });
}

// The checks of a stored client or refresh token (the database, or the JSON file of an older Loop).
// Each returns the clean record, or null for an entry that Loop must leave out.
function normalizeStoredClient(item) {
  if (
    !item ||
    typeof item.client_id !== 'string' ||
    !Array.isArray(item.redirect_uris) ||
    item.redirect_uris.length === 0 ||
    item.redirect_uris.length > MAX_REDIRECT_URIS_PER_CLIENT ||
    !item.redirect_uris.every(isValidRedirectUri)
  ) {
    return null;
  }
  const authMethod = TOKEN_AUTH_METHOD_SET.has(item.token_endpoint_auth_method) ? item.token_endpoint_auth_method : 'none';
  const secretHash =
    authMethod !== 'none' && typeof item.client_secret_hash === 'string' && /^[0-9a-f]{64}$/.test(item.client_secret_hash)
      ? item.client_secret_hash
      : null;
  if (authMethod !== 'none' && !secretHash) return null;
  return {
    client_id: item.client_id,
    client_name: normalizeClientName(item.client_name),
    redirect_uris: [...item.redirect_uris],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: authMethod,
    ...(secretHash ? { client_secret_hash: secretHash } : {}),
    confirmed: item.confirmed === true,
    createdAt: Number(item.createdAt) || Date.now(),
  };
}

function normalizeStoredRefresh(item, now = Date.now()) {
  if (!item || typeof item.hash !== 'string' || !/^[0-9a-f]{64}$/.test(item.hash)) return null;
  if (typeof item.familyId !== 'string' || !item.familyId || typeof item.clientId !== 'string' || !item.clientId) return null;
  const expiresAt = item.expiresAt === null || item.expiresAt === undefined
    ? null
    : Number.isFinite(Number(item.expiresAt))
      ? Number(item.expiresAt)
      : null;
  if (expiresAt !== null && expiresAt <= now) return null;
  return {
    hash: item.hash,
    entry: {
      familyId: item.familyId,
      agentId: typeof item.agentId === 'string' && item.agentId ? item.agentId : null,
      clientId: item.clientId,
      clientName: normalizeClientName(item.clientName),
      workspaceId: typeof item.workspaceId === 'string' && item.workspaceId ? item.workspaceId : null,
      scope: normalizeScope(item.scope),
      ...(typeof item.accessTokenHash === 'string' && item.accessTokenHash ? { accessTokenHash: item.accessTokenHash } : {}),
      issuedAt: Number(item.issuedAt) || now,
      expiresAt,
    },
  };
}

function normalizeStoredUsed(item, now = Date.now()) {
  if (!item || typeof item.hash !== 'string' || !/^[0-9a-f]{64}$/.test(item.hash)) return null;
  if (typeof item.familyId !== 'string' || !item.familyId) return null;
  return { hash: item.hash, info: { familyId: item.familyId, usedAt: Number(item.usedAt) || now } };
}

export class McpOAuthServer {
  constructor(
    dataDir,
    {
      maxClients = MAX_CLIENTS,
      hostedRoot = false,
      clientProtectedWindowMs = CLIENT_PROTECTED_WINDOW_MS,
      unconfirmedClientTtlMs = UNCONFIRMED_CLIENT_TTL_MS,
      refreshTtlMs = undefined,
      refreshGraceMs = undefined,
      maxRegistrationsPerIp = undefined,
      maxAuthorizePerIp = undefined,
      maxAuthorizePerClient = MAX_AUTHORIZE_PER_CLIENT,
      allowLoopbackCimd = false,
      cimdFetch = null,
      outboundPolicy = null,
    } = {},
  ) {
    this.dataDir = dataDir ? path.resolve(dataDir) : null;
    this.clientsFile = this.dataDir ? path.join(this.dataDir, 'oauth-clients.json') : null;
    this.refreshFile = this.dataDir ? path.join(this.dataDir, 'oauth-refresh.json') : null;
    this.maxClients = Number.isInteger(maxClients) && maxClients > 0 ? maxClients : MAX_CLIENTS;
    // Hosted (useloop.sh): a sign-in for the plain /mcp resource belongs to whichever account
    // approves it, because there is no Mac workspace behind the public site.
    this.hostedRoot = hostedRoot === true;
    this.clientProtectedWindowMs =
      Number.isFinite(clientProtectedWindowMs) && clientProtectedWindowMs >= 0
        ? clientProtectedWindowMs
        : CLIENT_PROTECTED_WINDOW_MS;
    this.unconfirmedClientTtlMs =
      Number.isFinite(unconfirmedClientTtlMs) && unconfirmedClientTtlMs > 0
        ? unconfirmedClientTtlMs
        : UNCONFIRMED_CLIENT_TTL_MS;
    // Default refresh token lifetime is permanent (null) until revoked or disabled, unless
    // explicitly configured via option, workspace setting, or LOOP_OAUTH_REFRESH_TTL_DAYS.
    if (refreshTtlMs === null) {
      this.refreshTtlMs = null;
    } else if (typeof refreshTtlMs === 'number' && Number.isFinite(refreshTtlMs) && refreshTtlMs > 0) {
      this.refreshTtlMs = refreshTtlMs;
    } else {
      this.refreshTtlMs = resolveEnvRefreshTtlMs(process.env);
    }
    const rawEnvGrace = process.env.LOOP_OAUTH_REFRESH_GRACE_MS;
    const envGraceMs =
      rawEnvGrace !== undefined && String(rawEnvGrace).trim() !== ''
        ? Number.parseInt(String(rawEnvGrace).trim(), 10)
        : NaN;
    const resolvedGrace =
      typeof refreshGraceMs === 'number' && Number.isFinite(refreshGraceMs) && refreshGraceMs >= 0
        ? refreshGraceMs
        : Number.isInteger(envGraceMs) && envGraceMs >= 0
          ? envGraceMs
          : DEFAULT_REFRESH_GRACE_MS;
    this.refreshGraceMs = Math.min(resolvedGrace, MAX_REFRESH_GRACE_MS);
    const envRegIp = Number.parseInt(String(process.env.LOOP_OAUTH_MAX_REGISTRATIONS_PER_IP || ''), 10);
    const envAuthIp = Number.parseInt(String(process.env.LOOP_OAUTH_MAX_AUTHORIZE_PER_IP || ''), 10);
    this.maxRegistrationsPerIp =
      Number.isInteger(maxRegistrationsPerIp) && maxRegistrationsPerIp > 0
        ? maxRegistrationsPerIp
        : Number.isInteger(envRegIp) && envRegIp > 0
          ? envRegIp
          : MAX_REGISTRATIONS_PER_IP;
    this.maxAuthorizePerIp =
      Number.isInteger(maxAuthorizePerIp) && maxAuthorizePerIp > 0
        ? maxAuthorizePerIp
        : Number.isInteger(envAuthIp) && envAuthIp > 0
          ? envAuthIp
          : MAX_AUTHORIZE_PER_IP;
    this.maxAuthorizePerClient =
      Number.isInteger(maxAuthorizePerClient) && maxAuthorizePerClient > 0
        ? maxAuthorizePerClient
        : MAX_AUTHORIZE_PER_CLIENT;
    this.allowLoopbackCimd = allowLoopbackCimd === true;
    this.cimdFetch = typeof cimdFetch === 'function' ? cimdFetch : null;
    this.outboundPolicy = outboundPolicy || null;
    this.clients = new Map();
    this.cimdCache = new Map(); // clientId -> { record, expiresAt }
    this._cimdFailures = new Map(); // clientId -> failedAt
    this._cimdInFlight = new Map(); // clientId -> promise of the fetch in progress
    this.pending = new Map();
    this.codes = new Map();
    this.handoffs = new Map();
    this._graceRefreshCache = new Map(); // sha256(oldToken) -> { expiresAt, clientId, workspaceId, result }
    this._registerHits = new Map();
    this._authorizeHits = new Map();
    this._authorizeClientHits = new Map();
    this._cimdHits = new Map();
    // Clients and refresh tokens live in hub.db (lib/storage/oauth-state.mjs). Clients are also kept
    // in memory (at most maxClients); refresh tokens are read from the database at each use.
    this._state = new OAuthStateStore(this.dataDir);
    this._nextRefreshPruneAt = 0;
    this._state.importLegacyFiles({
      clientsFile: this.clientsFile,
      refreshFile: this.refreshFile,
      normalizeClient: (item) => normalizeStoredClient(item),
      normalizeRefresh: (item) => normalizeStoredRefresh(item, Date.now()),
      normalizeUsed: (item) => normalizeStoredUsed(item, Date.now()),
    });
    this._loadClients();
  }

  _loadClients() {
    const valid = [];
    for (const item of this._state.listClients()) {
      const record = normalizeStoredClient(item);
      if (record) valid.push(record);
    }
    // Oldest first, keeping the newest maxClients, so a restart evicts the oldest first.
    valid.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
    const kept = valid.slice(-this.maxClients);
    for (const record of kept) this.clients.set(record.client_id, record);
    if (kept.length !== this._state.counts().clients) {
      try {
        this._state.replaceClients(kept);
      } catch {
        // The clients in memory are right; the database keeps extra rows until the next write.
      }
    }
  }

  /** Stores one client (a new one, or one that changed). */
  _putClient(record, { quiet = false } = {}) {
    try {
      this._state.putClient(record);
    } catch (err) {
      if (!quiet) throw err;
    }
  }

  /** Forgets one client, in memory and in the database. Housekeeping: a failed write is ignored. */
  _dropClient(id) {
    this.clients.delete(id);
    try {
      this._state.deleteClient(id);
    } catch {
      // The next flush() or restart makes the database the same as memory.
    }
  }

  /**
   * Writes every client in memory to the database. Each change is already written when it occurs;
   * this also covers a record that a caller changed in place. Refresh tokens need no flush.
   */
  async flush() {
    this._state.replaceClients([...this.clients.values()]);
  }

  _prune() {
    const now = Date.now();
    for (const [id, tx] of this.pending) {
      if (tx.expiresAt <= now) this.pending.delete(id);
    }
    for (const [code, entry] of this.codes) {
      if (entry.expiresAt <= now) this.codes.delete(code);
    }
    for (const [txId, handoff] of this.handoffs) {
      if (handoff.status === 'waiting' && handoff.expiresAt <= now) {
        handoff.status = 'expired';
        handoff.updatedAt = now;
        handoff.retainUntil = Math.max(handoff.retainUntil || 0, now + HANDOFF_RETAIN_MS);
      }
      if ((handoff.retainUntil || 0) <= now) {
        this.handoffs.delete(txId);
      }
    }
    this._expireUnconfirmedClients(now);
    this._pruneGraceCache(now);
  }

  _recordHandoff(txId, entry) {
    if (!this.handoffs.has(txId) && this.handoffs.size >= MAX_HANDOFFS) {
      const oldestKey = this.handoffs.keys().next().value;
      if (oldestKey !== undefined) this.handoffs.delete(oldestKey);
    }
    this.handoffs.set(txId, entry);
  }

  /** Client ids with a sign-in in flight (waiting for approval, or a code not yet exchanged). */
  _activeClientIds() {
    const active = new Set();
    for (const tx of this.pending.values()) active.add(tx.clientId);
    for (const entry of this.codes.values()) active.add(entry.clientId);
    return active;
  }

  /** Drops registrations nobody finished signing in with once they are older than the TTL. */
  _expireUnconfirmedClients(now = Date.now()) {
    let active = null;
    let dropped = false;
    for (const [id, client] of this.clients) {
      if (client.confirmed === true) continue;
      if (now - (Number(client.createdAt) || 0) < this.unconfirmedClientTtlMs) continue;
      active ||= this._activeClientIds();
      if (active.has(id)) continue;
      this._dropClient(id);
      dropped = true;
    }
    return dropped;
  }

  /**
   * Sign-ins an app started and nobody finished, one entry per app name:
   * { name, kind, attempts, lastAttemptAt }. Only tries made after that app's last approved
   * sign-in count, so an app that got in on a later try is not reported.
   */
  unfinishedSignIns() {
    this._prune();
    const lastApproved = new Map();
    for (const client of this.clients.values()) {
      if (client.confirmed !== true) continue;
      const key = client.client_name.toLowerCase();
      lastApproved.set(key, Math.max(lastApproved.get(key) || 0, Number(client.createdAt) || 0));
    }
    const groups = new Map();
    for (const client of this.clients.values()) {
      if (client.confirmed === true) continue;
      const key = client.client_name.toLowerCase();
      const at = Number(client.createdAt) || 0;
      if (at <= (lastApproved.get(key) || 0)) continue;
      const group = groups.get(key) || { name: client.client_name, attempts: 0, last: 0 };
      group.attempts += 1;
      if (at >= group.last) {
        group.last = at;
        group.name = client.client_name;
      }
      groups.set(key, group);
    }
    return [...groups.values()]
      .sort((a, b) => b.last - a.last)
      .map((group) => ({
        name: group.name,
        kind: inferAgentKind(group.name),
        attempts: group.attempts,
        lastAttemptAt: new Date(group.last).toISOString(),
      }));
  }

  /**
   * Forgets the unfinished sign-ins of one app name (the owner dismissed them). A sign-in that
   * is in flight right now is kept. Returns how many registrations were removed.
   */
  forgetUnfinishedSignIns(name) {
    this._prune();
    const key = normalizeClientName(name).toLowerCase();
    const active = this._activeClientIds();
    let removed = 0;
    for (const [id, client] of this.clients) {
      if (client.confirmed === true || active.has(id)) continue;
      if (client.client_name.toLowerCase() !== key) continue;
      this._dropClient(id);
      removed += 1;
    }
    return removed;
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
      for (const [k, list] of bucket) {
        const fresh = list.filter((ts) => ts > cutoff);
        if (fresh.length === 0) {
          bucket.delete(k);
        }
        if (bucket.size < MAX_RATE_LIMIT_IPS) break;
      }
      if (bucket.size >= MAX_RATE_LIMIT_IPS) {
        const oldestKey = bucket.keys().next().value;
        if (oldestKey !== undefined) bucket.delete(oldestKey);
      }
    }
    hits.push(now);
    bucket.set(ip, hits);
    return true;
  }

  _getScopedPending(txId, workspaceId = null, { allowLocalRestore = false } = {}) {
    this._prune();
    const tx = this.pending.get(String(txId || ''));
    if (!tx) return null;
    const targetWorkspaceId = targetWorkspaceIdForPath(tx.resourcePath);
    if (targetWorkspaceId === null) {
      if (workspaceId === null || allowLocalRestore === true) return tx;
      if (this.hostedRoot && typeof workspaceId === 'string' && /^[0-9a-f]{64}$/.test(workspaceId)) return tx;
      return null;
    }
    if (typeof workspaceId === 'string' && workspaceId === targetWorkspaceId) {
      return tx;
    }
    return null;
  }

  protectedResourceMetadata(origin, resourcePath = '/mcp') {
    const cleanOrigin = String(origin || '').replace(/\/+$/, '');
    const cleanPath = resourcePath === '/mcp' || SCOPED_MCP_RE.test(resourcePath) ? resourcePath : '/mcp';
    const wsId = targetWorkspaceIdForPath(cleanPath);
    const authServer = wsId ? `${cleanOrigin}/w/${wsId}` : cleanOrigin;
    return {
      resource: `${cleanOrigin}${cleanPath}`,
      authorization_servers: [authServer],
      bearer_methods_supported: ['header'],
      scopes_supported: [DEFAULT_SCOPE],
    };
  }

  authorizationServerMetadata(origin, workspaceId = null) {
    const cleanOrigin = String(origin || '').replace(/\/+$/, '');
    const validWs = typeof workspaceId === 'string' && WORKSPACE_ID_RE.test(workspaceId) ? workspaceId : null;
    const base = validWs ? `${cleanOrigin}/w/${validWs}` : cleanOrigin;
    return {
      issuer: base,
      authorization_endpoint: `${base}/oauth/authorize`,
      token_endpoint: `${base}/oauth/token`,
      device_authorization_endpoint: `${base}/oauth/device/code`,
      revocation_endpoint: `${base}/oauth/revoke`,
      revocation_endpoint_auth_methods_supported: ['none'],
      registration_endpoint: `${base}/oauth/register`,
      scopes_supported: [DEFAULT_SCOPE],
      response_types_supported: ['code'],
      grant_types_supported: [
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:device_code',
      ],
      token_endpoint_auth_methods_supported: [...SUPPORTED_TOKEN_AUTH_METHODS],
      code_challenge_methods_supported: ['S256'],
      client_id_metadata_document_supported: true,
    };
  }

  wwwAuthenticateHeader(origin, resourcePath = '/mcp', { error = null, errorDescription = null } = {}) {
    const cleanOrigin = String(origin || '').replace(/\/+$/, '');
    const cleanPath = resourcePath === '/mcp' || SCOPED_MCP_RE.test(resourcePath) ? resourcePath : '/mcp';
    const metaPath = cleanPath === '/mcp'
      ? '/.well-known/oauth-protected-resource'
      : `/.well-known/oauth-protected-resource${cleanPath}`;
    const parts = [`resource_metadata="${cleanOrigin}${metaPath}"`];
    if (typeof error === 'string' && /^[a-z0-9_]+$/i.test(error)) {
      parts.push(`error="${error}"`);
    }
    if (typeof errorDescription === 'string' && errorDescription.trim()) {
      const safe = errorDescription.replace(/["\\\r\n]/g, ' ').trim().slice(0, 200);
      if (safe) parts.push(`error_description="${safe}"`);
    }
    return `Bearer ${parts.join(', ')}`;
  }

  getClient(clientId, now = Date.now()) {
    const cleanId = String(clientId || '').trim();
    if (!cleanId) return null;
    const registered = this.clients.get(cleanId);
    if (registered) return registered;
    const cached = this.cimdCache.get(cleanId);
    if (cached && cached.expiresAt > now) return cached.record;
    if (cached) this.cimdCache.delete(cleanId);
    return null;
  }

  _isCimdFailureCached(clientId, now) {
    const failedAt = this._cimdFailures.get(clientId);
    if (failedAt === undefined) return false;
    if (now - failedAt < CIMD_FAILURE_TTL_MS) return true;
    this._cimdFailures.delete(clientId);
    return false;
  }

  _rememberCimdFailure(clientId, now) {
    const cutoff = now - CIMD_FAILURE_TTL_MS;
    for (const [key, failedAt] of this._cimdFailures) {
      if (failedAt <= cutoff) this._cimdFailures.delete(key);
    }
    if (this._cimdFailures.size >= MAX_CIMD_FAILURES) {
      const oldest = this._cimdFailures.keys().next().value;
      if (oldest !== undefined) this._cimdFailures.delete(oldest);
    }
    this._cimdFailures.set(clientId, now);
  }

  async resolveClient(clientId, { outboundPolicy = null, now = Date.now(), clientIp = null } = {}) {
    const cleanId = String(clientId || '').trim();
    if (!cleanId) return null;
    const existing = this.getClient(cleanId, now);
    if (existing) return existing;
    if (!isCimdClientId(cleanId, { allowLoopback: this.allowLoopbackCimd })) {
      return null;
    }
    if (this._isCimdFailureCached(cleanId, now)) return null;
    const inFlight = this._cimdInFlight.get(cleanId);
    if (inFlight) return inFlight;

    let parsed;
    try {
      parsed = new URL(cleanId);
    } catch {
      return null;
    }

    const policy = outboundPolicy || this.outboundPolicy || createOutboundPolicy({ personal: !this.allowLoopbackCimd });
    let safeFetch;
    if (this.cimdFetch) {
      if (!this.allowLoopbackCimd) policy.assertConnectionUrl(parsed.href);
      safeFetch = this.cimdFetch;
    } else {
      const checkedUrl = policy.assertConnectionUrl(parsed.href);
      safeFetch = policy.createFetchForUrl(checkedUrl, { allowedOrigin: checkedUrl.origin });
    }

    if (!this._consumeIpRateLimit(this._cimdHits, clientIp, MAX_CIMD_FETCH_PER_IP, now)) {
      throw Object.assign(oauthError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG), {
        code: 'CIMD_RATE_LIMITED',
      });
    }
    const failed = () => {
      this._rememberCimdFailure(cleanId, now);
      return null;
    };

    const task = (async () => {
      let res;
      try {
        res = await safeFetch(parsed.href, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: AbortSignal.timeout(8_000),
        });
      } catch {
        return null;
      }
      if (!res?.ok) {
        const status = Number(res?.status);
        // Cache only a definite refusal. A timeout or a server error is temporary.
        if (status >= 400 && status < 500 && status !== 408 && status !== 429) return failed();
        return null;
      }
      let rawText;
      try {
        rawText = await res.text();
      } catch {
        return null;
      }
      if (!rawText || Buffer.byteLength(rawText, 'utf8') > MAX_CIMD_BYTES) return failed();
      let doc;
      try {
        doc = JSON.parse(rawText);
      } catch {
        return failed();
      }
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return failed();
      if (doc.client_id !== cleanId) return failed();
      const authMethod = doc.token_endpoint_auth_method === undefined ? 'none' : String(doc.token_endpoint_auth_method);
      if (authMethod !== 'none') return failed();

      const rawUris = doc.redirect_uris;
      if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > MAX_REDIRECT_URIS_PER_CLIENT) {
        return failed();
      }
      const redirectUris = [];
      for (const uri of rawUris) {
        if (!isValidRedirectUri(uri)) return failed();
        if (!redirectUris.includes(uri)) redirectUris.push(uri);
      }

      let ttlMs = CIMD_DEFAULT_TTL_MS;
      const cc = String(res.headers?.get?.('cache-control') || '');
      const maxAgeMatch = cc.match(/max-age=(\d+)/i);
      if (maxAgeMatch) {
        const parsedMs = Number.parseInt(maxAgeMatch[1], 10) * 1000;
        if (Number.isFinite(parsedMs)) {
          ttlMs = Math.max(CIMD_MIN_TTL_MS, Math.min(parsedMs, CIMD_MAX_TTL_MS));
        }
      }

      const record = {
        client_id: cleanId,
        client_name: normalizeClientName(doc.client_name || parsed.hostname),
        redirect_uris: redirectUris,
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        confirmed: false,
        isCimd: true,
        createdAt: now,
      };
      if (this.cimdCache.size >= MAX_CIMD_CACHE) {
        const oldest = this.cimdCache.keys().next().value;
        if (oldest !== undefined) this.cimdCache.delete(oldest);
      }
      this.cimdCache.set(cleanId, { record, expiresAt: now + ttlMs });
      this._cimdFailures.delete(cleanId);
      return record;
    })();
    this._cimdInFlight.set(cleanId, task);
    try {
      return await task;
    } finally {
      this._cimdInFlight.delete(cleanId);
    }
  }

  peekGrantClientId(params = {}) {
    if (!params || typeof params !== 'object') return '';
    const grantType = String(params.grant_type || 'authorization_code').trim();
    if (grantType === 'refresh_token') {
      const raw = typeof params.refresh_token === 'string' ? params.refresh_token.trim() : '';
      if (!raw) return '';
      const tokenHash = hashRefreshToken(raw);
      const grace = this._graceRefreshCache.get(tokenHash);
      if (grace?.clientId) return grace.clientId;
      const entry = this._state.getRefresh(tokenHash);
      if (entry?.clientId) return entry.clientId;
      const used = this._state.getUsed(tokenHash);
      if (used?.clientId) return used.clientId;
      return '';
    }
    const code = typeof params.code === 'string' ? params.code.trim() : '';
    if (!code) return '';
    return this.codes.get(code)?.clientId || '';
  }

  authenticateClient(params = {}, { authorizationHeader = '', requireRegistered = false, expectedClientId = '', resolvedClient = null } = {}) {
    const basic = parseBasicClientAuth(authorizationHeader);
    if (typeof authorizationHeader === 'string' && /^\s*Basic\b/i.test(authorizationHeader) && !basic) {
      throw oauthError(401, 'invalid_client', 'Invalid Basic client authentication header.');
    }
    const bodyClientId = typeof params?.client_id === 'string' ? params.client_id.trim() : '';
    const bodySecret = typeof params?.client_secret === 'string' ? params.client_secret : undefined;
    if (basic && bodyClientId && basic.clientId !== bodyClientId) {
      throw oauthError(401, 'invalid_client', 'Conflicting client_id in Authorization header and request body.');
    }
    const clientId = basic ? basic.clientId : bodyClientId;
    const expectedId = typeof expectedClientId === 'string' ? expectedClientId.trim() : '';
    if (expectedId && clientId && clientId !== expectedId) {
      throw oauthError(401, 'invalid_client', 'client_id does not match grant.');
    }
    if (!clientId && expectedId) {
      const expected = this.getClient(expectedId);
      const expectedMethod = expected?.token_endpoint_auth_method || 'none';
      if (expected && expectedMethod !== 'none') {
        throw oauthError(401, 'invalid_client', 'Confidential client authentication is required.');
      }
    }
    const client = clientId
      ? (this.getClient(clientId) || (resolvedClient && resolvedClient.client_id === clientId ? resolvedClient : null))
      : null;
    if (requireRegistered && !client) {
      throw oauthError(400, 'invalid_client', 'Unknown client_id.');
    }
    if (!client) {
      if (basic) throw oauthError(401, 'invalid_client', 'Unknown client_id.');
      return { clientId, client: null };
    }
    const method = client.token_endpoint_auth_method || 'none';
    if (method === 'none') {
      if (basic || bodySecret !== undefined) {
        throw oauthError(401, 'invalid_client', 'Public client must not send client_secret.');
      }
      return { clientId: client.client_id, client };
    }
    if (method === 'client_secret_basic') {
      if (!basic || bodySecret !== undefined) {
        throw oauthError(401, 'invalid_client', 'Client must authenticate using HTTP Basic client_secret_basic.');
      }
      if (!timingSafeHexEqual(hashClientSecret(basic.clientSecret), client.client_secret_hash)) {
        throw oauthError(401, 'invalid_client', 'Invalid client credentials.');
      }
      return { clientId: client.client_id, client };
    }
    if (method === 'client_secret_post') {
      if (basic || typeof bodySecret !== 'string' || !bodySecret) {
        throw oauthError(401, 'invalid_client', 'Client must authenticate using client_secret in the request body.');
      }
      if (!timingSafeHexEqual(hashClientSecret(bodySecret), client.client_secret_hash)) {
        throw oauthError(401, 'invalid_client', 'Invalid client credentials.');
      }
      return { clientId: client.client_id, client };
    }
    throw oauthError(401, 'invalid_client', 'Unsupported client authentication method.');
  }

  registerClient(body, { clientIp = null } = {}) {
    this._prune();
    if (!this._consumeIpRateLimit(this._registerHits, clientIp, this.maxRegistrationsPerIp)) {
      throw oauthError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw oauthError(400, 'invalid_client_metadata', 'Registration payload must be a JSON object.');
    }
    const rawUris = body.redirect_uris;
    if (!Array.isArray(rawUris) || rawUris.length === 0 || rawUris.length > MAX_REDIRECT_URIS_PER_CLIENT) {
      throw oauthError(400, 'invalid_redirect_uri', 'At least one valid redirect_uri is required.');
    }
    const redirectUris = [];
    for (const uri of rawUris) {
      if (!isValidRedirectUri(uri)) {
        throw oauthError(400, 'invalid_redirect_uri', 'Redirect URI must be a loopback http URL, https URL, or safe desktop scheme.');
      }
      if (!redirectUris.includes(uri)) redirectUris.push(uri);
    }
    const rawAuthMethod = body.token_endpoint_auth_method === undefined
      ? 'none'
      : String(body.token_endpoint_auth_method || '').trim();
    if (!TOKEN_AUTH_METHOD_SET.has(rawAuthMethod)) {
      throw oauthError(
        400,
        'invalid_client_metadata',
        `token_endpoint_auth_method must be one of: ${SUPPORTED_TOKEN_AUTH_METHODS.join(', ')}.`,
      );
    }

    const now = Date.now();
    const clientId = `loop_client_${randomBytes(16).toString('base64url')}`;
    const issuedSecret = rawAuthMethod !== 'none' ? `loop_cs_${randomBytes(32).toString('base64url')}` : null;
    const record = {
      client_id: clientId,
      client_name: normalizeClientName(body.client_name),
      redirect_uris: redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: rawAuthMethod,
      ...(issuedSecret ? { client_secret_hash: hashClientSecret(issuedSecret) } : {}),
      confirmed: false,
      createdAt: now,
    };

    if (this.clients.size >= this.maxClients) {
      const activeClientIds = this._activeClientIds();
      let evictKey = null;
      for (const [key, existing] of this.clients) {
        if (activeClientIds.has(key)) continue;
        if (existing.confirmed === true) continue;
        const ageMs = now - (Number(existing.createdAt) || 0);
        if (ageMs < this.clientProtectedWindowMs) continue;
        evictKey = key;
        break;
      }
      if (!evictKey) {
        throw oauthError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
      }
      this._state.transaction(() => {
        this._state.deleteClient(evictKey);
        this._state.putClient(record);
      });
      this.clients.delete(evictKey);
    } else {
      this._putClient(record);
    }
    this.clients.set(clientId, record);

    return {
      client_id: record.client_id,
      ...(issuedSecret ? { client_secret: issuedSecret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: Math.floor(record.createdAt / 1000),
      client_name: record.client_name,
      redirect_uris: record.redirect_uris,
      grant_types: record.grant_types,
      response_types: record.response_types,
      token_endpoint_auth_method: record.token_endpoint_auth_method,
    };
  }

  async startAuthorizationWithCimd(searchParams, origin, opts = {}) {
    const clientId = String(searchParams.get('client_id') || '').trim();
    if (clientId && !this.getClient(clientId) && isCimdClientId(clientId, { allowLoopback: this.allowLoopbackCimd })) {
      try {
        await this.resolveClient(clientId, {
          outboundPolicy: opts.outboundPolicy || null,
          clientIp: opts.clientIp || null,
        });
      } catch (err) {
        if (err?.code === 'CIMD_RATE_LIMITED') {
          return {
            status: 429,
            error: 'temporarily_unavailable',
            error_description: TOO_MANY_REQUESTS_MSG,
          };
        }
      }
    }
    return this.startAuthorization(searchParams, origin, opts);
  }

  startAuthorization(searchParams, origin, { defaultWorkspaceId = null, clientIp = null } = {}) {
    this._prune();
    if (!this._consumeIpRateLimit(this._authorizeHits, clientIp, this.maxAuthorizePerIp)) {
      return {
        status: 429,
        error: 'temporarily_unavailable',
        error_description: TOO_MANY_REQUESTS_MSG,
      };
    }

    const clientId = String(searchParams.get('client_id') || '').trim();
    const redirectUri = String(searchParams.get('redirect_uri') || '');
    const state = String(searchParams.get('state') || '').slice(0, 512);
    const responseType = String(searchParams.get('response_type') || '');
    const codeChallenge = String(searchParams.get('code_challenge') || '');
    const codeChallengeMethod = String(searchParams.get('code_challenge_method') || '');
    const scope = normalizeScope(searchParams.get('scope') || '');
    const rawResource = searchParams.get('resource') || '';

    const client = this.getClient(clientId);
    if (!client) {
      return {
        status: 400,
        error: 'invalid_client',
        error_description: 'Unknown client_id. Re-authenticate from your agent to register.',
      };
    }
    if (clientIp && !this._consumeIpRateLimit(this._authorizeClientHits, `${client.client_id}`, this.maxAuthorizePerClient)) {
      return {
        status: 429,
        error: 'temporarily_unavailable',
        error_description: TOO_MANY_REQUESTS_MSG,
      };
    }
    if (!redirectUriRegistered(client.redirect_uris, redirectUri)) {
      return {
        status: 400,
        error: 'invalid_redirect_uri',
        error_description: 'redirect_uri does not match the registered client.',
      };
    }

    // G4a-08: Never redirect unconfirmed DCR clients on error (prevents open redirects to
    // attacker-supplied https:// or desktop scheme URIs). Render error on Loop's own page.
    const failParam = (error, description) => {
      if (client.confirmed === true) {
        return {
          redirectErrorUrl: appendQuery(redirectUri, {
            error,
            error_description: description,
            state: state || undefined,
          }),
        };
      }
      return {
        status: 400,
        error,
        error_description: description,
      };
    };

    if (responseType !== 'code') {
      return failParam('unsupported_response_type', 'Only response_type=code is supported.');
    }
    if (!PKCE_RE.test(codeChallenge) || codeChallengeMethod !== 'S256') {
      return failParam('invalid_request', 'PKCE S256 code_challenge is required.');
    }

    const scopedDefaultWs =
      typeof defaultWorkspaceId === 'string' && WORKSPACE_ID_RE.test(defaultWorkspaceId)
        ? defaultWorkspaceId
        : null;
    if (defaultWorkspaceId !== null && defaultWorkspaceId !== undefined && !scopedDefaultWs) {
      return failParam('invalid_target', 'Requested MCP workspace is not valid.');
    }

    const resourcePath = rawResource
      ? parseResourcePath(rawResource, origin)
      : (scopedDefaultWs ? `/w/${scopedDefaultWs}/mcp` : '/mcp');
    if (!resourcePath) {
      return failParam('invalid_target', 'Requested MCP resource is not served by this Loop server.');
    }
    if (scopedDefaultWs && resourcePath !== `/w/${scopedDefaultWs}/mcp`) {
      return failParam('invalid_target', 'Requested MCP resource does not match this workspace.');
    }

    const pendingIp = typeof clientIp === 'string' && clientIp.trim() ? clientIp.trim() : null;
    let clientPending = 0;
    let clientPendingTotal = 0;
    let ipPending = 0;
    for (const tx of this.pending.values()) {
      if (tx.clientId === clientId) {
        clientPendingTotal += 1;
        if (tx.clientIp === pendingIp) clientPending += 1;
      }
      if (pendingIp && tx.clientIp === pendingIp) ipPending += 1;
    }
    if (
      clientPending >= MAX_PENDING_PER_CLIENT ||
      clientPendingTotal >= MAX_PENDING_PER_CLIENT_TOTAL ||
      (pendingIp && ipPending >= MAX_PENDING_PER_IP) ||
      this.pending.size >= MAX_PENDING
    ) {
      return {
        status: 429,
        error: 'temporarily_unavailable',
        error_description: TOO_MANY_REQUESTS_MSG,
      };
    }

    const requestedProfile = parseResourceProfile(rawResource) || parseResourceProfile(searchParams.get('profile') ? `http://local/?profile=${encodeURIComponent(searchParams.get('profile'))}` : '');

    const txId = randomBytes(24).toString('base64url');
    this.pending.set(txId, {
      txId,
      clientId,
      clientIp: pendingIp,
      clientName: client.client_name,
      redirectUri,
      state,
      codeChallenge,
      resourcePath,
      ...(requestedProfile ? { requestedProfile } : {}),
      scope,
      createdAt: Date.now(),
      expiresAt: Date.now() + PENDING_TTL_MS,
    });
    return { txId };
  }

  // For the server only: the sign-in page never needs the client id.
  pendingClientId(txId) {
    return this.pending.get(String(txId || ''))?.clientId || null;
  }

  getPending(txId, { workspaceId = null, allowLocalRestore = false } = {}) {
    const tx = this._getScopedPending(txId, workspaceId, { allowLocalRestore });
    if (!tx) return null;
    let redirectHost = tx.redirectUri;
    try {
      const u = new URL(tx.redirectUri);
      redirectHost = u.host || u.protocol.replace(/:$/, '');
    } catch {
      // keep raw
    }
    return {
      txId: tx.txId,
      clientName: tx.clientName,
      redirectUri: tx.redirectUri,
      redirectHost,
      resourcePath: tx.resourcePath,
      ...(tx.requestedProfile ? { requestedProfile: tx.requestedProfile } : {}),
      targetWorkspaceId: targetWorkspaceIdForPath(tx.resourcePath),
      scope: tx.scope,
      expiresAt: tx.expiresAt,
    };
  }

  // The consent page found no request for the session's active workspace. Says only whether the request
  // targets a workspace that the signed-in owner owns (`ownerWorkspaceId`, the 64-hex id of that identity).
  // A session that does not own the target learns nothing of the request: no client name, no callback, no id.
  describeWorkspaceMismatch(txId, { workspaceId = null, ownerWorkspaceId = null } = {}) {
    this._prune();
    const tx = this.pending.get(String(txId || ''));
    if (!tx) return null;
    const targetWorkspaceId = targetWorkspaceIdForPath(tx.resourcePath);
    if (targetWorkspaceId !== null && workspaceId === targetWorkspaceId) return null;
    const ownsTarget = targetWorkspaceId !== null &&
      typeof ownerWorkspaceId === 'string' &&
      WORKSPACE_ID_RE.test(ownerWorkspaceId) &&
      ownerWorkspaceId === targetWorkspaceId;
    return ownsTarget ? { ownsTarget: true, clientName: tx.clientName } : { ownsTarget: false };
  }

  // "Switch workspace and continue": binds this one consent request to the owner's own workspace.
  // Only the owner of the target workspace can switch; every other caller gets the same 404 as an expired request.
  switchConsentWorkspace(txId, { ownerWorkspaceId = null } = {}) {
    this._prune();
    const tx = this.pending.get(String(txId || ''));
    const targetWorkspaceId = tx ? targetWorkspaceIdForPath(tx.resourcePath) : null;
    if (
      !tx ||
      targetWorkspaceId === null ||
      typeof ownerWorkspaceId !== 'string' ||
      !WORKSPACE_ID_RE.test(ownerWorkspaceId) ||
      ownerWorkspaceId !== targetWorkspaceId
    ) {
      throw oauthError(404, 'invalid_request', 'This sign-in request has expired. Start Authenticate again in your agent.');
    }
    tx.switchedWorkspaceId = targetWorkspaceId;
    return { switched: true };
  }

  // The workspace this consent request was switched to by its owner, or null.
  switchedConsentWorkspace(txId, ownerWorkspaceId = null) {
    const tx = this.pending.get(String(txId || ''));
    if (!tx || typeof tx.switchedWorkspaceId !== 'string') return null;
    if (typeof ownerWorkspaceId !== 'string' || tx.switchedWorkspaceId !== ownerWorkspaceId) return null;
    if (targetWorkspaceIdForPath(tx.resourcePath) !== ownerWorkspaceId) return null;
    return ownerWorkspaceId;
  }

  // `existingAgentId`: the Owner chose to reconnect this agent of the workspace (the route checks it; the store checks
  // it again when the code becomes a token).
  approvePending(txId, { workspaceId = null, userId = 'local', profile = 'all', access = null, existingAgentId = null } = {}) {
    const key = String(txId || '');
    const tx = this._getScopedPending(key, workspaceId);
    if (!tx) {
      throw oauthError(404, 'invalid_request', 'This sign-in request has expired. Start Authenticate again in your agent.');
    }

    let approvedProfile = 'all';
    if (profile !== undefined && profile !== null && profile !== '') {
      if (typeof profile !== 'string' || PROFILE_CONTROL_RE.test(profile)) {
        throw oauthError(400, 'invalid_request', 'Profile must be a valid string without control characters.');
      }
      approvedProfile = normalizeProfileTag(profile) || 'all';
    }

    let approvedExistingAgentId = null;
    if (existingAgentId !== undefined && existingAgentId !== null && existingAgentId !== '') {
      if (typeof existingAgentId !== 'string' || existingAgentId.length > 200 || /[\x00-\x1f\x7f]/.test(existingAgentId)) {
        throw oauthError(400, 'invalid_request', 'existingAgentId must be an agent id.');
      }
      approvedExistingAgentId = existingAgentId;
    }

    let approvedAccess = null;
    if (access !== undefined && access !== null) {
      if (typeof access !== 'object' || Array.isArray(access)) {
        throw oauthError(400, 'invalid_request', 'Access configuration must be an object.');
      }
      const nextAccess = {};
      const normalizeIdArray = (val, label) => {
        if (val === null) return null;
        if (!Array.isArray(val)) throw oauthError(400, 'invalid_request', `${label} must be an array or null.`);
        if (val.length > 1000) throw oauthError(400, 'invalid_request', `${label} has too many items.`);
        const out = [];
        const seen = new Set();
        for (const item of val) {
          if (typeof item !== 'string' || !item.trim() || item.length > 120 || /[\x00-\x1f\x7f]/.test(item)) {
            throw oauthError(400, 'invalid_request', `Invalid entry in ${label}.`);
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
        const grantKeys = grants && typeof grants === 'object' && !Array.isArray(grants) ? Object.keys(grants) : [];
        if (
          grantKeys.length === 0 ||
          grantKeys.length > 50 ||
          !Array.isArray(nextAccess.allowedConnections) ||
          nextAccess.allowedConnections.length !== grantKeys.length ||
          grantKeys.some((id) => !nextAccess.allowedConnections.includes(id)) ||
          !Array.isArray(nextAccess.allowedSkills) ||
          nextAccess.allowedSkills.length ||
          access.memoryAccess !== 'none' ||
          access.canManage !== false ||
          !Array.isArray(access.secrets) ||
          access.secrets.length
        ) {
          throw oauthError(400, 'invalid_request', 'An action grant requires selected connections matching toolGrants and no other access.');
        }
        const normalizedGrants = {};
        for (const id of grantKeys) {
          const names = normalizeIdArray(grants[id], 'toolGrants');
          if (!names?.length) throw oauthError(400, 'invalid_request', 'Select at least one action.');
          normalizedGrants[id] = names;
        }
        nextAccess.toolGrants = normalizedGrants;
      }
      if (access.toolMode !== undefined) {
        if (!['gateway', 'direct', 'hybrid'].includes(access.toolMode)) {
          throw oauthError(400, 'invalid_request', 'toolMode must be "gateway", "direct", or "hybrid".');
        }
        nextAccess.toolMode = access.toolMode;
      }
      if (access.memoryAccess !== undefined) {
        if (!isMemoryAccess(access.memoryAccess)) {
          throw oauthError(400, 'invalid_request', `memoryAccess must be ${MEMORY_ACCESS.map((v) => `"${v}"`).join(', ')}.`);
        }
        nextAccess.memoryAccess = normalizeMemoryAccess(access.memoryAccess);
      }
      // The parts of Loop and the mounts that the consent page shows (lib/access-fields.mjs).
      if (access.modules !== undefined) {
        const refusal = modulesRefusal(access.modules);
        if (refusal) throw oauthError(400, 'invalid_request', refusal);
        nextAccess.modules = storedModules(access.modules);
      }
      if (access.mounts !== undefined) {
        const refusal = mountsRefusal(access.mounts);
        if (refusal) throw oauthError(400, 'invalid_request', refusal);
        nextAccess.mounts = storedMounts(access.mounts);
      }
      if (access.canManage !== undefined) {
        if (typeof access.canManage !== 'boolean') {
          throw oauthError(400, 'invalid_request', 'canManage must be true or false.');
        }
        nextAccess.canManage = access.canManage;
      }
      if (access.secrets !== undefined) {
        if (!Array.isArray(access.secrets)) {
          throw oauthError(400, 'invalid_request', 'secrets must be an array.');
        }
        if (access.secrets.length > 500) {
          throw oauthError(400, 'invalid_request', 'Too many secrets selected.');
        }
        const out = [];
        const seen = new Set();
        for (const s of access.secrets) {
          if (typeof s !== 'string' || !/^[A-Za-z0-9_.-]{1,64}$/.test(s) || s.startsWith('__')) {
            throw oauthError(400, 'invalid_request', 'Invalid secret key in access grant.');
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
          throw oauthError(400, 'invalid_request', 'Invalid accessSet value.');
        }
        nextAccess.accessSet = access.accessSet ? access.accessSet.trim().toLowerCase() : null;
      }
      if (access.approvalMode !== undefined) {
        if (access.approvalMode !== null && !['ask', 'allow', 'guard'].includes(access.approvalMode)) {
          throw oauthError(400, 'invalid_request', 'approvalMode must be "ask", "allow", "guard", or null.');
        }
        nextAccess.approvalMode = access.approvalMode;
      }
      if (access.accountChoice !== undefined) {
        if (access.accountChoice !== null && (typeof access.accountChoice !== 'object' || Array.isArray(access.accountChoice))) {
          throw oauthError(400, 'invalid_request', 'accountChoice must be an object.');
        }
        nextAccess.accountChoice = access.accountChoice || {};
      }
      if (Object.keys(nextAccess).length > 0) {
        approvedAccess = nextAccess;
      }
    }

    const wsKey = workspaceId ?? '__local__';
    let wsCodes = 0;
    for (const entry of this.codes.values()) {
      if ((entry.workspaceId ?? '__local__') === wsKey) wsCodes += 1;
    }
    if (wsCodes >= MAX_CODES_PER_WORKSPACE || this.codes.size >= MAX_CODES) {
      throw oauthError(429, 'temporarily_unavailable', TOO_MANY_REQUESTS_MSG);
    }

    this.pending.delete(key);
    const client = this.clients.get(tx.clientId);
    if (client && !client.confirmed) {
      client.confirmed = true;
      this._putClient(client, { quiet: true });
    }

    const now = Date.now();
    const codeExpiresAt = now + CODE_TTL_MS;
    const code = randomBytes(32).toString('base64url');
    this.codes.set(code, {
      txId: key,
      clientId: tx.clientId,
      clientName: tx.clientName,
      redirectUri: tx.redirectUri,
      codeChallenge: tx.codeChallenge,
      resourcePath: tx.resourcePath,
      scope: tx.scope,
      workspaceId,
      userId,
      profile: approvedProfile,
      access: approvedAccess,
      ...(approvedExistingAgentId ? { existingAgentId: approvedExistingAgentId } : {}),
      expiresAt: codeExpiresAt,
    });

    this._recordHandoff(key, {
      status: 'waiting',
      clientName: tx.clientName,
      workspaceId: workspaceId ?? null,
      expiresAt: codeExpiresAt,
      retainUntil: codeExpiresAt + HANDOFF_RETAIN_MS,
      updatedAt: now,
      error: null,
    });

    return {
      redirectUrl: appendQuery(tx.redirectUri, {
        code,
        state: tx.state || undefined,
      }),
      status: 'waiting',
      expiresAt: codeExpiresAt,
    };
  }

  getHandoffStatus(txId, { workspaceId = null } = {}) {
    this._prune();
    const handoff = this.handoffs.get(String(txId || ''));
    if (!handoff) return null;
    if ((handoff.workspaceId ?? null) !== (workspaceId ?? null)) return null;
    return {
      status: handoff.status,
      clientName: handoff.clientName,
      expiresAt: handoff.expiresAt,
      updatedAt: handoff.updatedAt,
      ...(handoff.error ? { error: handoff.error } : {}),
    };
  }

  failHandoff(txId, errorMessage = 'Could not finish connecting the agent.') {
    const handoff = this.handoffs.get(String(txId || ''));
    if (!handoff) return;
    const now = Date.now();
    handoff.status = 'failed';
    handoff.error = String(errorMessage || 'Could not finish connecting the agent.');
    handoff.updatedAt = now;
    handoff.retainUntil = now + HANDOFF_RETAIN_MS;
  }

  denyPending(txId, { workspaceId = null } = {}) {
    const key = String(txId || '');
    const tx = this._getScopedPending(key, workspaceId);
    if (!tx) {
      throw oauthError(404, 'invalid_request', 'This sign-in request has expired.');
    }
    this.pending.delete(key);
    return {
      redirectUrl: appendQuery(tx.redirectUri, {
        error: 'access_denied',
        error_description: 'The user declined the connection request.',
        state: tx.state || undefined,
      }),
    };
  }

  exchangeCode(params, origin, { expectedWorkspaceId = null } = {}) {
    this._prune();
    const grantType = String(params?.grant_type || '');
    if (grantType !== 'authorization_code') {
      throw oauthError(400, 'unsupported_grant_type', 'Only grant_type=authorization_code is supported.');
    }
    const code = String(params?.code || '');
    const codeVerifier = String(params?.code_verifier || '');
    const redirectUri = String(params?.redirect_uri || '');
    const clientId = String(params?.client_id || '');
    const rawResource = params?.resource ? String(params.resource) : '';

    if (!code || !codeVerifier || !redirectUri) {
      throw oauthError(400, 'invalid_request', 'code, code_verifier, and redirect_uri are required.');
    }

    const entry = this.codes.get(code);
    // Always consume immediately (single-use even on failed verification).
    if (entry) this.codes.delete(code);

    const now = Date.now();
    const failAndThrow = (status, errCode, msg) => {
      if (entry?.txId) this.failHandoff(entry.txId, msg);
      throw oauthError(status, errCode, msg);
    };

    if (!entry || entry.expiresAt <= now) {
      if (entry?.txId) {
        const handoff = this.handoffs.get(entry.txId);
        if (handoff) {
          handoff.status = 'expired';
          handoff.updatedAt = now;
          handoff.retainUntil = now + HANDOFF_RETAIN_MS;
        }
      }
      throw oauthError(400, 'invalid_grant', 'Authorization code is invalid or expired.');
    }
    if (expectedWorkspaceId !== null && entry.workspaceId !== expectedWorkspaceId) {
      failAndThrow(400, 'invalid_grant', 'Authorization code does not match this workspace.');
    }
    if (clientId && clientId !== entry.clientId) {
      failAndThrow(401, 'invalid_client', 'client_id does not match authorization code.');
    }
    if (redirectUri !== entry.redirectUri) {
      failAndThrow(400, 'invalid_grant', 'redirect_uri does not match authorization code.');
    }
    if (rawResource) {
      const resourcePath = parseResourcePath(rawResource, origin);
      if (resourcePath !== entry.resourcePath) {
        failAndThrow(400, 'invalid_target', 'resource does not match authorization code.');
      }
    }
    if (!verifyPkceS256(codeVerifier, entry.codeChallenge)) {
      failAndThrow(400, 'invalid_grant', 'PKCE code_verifier verification failed.');
    }

    if (entry.txId) {
      const handoff = this.handoffs.get(entry.txId);
      if (handoff) {
        handoff.status = 'connected';
        handoff.error = null;
        handoff.updatedAt = now;
        handoff.retainUntil = now + HANDOFF_RETAIN_MS;
      }
    }

    return {
      txId: entry.txId || null,
      clientId: entry.clientId,
      clientName: entry.clientName,
      workspaceId: entry.workspaceId,
      resourcePath: entry.resourcePath,
      scope: entry.scope,
      profile: entry.profile || 'all',
      ...(entry.access ? { access: entry.access } : {}),
      ...(entry.existingAgentId ? { existingAgentId: entry.existingAgentId } : {}),
    };
  }

  // Issues a rotating refresh token bound to an agentId + clientId + workspaceId family.
  // Refresh tokens are permanent by default (expiresAt: null) until revoked, disabled, or replaced,
  // unless a finite ttlMs is configured via workspace settings or LOOP_OAUTH_REFRESH_TTL_DAYS.
  // Never snapshots profile or access grants: renewal always checks the live agent record.
  issueRefreshToken({
    agentId = null,
    clientId,
    clientName,
    workspaceId = null,
    scope = DEFAULT_SCOPE,
    familyId = null,
    accessTokenHash = null,
    ttlMs = undefined,
    now = Date.now(),
  } = {}) {
    const resolvedTtlMs =
      ttlMs === null
        ? null
        : typeof ttlMs === 'number' && Number.isFinite(ttlMs) && ttlMs > 0
          ? ttlMs
          : this.refreshTtlMs;
    const expiresAt = resolvedTtlMs !== null ? now + resolvedTtlMs : null;
    const token = `loop_rt_${randomBytes(32).toString('base64url')}`;
    const tokenHash = hashRefreshToken(token);
    const fam = familyId || `fam_${randomBytes(12).toString('hex')}`;
    this._state.transaction(() => {
      this._state.putRefresh(tokenHash, {
        familyId: fam,
        agentId: typeof agentId === 'string' && agentId ? agentId : null,
        clientId,
        clientName: normalizeClientName(clientName),
        workspaceId,
        scope: normalizeScope(scope),
        ...(typeof accessTokenHash === 'string' && accessTokenHash ? { accessTokenHash } : {}),
        issuedAt: now,
        expiresAt,
      });
      this._pruneRefreshTokens(now);
    });
    return { refreshToken: token, familyId: fam, expiresAt };
  }

  // At most once a minute: drop expired tokens, used tokens past their retention, and the oldest
  // rows above the limits (lib/limits.mjs). The limits are high: a live token is evicted only at a
  // count that no normal workspace reaches.
  _pruneRefreshTokens(now = Date.now(), { force = false } = {}) {
    this._pruneGraceCache(now);
    if (!force && now < this._nextRefreshPruneAt) return null;
    this._nextRefreshPruneAt = now + REFRESH_PRUNE_INTERVAL_MS;
    return this._state.prune({
      now,
      usedBefore: now - USED_REFRESH_RETENTION_MS,
      maxLive: limitOf('oauthRefreshTokens'),
      maxUsed: limitOf('oauthUsedRefreshTokens'),
    });
  }

  revokeRefreshTokens({
    agentId = null,
    clientId = null,
    workspaceId = undefined,
    token = null,
    familyId = null,
    accessTokenHash = null,
    fallbackAllForAgent = false,
  } = {}) {
    const now = Date.now();
    const families = new Set();
    if (typeof familyId === 'string' && familyId) families.add(familyId);
    const cleanAccessHash = typeof accessTokenHash === 'string' && accessTokenHash ? accessTokenHash : null;

    return this._state.transaction(() => {
      if (typeof token === 'string' && token) {
        const tokenHash = hashRefreshToken(token);
        const live = this._state.getRefresh(tokenHash);
        if (live) {
          const clientOk = !clientId || live.clientId === clientId;
          const wsOk = workspaceId === undefined || live.workspaceId === workspaceId;
          if (clientOk && wsOk) {
            families.add(live.familyId);
            this._state.deleteRefresh(tokenHash);
            this._state.putUsed(tokenHash, {
              familyId: live.familyId,
              agentId: live.agentId || null,
              clientId: live.clientId || null,
              workspaceId: live.workspaceId ?? null,
              usedAt: now,
              revoked: true,
            });
          }
        } else {
          const usedInfo = this._state.getUsed(tokenHash);
          if (usedInfo?.familyId) {
            const clientOk = !clientId || !usedInfo.clientId || usedInfo.clientId === clientId;
            const wsOk = workspaceId === undefined || usedInfo.workspaceId === undefined || usedInfo.workspaceId === workspaceId;
            if (clientOk && wsOk) {
              families.add(usedInfo.familyId);
              // Scrub any cached durable grace payload on an explicitly revoked token.
              this._state.putUsed(tokenHash, {
                familyId: usedInfo.familyId,
                agentId: usedInfo.agentId || null,
                clientId: usedInfo.clientId || null,
                workspaceId: usedInfo.workspaceId ?? null,
                usedAt: usedInfo.usedAt || now,
                revoked: true,
              });
            }
          }
        }
      }

      const candidates = this._state.refreshCandidates({
        familyIds: [...families],
        agentId: agentId || null,
        clientId: !agentId && !token && clientId ? clientId : null,
      });

      // When revoking by a single access token hash, target ONLY the refresh family linked to
      // that access token so sibling windows/sessions of the same agent stay signed in.
      let scopedByAccessHash = false;
      if (cleanAccessHash && !token && !familyId) {
        scopedByAccessHash = true;
        for (const { entry: v } of candidates) {
          const wsMatches = workspaceId === undefined || v.workspaceId === workspaceId;
          const clientMatches = !clientId || v.clientId === clientId;
          const agentMatches = !agentId || v.agentId === agentId;
          if (wsMatches && clientMatches && agentMatches && v.accessTokenHash === cleanAccessHash) {
            families.add(v.familyId);
          }
        }
      }

      let revoked = 0;
      const revokedFamilies = new Set(families);
      for (const { hash, entry: v } of candidates) {
        const wsMatches = workspaceId === undefined || v.workspaceId === workspaceId;
        const clientMatches = !clientId || v.clientId === clientId;
        const matchesFamily = families.size > 0 && families.has(v.familyId);
        let shouldRevoke = matchesFamily;
        if (!shouldRevoke && scopedByAccessHash) {
          // Legacy refresh tokens with no accessTokenHash: fall back ONLY when no linked family
          // matched AND the caller confirms this was the agent's last live access token.
          shouldRevoke = Boolean(fallbackAllForAgent) && families.size === 0 && Boolean(agentId) && v.agentId === agentId && clientMatches && wsMatches;
        } else if (!shouldRevoke) {
          const matchesAgent = Boolean(agentId) && v.agentId === agentId && wsMatches;
          const matchesClient = !agentId && !token && Boolean(clientId) && v.clientId === clientId && wsMatches;
          shouldRevoke = matchesAgent || matchesClient;
        }
        if (shouldRevoke) {
          revokedFamilies.add(v.familyId);
          this._state.deleteRefresh(hash);
          this._state.putUsed(hash, {
            familyId: v.familyId,
            agentId: v.agentId || null,
            clientId: v.clientId || null,
            workspaceId: v.workspaceId ?? null,
            usedAt: now,
            revoked: true,
          });
          revoked += 1;
        }
      }
      if (revokedFamilies.size > 0) {
        for (const fam of revokedFamilies) {
          this._state.clearFamilyGrace(fam);
        }
        if (this._graceRefreshCache?.size) {
          for (const [k, v] of this._graceRefreshCache) {
            if (revokedFamilies.has(v?.familyId) || revokedFamilies.has(v?.result?.familyId)) {
              this._graceRefreshCache.delete(k);
            }
          }
        }
      }
      return revoked;
    });
  }

  peekRefreshWorkspace(rawToken) {
    const raw = String(rawToken || '').trim();
    if (!raw) return undefined;
    const tokenHash = hashRefreshToken(raw);
    const entry = this._state.getRefresh(tokenHash);
    if (entry) return entry.workspaceId;
    const used = this._state.getUsed(tokenHash);
    return used && used.revoked !== true && used.workspaceId !== undefined ? used.workspaceId : undefined;
  }

  _isRefreshFamilyAlive(familyId) {
    if (typeof familyId !== 'string' || !familyId) return false;
    return this._state.refreshCandidates({ familyIds: [familyId] }).length > 0;
  }

  _pruneGraceCache(now = Date.now()) {
    if (!this._graceRefreshCache?.size) return;
    for (const [k, cached] of this._graceRefreshCache) {
      if (!cached || !Number.isFinite(cached.expiresAt) || cached.expiresAt <= now) {
        this._graceRefreshCache.delete(k);
      }
    }
  }

  _clearFamilyGraceMemory(familyId) {
    if (typeof familyId !== 'string' || !familyId || !this._graceRefreshCache?.size) return;
    for (const [k, v] of this._graceRefreshCache) {
      if (v?.familyId === familyId || v?.result?.familyId === familyId) {
        this._graceRefreshCache.delete(k);
      }
    }
  }

  _clearFamilyGrace(familyId) {
    if (typeof familyId !== 'string' || !familyId) return;
    this._clearFamilyGraceMemory(familyId);
    this._state.clearFamilyGrace(familyId);
  }

  // True while the stored grace window of a used token is open and its immediate successor is still live.
  _withinStoredGrace(usedInfo, now = Date.now()) {
    if (this.refreshGraceMs <= 0 || !usedInfo || usedInfo.revoked === true) return false;
    if (!Number.isFinite(usedInfo.graceUntil) || now >= usedInfo.graceUntil) return false;
    if (typeof usedInfo.rotatedToHash !== 'string' || !usedInfo.rotatedToHash) return false;
    const next = this._state.getRefresh(usedInfo.rotatedToHash);
    return Boolean(next && next.familyId === usedInfo.familyId && (next.expiresAt === null || next.expiresAt > now));
  }

  // Validates whether a recently rotated token qualifies for an in-memory grace hit.
  // Plaintext rotated tokens are NEVER persisted in SQLite, and a grace hit is allowed ONLY
  // while the immediate successor refresh token is STILL live (preventing grace chaining).
  _resolveGraceEntry(tokenHash, usedInfo, now) {
    this._pruneGraceCache(now);
    if (this.refreshGraceMs <= 0 || !usedInfo || usedInfo.revoked === true) {
      this._graceRefreshCache?.delete(tokenHash);
      return { status: 'none' };
    }
    const memGrace = this._graceRefreshCache?.get(tokenHash);
    if (!memGrace || !Number.isFinite(memGrace.expiresAt) || now >= memGrace.expiresAt) {
      this._graceRefreshCache?.delete(tokenHash);
      return { status: 'none' };
    }
    if (Number.isFinite(usedInfo.graceUntil) && now >= usedInfo.graceUntil) {
      this._graceRefreshCache.delete(tokenHash);
      return { status: 'none' };
    }
    const nextToken = memGrace.result?.refreshToken;
    if (typeof nextToken !== 'string' || !nextToken) {
      this._graceRefreshCache.delete(tokenHash);
      return { status: 'none' };
    }
    const nextHash = hashRefreshToken(nextToken);
    const nextLive = this._state.getRefresh(nextHash);
    if (
      !nextLive ||
      (nextLive.expiresAt !== null && nextLive.expiresAt <= now) ||
      nextLive.familyId !== usedInfo.familyId
    ) {
      this._graceRefreshCache.delete(tokenHash);
      if (!this._isRefreshFamilyAlive(usedInfo.familyId)) {
        return { status: 'revoked' };
      }
      return { status: 'none' };
    }
    return {
      status: 'grace',
      grant: { ...memGrace.result, graceHit: true },
      rotatedToPayload: memGrace.rotatedToPayload || null,
    };
  }

  _attachTokenMeta(err, info) {
    if (!err || !info) return err;
    if (info.familyId) err.familyId = info.familyId;
    if (info.agentId) err.agentId = info.agentId;
    if (info.clientId) err.clientId = info.clientId;
    if (info.clientName) err.clientName = info.clientName;
    if (info.workspaceId !== undefined) err.workspaceId = info.workspaceId ?? null;
    return err;
  }

  /**
   * Read-only validation of a refresh_token before rotating it.
   * Returns:
   *  - `{ status: 'grace', tokenHash, grant, rotatedToPayload }` when reused inside the in-memory grace window
   *    and its immediate rotated successor token is still live.
   *  - `{ status: 'replay', tokenHash, usedInfo }` when reused after grace expired or superseded.
   *  - `{ status: 'live', tokenHash, entry }` when the token is live and valid for rotation.
   * Throws OAuth errors without marking the token used or revoking any family.
   */
  inspectRefreshToken(params, { expectedWorkspaceId = null, now = Date.now() } = {}) {
    const raw = String(params?.refresh_token || '').trim();
    const clientId = String(params?.client_id || '').trim();
    if (!raw) {
      throw oauthError(400, 'invalid_request', 'refresh_token is required.');
    }
    const tokenHash = hashRefreshToken(raw);

    const usedInfo = this._state.getUsed(tokenHash);
    if (usedInfo) {
      if (expectedWorkspaceId !== null && usedInfo.workspaceId !== undefined && usedInfo.workspaceId !== expectedWorkspaceId) {
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token does not match this workspace.'), usedInfo);
      }
      if (clientId && usedInfo.clientId && clientId !== usedInfo.clientId) {
        throw this._attachTokenMeta(oauthError(401, 'invalid_client', 'client_id does not match refresh token.'), usedInfo);
      }
      if (usedInfo.revoked === true) {
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token was revoked. Re-authenticate the agent.'), usedInfo);
      }
      const grace = this._resolveGraceEntry(tokenHash, usedInfo, now);
      if (grace.status === 'revoked') {
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token was revoked. Re-authenticate the agent.'), usedInfo);
      }
      if (grace.status === 'grace') {
        return {
          status: 'grace',
          tokenHash,
          grant: grace.grant,
          rotatedToPayload: grace.rotatedToPayload,
        };
      }
      return { status: 'replay', tokenHash, usedInfo };
    }

    const entry = this._state.getRefresh(tokenHash);
    if (!entry || (entry.expiresAt !== null && entry.expiresAt <= now)) {
      if (entry) this._state.deleteRefresh(tokenHash);
      throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token is invalid or expired.'), entry);
    }
    if (expectedWorkspaceId !== null && entry.workspaceId !== expectedWorkspaceId) {
      throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token does not match this workspace.'), entry);
    }
    if (clientId && clientId !== entry.clientId) {
      throw this._attachTokenMeta(oauthError(401, 'invalid_client', 'client_id does not match refresh token.'), entry);
    }
    return { status: 'live', tokenHash, entry };
  }

  /**
   * Stores the full token response payload in the short-lived in-memory grace cache (never persisted
   * to SQLite) so immediate network retries receive the exact same token pair.
   */
  saveRefreshGracePayload(rawToken, payload, { now = Date.now() } = {}) {
    if (this.refreshGraceMs <= 0 || !rawToken || !payload || typeof payload !== 'object') return false;
    this._pruneGraceCache(now);
    const tokenHash = hashRefreshToken(String(rawToken).trim());
    const memGrace = this._graceRefreshCache?.get(tokenHash);
    if (
      !memGrace ||
      !Number.isFinite(memGrace.expiresAt) ||
      now >= memGrace.expiresAt ||
      memGrace.result?.refreshToken !== payload.refresh_token
    ) {
      return false;
    }
    const nextLive = this._state.getRefresh(hashRefreshToken(payload.refresh_token));
    if (!nextLive || (nextLive.expiresAt !== null && nextLive.expiresAt <= now)) {
      this._graceRefreshCache.delete(tokenHash);
      return false;
    }
    memGrace.rotatedToPayload = payload;
    return true;
  }

  exchangeRefreshToken(
    params,
    { expectedWorkspaceId = null, now = Date.now(), ttlMs = undefined, accessTokenHash = null, buildRotatedPayload = null } = {},
  ) {
    if (!this._graceRefreshCache) this._graceRefreshCache = new Map();
    const raw = String(params?.refresh_token || '').trim();
    const clientId = String(params?.client_id || '').trim();
    if (!raw) {
      throw oauthError(400, 'invalid_request', 'refresh_token is required.');
    }
    this._pruneGraceCache(now);

    const tokenHash = hashRefreshToken(raw);

    // Used-token check: short-lived in-memory grace while successor token is still live;
    // replay detection otherwise (revokes entire family).
    const usedInfo = this._state.getUsed(tokenHash);
    if (usedInfo) {
      if (expectedWorkspaceId !== null && usedInfo.workspaceId !== undefined && usedInfo.workspaceId !== expectedWorkspaceId) {
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token does not match this workspace.'), usedInfo);
      }
      if (clientId && usedInfo.clientId && clientId !== usedInfo.clientId) {
        throw this._attachTokenMeta(oauthError(401, 'invalid_client', 'client_id does not match refresh token.'), usedInfo);
      }
      const fam = usedInfo.familyId || null;
      if (usedInfo.revoked === true) {
        if (fam) {
          this._state.deleteFamily(fam);
          this._clearFamilyGrace(fam);
        }
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token was revoked. Re-authenticate the agent.'), usedInfo);
      }
      const grace = this._resolveGraceEntry(tokenHash, usedInfo, now);
      if (grace.status === 'revoked') {
        if (fam) this._clearFamilyGrace(fam);
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token was revoked. Re-authenticate the agent.'), usedInfo);
      }
      if (grace.status === 'grace') {
        return {
          ...grace.grant,
          ...(grace.rotatedToPayload ? { rotatedToPayload: grace.rotatedToPayload } : {}),
        };
      }
      // A retry inside the grace window whose answer is no longer in memory (the server restarted): the window and
      // the successor are on disk. While the successor is live, this is the same client, not a thief: refuse this
      // one token and keep the family, so the client goes on with its newest token.
      if (this._withinStoredGrace(usedInfo, now)) {
        throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token was already used. Use the newest refresh token.'), usedInfo);
      }
      // Replay detection: reuse after grace expires or after successor rotated revokes every live token in its family.
      this._state.transaction(() => {
        if (fam) this._state.deleteFamily(fam);
        if (usedInfo.agentId && usedInfo.clientId) {
          const db = this._state._db();
          db.exec(REVOCATION_SCHEMA);
          db.prepare(`INSERT INTO oauth_access_revocations VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(workspaceId, agentId, clientId) DO UPDATE SET
              revokedBefore = MAX(revokedBefore, excluded.revokedBefore), pending = 1`)
            .run(usedInfo.workspaceId || '', usedInfo.agentId, usedInfo.clientId, now);
        }
      });
      if (fam) this._clearFamilyGrace(fam);
      this._graceRefreshCache.delete(tokenHash);
      const err = oauthError(400, 'invalid_grant', 'Refresh token was already used. Re-authenticate the agent.');
      err.replay = true;
      err.familyId = fam;
      err.agentId = usedInfo.agentId || null;
      err.clientId = usedInfo.clientId || null;
      err.workspaceId = usedInfo.workspaceId ?? null;
      if (usedInfo.clientName) err.clientName = usedInfo.clientName;
      throw err;
    }

    const entry = this._state.getRefresh(tokenHash);
    if (!entry || (entry.expiresAt !== null && entry.expiresAt <= now)) {
      if (entry) this._state.deleteRefresh(tokenHash);
      throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token is invalid or expired.'), entry);
    }
    if (expectedWorkspaceId !== null && entry.workspaceId !== expectedWorkspaceId) {
      throw this._attachTokenMeta(oauthError(400, 'invalid_grant', 'Refresh token does not match this workspace.'), entry);
    }
    if (clientId && clientId !== entry.clientId) {
      throw this._attachTokenMeta(oauthError(401, 'invalid_client', 'client_id does not match refresh token.'), entry);
    }
    // One transaction: clear prior family grace metadata, mark the old token used (hashes/metadata
    // only — never plaintext tokens in SQLite), and insert the new live refresh token.
    const { result, rotatedToPayload } = this._state.transaction(() => {
      this._state.deleteRefresh(tokenHash);
      this._state.clearFamilyGrace(entry.familyId);
      const next = this.issueRefreshToken({
        agentId: entry.agentId,
        clientId: entry.clientId,
        clientName: entry.clientName,
        workspaceId: entry.workspaceId,
        scope: entry.scope,
        familyId: entry.familyId,
        accessTokenHash,
        ttlMs,
        now,
      });
      const builtResult = {
        agentId: entry.agentId,
        familyId: entry.familyId,
        clientId: entry.clientId,
        clientName: entry.clientName,
        workspaceId: entry.workspaceId,
        scope: entry.scope,
        refreshToken: next.refreshToken,
        expiresAt: next.expiresAt,
      };
      const builtPayload = typeof buildRotatedPayload === 'function' ? buildRotatedPayload(builtResult) : null;
      this._state.putUsed(tokenHash, {
        familyId: entry.familyId,
        agentId: entry.agentId || null,
        clientId: entry.clientId || null,
        clientName: entry.clientName || null,
        workspaceId: entry.workspaceId ?? null,
        usedAt: now,
        ...(this.refreshGraceMs > 0
          ? {
              rotatedAt: now,
              graceUntil: now + this.refreshGraceMs,
              rotatedToHash: hashRefreshToken(next.refreshToken),
            }
          : {}),
      });
      return { result: builtResult, rotatedToPayload: builtPayload };
    });
    // Scrub prior in-memory grace entries for this family so earlier tokens cannot grace-chain.
    this._clearFamilyGraceMemory(entry.familyId);
    if (this.refreshGraceMs > 0) {
      if (this._graceRefreshCache.size >= MAX_GRACE_CACHE) {
        this._pruneGraceCache(now);
        while (this._graceRefreshCache.size >= MAX_GRACE_CACHE) {
          const oldest = this._graceRefreshCache.keys().next().value;
          if (oldest === undefined) break;
          this._graceRefreshCache.delete(oldest);
        }
      }
      this._graceRefreshCache.set(tokenHash, {
        expiresAt: now + this.refreshGraceMs,
        familyId: entry.familyId,
        clientId: entry.clientId,
        workspaceId: entry.workspaceId ?? null,
        result,
        ...(rotatedToPayload ? { rotatedToPayload } : {}),
      });
    }
    return rotatedToPayload ? { ...result, rotatedToPayload } : result;
  }
}
