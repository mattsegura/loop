// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// MCP OAuth 2.1 client helper (RFC 9728 Protected Resource + RFC 8414 Auth Server + PKCE + DCR + RFC 8707 + RFC 9207).

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, unlinkSync } from 'node:fs';
import path from 'node:path';
import { atomicWriteFileSync } from './json-file-store.mjs';
import { createOutboundPolicy, isLoopbackHostname } from './outbound-policy.mjs';
import {
  deploymentOAuthClient,
  findOAuthProviderForUrl,
  getOAuthProvider,
  providerOAuthMetadata,
} from './oauth-providers.mjs';
import { normalizedOriginOf } from './sink.mjs';
import { withRefreshLock } from './storage/refresh-lock.mjs';
import { normalizeScopeList, signInScope } from './mcp/tool-scopes.mjs';

// The token and registration endpoints come from the authorization server's own metadata,
// fetched from its issuer origin over HTTPS with the issuer checked (RFC 8414), so they are
// exactly as trustworthy as the server itself. Plenty of real servers split them across hosts
// (Google, Microsoft, Composio, Auth0 custom domains...). What we refuse is a downgrade: an
// HTTPS authorization server sending codes or secrets to a plain-HTTP endpoint. Private and
// internal addresses are refused separately by the outbound network policy (assertUrl).
// Static client secrets are only ever re-sent to the exact token endpoint they were stored
// with (see storedMatches in startOAuth), so a changed endpoint cannot collect them.
export function isAllowedTokenEndpointOrigin(tokenOrigin, authServerOrigin) {
  if (typeof tokenOrigin !== 'string' || typeof authServerOrigin !== 'string') return false;
  const tok = tokenOrigin.trim().toLowerCase();
  const auth = authServerOrigin.trim().toLowerCase();
  if (!tok || !auth) return false;
  if (tok === auth) return true;
  return tok.startsWith('https://');
}

// MCP 2025-11-25 Client ID Metadata Document (CIMD): only valid over public HTTPS.
export function buildCimdClientId(callbackUrl) {
  if (typeof callbackUrl !== 'string' || !callbackUrl.trim()) return null;
  try {
    const parsed = new URL(callbackUrl.trim());
    if (parsed.protocol !== 'https:' || isLoopbackHostname(parsed.hostname)) return null;
    return `${parsed.origin}/oauth/client.json`;
  } catch {
    return null;
  }
}

// RFC 8252 / OIDC DCR 1.0: only public HTTPS callbacks are `web` clients;
// loopback or plain-HTTP callbacks must register as `native` clients.
export function applicationTypeForCallback(callbackUrl) {
  if (typeof callbackUrl !== 'string' || !callbackUrl.trim()) return 'web';
  try {
    const parsed = new URL(callbackUrl.trim());
    if (parsed.protocol === 'https:' && !isLoopbackHostname(parsed.hostname)) {
      return 'web';
    }
    return 'native';
  } catch {
    return 'web';
  }
}

function chooseDcrAuthMethod(supportedMethods) {
  if (!Array.isArray(supportedMethods) || supportedMethods.length === 0) return 'none';
  if (supportedMethods.includes('none')) return 'none';
  if (supportedMethods.includes('client_secret_post')) return 'client_secret_post';
  if (supportedMethods.includes('client_secret_basic')) return 'client_secret_basic';
  return 'none';
}

function applyTokenClientAuth(headers, body, { clientId, clientSecret, authMethod }) {
  if (clientSecret && authMethod === 'client_secret_basic' && clientId) {
    const basic = Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`, 'utf8').toString('base64');
    headers.Authorization = `Basic ${basic}`;
    body.delete('client_id');
    body.delete('client_secret');
    return;
  }
  if (clientId) body.set('client_id', clientId);
  if (clientSecret) body.set('client_secret', clientSecret);
}

// The body of a token request in the form its endpoint reads: form fields (RFC 6749), or JSON for a
// provider of the registry that takes only JSON (lib/oauth-providers.mjs).
function encodeTokenRequest(headers, body, format) {
  if (format === 'json') {
    headers['Content-Type'] = 'application/json';
    return JSON.stringify(Object.fromEntries(body));
  }
  headers['Content-Type'] = 'application/x-www-form-urlencoded';
  return body.toString();
}

// Where the OAuth apps of this deployment come from: the environment, and `deploymentOAuthApps` of a
// caller (configuration, tests).
function deploymentOptions(options) {
  return { env: options?.env ?? process.env, apps: options?.deploymentOAuthApps ?? null };
}

function sameUrl(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  try {
    return new URL(a).href === new URL(b).href;
  } catch {
    return false;
  }
}

// The client secret of a grant made with the OAuth app of this deployment. It is never copied into the
// flow file or the Vault: Loop reads it from the deployment each time, and sends it only to the token
// endpoint of the provider in the registry. null when the app is gone or is another app now.
function deploymentSecretFor({ provider, clientId, tokenEndpoint }, options) {
  const def = getOAuthProvider(provider);
  if (!def || !sameUrl(tokenEndpoint, def.tokenUrl)) return null;
  const app = deploymentOAuthClient(def.id, deploymentOptions(options));
  if (!app || app.clientId !== clientId) return null;
  return { clientSecret: app.clientSecret, provider: def };
}

function oauthSetupError(message, details = {}) {
  return Object.assign(new Error(message), details);
}

// True when OAuth sign-in failed for a structural client/server incompatibility
// rather than a transient network failure or 5xx upstream outage.
export function isOAuthSetupIncompatibleError(err) {
  if (!err || typeof err !== 'object') return false;
  switch (err.code) {
    case 'OAUTH_CLIENT_REQUIRED':
    case 'OAUTH_REGISTRATION_UNSUPPORTED':
    case 'OAUTH_NOT_SUPPORTED':
    case 'OAUTH_DISCOVERY_FAILED':
      return true;
    case 'OAUTH_REGISTRATION_FAILED':
      return !(Number.isInteger(err.httpStatus) && err.httpStatus >= 500);
    default:
      return false;
  }
}

function clientRequiredError(provider) {
  const key = provider.id.toUpperCase().replaceAll('-', '_');
  return oauthSetupError(
    `${provider.name} has no automatic sign-in: it needs an OAuth app. The operator of this Loop can set LOOP_OAUTH_${key}_CLIENT_ID and LOOP_OAUTH_${key}_CLIENT_SECRET, or you can enter a Client ID.`,
    { code: 'OAUTH_CLIENT_REQUIRED', oauthStage: 'registration', provider: provider.id },
  );
}

const FLOW_TTL_MS = 15 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 15_000;
const MAX_PENDING_FLOWS = 50;
const MAX_TOKEN_LENGTH = 65536;
const MAX_EXPIRES_IN_SEC = 365 * 24 * 60 * 60;
const FLOWS_FILE = 'oauth-pending.json';
export const SIGN_IN_EXPIRED_MESSAGE = 'This sign-in link expired. Start the sign-in again.';

// Used only by callers that give no data directory; a workspace keeps its flows on disk.
const memoryFlows = new Map();

// Single-flight deduplication for concurrent token refreshes (prevents rotating refresh-token races).
const inFlightRefreshes = new Map();
// Honor Retry-After backoff windows on 429 / 503 token renewal responses.
const refreshRetryAfterUntil = new Map();
const MAX_RETRY_AFTER_MS = 15 * 60 * 1000;
const DEAD_GRANT_ERRORS = new Set([
  'invalid_grant',
  'refresh_token_already_used',
  'bad_refresh_token',
  'invalid_refresh_token',
  'token_expired',
]);
const CLIENT_REJECTED_ERRORS = new Set([
  'invalid_client',
  'unauthorized_client',
]);
const vaultInstanceIds = new WeakMap();
let nextVaultInstanceId = 1;

function parseRetryAfterMs(headerVal) {
  if (typeof headerVal !== 'string' || !headerVal.trim()) return 0;
  const trimmed = headerVal.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number(trimmed) * 1000, MAX_RETRY_AFTER_MS);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, Math.min(dateMs - Date.now(), MAX_RETRY_AFTER_MS));
  }
  return 0;
}

function isDeadGrantError(code) {
  return typeof code === 'string' && DEAD_GRANT_ERRORS.has(code.trim().toLowerCase());
}

function isClientRejectedError(code) {
  return typeof code === 'string' && CLIENT_REJECTED_ERRORS.has(code.trim().toLowerCase());
}

function vaultFlightPrefix(vault) {
  if (typeof vault?.dir === 'string' && vault.dir) return vault.dir;
  if (vault && typeof vault === 'object') {
    let id = vaultInstanceIds.get(vault);
    if (!id) {
      id = `mem:${nextVaultInstanceId++}`;
      vaultInstanceIds.set(vault, id);
    }
    return id;
  }
  return 'mem';
}

// Always enforce an outbound network policy — direct callers never get an unguarded raw fetch.
function networkOf(options, connectionUrl = null) {
  if (options?.network) return options.network;
  return createOutboundPolicy({
    personal: false,
    selfIdentity: options?.selfIdentity || null,
  }).oauthNetwork(connectionUrl);
}

function workspaceOf(options) {
  return typeof options?.workspace === 'string' && options.workspace ? options.workspace : 'local';
}

function normalizeIssuer(value) {
  return typeof value === 'string' ? value.trim().replace(/\/+$/, '') : '';
}

function base64url(buf) {
  return buf.toString('base64url');
}

function createPkce() {
  const verifier = base64url(randomBytes(32));
  const challenge = base64url(createHash('sha256').update(verifier).digest());
  return { verifier, challenge };
}

function flowsFile(options) {
  return options?.dataDir ? path.join(path.resolve(options.dataDir), FLOWS_FILE) : null;
}

function isFlow(flow) {
  return Boolean(flow) && typeof flow === 'object' &&
    ['connId', 'workspace', 'callbackUrl', 'tokenEndpoint', 'clientId', 'verifier'].every((k) => typeof flow[k] === 'string') &&
    Number.isFinite(flow.createdAt);
}

// A pending sign-in holds a PKCE verifier and maybe a client secret. It lives only in the
// workspace's own data directory (0600), is never logged and is never returned by any API.
function loadFlows(file, now = Date.now()) {
  if (!file) {
    for (const [state, flow] of memoryFlows) {
      if (now - flow.createdAt > FLOW_TTL_MS) memoryFlows.delete(state);
    }
    return memoryFlows;
  }
  let raw = null;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))?.flows;
  } catch {
    raw = null; // Missing or unreadable: no sign-in is waiting.
  }
  const flows = new Map();
  if (raw && typeof raw === 'object') {
    for (const [state, flow] of Object.entries(raw)) {
      if (isFlow(flow) && now - flow.createdAt <= FLOW_TTL_MS) flows.set(state, flow);
    }
  }
  return flows;
}

// Synchronous on purpose: a read-modify-write never interleaves with another one in this process,
// so a flow is handed out at most once.
function saveFlows(file, flows) {
  if (!file) return;
  if (!flows.size) {
    try { unlinkSync(file); } catch (err) { if (err.code !== 'ENOENT') throw err; }
    return;
  }
  atomicWriteFileSync(
    file,
    JSON.stringify({ version: 1, flows: Object.fromEntries(flows) }) + '\n',
    { mode: 0o600 },
  );
}

function parseResourceMetadataUrl(wwwAuthenticate) {
  if (typeof wwwAuthenticate !== 'string' || !wwwAuthenticate.trim()) return null;
  const match = /(?:^|[\s,])resource_metadata\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|([^\s,;"]+))/i.exec(wwwAuthenticate);
  const raw = match?.[1] ?? match?.[2] ?? '';
  const cleaned = raw.replace(/\\(.)/g, '$1').trim();
  return cleaned || null;
}

export function parseAuthChallengeScope(wwwAuthenticate) {
  if (typeof wwwAuthenticate !== 'string' || !wwwAuthenticate.trim()) return '';
  const match = /(?:^|[\s,])scope\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|([^\s,;"]+))/i.exec(wwwAuthenticate);
  const raw = match?.[1] ?? match?.[2] ?? '';
  return raw.replace(/\\(.)/g, '$1').trim();
}

function validateTokenResponse(tokens) {
  if (!tokens || typeof tokens !== 'object') {
    return { valid: false, error: 'Invalid token response.' };
  }
  if (typeof tokens.error === 'string' && tokens.error.trim()) {
    const code = tokens.error.trim();
    return {
      valid: false,
      oauthError: code,
      error: typeof tokens.error_description === 'string' && tokens.error_description.trim()
        ? tokens.error_description.trim().slice(0, 500)
        : code,
    };
  }
  if (tokens.ok === false) {
    return { valid: false, oauthError: 'token_error', error: 'Token response reported ok=false.' };
  }
  const accessTokenRaw =
    typeof tokens.access_token === 'string'
      ? tokens.access_token
      : (typeof tokens.authed_user?.access_token === 'string' ? tokens.authed_user.access_token : null);
  if (typeof accessTokenRaw !== 'string' ||
      accessTokenRaw.length === 0 ||
      accessTokenRaw.length > MAX_TOKEN_LENGTH ||
      /[\r\n]/.test(accessTokenRaw)) {
    return { valid: false, error: 'Token response contained an invalid access_token.' };
  }
  const refreshTokenRaw =
    tokens.refresh_token !== undefined && tokens.refresh_token !== null
      ? tokens.refresh_token
      : tokens.authed_user?.refresh_token;
  if (refreshTokenRaw !== undefined && refreshTokenRaw !== null) {
    if (typeof refreshTokenRaw !== 'string' || refreshTokenRaw.length > MAX_TOKEN_LENGTH) {
      return { valid: false, error: 'Token response contained an invalid refresh_token.' };
    }
  }
  let expiresAt = null;
  let ttlMs = null;
  if (tokens.expires_in !== undefined && tokens.expires_in !== null) {
    const numericExpires =
      typeof tokens.expires_in === 'number'
        ? tokens.expires_in
        : (typeof tokens.expires_in === 'string' && /^\d+(?:\.\d+)?$/.test(tokens.expires_in.trim())
            ? Number(tokens.expires_in.trim())
            : NaN);
    if (Number.isFinite(numericExpires) && numericExpires > 0) {
      ttlMs = Math.min(numericExpires, MAX_EXPIRES_IN_SEC) * 1000;
      expiresAt = Date.now() + ttlMs;
    }
  }
  return {
    valid: true,
    accessToken: accessTokenRaw,
    refreshToken: typeof refreshTokenRaw === 'string' && refreshTokenRaw.length > 0
      ? refreshTokenRaw
      : null,
    expiresAt,
    ttlMs,
    // RFC 6749 section 5.1: present when the granted scope differs from the requested one.
    scope: typeof tokens.scope === 'string' && tokens.scope.trim()
      ? tokens.scope
      : (typeof tokens.authed_user?.scope === 'string' && tokens.authed_user.scope.trim() ? tokens.authed_user.scope : null),
  };
}

// The scopes of a grant for the Connection record: what the token answer names, or else what Loop
// asked for (the standard says a server that grants something else must say so). Null: not known.
function grantedScopeFields(tokenScope, requestedScope) {
  const fromToken = normalizeScopeList(tokenScope);
  if (fromToken.length > 0) return { grantedScopes: fromToken, scopeSource: 'token' };
  const requested = normalizeScopeList(requestedScope);
  if (requested.length > 0) return { grantedScopes: requested, scopeSource: 'requested' };
  return {};
}

async function fetchJson(url, net, timeoutMs = REQUEST_TIMEOUT_MS) {
  try {
    const res = await net.fetch(url, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    return await res.json().catch(() => null);
  } catch {
    return null;
  }
}

function buildAuthServerMetadataUrls(authServerUrl) {
  const urls = [];
  const trimmed = String(authServerUrl || '').replace(/\/+$/, '');
  try {
    const parsed = new URL(trimmed);
    const pathname = parsed.pathname.replace(/\/+$/, '');
    if (pathname && pathname !== '/') {
      // RFC 8414 path-inserted well-known URLs
      urls.push(`${parsed.origin}/.well-known/oauth-authorization-server${pathname}`);
      urls.push(`${parsed.origin}/.well-known/openid-configuration${pathname}`);
      urls.push(`${trimmed}/.well-known/openid-configuration`);
    }
    urls.push(`${parsed.origin}/.well-known/oauth-authorization-server`);
    urls.push(`${parsed.origin}/.well-known/openid-configuration`);
  } catch {
    urls.push(`${trimmed}/.well-known/oauth-authorization-server`);
    urls.push(`${trimmed}/.well-known/openid-configuration`);
  }
  return [...new Set(urls)];
}

export async function discoverOAuth(mcpUrl, options = {}) {
  const net = networkOf(options, mcpUrl);
  net.assertUrl(mcpUrl, 'sign-in server');
  const parsed = new URL(mcpUrl);
  const origin = parsed.origin;
  const pathname = parsed.pathname.replace(/\/+$/, '');

  // 1. Try RFC 9728 Protected Resource Metadata (WWW-Authenticate resource_metadata first)
  let authServerUrl = origin;
  let scopesSupported = [];
  let challengeScope = parseAuthChallengeScope(options?.wwwAuthenticate);
  const prmCandidates = [];
  const hintUrl = parseResourceMetadataUrl(options?.wwwAuthenticate);
  if (hintUrl) {
    net.assertUrl(hintUrl, 'sign-in server');
    prmCandidates.push(hintUrl);
  }
  if (pathname && pathname !== '/') {
    prmCandidates.push(`${origin}/.well-known/oauth-protected-resource${pathname}`);
  }
  prmCandidates.push(`${origin}/.well-known/oauth-protected-resource`);

  let prm = null;
  for (const candidate of [...new Set(prmCandidates)]) {
    prm = await fetchJson(candidate, net);
    if (prm) break;
  }

  // If caller did not supply WWW-Authenticate and well-known PRM was absent, probe mcpUrl once
  // (zero credentials) to read any RFC 9728 WWW-Authenticate resource_metadata or scope hint.
  if (!prm && options?.wwwAuthenticate === undefined) {
    let challengeHeader = null;
    try {
      const challengeRes = await net.fetch(mcpUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'loop-oauth-discovery', version: '1.0.0' },
          },
        }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (challengeRes.status === 401 || challengeRes.status === 403) {
        challengeHeader = challengeRes.headers.get('www-authenticate');
      }
      await challengeRes.body?.cancel().catch(() => {});
    } catch {
      challengeHeader = null;
    }
    if (!challengeScope) challengeScope = parseAuthChallengeScope(challengeHeader);
    const discoveredHint = parseResourceMetadataUrl(challengeHeader);
    if (discoveredHint) {
      net.assertUrl(discoveredHint, 'sign-in server');
      prm = await fetchJson(discoveredHint, net);
    }
  }

  if (prm && typeof prm === 'object') {
    if (prm.resource !== undefined && prm.resource !== null) {
      let prmResourceOrigin = null;
      try {
        prmResourceOrigin = new URL(String(prm.resource)).origin;
      } catch {
        prmResourceOrigin = null;
      }
      if (!prmResourceOrigin || prmResourceOrigin !== parsed.origin) {
        throw oauthSetupError(`Protected resource metadata resource does not match ${parsed.origin}.`, {
          code: 'OAUTH_DISCOVERY_FAILED',
          oauthStage: 'discovery',
        });
      }
    }
    if (Array.isArray(prm.authorization_servers) && prm.authorization_servers[0]) {
      authServerUrl = String(prm.authorization_servers[0]).replace(/\/+$/, '');
    }
    if (Array.isArray(prm.scopes_supported)) {
      scopesSupported = prm.scopes_supported.filter((s) => typeof s === 'string');
    }
  }

  // 2. Fetch RFC 8414 Authorization Server Metadata (or OIDC fallback)
  const normalizedAuthServer = normalizeIssuer(authServerUrl);
  net.assertUrl(normalizedAuthServer, 'sign-in server');
  const authServerOrigin = new URL(normalizedAuthServer).origin;

  let meta = null;
  for (const candidate of buildAuthServerMetadataUrls(normalizedAuthServer)) {
    meta = await fetchJson(candidate, net);
    if (meta?.authorization_endpoint && meta?.token_endpoint) break;
  }

  if (!meta?.authorization_endpoint || !meta?.token_endpoint) {
    throw oauthSetupError(`Could not discover OAuth endpoints for ${origin}.`, {
      code: 'OAUTH_NOT_SUPPORTED',
      oauthStage: 'discovery',
    });
  }

  // Validate RFC 8414 issuer strictly against the authorization server identifier when present.
  let issuer = null;
  if (meta.issuer !== undefined && meta.issuer !== null) {
    const normalizedMetaIssuer = normalizeIssuer(meta.issuer);
    if (!normalizedMetaIssuer || normalizedMetaIssuer !== normalizedAuthServer) {
      throw oauthSetupError('OAuth server metadata issuer does not match the authorization server.', {
        code: 'OAUTH_DISCOVERY_FAILED',
        oauthStage: 'discovery',
      });
    }
    issuer = normalizedMetaIssuer;
  }

  // Validate every discovered endpoint against the outbound network policy.
  net.assertUrl(meta.authorization_endpoint, 'sign-in page');
  net.assertUrl(meta.token_endpoint, 'token');
  if (meta.registration_endpoint) net.assertUrl(meta.registration_endpoint, 'registration');

  // Backchannel endpoints may live on another host, but never downgrade to plain HTTP.
  const tokenOrigin = new URL(meta.token_endpoint).origin;
  if (!isAllowedTokenEndpointOrigin(tokenOrigin, authServerOrigin)) {
    throw oauthSetupError(`OAuth token endpoint origin does not match authorization server (${authServerOrigin}).`, {
      code: 'OAUTH_DISCOVERY_FAILED',
      oauthStage: 'discovery',
    });
  }
  if (meta.registration_endpoint && !isAllowedTokenEndpointOrigin(new URL(meta.registration_endpoint).origin, authServerOrigin)) {
    throw oauthSetupError(`OAuth registration endpoint origin does not match authorization server (${authServerOrigin}).`, {
      code: 'OAUTH_DISCOVERY_FAILED',
      oauthStage: 'discovery',
    });
  }
  // RFC 7009: kept for the disconnect of this grant. An endpoint that the policy refuses is left out;
  // it never stops a sign-in.
  let revocationEndpoint = null;
  if (typeof meta.revocation_endpoint === 'string' && meta.revocation_endpoint.trim()) {
    try {
      const revocationUrl = net.assertUrl(meta.revocation_endpoint.trim(), 'token');
      if (isAllowedTokenEndpointOrigin(new URL(revocationUrl).origin, authServerOrigin)) {
        revocationEndpoint = meta.revocation_endpoint.trim();
      }
    } catch {
      revocationEndpoint = null;
    }
  }

  const tokenEndpointAuthMethods = Array.isArray(meta.token_endpoint_auth_methods_supported)
    ? meta.token_endpoint_auth_methods_supported.filter((m) => typeof m === 'string')
    : [];
  const grantTypesSupported = Array.isArray(meta.grant_types_supported)
    ? meta.grant_types_supported.filter((g) => typeof g === 'string')
    : [];
  const serverScopesSupported = Array.isArray(meta.scopes_supported)
    ? meta.scopes_supported.filter((s) => typeof s === 'string')
    : [];
  const combinedScopeParts = (challengeScope || scopesSupported.join(' ')).split(/\s+/).filter(Boolean);
  if (serverScopesSupported.includes('offline_access') && !combinedScopeParts.includes('offline_access')) {
    combinedScopeParts.push('offline_access');
  }

  return {
    authorizationEndpoint: meta.authorization_endpoint,
    tokenEndpoint: meta.token_endpoint,
    registrationEndpoint: meta.registration_endpoint || null,
    revocationEndpoint,
    cimdSupported: Boolean(meta.client_id_metadata_document_supported),
    tokenEndpointAuthMethods,
    grantTypesSupported,
    hasPrm: Boolean(prm && typeof prm === 'object'),
    scope: combinedScopeParts.join(' '),
    issuer,
    authServerUrl: normalizedAuthServer,
    authServerOrigin,
    issSupported: Boolean(meta.authorization_response_iss_parameter_supported),
  };
}

// Preflight check: verifies whether Loop can run a zero-setup instant OAuth sign-in
// (DCR or CIMD) for mcpUrl before saving a connection or issuing a signInUrl.
export async function checkInstantOAuth(mcpUrl, options = {}) {
  try {
    const meta = await discoverOAuth(mcpUrl, options);
    const hasDcr = Boolean(meta.registrationEndpoint);
    const hasCimd = Boolean(meta.cimdSupported && buildCimdClientId(options?.callbackUrl));
    if (hasDcr || hasCimd) {
      return {
        ok: true,
        mode: hasDcr ? 'dcr' : 'cimd',
        meta,
      };
    }
    return {
      ok: false,
      reason: 'no_instant_oauth',
      issuer: meta.issuer || meta.authServerUrl || meta.authServerOrigin,
      meta,
      error: `This server (${meta.issuer || meta.authServerOrigin}) does not support Dynamic Client Registration or Client ID Metadata Documents.`,
    };
  } catch (err) {
    const msg = err?.message || 'Could not discover OAuth endpoints.';
    if (err?.code === 'OAUTH_NOT_SUPPORTED' || /Could not discover OAuth endpoints/i.test(msg)) {
      return {
        ok: false,
        reason: 'no_oauth',
        error: msg,
      };
    }
    return {
      ok: false,
      reason: 'oauth_incompatible',
      error: msg,
    };
  }
}

async function registerClient(registrationEndpoint, callbackUrl, net, { authMethods = [], grantTypesSupported = [] } = {}) {
  net.assertUrl(registrationEndpoint, 'registration');
  const chosenMethod = chooseDcrAuthMethod(authMethods);
  const supportsRefresh = grantTypesSupported.length === 0 || grantTypesSupported.includes('refresh_token');
  const grantTypes = supportsRefresh ? ['authorization_code', 'refresh_token'] : ['authorization_code'];
  const res = await net.fetch(registrationEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      client_name: 'Loop MCP Gateway',
      application_type: applicationTypeForCallback(callbackUrl),
      redirect_uris: [callbackUrl],
      grant_types: grantTypes,
      response_types: ['code'],
      token_endpoint_auth_method: chosenMethod,
    }),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.client_id) {
    const oauthError = typeof data.error === 'string' && data.error.trim() ? data.error.trim() : null;
    const description =
      typeof data.error_description === 'string' && data.error_description.trim()
        ? data.error_description.trim()
        : null;
    throw oauthSetupError(
      description || oauthError || `Dynamic client registration failed (HTTP ${res.status}).`,
      {
        code: 'OAUTH_REGISTRATION_FAILED',
        oauthStage: 'registration',
        oauthError,
        httpStatus: res.status,
      },
    );
  }
  const clientSecret = typeof data.client_secret === 'string' && data.client_secret ? data.client_secret : null;
  const serverMethod =
    typeof data.token_endpoint_auth_method === 'string' && data.token_endpoint_auth_method.trim()
      ? data.token_endpoint_auth_method.trim()
      : chosenMethod;
  const effectiveMethod = clientSecret && serverMethod === 'none'
    ? (authMethods.includes('client_secret_basic') && !authMethods.includes('client_secret_post')
        ? 'client_secret_basic'
        : 'client_secret_post')
    : serverMethod;
  return {
    clientId: String(data.client_id),
    clientSecret,
    tokenEndpointAuthMethod: effectiveMethod,
  };
}

// options: { network, selfIdentity, dataDir, workspace, wwwAuthenticate, vault, env, deploymentOAuthApps }.
// The flow is bound to `workspace` (the workspace id, or "local" for the device workspace)
// and saved in `dataDir`, so it survives a Loop restart.
//
// The OAuth client comes from the first of these that applies:
//   1. the client ID that the caller gives (`clientId`, `clientSecret`);
//   2. the client stored with the connection, for the same token endpoint, callback and origin;
//   3. the OAuth app of this deployment for the provider of the connection's host (lib/oauth-providers.mjs);
//   4. Dynamic Client Registration;
//   5. a Client ID Metadata Document.
// For a host of the provider registry, 1 to 3 use the endpoints of the registry and need no discovery.
export async function startOAuthFlow(conn, callbackUrl, options = {}) {
  if (!conn?.url) {
    throw new Error('Connection URL is required to start OAuth.');
  }
  const connOrigin = normalizedOriginOf(conn.url);
  if (!connOrigin) {
    throw new Error('Connection URL must be a valid http or https address.');
  }
  const net = networkOf(options, conn.url);

  const explicitClientId = typeof options?.clientId === 'string' && options.clientId.trim()
    ? options.clientId.trim()
    : null;
  const explicitClientSecret = explicitClientId && typeof options?.clientSecret === 'string' && options.clientSecret.trim()
    ? options.clientSecret.trim()
    : null;

  const clientWasRejected = Boolean(conn.oauth?.clientRejected) && conn.oauth?.clientOrigin !== 'static';
  // A stored deployment client is never reused as it is: the deployment is asked again (3), so a
  // rotated or removed app takes effect at the next sign-in.
  const storedClientFor = (tokenEndpoint) =>
    !explicitClientId &&
    !clientWasRejected &&
    Boolean(conn.oauth?.clientId) &&
    conn.oauth.clientOrigin !== 'deployment' &&
    conn.oauth.callbackUrl === callbackUrl &&
    conn.oauth.tokenEndpoint === tokenEndpoint &&
    (!conn.oauth.boundOrigin || String(conn.oauth.boundOrigin).toLowerCase() === connOrigin);

  const deployOpts = deploymentOptions(options);
  const provider = findOAuthProviderForUrl(conn.url, deployOpts);
  const deployment = provider ? deploymentOAuthClient(provider.id, deployOpts) : null;
  let meta = null;
  if (provider && (explicitClientId || deployment || storedClientFor(provider.tokenUrl))) {
    meta = providerOAuthMetadata(provider, { scopes: deployment?.scopes });
    net.assertUrl(meta.authorizationEndpoint, 'sign-in page');
    net.assertUrl(meta.tokenEndpoint, 'token');
  }
  if (!meta) {
    try {
      meta = await discoverOAuth(conn.url, { ...options, network: net });
    } catch (err) {
      // The API of a known provider has no sign-in metadata of its own: say what is missing.
      if (provider) throw clientRequiredError(provider);
      throw err;
    }
  }
  const flowProvider = meta.provider ? provider : null;
  const cimdClientId = meta.cimdSupported ? buildCimdClientId(callbackUrl) : null;
  const storedMatches = storedClientFor(meta.tokenEndpoint);
  let clientId = explicitClientId || (storedMatches ? conn.oauth.clientId : null);
  let clientOrigin = explicitClientId ? 'static' : (storedMatches ? (conn.oauth.clientOrigin || 'dcr') : null);
  let clientSecret = explicitClientId
    ? explicitClientSecret
    : (storedMatches && !conn.oauth.clientSecretVaultKey ? (conn.oauth.clientSecret || null) : null);
  let clientSecretVaultKey = explicitClientId ? null : (storedMatches ? (conn.oauth.clientSecretVaultKey || null) : null);
  let tokenEndpointAuthMethod = explicitClientId
    ? (explicitClientSecret
        ? (meta.tokenEndpointAuthMethods.includes('client_secret_basic') &&
           !meta.tokenEndpointAuthMethods.includes('client_secret_post')
            ? 'client_secret_basic'
            : 'client_secret_post')
        : 'none')
    : (storedMatches ? (conn.oauth.tokenEndpointAuthMethod || null) : null);

  if (!clientId && flowProvider && deployment) {
    clientId = deployment.clientId;
    clientOrigin = 'deployment';
    clientSecret = null; // Read from the deployment again at the token request.
    clientSecretVaultKey = null;
    tokenEndpointAuthMethod = deployment.clientSecret ? flowProvider.tokenAuthMethod : 'none';
  }

  if (!clientId) {
    if (meta.registrationEndpoint) {
      try {
        const reg = await registerClient(meta.registrationEndpoint, callbackUrl, net, {
          authMethods: meta.tokenEndpointAuthMethods,
          grantTypesSupported: meta.grantTypesSupported,
        });
        clientId = reg.clientId;
        clientOrigin = 'dcr';
        clientSecret = reg.clientSecret;
        clientSecretVaultKey = null;
        tokenEndpointAuthMethod = reg.tokenEndpointAuthMethod;
      } catch (regErr) {
        if (cimdClientId) {
          clientId = cimdClientId;
          clientOrigin = 'cimd';
          clientSecret = null;
          clientSecretVaultKey = null;
          tokenEndpointAuthMethod = 'none';
        } else {
          throw regErr;
        }
      }
    } else if (cimdClientId) {
      clientId = cimdClientId;
      clientOrigin = 'cimd';
      clientSecret = null;
      clientSecretVaultKey = null;
      tokenEndpointAuthMethod = 'none';
    } else if (conn.oauth?.clientId && !clientWasRejected && conn.oauth.clientOrigin !== 'deployment') {
      // No DCR/CIMD endpoint: reuse a stored client registration only when token_endpoint
      // and boundOrigin still match so stored client secrets can never be posted to a new endpoint.
      const endpointMatches = Boolean(conn.oauth.tokenEndpoint) && conn.oauth.tokenEndpoint === meta.tokenEndpoint;
      const originMatches = !conn.oauth.boundOrigin || String(conn.oauth.boundOrigin).toLowerCase() === connOrigin;
      if (!endpointMatches || !originMatches) {
        throw oauthSetupError(
          'OAuth token_endpoint or connection origin changed and the server does not support Dynamic Client Registration or CIMD. Re-enter OAuth client credentials to continue.',
          { code: 'OAUTH_CLIENT_REQUIRED', oauthStage: 'registration' },
        );
      }
      clientId = conn.oauth.clientId;
      clientOrigin = conn.oauth.clientOrigin || 'static';
      clientSecret = conn.oauth.clientSecretVaultKey ? null : (conn.oauth.clientSecret || null);
      clientSecretVaultKey = conn.oauth.clientSecretVaultKey || null;
      tokenEndpointAuthMethod = conn.oauth.tokenEndpointAuthMethod || null;
    } else if (provider) {
      throw clientRequiredError(provider);
    } else {
      throw oauthSetupError(
        'This server does not support Dynamic Client Registration or Client ID Metadata Documents.',
        { code: 'OAUTH_REGISTRATION_UNSUPPORTED', oauthStage: 'registration' },
      );
    }
  }

  const pkce = createPkce();
  const state = base64url(randomBytes(24));
  const now = Date.now();
  const expectedIssuer = meta.issuer || meta.authServerUrl || meta.authServerOrigin;
  // After an upstream refused a call with `insufficient_scope`, this sign-in also asks for the
  // scopes it named and for those granted before (a step-up never loses a permission).
  const requestedScope = signInScope(meta.scope, conn, flowProvider?.scopeSeparator || ' ');

  const file = flowsFile(options);
  const flows = loadFlows(file, now);
  // The oldest waiting sign-ins give way first; one person rarely has more than a few open.
  for (const key of [...flows.keys()].slice(0, Math.max(0, flows.size - MAX_PENDING_FLOWS + 1))) flows.delete(key);
  flows.set(state, {
    connId: conn.id,
    connUrl: conn.url,
    connOrigin,
    resource: conn.url,
    workspace: workspaceOf(options),
    callbackUrl,
    tokenEndpoint: meta.tokenEndpoint,
    tokenEndpointAuthMethod: tokenEndpointAuthMethod || null,
    revocationEndpoint: meta.revocationEndpoint || null,
    ...(flowProvider
      ? {
          provider: flowProvider.id,
          pkce: flowProvider.pkce,
          sendResource: flowProvider.resourceIndicator,
          tokenRequestFormat: flowProvider.tokenRequestFormat,
        }
      : {}),
    issuer: meta.issuer || null,
    expectedIssuer,
    authServerOrigin: meta.authServerOrigin,
    issSupported: Boolean(meta.issSupported),
    clientId,
    clientOrigin: clientOrigin || 'dcr',
    clientSecret,
    clientSecretVaultKey,
    verifier: pkce.verifier,
    ...(requestedScope ? { scope: requestedScope } : {}),
    createdAt: now,
  });
  try {
    saveFlows(file, flows);
  } catch {
    throw new Error('Loop could not save this sign-in. Try again.');
  }

  const authUrl = new URL(meta.authorizationEndpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', clientId);
  authUrl.searchParams.set('redirect_uri', callbackUrl);
  if (!flowProvider || flowProvider.pkce) {
    authUrl.searchParams.set('code_challenge', pkce.challenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
  }
  authUrl.searchParams.set('state', state);
  // RFC 8707. A provider of the registry gets it only when it reads it; some refuse a parameter they do not know.
  if (!flowProvider || flowProvider.resourceIndicator) authUrl.searchParams.set('resource', conn.url);
  if (requestedScope) authUrl.searchParams.set('scope', requestedScope);
  if (flowProvider) {
    for (const [name, value] of Object.entries(flowProvider.authorizationParams)) {
      if (!authUrl.searchParams.has(name)) authUrl.searchParams.set(name, value);
    }
  }
  // Google only issues a refresh_token when access_type=offline is requested.
  if (authUrl.origin === 'https://accounts.google.com') {
    if (!authUrl.searchParams.has('access_type')) authUrl.searchParams.set('access_type', 'offline');
    if (!authUrl.searchParams.has('prompt')) authUrl.searchParams.set('prompt', 'consent');
  }

  return {
    authorizeUrl: authUrl.href,
    sameOrigin: authUrl.origin.toLowerCase() === connOrigin,
    authHost: authUrl.host,
    issuer: meta.issuer || null,
    provider: flowProvider ? flowProvider.id : null,
    clientOrigin: clientOrigin || 'dcr',
  };
}

// The connection of a sign-in that is not finished, or ''. Read-only: the flow stays. A state of another workspace is
// the same as an unknown one.
export function peekOAuthFlowConnId(state, options = {}) {
  const key = String(state ?? '');
  if (!key) return '';
  const now = Date.now();
  const flows = loadFlows(flowsFile(options), now);
  const flow = flows.get(key);
  if (!flow || flow.workspace !== workspaceOf(options) || now - flow.createdAt > FLOW_TTL_MS) {
    return '';
  }
  return typeof flow.connId === 'string' ? flow.connId : '';
}

// options: { network, selfIdentity, dataDir, workspace, iss, env, deploymentOAuthApps }, the same as the start.
// A state that belongs to another workspace is refused exactly like an unknown one and stays unused.
export async function finishOAuthFlow(code, state, vault, options = {}) {
  const now = Date.now();
  const file = flowsFile(options);
  const flows = loadFlows(file, now);
  const key = String(state ?? '');
  const flow = flows.get(key);
  if (!flow || flow.workspace !== workspaceOf(options) || now - flow.createdAt > FLOW_TTL_MS) {
    throw new Error(SIGN_IN_EXPIRED_MESSAGE);
  }
  // Single use: the flow is gone from disk before any network request is made.
  flows.delete(key);
  try {
    try {
      saveFlows(file, flows);
    } catch {
      throw new Error('Loop could not finish this sign-in. Start the sign-in again.');
    }
    return await exchangeOAuthCode(code, flow, vault, options);
  } catch (err) {
    // The page that started the sign-in shows the problem at this connection.
    if (err && typeof err === 'object' && !err.connId && flow.connId) err.connId = flow.connId;
    throw err;
  }
}

/** Trades the code of a flow for its tokens, and saves them in the Vault. */
async function exchangeOAuthCode(code, flow, vault, options) {
  const expectedIssuer = normalizeIssuer(flow.expectedIssuer || flow.issuer || flow.authServerOrigin);
  const hasIssOption = options?.iss !== undefined && options?.iss !== null;
  const providedIss = typeof options?.iss === 'string' ? normalizeIssuer(options.iss) : '';
  if (hasIssOption || flow.issSupported) {
    if (!providedIss || !expectedIssuer || providedIss !== expectedIssuer) {
      throw new Error('OAuth callback issuer mismatch. Start the sign-in again.');
    }
  }

  const net = networkOf(options, flow.connUrl || flow.resource || null);
  net.assertUrl(flow.tokenEndpoint, 'token');
  if (flow.authServerOrigin && !isAllowedTokenEndpointOrigin(new URL(flow.tokenEndpoint).origin, flow.authServerOrigin)) {
    throw new Error('OAuth token endpoint origin does not match the authorization server.');
  }

  const fromDeployment = flow.clientOrigin === 'deployment';
  let clientSecret = flow.clientSecret || null;
  if (fromDeployment) {
    const app = deploymentSecretFor(flow, options);
    if (!app) {
      throw new Error('The OAuth app of this Loop changed during the sign-in. Start the sign-in again.');
    }
    clientSecret = app.clientSecret;
  } else if (!clientSecret && flow.clientSecretVaultKey && vault && typeof vault.get === 'function') {
    clientSecret = await vault.get(flow.clientSecretVaultKey);
  }

  const tokenHeaders = { Accept: 'application/json' };
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: flow.callbackUrl,
  });
  if (flow.pkce !== false) body.set('code_verifier', flow.verifier);
  const resource = flow.resource || flow.connUrl;
  if (resource && (!flow.provider || flow.sendResource === true)) body.set('resource', resource);
  applyTokenClientAuth(tokenHeaders, body, {
    clientId: flow.clientId,
    clientSecret,
    authMethod: flow.tokenEndpointAuthMethod,
  });

  const res = await net.fetch(flow.tokenEndpoint, {
    method: 'POST',
    headers: tokenHeaders,
    body: encodeTokenRequest(tokenHeaders, body, flow.tokenRequestFormat),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const tokens = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      tokens.error_description || tokens.error || `Token exchange failed (HTTP ${res.status}).`,
    );
  }

  const validated = validateTokenResponse(tokens);
  if (!validated.valid) {
    throw new Error(validated.error);
  }

  if (!vault || typeof vault.set !== 'function') {
    throw new Error('Vault is required to store OAuth tokens.');
  }

  const grantId = randomUUID();
  const grantTag = grantId.slice(0, 8);
  const boundOrigin =
    typeof flow.connOrigin === 'string' && flow.connOrigin.trim()
      ? flow.connOrigin.trim().toLowerCase()
      : normalizedOriginOf(flow.connUrl || flow.resource || '');
  const issuedAt = Date.now();

  const accessTokenVaultKey = `__oauth_access_${flow.connId}_${grantTag}`;
  await vault.set(accessTokenVaultKey, validated.accessToken);

  let refreshTokenVaultKey = null;
  if (validated.refreshToken) {
    refreshTokenVaultKey = `__oauth_refresh_${flow.connId}_${grantTag}`;
    await vault.set(refreshTokenVaultKey, validated.refreshToken);
  }

  let clientSecretVaultKey = null;
  if (clientSecret && !fromDeployment) {
    clientSecretVaultKey = `__oauth_client_secret_${flow.connId}_${grantTag}`;
    await vault.set(clientSecretVaultKey, clientSecret);
  }

  return {
    connId: flow.connId,
    connUrl: typeof flow.connUrl === 'string' ? flow.connUrl : null,
    oauth: {
      grantId,
      boundOrigin: boundOrigin || null,
      clientId: flow.clientId,
      clientOrigin: flow.clientOrigin || 'dcr',
      clientRejected: false,
      clientSecret: null,
      clientSecretVaultKey,
      issuer: expectedIssuer || null,
      tokenEndpoint: flow.tokenEndpoint,
      ...(typeof flow.provider === 'string' && flow.provider ? { provider: flow.provider } : {}),
      ...(typeof flow.revocationEndpoint === 'string' && flow.revocationEndpoint
        ? { revocationEndpoint: flow.revocationEndpoint }
        : {}),
      ...(flow.tokenEndpointAuthMethod ? { tokenEndpointAuthMethod: flow.tokenEndpointAuthMethod } : {}),
      callbackUrl: flow.callbackUrl,
      accessTokenVaultKey,
      refreshTokenVaultKey,
      issuedAt,
      ttlMs: validated.ttlMs,
      expiresAt: validated.expiresAt,
      ...grantedScopeFields(validated.scope, flow.scope),
    },
  };
}

function isNewerOAuthSnapshot(latestOauth, candidateOauth) {
  if (!latestOauth || !candidateOauth) return false;
  const latestIssued = Number(latestOauth.issuedAt) || 0;
  const candIssued = Number(candidateOauth.issuedAt) || 0;
  if (latestIssued > candIssued) return true;
  const latestExpires = Number(latestOauth.expiresAt) || 0;
  const candExpires = Number(candidateOauth.expiresAt) || 0;
  return latestIssued === candIssued && latestExpires > candExpires;
}

async function deleteReplacedGrantVaultItems(vault, oldOauth, latestConn) {
  if (!vault || typeof vault.delete !== 'function' || !oldOauth) return;
  const live = new Set([
    latestConn?.oauth?.accessTokenVaultKey,
    latestConn?.oauth?.refreshTokenVaultKey,
    latestConn?.oauth?.clientSecretVaultKey,
  ].filter(Boolean));
  for (const key of [oldOauth.accessTokenVaultKey, oldOauth.refreshTokenVaultKey, oldOauth.clientSecretVaultKey]) {
    if (key && !live.has(key)) await vault.delete(key).catch(() => {});
  }
}

async function performRefreshOAuthToken(conn, vault, options = {}, { preLockRefreshToken = null } = {}) {
  const oauth = conn?.oauth;
  if (!oauth?.refreshTokenVaultKey || !oauth?.tokenEndpoint || !vault || typeof vault.get !== 'function') {
    return { refreshed: null, outcome: { status: 'none' } };
  }

  const connOrigin = normalizedOriginOf(conn?.url);
  const declaredBoundOrigin =
    typeof oauth.boundOrigin === 'string' && oauth.boundOrigin.trim()
      ? oauth.boundOrigin.trim().toLowerCase()
      : null;
  if (declaredBoundOrigin && (!connOrigin || connOrigin !== declaredBoundOrigin)) {
    return { refreshed: null, outcome: { status: 'none' } };
  }
  const boundOrigin = declaredBoundOrigin || connOrigin || null;

  const net = networkOf(options, conn?.url || null);
  try {
    const tokenUrl = net.assertUrl(oauth.tokenEndpoint, 'token');
    if (oauth.issuer) {
      const issuerUrl = net.assertUrl(oauth.issuer, 'sign-in server');
      if (!isAllowedTokenEndpointOrigin(tokenUrl.origin, issuerUrl.origin)) {
        return { refreshed: null, outcome: { status: 'none' } };
      }
    }
  } catch {
    return { refreshed: null, outcome: { status: 'none' } };
  }

  const refreshToken = await vault.get(oauth.refreshTokenVaultKey);

  // Inside the cross-process refresh lock, re-read the connection record to see if another process
  // already refreshed this grant (newer issuedAt/expiresAt or rotated refresh token) or replaced it.
  const nowMs = typeof options.now === 'function' ? options.now() : Date.now();
  if (options.store && typeof options.store.get === 'function' && conn?.id) {
    let latestConn;
    let storeReadOk = true;
    try {
      latestConn = await options.store.get(conn.id);
    } catch {
      storeReadOk = false;
    }
    if (storeReadOk) {
      if (!latestConn || !sameOAuthGrant(latestConn, oauth, boundOrigin)) {
        await deleteReplacedGrantVaultItems(vault, oauth, latestConn);
        return { refreshed: null, outcome: { status: 'changed' } };
      }
      const latestOauth = latestConn.oauth;
      const rotated = Boolean(preLockRefreshToken && refreshToken && refreshToken !== preLockRefreshToken);
      if (isNewerOAuthSnapshot(latestOauth, oauth) || rotated) {
        const latestExpires = Number(latestOauth.expiresAt) || 0;
        const stillFresh = latestExpires === 0 || latestExpires > nowMs;
        const accessToken = stillFresh && latestOauth.accessTokenVaultKey
          ? await vault.get(latestOauth.accessTokenVaultKey).catch(() => null)
          : null;
        if (accessToken) {
          return { refreshed: latestOauth, outcome: { status: 'ok', alreadyRefreshed: true } };
        }
      }
    }
  }

  if (!refreshToken) {
    return { refreshed: null, outcome: { status: 'none' } };
  }

  const provider = getOAuthProvider(oauth.provider);
  const fromDeployment = oauth.clientOrigin === 'deployment';
  let clientSecret = null;
  if (fromDeployment) {
    const app = deploymentSecretFor(oauth, options);
    if (!app) {
      // The operator removed or replaced the OAuth app: the grant of the old app cannot be renewed.
      return {
        refreshed: null,
        outcome: {
          status: 'error',
          detail: { kind: 'client_unavailable', error: 'The OAuth app of this Loop is not configured for this sign-in.' },
        },
      };
    }
    clientSecret = app.clientSecret;
  } else {
    if (oauth.clientSecretVaultKey) {
      clientSecret = await vault.get(oauth.clientSecretVaultKey);
    }
    if (!clientSecret && oauth.clientSecret) {
      clientSecret = oauth.clientSecret;
    }
  }

  const refreshHeaders = { Accept: 'application/json' };
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
  });
  applyTokenClientAuth(refreshHeaders, body, {
    clientId: oauth.clientId,
    clientSecret,
    authMethod: oauth.tokenEndpointAuthMethod,
  });
  if (conn?.url && (!provider || provider.resourceIndicator)) body.set('resource', conn.url);

  const backoffKey = `${vaultFlightPrefix(vault)}::${conn?.id || ''}::${oauth.grantId || oauth.refreshTokenVaultKey}`;
  const retryAfterUntil = refreshRetryAfterUntil.get(backoffKey) || 0;
  if (retryAfterUntil > Date.now()) {
    return {
      refreshed: null,
      outcome: {
        status: 'error',
        detail: { kind: 'rate_limited', retryAfterMs: retryAfterUntil - Date.now(), error: 'Refresh backoff active.' },
      },
    };
  }

  let res;
  try {
    res = await net.fetch(oauth.tokenEndpoint, {
      method: 'POST',
      headers: refreshHeaders,
      body: encodeTokenRequest(refreshHeaders, body, provider?.tokenRequestFormat),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    return {
      refreshed: null,
      outcome: { status: 'error', detail: { kind: 'network', error: 'The sign-in server did not answer.' } },
    };
  }

  const tokens = await res.json().catch(() => ({}));
  if (res.status === 429 || res.status === 503) {
    const waitMs = parseRetryAfterMs(res.headers?.get?.('retry-after')) || 30_000;
    refreshRetryAfterUntil.set(backoffKey, Date.now() + waitMs);
    return {
      refreshed: null,
      outcome: {
        status: 'error',
        detail: {
          kind: res.status === 429 ? 'rate_limited' : 'service_unavailable',
          status: res.status,
          retryAfterMs: waitMs,
          error: typeof tokens?.error === 'string' ? tokens.error : `HTTP ${res.status}`,
        },
      },
    };
  }
  if (!res.ok) {
    const errCode = typeof tokens?.error === 'string' ? tokens.error.trim() : '';
    if ((res.status === 400 || res.status === 401) && isDeadGrantError(errCode)) {
      if (typeof vault.delete === 'function') {
        await vault.delete(oauth.refreshTokenVaultKey, null, { expectedValue: refreshToken }).catch(() => {});
      }
      return { refreshed: null, outcome: { status: 'revoked', code: errCode } };
    }
    if ((res.status === 400 || res.status === 401) && isClientRejectedError(errCode)) {
      // Keep the refresh token intact on client rejection; mark the registered client rejected
      // so the next sign-in registers a fresh client instead of reusing a dead client_id.
      if (conn.oauth && typeof conn.oauth === 'object') {
        conn.oauth.clientRejected = true;
      }
      return {
        refreshed: null,
        outcome: { status: 'client_rejected', info: { error: errCode, clientId: oauth.clientId || null } },
      };
    }
    return {
      refreshed: null,
      outcome: {
        status: 'error',
        detail: { kind: 'http_error', status: res.status, error: (errCode || `HTTP ${res.status}`).slice(0, 120) },
      },
    };
  }

  const validated = validateTokenResponse(tokens);
  if (!validated.valid) {
    const errCode = validated.oauthError || '';
    if (isDeadGrantError(errCode)) {
      if (typeof vault.delete === 'function') {
        await vault.delete(oauth.refreshTokenVaultKey, null, { expectedValue: refreshToken }).catch(() => {});
      }
      return { refreshed: null, outcome: { status: 'revoked', code: errCode } };
    }
    if (isClientRejectedError(errCode)) {
      if (conn.oauth && typeof conn.oauth === 'object') {
        conn.oauth.clientRejected = true;
      }
      return {
        refreshed: null,
        outcome: { status: 'client_rejected', info: { error: errCode, clientId: oauth.clientId || null } },
      };
    }
    return {
      refreshed: null,
      outcome: {
        status: 'error',
        detail: { kind: 'invalid_response', status: res.status, error: (errCode || 'The token answer was not valid.').slice(0, 120) },
      },
    };
  }
  refreshRetryAfterUntil.delete(backoffKey);

  const grantId = typeof oauth.grantId === 'string' && oauth.grantId ? oauth.grantId : null;
  const grantSuffix = grantId ? `_${grantId.slice(0, 8)}` : '';
  const accessTokenVaultKey = oauth.accessTokenVaultKey || `__oauth_access_${conn.id}${grantSuffix}`;
  await vault.set(accessTokenVaultKey, validated.accessToken);

  const refreshTokenVaultKey = oauth.refreshTokenVaultKey;
  if (validated.refreshToken) {
    await vault.set(refreshTokenVaultKey, validated.refreshToken);
  }

  let clientSecretVaultKey = oauth.clientSecretVaultKey || null;
  if (clientSecret && !fromDeployment && !clientSecretVaultKey && conn?.id && typeof vault.set === 'function') {
    clientSecretVaultKey = `__oauth_client_secret_${conn.id}${grantSuffix}`;
    await vault.set(clientSecretVaultKey, clientSecret);
  }

  return {
    refreshed: {
      grantId,
      boundOrigin,
      clientId: oauth.clientId || null,
      clientOrigin: oauth.clientOrigin || 'dcr',
      clientRejected: false,
      clientSecret: null,
      clientSecretVaultKey,
      issuer: oauth.issuer || null,
      tokenEndpoint: oauth.tokenEndpoint,
      ...(typeof oauth.provider === 'string' && oauth.provider ? { provider: oauth.provider } : {}),
      ...(typeof oauth.revocationEndpoint === 'string' && oauth.revocationEndpoint
        ? { revocationEndpoint: oauth.revocationEndpoint }
        : {}),
      ...(oauth.tokenEndpointAuthMethod ? { tokenEndpointAuthMethod: oauth.tokenEndpointAuthMethod } : {}),
      callbackUrl: oauth.callbackUrl || null,
      accessTokenVaultKey,
      refreshTokenVaultKey,
      issuedAt: Date.now(),
      ttlMs: validated.ttlMs,
      expiresAt: validated.expiresAt,
      // A refresh keeps the scopes of the grant unless the server names other ones.
      ...(normalizeScopeList(validated.scope).length > 0
        ? grantedScopeFields(validated.scope, null)
        : Array.isArray(oauth.grantedScopes)
          ? { grantedScopes: normalizeScopeList(oauth.grantedScopes), ...(oauth.scopeSource ? { scopeSource: oauth.scopeSource } : {}) }
          : {}),
    },
    outcome: { status: 'ok' },
  };
}

async function deliverRefreshOutcome(outcome, options = {}) {
  if (!outcome || outcome.status === 'ok' || outcome.status === 'none') return;
  if (outcome.status === 'revoked') {
    if (typeof options.onRevoked === 'function') await options.onRevoked(outcome.code);
    return;
  }
  if (outcome.status === 'client_rejected') {
    if (typeof options.onClientRejected === 'function') await options.onClientRejected(outcome.info);
    return;
  }
  if (outcome.status === 'changed') {
    if (typeof options.onGrantChanged === 'function') await options.onGrantChanged();
    return;
  }
  if (outcome.status === 'error') {
    if (typeof options.onRefreshError === 'function') await options.onRefreshError(outcome.detail);
  }
}

// options: { network, selfIdentity, store, now, onRevoked, onClientRejected, onRefreshError, onGrantChanged, env, deploymentOAuthApps }.
// onRefreshError({ kind, status?, error }) tells why a refresh gave nothing when the grant itself is not
// dead: network, http_error, invalid_response, rate_limited, service_unavailable, client_unavailable, lock_timeout.
// Concurrent calls for the same connection & grant share one in-flight request while each waiter receives
// the captured outcome callbacks.
export function refreshOAuthToken(conn, vault, options = {}) {
  const oauth = conn?.oauth;
  if (!oauth?.refreshTokenVaultKey || !oauth?.tokenEndpoint || !vault || typeof vault.get !== 'function') {
    return Promise.resolve(null);
  }
  const connKey = conn?.id || oauth.refreshTokenVaultKey;
  const grantKey = oauth.grantId || oauth.refreshTokenVaultKey;
  const flightKey = `${vaultFlightPrefix(vault)}:${connKey}:${grantKey}`;
  let flight = inFlightRefreshes.get(flightKey);
  if (!flight) {
    // Across processes on one data folder: one refresh per refresh-token family at a time
    // (lib/storage/refresh-lock.mjs). A wait that is too long counts as a failed refresh, never as
    // permission to send the old refresh token again.
    const lockDir = typeof vault?.dir === 'string' && vault.dir ? vault.dir : null;
    const family = `oauth:${oauth.refreshTokenVaultKey}`;
    flight = (async () => {
      const preLockRefreshToken = lockDir ? await vault.get(oauth.refreshTokenVaultKey).catch(() => null) : null;
      return withRefreshLock(lockDir, family, () =>
        performRefreshOAuthToken(conn, vault, options, { preLockRefreshToken }),
      );
    })()
      .catch((err) => {
        if (err?.code === 'REFRESH_LOCK_TIMEOUT') {
          return {
            refreshed: null,
            outcome: { status: 'error', detail: { kind: 'lock_timeout', error: err.message } },
          };
        }
        throw err;
      })
      .finally(() => {
        if (inFlightRefreshes.get(flightKey) === flight) {
          inFlightRefreshes.delete(flightKey);
        }
      });
    inFlightRefreshes.set(flightKey, flight);
  }
  return flight.then(async (result) => {
    const outcome = result?.outcome || { status: 'none' };
    if (outcome.status === 'client_rejected' && conn?.oauth && typeof conn.oauth === 'object') {
      conn.oauth.clientRejected = true;
    }
    await deliverRefreshOutcome(outcome, options);
    return result?.refreshed ?? null;
  });
}

// ---------------------------------------------------------------------------------------------------------
// A fresh access token for one call (the web API transports, the background sweep).

const DEFAULT_REFRESH_WINDOW_MS = 60_000;

// How long before its end Loop renews an access token: a quarter of its life, at most one minute.
export function oauthRefreshWindowMs(oauth) {
  const ttlMs = Number(oauth?.ttlMs);
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) return DEFAULT_REFRESH_WINDOW_MS;
  const quarter = Math.floor(ttlMs * 0.25);
  if (ttlMs <= 10_000) return quarter;
  return Math.min(DEFAULT_REFRESH_WINDOW_MS, Math.max(5_000, quarter));
}

// True when `latest` still has the grant that `oauth` describes, at the same origin.
export function sameOAuthGrant(latest, oauth, origin = null) {
  if (!latest?.oauth || !oauth) return false;
  if (typeof oauth.grantId === 'string' && oauth.grantId) {
    if (latest.oauth.grantId !== oauth.grantId) return false;
  } else if (latest.oauth.accessTokenVaultKey !== oauth.accessTokenVaultKey) {
    return false;
  }
  return !origin || normalizedOriginOf(latest.url) === origin;
}

/**
 * Saves a renewed grant in the connection record, only while the record still has the grant that was
 * renewed (`conn.oauth`) at the same origin. When the record has another grant now (a new sign-in), the
 * Vault items that only the renewed grant names are removed. `patch` adds fields to the same write.
 * @returns {Promise<boolean>} false when the record no longer has this grant.
 */
export async function persistRefreshedGrant(store, vault, conn, refreshed, patch = {}) {
  if (!store || typeof store.updateIf !== 'function' || !conn?.id) return true;
  const origin = normalizedOriginOf(conn.url);
  const kept = await store.updateIf(
    conn.id,
    (latest) => sameOAuthGrant(latest, conn.oauth, origin) && !isNewerOAuthSnapshot(latest.oauth, refreshed),
    { ...patch, oauth: refreshed },
  );
  if (kept) return true;
  const latest = typeof store.get === 'function' ? await store.get(conn.id).catch(() => null) : null;
  if (latest && sameOAuthGrant(latest, conn.oauth, origin) && isNewerOAuthSnapshot(latest.oauth, refreshed)) {
    // Another process already persisted a newer refresh of the same grant; keep it monotonically.
    return true;
  }
  await deleteReplacedGrantVaultItems(vault, refreshed, latest);
  return false;
}

/**
 * The access token of a connection's OAuth grant, renewed first when it is at its end (or when `force`
 * is set, after the API refused it). It never throws for a grant problem; `state` tells the result:
 *   none     the connection has no grant in the Vault;
 *   unbound  the grant belongs to another origin than the address of the connection, so it is not used;
 *   ready    `accessToken` is good to send;
 *   expired  the token is at its end (or is gone) and Loop could not renew it;
 *   changed  the connection got another grant during the renewal (a new sign-in); the caller tries again.
 * `persist(refreshed)` saves a renewed grant in the connection record and returns false when the record
 * no longer has this grant. `secrets` are the values to mask in what the call shows.
 * options: { network, selfIdentity, force, windowMs, now, persist, onRevoked, onClientRejected,
 * onRefreshError, env, deploymentOAuthApps }.
 */
export async function ensureFreshOAuthAccess(conn, vault, options = {}) {
  const oauth = conn?.oauth;
  const secrets = [];
  const addSecret = (value) => {
    if (typeof value === 'string' && value) secrets.push(value);
  };
  if (!oauth?.accessTokenVaultKey || !vault || typeof vault.get !== 'function') {
    return { state: 'none', accessToken: null, oauth: oauth || null, refreshed: false, secrets };
  }
  const connOrigin = normalizedOriginOf(conn?.url);
  const boundOrigin =
    typeof oauth.boundOrigin === 'string' && oauth.boundOrigin.trim() ? oauth.boundOrigin.trim().toLowerCase() : null;
  if (boundOrigin && connOrigin !== boundOrigin) {
    return { state: 'unbound', accessToken: null, oauth, refreshed: false, secrets };
  }

  const now = typeof options.now === 'function' ? options.now() : Date.now();
  const expiryOf = (o) => {
    const at = Number(o?.expiresAt);
    return Number.isFinite(at) && at > 0 ? at : null;
  };
  const windowMs = Number.isFinite(options.windowMs) ? options.windowMs : oauthRefreshWindowMs(oauth);
  const expiresAt = expiryOf(oauth);
  const due = options.force === true || (expiresAt !== null && expiresAt - now <= windowMs);

  let current = oauth;
  let refreshed = false;
  if (due && oauth.refreshTokenVaultKey) {
    let grantChanged = false;
    const next = await refreshOAuthToken(conn, vault, {
      network: options.network,
      selfIdentity: options.selfIdentity,
      store: options.store,
      now: options.now,
      windowMs: options.windowMs,
      onRevoked: options.onRevoked,
      onClientRejected: options.onClientRejected,
      onRefreshError: options.onRefreshError,
      onGrantChanged: () => { grantChanged = true; },
      env: options.env,
      deploymentOAuthApps: options.deploymentOAuthApps,
    });
    if (grantChanged) {
      return { state: 'changed', accessToken: null, oauth, refreshed: false, secrets };
    }
    if (next) {
      const kept = typeof options.persist === 'function' ? await options.persist(next) : true;
      if (kept === false) {
        return { state: 'changed', accessToken: null, oauth, refreshed: false, secrets };
      }
      current = next;
      refreshed = true;
    }
  }

  for (const key of [current.refreshTokenVaultKey, current.clientSecretVaultKey]) {
    if (key) addSecret(await vault.get(key).catch(() => null));
  }
  const currentExpiry = expiryOf(current);
  // A forced renewal that gave nothing means the API refused the token that Loop has.
  const atEnd = (currentExpiry !== null && currentExpiry <= now) || (options.force === true && !refreshed);
  const accessToken = atEnd ? null : await vault.get(current.accessTokenVaultKey).catch(() => null);
  if (!accessToken) {
    return { state: 'expired', accessToken: null, oauth: current, refreshed, secrets };
  }
  addSecret(accessToken);
  return { state: 'ready', accessToken, oauth: current, refreshed, secrets };
}

// ---------------------------------------------------------------------------------------------------------
// Disconnect: tell the provider to end the grant (RFC 7009, or the provider's own form).

const REVOCATION_TIMEOUT_MS = 8_000;
const REVOCATION_DISCOVERY_TIMEOUT_MS = 4_000;

// For a grant from before Loop kept the revocation endpoint: read it from the metadata of the issuer,
// and take it only when that metadata names the token endpoint of this grant.
async function discoverRevocationEndpoint(oauth, net) {
  const issuer = normalizeIssuer(oauth.issuer);
  if (!issuer) return null;
  try {
    net.assertUrl(issuer, 'sign-in server');
  } catch {
    return null;
  }
  for (const candidate of buildAuthServerMetadataUrls(issuer).slice(0, 3)) {
    const meta = await fetchJson(candidate, net, REVOCATION_DISCOVERY_TIMEOUT_MS);
    if (!meta?.token_endpoint) continue;
    if (!sameUrl(meta.token_endpoint, oauth.tokenEndpoint)) return null;
    if (meta.issuer !== undefined && meta.issuer !== null && normalizeIssuer(meta.issuer) !== issuer) return null;
    return typeof meta.revocation_endpoint === 'string' && meta.revocation_endpoint.trim()
      ? meta.revocation_endpoint.trim()
      : null;
  }
  return null;
}

function revocationErrorCode(payload, status) {
  const raw = typeof payload?.error === 'string' ? payload.error : '';
  const clean = raw.replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 60);
  return clean || `http_${status}`;
}

async function sendRevocation(plan, token, tokenType, client, net) {
  const headers = { Accept: 'application/json', ...plan.headers };
  let body;
  if (plan.style === 'bearer') {
    headers.Authorization = `Bearer ${token}`;
  } else if (plan.style === 'json') {
    if (!client.clientId || !client.clientSecret) return { type: tokenType, status: 'failed', error: 'client_secret_missing' };
    const basic = Buffer.from(`${client.clientId}:${client.clientSecret}`, 'utf8').toString('base64');
    headers.Authorization = `Basic ${basic}`;
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify({ [plan.tokenParam]: token });
  } else {
    const form = new URLSearchParams({ [plan.tokenParam]: token, token_type_hint: tokenType });
    applyTokenClientAuth(headers, form, client);
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = form.toString();
  }
  let res;
  try {
    res = await net.fetch(plan.url, {
      method: plan.method,
      headers,
      ...(body !== undefined ? { body } : {}),
      signal: AbortSignal.timeout(REVOCATION_TIMEOUT_MS),
    });
  } catch {
    return { type: tokenType, status: 'failed', error: 'network' };
  }
  const payload = await res.json().catch(() => null);
  if (res.ok) {
    // A provider that answers HTTP 200 for a refusal tells it in "ok".
    if (payload && payload.ok === false) {
      return { type: tokenType, status: 'failed', httpStatus: res.status, error: revocationErrorCode(payload, res.status) };
    }
    return { type: tokenType, status: 'revoked', httpStatus: res.status };
  }
  const error = revocationErrorCode(payload, res.status);
  return {
    type: tokenType,
    status: res.status === 400 && error === 'unsupported_token_type' ? 'unsupported_token_type' : 'failed',
    httpStatus: res.status,
    error,
  };
}

/**
 * Ends the upstream grant of a connection: the refresh token first, then the access token. Best effort:
 * it never throws, it never changes the Vault or the connection, and the result holds no token value.
 * A provider that binds a grant to the account and the app (Google) ends every token of that account
 * for this app, so another connection of the same account with the same app needs a new sign-in.
 * options: { network, selfIdentity, env, deploymentOAuthApps }.
 * @returns {Promise<{
 *   status: 'revoked'|'partial'|'failed'|'unsupported'|'skipped',
 *   reason: string|null, provider: string|null, endpointHost: string|null,
 *   tokens: Array<{ type: 'refresh_token'|'access_token', status: string, httpStatus?: number, error?: string }>,
 *   at: string,
 * }>}
 */
export async function revokeOAuthGrant(conn, vault, options = {}) {
  const oauth = conn?.oauth;
  const provider = getOAuthProvider(oauth?.provider);
  const outcome = (status, reason = null, extra = {}) => ({
    status,
    reason,
    provider: provider?.id || null,
    endpointHost: null,
    tokens: [],
    at: new Date().toISOString(),
    ...extra,
  });
  try {
    if (!oauth || typeof oauth !== 'object' || (!oauth.accessTokenVaultKey && !oauth.refreshTokenVaultKey)) {
      return outcome('skipped', 'no_grant');
    }
    if (!vault || typeof vault.get !== 'function') return outcome('skipped', 'no_vault');
    const held = {
      refresh_token: oauth.refreshTokenVaultKey ? await vault.get(oauth.refreshTokenVaultKey).catch(() => null) : null,
      access_token: oauth.accessTokenVaultKey ? await vault.get(oauth.accessTokenVaultKey).catch(() => null) : null,
    };
    if (!held.refresh_token && !held.access_token) return outcome('skipped', 'no_tokens');

    const net = networkOf(options, conn?.url || null);
    const fromRegistry = Boolean(provider && sameUrl(oauth.tokenEndpoint, provider.tokenUrl));
    let plan;
    if (fromRegistry) {
      if (!provider.revocation) return outcome('unsupported', 'provider_has_no_revocation');
      plan = {
        ...provider.revocation,
        url: provider.revocation.url.replaceAll('{client_id}', encodeURIComponent(oauth.clientId || '')),
      };
    } else {
      const endpoint = (typeof oauth.revocationEndpoint === 'string' && oauth.revocationEndpoint) ||
        (await discoverRevocationEndpoint(oauth, net));
      if (!endpoint) return outcome('unsupported', 'no_revocation_endpoint');
      plan = { url: endpoint, method: 'POST', style: 'rfc7009', tokenParam: 'token', tokenTypes: ['refresh_token', 'access_token'], headers: {} };
    }

    let revocationUrl;
    let tokenOrigin = null;
    try {
      revocationUrl = new URL(net.assertUrl(plan.url, 'token'));
      tokenOrigin = oauth.tokenEndpoint ? new URL(oauth.tokenEndpoint).origin : null;
    } catch {
      return outcome('failed', 'endpoint_refused');
    }
    if (tokenOrigin && !isAllowedTokenEndpointOrigin(revocationUrl.origin, tokenOrigin)) {
      return outcome('failed', 'endpoint_refused');
    }

    // The client secret goes to the registry endpoint of its provider, or to an endpoint at the origin
    // of the token endpoint or of the issuer. Any other revocation endpoint gets the token and the
    // client ID only.
    let clientSecret = null;
    if (oauth.clientOrigin === 'deployment') {
      clientSecret = deploymentSecretFor(oauth, options)?.clientSecret || null;
    } else if (oauth.clientSecretVaultKey) {
      clientSecret = await vault.get(oauth.clientSecretVaultKey).catch(() => null);
    } else if (oauth.clientSecret) {
      clientSecret = oauth.clientSecret;
    }
    let issuerOrigin = null;
    try { issuerOrigin = oauth.issuer ? new URL(oauth.issuer).origin : null; } catch { issuerOrigin = null; }
    const secretAllowed = fromRegistry || revocationUrl.origin === tokenOrigin || revocationUrl.origin === issuerOrigin;
    const client = {
      clientId: oauth.clientId || null,
      clientSecret: secretAllowed ? clientSecret : null,
      authMethod: oauth.tokenEndpointAuthMethod,
    };

    const tokens = [];
    for (const type of ['refresh_token', 'access_token']) {
      if (!held[type] || !plan.tokenTypes.includes(type)) continue;
      tokens.push(await sendRevocation(plan, held[type], type, client, net));
    }
    const extra = { endpointHost: revocationUrl.host, tokens };
    if (!tokens.length) return outcome('skipped', 'no_matching_token', extra);
    const revoked = tokens.filter((t) => t.status === 'revoked').length;
    // The first token is the root of the grant: when the provider took it, the grant is at its end,
    // whatever it says about a token that came from it.
    if (tokens[0].status === 'revoked' || revoked === tokens.length) return outcome('revoked', null, extra);
    if (revoked > 0) return outcome('partial', tokens[0].error || null, extra);
    return outcome('failed', tokens[0].error || null, extra);
  } catch {
    return outcome('failed', 'unexpected_error');
  }
}
