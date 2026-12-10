// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Personal workspace upstream policy built on top of lib/outbound-policy.mjs.
// By default any public HTTPS domain on port 443 is allowed (private IPv4, local suffixes,
// and Loop itself remain blocked). Setting LOOP_TRUSTED_MCP_ORIGINS switches to an explicit allowlist.

import { validateHeaderValue } from 'node:http';
import { TRANSPORTS, isApiTransport } from './transports.mjs';
import {
  assertPublicIPv4,
  buildSelfIdentity,
  createOutboundPolicy,
  createSafeFetch,
  getHostedOriginPolicy,
  parsePublicHttpsUrl,
} from './outbound-policy.mjs';
import { normalizedOriginOf } from './sink.mjs';
import { isAllowedTokenEndpointOrigin } from './oauth.mjs';
import { localProgramsAllowed } from './owner-computer.mjs';
import { validateRevision } from './sync-revisions.mjs';

export { assertPublicIPv4 };

export const MAX_UPSTREAM_RESPONSE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;
export const DEFAULT_SSE_IDLE_TIMEOUT_MS = 5 * 60 * 1000;

const USER_HEADERS = new Set(['authorization', 'api-key', 'x-api-key', 'x-treg-token', 'notion-version']);
const CONNECTION_FIELDS = new Set([
  'id', 'name', 'description', 'accountLabel', 'agentNote', 'specUrl', 'apiOperations',
  'parentConnectionId', 'hubProvider', 'hubApp', 'hubAccountId', 'hubMaxCostUsd', 'hubToolMap', 'hubMeta',
  'serverInstructions', 'transport', 'type', 'url', 'headers', 'command', 'args', 'env', 'cwd',
  'profiles', 'enabled', 'partnerSkillsEnabled', 'disabledTools', 'allowedTools', 'pinnedTools', 'pinsCustomized', 'tools', 'resources', 'prompts', 'skills', 'oauth', 'token', 'approval',
  'authRequired', 'signInRejectedCall', 'signInBroken', 'agentLogin', 'syncVersion', 'lastSyncAt', 'lastSyncAttemptAt', 'syncFailures', 'lastError', 'createdAt',
  'serverIcons', 'websiteUrl', 'remoteAccess', 'home', 'toolSetupId',
  // Who may use the account (lib/credential-modes.mjs) and its row rules (lib/row-rules.mjs); only the owner sets them.
  'credential', 'rowRules',
  // The connection the owner put the account in, and where Loop found it (lib/store.mjs); only the owner sets them.
  'serviceKey', 'source',
  // Set by Loop from who made the write (lib/context-names.mjs); never taken from agent input.
  'addedBy',
]);

const isTextList = (value) => Array.isArray(value) && value.every((item) => typeof item === 'string');

// Fields that only Loop's own store writes (lib/store.mjs), each with its format. A saved connection
// may carry them; what an owner or an agent sends may not.
const LOOP_WRITTEN_FIELDS = new Map([
  ['accessRevision', (value) => { try { validateRevision(value, false); return true; } catch { return false; } }],
  ['projectToolGrants', (value) => isRecord(value) && Object.values(value).every(isTextList)],
  ['syncWarnings', isTextList],
  ['toolNames', isTextList],
  ['serverVersion', (value) => typeof value === 'string' && value.length <= 80],
  // Legacy fields from removed tool pinning: allow and strip when reading older saved records.
  ['toolPins', () => true],
  ['heldTools', () => true],
  // Scopes an upstream asked for with `insufficient_scope` (lib/mcp/tool-scopes.mjs).
  ['scopeChallenge', (value) => isRecord(value) && isTextList(value.scopes)],
  // The first failure after it worked (lib/store.mjs).
  ['stoppedAt', (value) => typeof value === 'string' && value.length <= 40],
  // Whose account it is, as Loop looked it up (lib/connection-whose.mjs).
  ['whose', (value) => isRecord(value) && typeof value.signIn === 'string'],
  // Background refresh and declarative credential test state (lib/credential-refresh.mjs).
  ['credentialHealth', (value) => isRecord(value) && ['ok', 'failing', 'exhausted', 'revoked', 'invalid'].includes(value.status)],
  // A friend's account from a Connect Link, and the notice that its sign-in is done (lib/connect-links.mjs,
  // lib/routes/connect-links.mjs). The store keeps each only as `true` (lib/store.mjs).
  ['explicitAgentsOnly', (value) => value === true],
  ['connectLinkNotice', (value) => value === true],
]);

function withoutLoopWrittenFields(conn) {
  const rest = { ...conn };
  for (const [field, isValid] of LOOP_WRITTEN_FIELDS) {
    if (rest[field] != null && !isValid(rest[field])) {
      throw new Error(`Personal MCP field "${field}", as saved by Loop, is not valid.`);
    }
    delete rest[field];
  }
  return rest;
}

const AGENT_LOGIN_FIELDS = new Set(['vaultKey', 'origin', 'username', 'savedAt']);

function assertPersonalAgentLogin(agentLogin) {
  if (agentLogin == null) return;
  if (
    !isRecord(agentLogin) ||
    Object.keys(agentLogin).some((k) => !AGENT_LOGIN_FIELDS.has(k)) ||
    typeof agentLogin.vaultKey !== 'string' ||
    !agentLogin.vaultKey.trim() ||
    agentLogin.vaultKey.startsWith('__') ||
    typeof agentLogin.origin !== 'string' ||
    (agentLogin.username != null && typeof agentLogin.username !== 'string') ||
    (agentLogin.savedAt != null && typeof agentLogin.savedAt !== 'string')
  ) {
    throw new Error('Personal MCP agent login metadata is invalid.');
  }
  parsePublicHttpsUrl(agentLogin.origin, { label: 'Personal MCP login' });
}

const STORED_OAUTH_FIELDS = new Set([
  'grantId', 'boundOrigin', 'boundSinkKey', 'issuedAt', 'ttlMs',
  'clientId', 'clientOrigin', 'clientRejected', 'clientSecret', 'clientSecretVaultKey', 'tokenEndpoint', 'tokenEndpointAuthMethod', 'callbackUrl',
  'issuer', 'provider', 'revocationEndpoint', 'accessTokenVaultKey', 'refreshTokenVaultKey', 'expiresAt',
  // What the sign-in granted, as the token answer or the request named it (lib/oauth.mjs).
  'grantedScopes', 'scopeSource',
]);

function parseOAuthVaultKey(prefix, connId, key) {
  if (typeof key !== 'string' || !connId) return null;
  const base = `${prefix}_${connId}`;
  if (key === base) return '';
  if (key.startsWith(`${base}_`)) {
    const suffix = key.slice(base.length + 1);
    if (/^[0-9a-f]{8}$/i.test(suffix)) return suffix.toLowerCase();
  }
  return null;
}

function isRecord(value) {
  return value !== null && typeof value === 'object' &&
    [null, Object.prototype].includes(Object.getPrototypeOf(value));
}

function personalPolicy(selfIdentity = null) {
  return createOutboundPolicy({
    personal: true,
    selfIdentity: selfIdentity || buildSelfIdentity(),
  });
}

export function listPersonalUpstreamOrigins() {
  return getHostedOriginPolicy().allowlist;
}

// A REST, OpenAPI or GraphQL connection in hosted mode may carry a credential in any header that the API
// names (PRIVATE-TOKEN, X-Shopify-Access-Token, apikey…), but only as a Vault placeholder: never a raw key.
// Settings that are not secret pass by name: a version header with a date or a version, or Accept.
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/;
const TRANSPORT_HEADERS = new Set([
  'host', 'cookie', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade', 'te', 'trailer',
  'proxy-authorization', 'proxy-connection', 'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto',
  'x-http-method-override', 'x-http-method', 'x-method-override',
]);
const API_VERSION_HEADERS = new Set(['stripe-version', 'notion-version', 'x-github-api-version', 'anthropic-version', 'openai-beta', 'linear-version']);
const VERSION_VALUE_RE = /^(?:\d{4}-\d{2}-\d{2}(?:\.[a-z]{1,20})?|v?\d{1,4}(?:\.\d{1,4}){0,2}|[a-z][a-z0-9._-]{0,23})$/i;
const ACCEPT_VALUE_RE = /^[a-z*]+\/[a-z0-9.+*-]{1,60}(?:\s*;\s*[a-z0-9=.\s-]{1,40})?(?:\s*,\s*[a-z*]+\/[a-z0-9.+*-]{1,60})*$/i;

// True when the value is one or more complete {{vault:KEY}} placeholders with at most a short scheme word
// beside them ("Bearer", "Token", "Klaviyo-API-Key"), and nothing that could be a raw key.
export function isVaultOnlyHeaderValue(value) {
  const text = String(value ?? '');
  if (!/\{\{vault:[A-Za-z0-9_.-]{1,100}\}\}/.test(text)) return false;
  const outside = text.replace(/\{\{vault:[A-Za-z0-9_.-]{1,100}\}\}/g, ' ');
  if (outside.includes('{{') || outside.includes('}}')) return false;
  const words = outside.match(/[^\s:]+/g) || [];
  if (words.length > 1) return false;
  return words.every((word) => word.length <= 24 && /^[A-Za-z][A-Za-z-]*$/.test(word));
}

function apiHeaderAllowed(lower, value) {
  if (!HEADER_NAME_RE.test(lower) || TRANSPORT_HEADERS.has(lower)) return false;
  if (isVaultOnlyHeaderValue(value)) return true;
  if (value.includes('{{')) return false;
  if (API_VERSION_HEADERS.has(lower)) return VERSION_VALUE_RE.test(value.trim());
  if (lower === 'accept') return value.length <= 200 && ACCEPT_VALUE_RE.test(value.trim());
  return false;
}

export function assertPersonalHeaders(headers, { transport = null } = {}) {
  if (headers == null) return;
  if (!isRecord(headers)) throw new Error('Personal MCP headers must be an object.');
  const api = isApiTransport(transport);
  const seen = new Set();
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (api && typeof value === 'string' && !seen.has(lower) && !USER_HEADERS.has(lower)) {
      if (!apiHeaderAllowed(lower, value)) {
        throw new Error(`Header "${name}" of a hosted API connection must hold only a {{vault:KEY}} placeholder (with an optional word such as Bearer), or be a version header or Accept.`);
      }
      seen.add(lower);
      try { validateHeaderValue(name, value); } catch { throw new Error('Invalid personal MCP header value.'); }
      continue;
    }
    if (!USER_HEADERS.has(lower) || seen.has(lower) || typeof value !== 'string') {
      throw new Error('Personal MCP supports only approved credential and service headers.');
    }
    seen.add(lower);
    try { validateHeaderValue(name, value); } catch { throw new Error('Invalid personal MCP header value.'); }
  }
}

// Is this record a local program that the work running now may use? Only in the workspace of the person
// whose computer runs this hosted Loop, and only for work that this computer asked for
// (lib/owner-computer.mjs). `localPrograms` is what the workspace was given when it was made.
export function isPermittedLocalProgram(conn, { localPrograms = false } = {}) {
  return isLocalProgramRecord(conn) && localProgramsAllowed(localPrograms);
}

// Is this text the refusal that every hosted workspace gives to a local program? A record can still
// carry it as its last error, from the time before its workspace could run one.
export const isPersonalLocalRefusal = (text) => /Personal MCP allows only remote HTTP or SSE/i.test(String(text || ''));

// The workspace may run local programs, and the work that runs now did not start on the computer.
// The text must not look like the refusal of every other hosted workspace: a saved copy of that one
// marks a connection as one that can never run here (lib/connection-readiness.mjs).
export function notFromThisComputerError() {
  return Object.assign(
    new Error('This connection starts a program on the computer of the owner of this Loop. Loop runs it only for a request that comes directly from that computer.'),
    {
      status: 400,
      code: 'NOT_SUPPORTED_HERE',
      retryable: false,
      recovery: {
        action: 'use_other_tool',
        instructions: 'Do not retry this connection from here. Use it from an agent or a page on the computer of the owner, or use another tool.',
      },
    },
  );
}

// A record that starts a program, by the one name these checks know it by.
export function isLocalProgramRecord(conn) {
  return isRecord(conn) && (conn.transport ?? conn.type ?? 'http') === 'stdio';
}

// A permitted local program has a command, and no address, key or sign-in of its own.
function assertOwnerLocalProgram(input) {
  if ((input.type != null && input.type !== 'stdio') ||
      typeof input.command !== 'string' || !input.command.trim() ||
      input.url != null || input.oauth != null ||
      (input.token != null && typeof input.token !== 'string') ||
      (input.cwd != null && typeof input.cwd !== 'string') ||
      (input.args != null && !isTextList(input.args)) ||
      (input.env != null && (!isRecord(input.env) || !isTextList(Object.values(input.env)))) ||
      (input.headers != null && (!isRecord(input.headers) || Object.keys(input.headers).length))) {
    throw new Error('A local program needs a command, and takes no address, headers or sign-in.');
  }
  assertPersonalAgentLogin(input.agentLogin);
  return null;
}

// Returns the address of the connection. A permitted local program has none.
export function assertPersonalConnection(input, { selfIdentity = null, localPrograms = false } = {}) {
  if (!isRecord(input) || Object.keys(input).some((field) => !CONNECTION_FIELDS.has(field))) {
    throw new Error('Unsupported personal MCP connection fields.');
  }
  const transport = input.transport ?? input.type ?? 'http';
  if (isPermittedLocalProgram(input, { localPrograms })) return assertOwnerLocalProgram(input);
  if (localPrograms === true && isLocalProgramRecord(input)) throw notFromThisComputerError();
  if (transport === 'hub') {
    if ((input.type != null && input.type !== 'hub') ||
        input.command != null || input.cwd != null || input.oauth != null || input.url != null ||
        typeof input.parentConnectionId !== 'string' || !input.parentConnectionId.trim() ||
        !['composio', 'treg'].includes(String(input.hubProvider || '').trim().toLowerCase()) ||
        typeof input.hubApp !== 'string' || !input.hubApp.trim() ||
        (input.args != null && (!Array.isArray(input.args) || input.args.length)) ||
        (input.env != null && (!isRecord(input.env) || Object.keys(input.env).length)) ||
        (input.headers != null && (!isRecord(input.headers) || Object.keys(input.headers).length))) {
      throw new Error('Hub connections require parentConnectionId, hubProvider, and hubApp, and take no URL, headers, or local command.');
    }
    return null;
  }
  if (!(typeof transport === 'string' && Object.hasOwn(TRANSPORTS, transport) && TRANSPORTS[transport].remote) || (input.type != null && input.type !== transport) ||
      input.command != null || input.cwd != null || input.oauth != null ||
      (input.token != null && typeof input.token !== 'string') ||
      (input.args != null && (!Array.isArray(input.args) || input.args.length)) ||
      (input.env != null && (!isRecord(input.env) || Object.keys(input.env).length))) {
    throw Object.assign(
      new Error('Personal MCP allows only remote HTTP or SSE without command, environment, or OAuth settings.'),
      {
        status: 400,
        code: 'NOT_SUPPORTED_HERE',
        retryable: false,
        recovery: {
          action: 'use_other_tool',
          instructions: 'This Loop workspace runs in hosted (personal) mode and cannot start local command programs. Do not retry this connection here; use another tool, a remote HTTP/SSE connection, or local mode.',
        },
      },
    );
  }
  assertPersonalHeaders(input.headers, { transport });
  assertPersonalAgentLogin(input.agentLogin);
  return personalPolicy(selfIdentity).assertConnectionUrl(input.url);
}

// The sign-in record Loop itself saves after a personal sign-in. It is checked on every use and is
// never accepted from a client: assertPersonalConnection keeps rejecting any supplied `oauth`.
export function assertPersonalStoredOAuth(conn, { selfIdentity = null } = {}) {
  const oauth = conn?.oauth;
  if (oauth == null) return;
  const id = typeof conn.id === 'string' ? conn.id : '';
  const grantIdValid =
    oauth.grantId == null ||
    (typeof oauth.grantId === 'string' && /^[0-9a-f-]{8,64}$/i.test(oauth.grantId));
  const expectedTag =
    typeof oauth.grantId === 'string' && grantIdValid ? oauth.grantId.slice(0, 8).toLowerCase() : null;
  const accessTag = parseOAuthVaultKey('__oauth_access', id, oauth.accessTokenVaultKey);
  const refreshTag =
    oauth.refreshTokenVaultKey == null
      ? null
      : parseOAuthVaultKey('__oauth_refresh', id, oauth.refreshTokenVaultKey);
  const secretTag =
    oauth.clientSecretVaultKey == null
      ? null
      : parseOAuthVaultKey('__oauth_client_secret', id, oauth.clientSecretVaultKey);

  const keysMatchGrant =
    accessTag !== null &&
    (expectedTag === null || accessTag === '' || accessTag === expectedTag) &&
    (oauth.refreshTokenVaultKey == null || (refreshTag !== null && refreshTag === accessTag)) &&
    (oauth.clientSecretVaultKey == null || (secretTag !== null && secretTag === accessTag));

  let boundOriginValid = true;
  if (oauth.boundOrigin != null) {
    if (typeof oauth.boundOrigin !== 'string') {
      boundOriginValid = false;
    } else {
      try {
        const parsedBound = parsePublicHttpsUrl(oauth.boundOrigin, { label: 'Personal MCP' });
        const normBound = parsedBound.origin.toLowerCase();
        boundOriginValid = normBound === oauth.boundOrigin.trim().toLowerCase();
        if (boundOriginValid && conn.url) {
          boundOriginValid = normBound === normalizedOriginOf(conn.url);
        }
      } catch {
        boundOriginValid = false;
      }
    }
  }

  const ok = isRecord(oauth) && !!id &&
    Object.keys(oauth).every((field) => STORED_OAUTH_FIELDS.has(field)) &&
    grantIdValid &&
    boundOriginValid &&
    keysMatchGrant &&
    typeof oauth.clientId === 'string' && oauth.clientId.length > 0 &&
    (oauth.clientSecret == null || typeof oauth.clientSecret === 'string') &&
    (oauth.tokenEndpointAuthMethod == null || typeof oauth.tokenEndpointAuthMethod === 'string') &&
    (oauth.callbackUrl == null || typeof oauth.callbackUrl === 'string') &&
    (oauth.issuer == null || typeof oauth.issuer === 'string') &&
    (oauth.provider == null || (typeof oauth.provider === 'string' && /^[a-z][a-z0-9-]{0,39}$/.test(oauth.provider))) &&
    (oauth.revocationEndpoint == null || typeof oauth.revocationEndpoint === 'string') &&
    (oauth.boundSinkKey == null || typeof oauth.boundSinkKey === 'string') &&
    (oauth.issuedAt == null || (typeof oauth.issuedAt === 'number' && Number.isFinite(oauth.issuedAt))) &&
    (oauth.ttlMs == null || (typeof oauth.ttlMs === 'number' && Number.isFinite(oauth.ttlMs) && oauth.ttlMs > 0)) &&
    (oauth.expiresAt == null || Number.isFinite(oauth.expiresAt)) &&
    (oauth.grantedScopes == null || isTextList(oauth.grantedScopes)) &&
    (oauth.scopeSource == null || oauth.scopeSource === 'token' || oauth.scopeSource === 'requested');
  if (!ok) throw new Error('Personal MCP sign-in record is not valid. Sign in to this connection again.');
  const tokenUrl = assertApprovedOAuthUrl(oauth.tokenEndpoint, 'token', { selfIdentity });
  if (oauth.revocationEndpoint != null) {
    assertApprovedOAuthUrl(oauth.revocationEndpoint, 'revocation', { selfIdentity });
  }
  if (oauth.issuer != null) {
    const issuerUrl = assertApprovedOAuthUrl(oauth.issuer, 'sign-in server', { selfIdentity });
    if (!isAllowedTokenEndpointOrigin(tokenUrl.origin, issuerUrl.origin)) {
      throw new Error('Personal MCP sign-in record is not valid. Sign in to this connection again.');
    }
  }
}

// A connection record read from a personal workspace's own store.
export function assertPersonalStoredConnection(conn, { selfIdentity = null, localPrograms = false } = {}) {
  if (!isRecord(conn)) throw new Error('Unsupported personal MCP connection fields.');
  const { oauth, ...rest } = conn;
  const url = assertPersonalConnection(withoutLoopWrittenFields(rest), { selfIdentity, localPrograms });
  // A sign-in belongs to an address, and a local program has none.
  if (oauth != null && isPermittedLocalProgram(rest, { localPrograms })) {
    throw new Error('A local program needs a command, and takes no address, headers or sign-in.');
  }
  assertPersonalStoredOAuth(conn, { selfIdentity });
  return url;
}

// A change requested by the owner or an agent to a personal connection. `input` must never carry
// `oauth` or a field that only Loop writes; a sign-in Loop stored earlier is kept, but only while the
// connection stays on its origin.
export function assertPersonalEdit(existing, input, { selfIdentity = null, localPrograms = false } = {}) {
  if (!existing) return assertPersonalConnection(input, { selfIdentity, localPrograms });
  if (!isRecord(input)) throw new Error('Unsupported personal MCP connection fields.');
  const { oauth, ...rest } = existing;
  const url = assertPersonalConnection({ ...withoutLoopWrittenFields(rest), ...input }, { selfIdentity, localPrograms });
  if (oauth != null) {
    assertPersonalStoredOAuth(existing, { selfIdentity });
    if (!url || url.origin !== parsePublicHttpsUrl(existing.url, { label: 'Personal MCP' }).origin) {
      throw new Error('This connection is signed in to a different address. Remove it and add it again to use a new address.');
    }
  }
  return url;
}

// Every sign-in address a personal workspace uses (server requests and the page the browser opens)
// must be a public https address (and on an approved origin when LOOP_TRUSTED_MCP_ORIGINS is set).
export function assertApprovedOAuthUrl(value, purpose = 'sign-in server', { selfIdentity = null } = {}) {
  return personalPolicy(selfIdentity).assertOAuthUrl(value, purpose);
}

// Network policy for signing in from a personal workspace: public HTTPS (or operator allowlist),
// through the SSRF-safe fetch (public IPv4, no redirects, pinned to the request's own origin).
export function personalOAuthNetwork({ selfIdentity = null } = {}) {
  return personalPolicy(selfIdentity).oauthNetwork(null);
}

function wrapResponseWithIdleTimeout(res, idleTimeoutMs, onAbort, onFinish) {
  if (!res.body || !Number.isFinite(idleTimeoutMs) || idleTimeoutMs <= 0) {
    onFinish();
    return res;
  }
  const reader = res.body.getReader();
  let timer = null;
  let done = false;

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  const finish = () => {
    if (!done) {
      done = true;
      clearTimer();
      onFinish();
    }
  };

  const wrappedBody = new ReadableStream({
    async pull(controller) {
      if (done) return;
      let timedOut = false;
      let timeoutErr = null;
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          timeoutErr = Object.assign(new Error('Upstream response timed out.'), { code: 'UPSTREAM_TIMEOUT' });
          reject(timeoutErr);
          onAbort(timeoutErr);
          reader.cancel(timeoutErr).catch(() => {});
        }, idleTimeoutMs);
        timer.unref?.();
      });
      try {
        const readPromise = reader.read();
        readPromise.catch(() => {});
        const result = await Promise.race([readPromise, timeoutPromise]);
        clearTimer();
        if (timedOut) {
          throw timeoutErr;
        }
        if (result.done) {
          finish();
          controller.close();
        } else {
          controller.enqueue(result.value);
        }
      } catch (err) {
        clearTimer();
        finish();
        if (!timedOut) {
          onAbort(err);
        }
        controller.error(timedOut ? timeoutErr : err);
      }
    },
    async cancel(reason) {
      finish();
      onAbort(reason);
      await reader.cancel(reason).catch(() => {});
    },
  });

  return new Response(wrappedBody, {
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
  });
}

export function createPersonalFetch(
  origin,
  {
    selfIdentity = null,
    maxResponseBytes = MAX_UPSTREAM_RESPONSE_BYTES,
    timeoutMs = DEFAULT_UPSTREAM_TIMEOUT_MS,
    idleTimeoutMs = null,
    sseIdleTimeoutMs = DEFAULT_SSE_IDLE_TIMEOUT_MS,
  } = {},
) {
  const identity = selfIdentity || buildSelfIdentity();
  const effectiveMaxBytes =
    Number.isFinite(maxResponseBytes) && maxResponseBytes > 0
      ? maxResponseBytes
      : MAX_UPSTREAM_RESPONSE_BYTES;
  const effectiveTimeoutMs =
    Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : DEFAULT_UPSTREAM_TIMEOUT_MS;
  const effectiveSseIdleMs =
    Number.isFinite(sseIdleTimeoutMs) && sseIdleTimeoutMs > 0
      ? sseIdleTimeoutMs
      : DEFAULT_SSE_IDLE_TIMEOUT_MS;

  return async (input, init = {}) => {
    const hosted = getHostedOriginPolicy();
    const allowlist = hosted.mode === 'allowlist' ? hosted.allowlist : null;
    const fetcher = createSafeFetch({
      requirePublic: true,
      allowedOrigin: origin,
      allowlist,
      selfIdentity: identity,
      maxResponseBytes: effectiveMaxBytes,
    });

    const controller = new AbortController();
    const callerSignal = init.signal || null;
    const onCallerAbort = () => {
      if (!controller.signal.aborted) {
        controller.abort(callerSignal?.reason || new Error('Request aborted.'));
      }
    };
    let signalAttached = false;
    if (callerSignal) {
      if (callerSignal.aborted) {
        onCallerAbort();
      } else {
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
        signalAttached = true;
      }
    }
    const detachSignal = () => {
      if (signalAttached && callerSignal) {
        callerSignal.removeEventListener('abort', onCallerAbort);
        signalAttached = false;
      }
    };

    const abortRequest = (reason) => {
      if (!controller.signal.aborted) {
        controller.abort(reason);
      }
    };

    let headerTimer = null;
    const clearHeaderTimer = () => {
      if (headerTimer !== null) {
        clearTimeout(headerTimer);
        headerTimer = null;
      }
    };

    const headerTimeoutPromise = new Promise((_, reject) => {
      headerTimer = setTimeout(() => {
        const err = Object.assign(new Error('Upstream request timed out.'), { code: 'UPSTREAM_TIMEOUT' });
        abortRequest(err);
        reject(err);
      }, effectiveTimeoutMs);
      headerTimer.unref?.();
    });

    let res;
    try {
      const fetchPromise = fetcher(input, { ...init, signal: controller.signal });
      fetchPromise.catch(() => {});
      res = await Promise.race([fetchPromise, headerTimeoutPromise]);
      clearHeaderTimer();
    } catch (err) {
      clearHeaderTimer();
      detachSignal();
      throw err;
    }

    const contentType = String(res.headers.get('content-type') || '').toLowerCase();
    const isSse = contentType.includes('text/event-stream');
    const streamIdleMs =
      Number.isFinite(idleTimeoutMs) && idleTimeoutMs > 0
        ? idleTimeoutMs
        : isSse
          ? effectiveSseIdleMs
          : effectiveTimeoutMs;

    return wrapResponseWithIdleTimeout(res, streamIdleMs, abortRequest, detachSignal);
  };
}
