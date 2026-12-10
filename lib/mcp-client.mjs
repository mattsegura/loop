// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Official @modelcontextprotocol/sdk ConnectionPool supporting Streamable HTTP (with SSE fallback),
// SSE, and stdio transports, vault-backed auth resolution, and automatic OAuth token refresh.

import { createHash, randomUUID } from 'node:crypto';
import { stat } from 'node:fs/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Protocol } from '@modelcontextprotocol/sdk/shared/protocol.js';
import {
  CallToolResultSchema,
  ElicitRequestSchema,
  ErrorCode,
  McpError,
  PromptListChangedNotificationSchema,
  ResourceListChangedNotificationSchema,
  ResultSchema,
  ToolListChangedNotificationSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { AppSignIns, SIGN_IN_META, asksOfError, asksOfResult, signInAddress, signInResult } from './app-sign-ins.mjs';
import { programPathEnv, stdioLaunchFor } from './cli-tool.mjs';
import { refreshOAuthToken } from './oauth.mjs';
import { createOutboundPolicy } from './outbound-policy.mjs';
import {
  assertPersonalHeaders, assertPersonalStoredConnection, createPersonalFetch, isLocalProgramRecord, isPermittedLocalProgram,
  isPersonalLocalRefusal, notFromThisComputerError, personalOAuthNetwork,
} from './personal-upstreams.mjs';
import {
  PLACEHOLDER_RE,
  connectionSecretKeys,
  createRedactor,
  findSecretRefs,
  isInternalVaultKey,
  readSecrets,
} from './secret-refs.mjs';
import { assertSecretsMayGoTo, normalizedOriginOf } from './sink.mjs';
import { serviceEndpointKeyOf } from './services.mjs';
import { isToolEnabled, normalizeToolAnnotations } from './store.mjs';
import { parseScopeChallengeHeader, toolScopeMetadata } from './mcp/tool-scopes.mjs';
import { MCP_SKILLS_EXTENSION, MAX_REMOTE_SKILLS_PER_CONN, normalizeUpstreamSkills } from './mcp-skills.mjs';
import { isCloudRouteConnection, isRelayConnection } from './loop-connect.mjs';
import { isSharedConnection } from './shared-connection.mjs';
import { executeApiTransportTool } from './api-transports.mjs';
import { normalizeEncodedVaultRefs } from './api-common.mjs';
import { GRAPHQL_INTROSPECTION_QUERY, compileRestTools, graphqlToolsNameFields, importApiConnection } from './api-import.mjs';
import { isApiTransport, isRemoteMcpTransport } from './transports.mjs';
import { UpstreamGate, isGateError, upstreamGate as sharedUpstreamGate, upstreamKey } from './upstream-gate.mjs';
import {
  HUB_PROVIDER_DEFAULTS,
  detectHubParent,
  executeApiKeyHubParentTool,
  executeHubTool,
  isApiKeyHubParent,
  normalizeHubProvider,
  syncApiKeyHubParent,
  syncHubChildConnection,
} from './hubs/index.mjs';

const CLIENT_INFO = { name: 'loop-gateway', version: '1.0.0' };
const OAUTH_REFRESH_WINDOW_MS = 60_000;
const CONNECT_TIMEOUT_MS = 20_000;
const REQUEST_TIMEOUT_MS = 60_000;
// A tool may work for minutes (a video, a crawl). Below the 300 seconds after which Node itself
// gives up on a reply.
export const TOOL_CALL_TIMEOUT_MS = 240_000;
const MAX_LIST_PAGES = 50;
export const MAX_TOOLS_PER_CONN = 500;
export const MAX_RESOURCES_PER_CONN = 500;
export const MAX_PROMPTS_PER_CONN = 500;
export const MAX_TOOL_NAME_CHARS = 256;
export const MAX_TOOL_DESCRIPTION_CHARS = 4000;
export const MAX_TOOL_INPUT_SCHEMA_BYTES = 64 * 1024;
export const MAX_RESOURCE_URI_CHARS = 2048;
export const MAX_RESOURCE_NAME_CHARS = 256;
export const MAX_RESOURCE_MIME_TYPE_CHARS = 128;
export const MAX_PROMPT_NAME_CHARS = 256;
export const MAX_PROMPT_ARGS = 50;
export const MAX_PROMPT_ARG_NAME_CHARS = 256;
export const MAX_PROMPT_ARG_DESC_CHARS = 1000;
export const MAX_PROMPT_ARGS_BYTES = 16 * 1024;
export const MAX_LAST_ERROR_CHARS = 500;
export const DEFAULT_STDIO_IDLE_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_HTTP_IDLE_TTL_MS = 10 * 60 * 1000;
const SSE_RECONNECT_MIN_INTERVAL_MS = 1_000;
const SSE_RAPID_RECONNECT_WINDOW_MS = 10_000;
const SSE_MAX_RAPID_RECONNECTS = 5;
export const SYNC_BACKOFF_BASE_MS = 5_000;
export const SYNC_BACKOFF_MAX_MS = 60_000;
const OVERSIZED_SCHEMA_NOTE = '[Input schema omitted: exceeded 64 KB limit.]';

// Same rule as connectionAuthInfo(conn).hasAuth in mcp-server.mjs: a sign-in token or a key header.
function hasStoredCredential(conn) {
  const headerKeys = conn?.headers && typeof conn.headers === 'object' ? Object.keys(conn.headers) : [];
  return headerKeys.length > 0 || Boolean(conn?.oauth?.accessTokenVaultKey || conn?.oauth?.accessToken);
}

// The HTTP status of the answer of an API tool (lib/api-transports.mjs sets it), or 0 when unknown.
const API_HTTP_STATUS_KEY = Symbol.for('loop.api.httpStatus');
export function apiHttpStatusOf(result) {
  const status = result && typeof result === 'object' ? Number(result[API_HTTP_STATUS_KEY]) : 0;
  return Number.isInteger(status) && status >= 100 && status <= 599 ? status : 0;
}

// The status that a result proves. Without the status mark, a result that is not an error still shows a 2xx
// (lib/api-transports.mjs sets isError from res.ok); an error without the mark proves nothing (0).
function apiEvidenceStatus(result) {
  const status = apiHttpStatusOf(result);
  if (status) return status;
  return result && typeof result === 'object' && result.isError === false ? 200 : 0;
}

// Same rule as isCredentialHeader in lib/mcp/sign-in.mjs: a header that carries a saved key.
function hasCredentialHeader(conn) {
  const headers = conn?.headers && typeof conn.headers === 'object' ? Object.keys(conn.headers) : [];
  return headers.some((name) => {
    const lower = String(name).toLowerCase();
    return lower === 'authorization' || lower === 'cookie' || /key|token|secret|auth/.test(lower);
  }) || /\{\{vault:/.test(String(conn?.url || '')) || /%7b%7bvault/i.test(String(conn?.url || ''));
}

// The note of a sync whose read of the base address got HTTP 403. Many APIs answer 403 at their bare root (no
// route there, or the key may read some paths only): it does not show that the key is wrong, and the connection
// stays usable. Only a 401 shows a refused key.
export const API_PROBE_FORBIDDEN_NOTE =
  'The base address of this API answered HTTP 403, so Loop could not check the key there. Calls to the paths of the API can still work.';

function apiRefusalText(conn, status, hasKey) {
  const name = conn?.name || conn?.id || 'The API';
  return hasKey
    ? `${name} refused the saved key (HTTP ${status}). Put a new key in the connection's settings.`
    : `${name} needs a key (HTTP ${status}). Add one in the connection's settings.`;
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const key of keys) {
    if (value[key] === undefined) continue;
    parts.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  }
  return `{${parts.join(',')}}`;
}

function normalizeIdleTtlMs(value, fallback) {
  if (value === undefined) return fallback;
  if (value === null || value === false || value === 0 || value === Infinity) return 0;
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : 0;
}

function createAbortError(signal) {
  const reason = signal?.reason;
  const message =
    reason instanceof Error
      ? reason.message || 'The operation was aborted.'
      : typeof reason === 'string' && reason.trim()
        ? reason
        : 'The operation was aborted.';
  const err = new Error(message);
  err.name = 'AbortError';
  err.code = 'ABORT_ERR';
  if (reason !== undefined && reason !== err) {
    err.cause = reason;
  }
  return err;
}

function isAbortError(err, signal = null) {
  if (signal?.aborted) return true;
  if (!err || typeof err !== 'object') return false;
  return err.name === 'AbortError' || err.code === 'ABORT_ERR';
}

export function computeSyncBackoffMs(failures) {
  const count = Math.max(1, Number(failures) || 1);
  return Math.min(SYNC_BACKOFF_MAX_MS, SYNC_BACKOFF_BASE_MS * (3 ** (count - 1)));
}

function truncateText(text, maxChars) {
  if (typeof text !== 'string') return '';
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(0, maxChars - 1))}…`;
}

export function computeOAuthRefreshWindowMs(oauth) {
  const ttlMs = Number(oauth?.ttlMs);
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    return OAUTH_REFRESH_WINDOW_MS;
  }
  const quarter = Math.floor(ttlMs * 0.25);
  if (ttlMs <= 10_000) {
    return quarter;
  }
  return Math.min(OAUTH_REFRESH_WINDOW_MS, Math.max(5_000, quarter));
}

export function isUnauthorizedError(err) {
  if (!err || typeof err !== 'object') return false;
  if (
    err.status === 401 ||
    err.statusCode === 401 ||
    err.code === 401 ||
    err.event?.code === 401
  ) {
    return true;
  }
  return err.name === 'UnauthorizedError';
}

function normalizeError(err, stderrOutput = '') {
  const error = err instanceof Error ? err : new Error(String(err || 'Upstream MCP error.'));
  if (isUnauthorizedError(error)) {
    error.status = 401;
  } else if (error.status === undefined) {
    const httpCode =
      typeof error.statusCode === 'number' && error.statusCode >= 400 && error.statusCode < 600
        ? error.statusCode
        : typeof error.code === 'number' && error.code >= 400 && error.code < 600
          ? error.code
          : typeof error.event?.code === 'number' && error.event.code >= 400 && error.event.code < 600
            ? error.event.code
            : undefined;
    if (httpCode !== undefined) {
      error.status = httpCode;
    }
  }
  if (stderrOutput && !error.message.includes(stderrOutput.trim())) {
    const snippet = stderrOutput.trim().slice(-400);
    if (snippet) {
      error.message = `${error.message} (stderr: ${snippet})`;
    }
  }
  return error;
}

function redactError(err, redactor) {
  if (!err || !redactor || !redactor.hasSecrets) return err;
  if (err instanceof Error) {
    err.message = redactor.redact(String(err.message || ''));
    if (typeof err.name === 'string') {
      err.name = redactor.redact(err.name);
    }
    if (typeof err.stack === 'string') {
      err.stack = redactor.redact(err.stack);
    }
    if (err.cause !== undefined) {
      err.cause = redactor.redact(err.cause);
    }
    for (const [k, v] of Object.entries(err)) {
      if (typeof v === 'string' || (v && typeof v === 'object')) {
        err[k] = redactor.redact(v);
      }
    }
    return err;
  }
  return redactor.redact(err);
}

export function shouldFallbackToSse(err) {
  if (!err || typeof err !== 'object' || isUnauthorizedError(err)) return false;
  return (
    err.code === 404 ||
    err.code === 405 ||
    err.status === 404 ||
    err.status === 405 ||
    err.statusCode === 404 ||
    err.statusCode === 405
  );
}

function isUnsupportedMethodError(err) {
  if (!err || isUnauthorizedError(err)) return false;
  if (err.code === -32601) return true;
  const msg = String(err.message || '');
  return /method not found|does not support|not supported|not implemented/i.test(msg);
}

function isNonRetryableRpcError(err) {
  if (!err) return false;
  // Invalid params (-32602), method not found (-32601), invalid request (-32600)
  return err.code === -32602 || err.code === -32601 || err.code === -32600;
}

// Connection failures where the request cannot have reached the upstream.
const NEVER_CONNECTED_CODES = new Set([
  'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'UND_ERR_CONNECT_TIMEOUT',
]);

// True only when the upstream cannot have run the request: it never left Loop, the connection was
// refused, or the server rejected the HTTP request itself (an expired session or token). Anything
// else (a JSON-RPC answer, a timeout, a connection that closed mid-call, a 5xx) may have run.
function wasNeverAccepted(err) {
  if (!err) return false;
  if (typeof err.code === 'number' && err.code < 0) return false;
  if (err.message === 'Not connected') return true;
  const posted = /\(HTTP (\d{3})\)/.exec(String(err.message || ''));
  const status = Number(err.status) || (posted ? Number(posted[1]) : 0);
  if (status) return status >= 400 && status < 500 && status !== 408 && status !== 429;
  return NEVER_CONNECTED_CODES.has(err.cause?.code);
}

const UNCONFIRMED_NOTE = 'Loop did not send it again because the call may already have run. Check before repeating it.';

// Tells the caller when a failed call may still have run upstream, so it checks before repeating it.
function noteIfUnconfirmed(err) {
  const message = String(err.message || '');
  const causeMessage = String(err.cause?.message || '');
  const lostAfterSending =
    (err.code === -32001 && /timed? ?out/i.test(message)) ||
    (err.code === -32000 && /connection closed/i.test(message)) ||
    /Upstream (?:request|response) timed out/i.test(message) ||
    /Upstream (?:request|response) timed out/i.test(causeMessage) ||
    (err.status >= 500 && err.status < 600) ||
    (err.name === 'TypeError' && /fetch failed|terminated/i.test(message));
  if (lostAfterSending && !message.includes(UNCONFIRMED_NOTE)) {
    err.message = `${message.replace(/[.\s]+$/, '')}. ${UNCONFIRMED_NOTE}`;
  }
  return err;
}

function sleepAbortable(ms, signal = null) {
  if (!Number.isFinite(ms) || ms <= 0) return Promise.resolve();
  if (signal?.aborted) return Promise.reject(createAbortError(signal));
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener?.('abort', onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    signal?.addEventListener?.('abort', onAbort, { once: true });
  });
}

function headerValueFromInit(headers, name) {
  if (!headers) return '';
  const target = name.toLowerCase();
  if (typeof headers.get === 'function') {
    return String(headers.get(name) || '');
  }
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && String(pair[0] || '').toLowerCase() === target) {
        return String(pair[1] || '');
      }
    }
    return '';
  }
  if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === target) return String(v || '');
    }
  }
  return '';
}

function sanitizePromptArguments(rawArgs, redactVal) {
  if (!Array.isArray(rawArgs)) return [];
  const out = [];
  let bytes = 2;
  for (const raw of rawArgs) {
    if (out.length >= MAX_PROMPT_ARGS) break;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const name = typeof raw.name === 'string' ? truncateText(redactVal(raw.name.trim()), MAX_PROMPT_ARG_NAME_CHARS) : '';
    if (!name) continue;
    const entry = {
      name,
      ...(typeof raw.description === 'string' && raw.description
        ? { description: truncateText(redactVal(raw.description), MAX_PROMPT_ARG_DESC_CHARS) }
        : {}),
      ...(typeof raw.required === 'boolean' ? { required: raw.required } : {}),
    };
    const size = Buffer.byteLength(JSON.stringify(entry), 'utf8') + (out.length > 0 ? 1 : 0);
    if (bytes + size > MAX_PROMPT_ARGS_BYTES) break;
    bytes += size;
    out.push(entry);
  }
  return out;
}

function sortRecord(record) {
  if (!record || typeof record !== 'object') return {};
  const sorted = {};
  for (const key of Object.keys(record).sort()) {
    sorted[key] = record[key];
  }
  return sorted;
}

function computeFingerprint(conn, resolvedHeaders, resolvedEnv, oauth, resolvedUrl = null, resolvedArgs = null) {
  return createHash('sha256')
    .update(
      JSON.stringify({
        transport: conn.transport || (conn.command ? 'stdio' : 'http'),
        url: resolvedUrl?.href || conn.url || null,
        command: conn.command || null,
        args: Array.isArray(resolvedArgs) ? resolvedArgs : (Array.isArray(conn.args) ? conn.args : []),
        cwd: conn.cwd || null,
        inheritEnv: conn.inheritEnv === true,
        headers: sortRecord(resolvedHeaders),
        env: sortRecord(resolvedEnv),
        oauthGrantId: oauth?.grantId ?? null,
        oauthBoundOrigin: oauth?.boundOrigin ?? null,
        oauthExpiresAt: oauth?.expiresAt ?? null,
        oauthAccessKey: oauth?.accessTokenVaultKey ?? null,
      }),
    )
    .digest('base64');
}

// A short mark for a Connection's saved settings and sign-in. A refreshed token does not change it.
function settingsMark(conn) {
  const { url, command, args, cwd, headers, env, oauth, createdAt } = conn;
  return createHash('sha256')
    .update(JSON.stringify([url, command, args, cwd, sortRecord(headers), sortRecord(env), oauth?.grantId, createdAt]))
    .digest('base64');
}

function readSettingsMark(conn, vault) {
  return createHash('sha256').update(JSON.stringify([
    settingsMark(conn), conn.transport, conn.oauth, conn.accountLabel, conn.name,
    conn.accessRevision, conn.specUrl, conn.inheritEnv, vault?.writeGeneration,
  ])).digest('base64');
}

function advertisedRead(conn, name) {
  const tool = conn?.tools?.find((t) => t.name === name);
  return tool?.annotations?.readOnlyHint === true && tool.annotations.destructiveHint !== true && isToolEnabled(conn, name);
}

function reportedToolSuccess(result) {
  if (!result || result.isError || result._meta?.[SIGN_IN_META] || (!result.structuredContent && !Array.isArray(result.content))) return false;
  let payload = result.structuredContent;
  const item = result.content?.length === 1 ? result.content[0] : null;
  if (!payload && item?.type === 'text' && typeof item.text === 'string' &&
      item.text.length <= 65536 && item.text.trimStart().startsWith('{')) {
    try { payload = JSON.parse(item.text); } catch { /* Ordinary text result. */ }
  }
  return !payload?.error && payload?.success !== false && payload?.successful !== false && payload?.ok !== false;
}

export function buildStdioEnv(resolvedEnv, { inheritEnv = false, programDir = '' } = {}) {
  const base = inheritEnv ? process.env : getDefaultEnvironment();
  const env = {};
  for (const [key, value] of Object.entries({ ...base, ...resolvedEnv })) {
    if (value !== undefined && value !== null) {
      env[key] = String(value);
    }
  }
  // A service (macOS launchd, systemd) starts Loop with a short PATH. The program then starts, but a script
  // that begins with `#!/usr/bin/env node`, or `npx` when it looks for `node`, stops with "not found". Add
  // the folder of the program and the standard bin folders after the PATH that the program gets. A PATH
  // that the Connection sets itself stays as it is.
  const ownPath = resolvedEnv && Object.keys(resolvedEnv).some((key) => key.toUpperCase() === 'PATH');
  if (!ownPath && process.platform !== 'win32') {
    env.PATH = programPathEnv(env.PATH || '', { extraDirs: programDir ? [programDir] : [] });
  }
  return env;
}

async function safeClose(client, transport) {
  if (client) {
    try {
      await client.close();
      return;
    } catch {
      // Fall through to ensure transport closes too
    }
  }
  if (transport) {
    try {
      await transport.close();
    } catch {
      // Ignore cleanup errors
    }
  }
}

export async function listAllPages(fetcher, key, { maxItems = Infinity } = {}) {
  const items = [];
  const seenCursors = new Set();
  let cursor;
  let truncated = false;
  let truncationReason = null;

  for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
    const res = await fetcher(cursor ? { cursor } : undefined);
    if (Array.isArray(res?.[key])) {
      for (const entry of res[key]) {
        if (items.length >= maxItems) {
          truncated = true;
          truncationReason = truncationReason || 'limit';
          break;
        }
        items.push(entry);
      }
      if (truncated) break;
    }
    const nextCursor =
      typeof res?.nextCursor === 'string' && res.nextCursor.length > 0 ? res.nextCursor : null;
    if (!nextCursor) break;
    if (nextCursor === cursor || seenCursors.has(nextCursor)) {
      truncated = true;
      truncationReason = 'cursor_cycle';
      break;
    }
    seenCursors.add(nextCursor);
    cursor = nextCursor;
    if (page === MAX_LIST_PAGES - 1) {
      truncated = true;
      truncationReason = 'max_pages';
    }
  }
  return { items, truncated, truncationReason };
}

export const SYNC_VERSION = 3;
export const STALE_SYNC_MS = 6 * 60 * 60 * 1000;
export const REMOTE_STALE_SYNC_MS = 60 * 60 * 1000;
export const SYNC_RETRY_MS = 30 * 60 * 1000;
export const REACTIVE_SYNC_COOLDOWN_MS = 60 * 1000;
const RESYNC_AFTER_CALL_MS = 60 * 1000;
// How often a "needs sign-in" mark with no evidence behind it is checked again (ConnectionPool.recheckSignIn).
export const SIGN_IN_RECHECK_MS = 5 * 60 * 1000;

const TOOL_MISMATCH_RE = /\b(?:unknown tool|tool\b[^.\n]{0,48}\bnot found|no such tool|method not found|invalid (?:params|arguments|input|schema)|missing required (?:parameter|argument|field|property)|unexpected (?:parameter|argument|property|field)|unrecognized key)\b/i;

function cleanServerVersion(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80);
}

// True when an upstream error or tool result looks like a renamed/removed tool or updated input schema,
// so Loop refreshes the tool catalog immediately instead of waiting for the next periodic sync.
export function isToolSchemaMismatchError(errOrResult) {
  if (!errOrResult || typeof errOrResult !== 'object') return false;
  const code = errOrResult.code;
  if (code === -32601 || code === -32602 || code === ErrorCode.MethodNotFound || code === ErrorCode.InvalidParams) {
    return true;
  }
  const chunks = [];
  if (typeof errOrResult.message === 'string') chunks.push(errOrResult.message);
  if (Array.isArray(errOrResult.content)) {
    for (const part of errOrResult.content) {
      if (typeof part?.text === 'string') chunks.push(part.text);
    }
  }
  const combined = chunks.join('\n').slice(0, 2000);
  return Boolean(combined && TOOL_MISMATCH_RE.test(combined));
}

// How long a Connection is left alone after its Nth failed sync in a row: 30 min, 1 h, 2 h, 4 h, then 6 h.
export function syncRetryDelayMs(failures) {
  return Math.min(STALE_SYNC_MS, SYNC_RETRY_MS * 2 ** Math.max(0, failures - 1));
}

export function needsAutoSync(conn, now = Date.now()) {
  if (!conn || conn.enabled === false || conn.authRequired === true || isRelayConnection(conn)) return false;
  // A failing Connection waits out its retry delay first, whatever else is due. An error recorded
  // before attempts were tracked counts as one failure with no attempt time, so it is due now.
  const failures = Math.max(Number(conn.syncFailures) || 0, conn.lastError ? 1 : 0);
  if (failures > 0) {
    const attemptTs = Date.parse(conn.lastSyncAttemptAt);
    if (!Number.isFinite(attemptTs) || attemptTs > now) return true;
    return now - attemptTs >= syncRetryDelayMs(failures);
  }
  if (!conn.lastSyncAt) return true;
  if ((Number(conn.syncVersion) || 0) < SYNC_VERSION) return true;
  const lastTs = Date.parse(conn.lastSyncAt);
  if (!Number.isFinite(lastTs) || lastTs <= 0) return true;
  const isRemoteHttp = isRemoteMcpTransport(conn.transport) && Boolean(conn.url);
  const staleLimit = isRemoteHttp ? REMOTE_STALE_SYNC_MS : STALE_SYNC_MS;
  return now - lastTs >= staleLimit;
}

// A call that just worked on a Connection marked failed is proof it is reachable again, so it is
// synced now (at most once a minute) instead of waiting out the retry delay.
function shouldSyncAfterCall(conn, now = Date.now()) {
  if (needsAutoSync(conn, now)) return true;
  if (!conn || conn.enabled === false || conn.authRequired === true || !conn.lastError) return false;
  const attemptTs = Date.parse(conn.lastSyncAttemptAt);
  return !Number.isFinite(attemptTs) || now - attemptTs >= RESYNC_AFTER_CALL_MS;
}

export class ConnectionPool {
  constructor(
    store,
    vault,
    {
      personal = false,
      localPrograms = false,
      outboundPolicy = null,
      selfIdentity = null,
      onSync = null,
      onCatalogChanged = null,
      idleTtlMs = undefined,
      stdioIdleTtlMs = undefined,
      httpIdleTtlMs = undefined,
      idleSweepIntervalMs = undefined,
      now = null,
      upstreamFetch = null,
      relayDispatcher = null,
      sharedDispatcher = null,
      upstreamGate = null,
      apiExecutor = null,
    } = {},
  ) {
    this.store = store;
    // Runs a tool of a REST, OpenAPI or GraphQL connection (lib/api-transports.mjs); a test can give its own.
    this.apiExecutor = typeof apiExecutor === 'function' ? apiExecutor : executeApiTransportTool;
    this.vault = vault;
    this.personal = personal === true;
    // The personal workspace of the owner of the computer: its local programs run for work that the
    // computer itself asked for (lib/owner-computer.mjs). Every other rule of a personal pool stays.
    this.localPrograms = this.personal && localPrograms === true;
    this.upstreamFetch = typeof upstreamFetch === 'function' ? upstreamFetch : null;
    this.relayDispatcher = relayDispatcher && typeof relayDispatcher === 'object' ? relayDispatcher : null;
    // Connections that another Loop lends to this one (lib/people.mjs). Only a hosted Loop has it.
    this.sharedDispatcher = sharedDispatcher && typeof sharedDispatcher === 'object' ? sharedDispatcher : null;
    // The limit and the pause for the calls to each upstream service (lib/upstream-gate.mjs). One gate
    // serves the whole process; a test can give its own.
    this.gate = upstreamGate instanceof UpstreamGate ? upstreamGate : sharedUpstreamGate;
    // A service without credentials gets one limit for each pool (each workspace).
    this._gateScope = randomUUID();
    this.outboundPolicy = outboundPolicy || createOutboundPolicy({ personal: this.personal, localPrograms: this.localPrograms, selfIdentity });
    this.selfIdentity = this.outboundPolicy.selfIdentity || selfIdentity || null;
    this.onSync = typeof onSync === 'function' ? onSync : null;
    this._catalogListeners = new Set();
    if (typeof onCatalogChanged === 'function') {
      this._catalogListeners.add(onCatalogChanged);
    }
    this._now = typeof now === 'function' ? now : () => Date.now();
    if (idleTtlMs !== undefined) {
      const baseTtl = normalizeIdleTtlMs(idleTtlMs, 0);
      this.stdioIdleTtlMs = stdioIdleTtlMs !== undefined ? normalizeIdleTtlMs(stdioIdleTtlMs, 0) : baseTtl;
      this.httpIdleTtlMs = httpIdleTtlMs !== undefined ? normalizeIdleTtlMs(httpIdleTtlMs, 0) : baseTtl;
    } else {
      this.stdioIdleTtlMs = normalizeIdleTtlMs(stdioIdleTtlMs, DEFAULT_STDIO_IDLE_TTL_MS);
      this.httpIdleTtlMs = normalizeIdleTtlMs(httpIdleTtlMs, DEFAULT_HTTP_IDLE_TTL_MS);
    }
    const activeTtls = [this.stdioIdleTtlMs, this.httpIdleTtlMs].filter((ms) => ms > 0);
    if (activeTtls.length === 0) {
      this.idleSweepIntervalMs = 0;
    } else if (idleSweepIntervalMs !== undefined) {
      this.idleSweepIntervalMs = normalizeIdleTtlMs(idleSweepIntervalMs, 0);
    } else {
      const minTtl = Math.min(...activeTtls);
      this.idleSweepIntervalMs = Math.max(1, Math.min(60_000, Math.floor(minTtl / 2) || minTtl));
    }
    this.sessions = new Map();
    this.draining = new Set(); // replaced sessions that close once the calls still using them finish
    this.pendingConnects = new Map();
    this.bgSyncs = new Map();
    this.reactiveSyncs = new Map();
    this.inFlightSyncs = new Map();
    this.activeCalls = new Map();
    this._invalidations = new Map(); // connId -> incrementing counter
    this._syncBackoff = new Map(); // connId -> { failures, nextRetryAt }
    this._signInRecheckAt = new Map(); // connId -> when recheckSignIn last checked it
    this._reactiveSyncAt = new Map(); // connId -> last reactive refresh timestamp
    this._listChangedSyncAt = new Map(); // connId -> last list_changed-triggered refresh timestamp
    this._failedCalls = new Map(); // connId -> { count, latestAt, mark }
    this._scopeChallenges = new Map(); // connId -> { scopes, at }: a 403 that asked for more OAuth scopes
    this._readObservations = new Map();
    this._opening = new Set();
    // Sign-ins that a Connection asks for during a call (lib/app-sign-ins.mjs).
    this.signIns = new AppSignIns({
      dir: store?.dir,
      mark: settingsMark,
      address: (url) => signInAddress(url, { personal: this.personal, selfIdentity: this.selfIdentity }),
      now: this._now,
    });
    this._liveCalls = new WeakMap(); // client -> tool calls that run on it
    this._formAskers = new Set(); // connIds of servers that ask for a form, which Loop does not offer
    this._idleSweepTimer = null;
    this._closed = false;
  }

  _emitCatalogChanged(event) {
    for (const listener of [...this._catalogListeners]) {
      try {
        listener(event);
      } catch {
        // Listener errors must never break sync.
      }
    }
  }

  _ttlForSession(session) {
    if (!session) return 0;
    return session.transportType === 'stdio' ? this.stdioIdleTtlMs : this.httpIdleTtlMs;
  }

  _ensureIdleSweep() {
    if (this._closed || this._idleSweepTimer || this.idleSweepIntervalMs <= 0) return;
    this._idleSweepTimer = setInterval(() => {
      if (this._closed) {
        this._stopIdleSweep();
        return;
      }
      this.evictIdle().catch(() => {});
    }, this.idleSweepIntervalMs);
    this._idleSweepTimer.unref?.();
  }

  _stopIdleSweep() {
    if (this._idleSweepTimer) {
      clearInterval(this._idleSweepTimer);
      this._idleSweepTimer = null;
    }
  }

  // A remote MCP connection marked "needs sign-in" that holds no credential and was never refused a call (a
  // real 401 sets signInRejectedCall) has no evidence for the mark: it may come from the old rule that read
  // only published OAuth metadata, or the server may have dropped its sign-in. Before Loop hands out a sign-in
  // link, one sync without credentials checks it; a server that lists its tools clears the mark (_runSync).
  // At most once per connection per SIGN_IN_RECHECK_MS, so a server that does need sign-in rarely costs a probe.
  // Returns the connection as it is after the check.
  async recheckSignIn(conn) {
    if (!conn?.id || !conn.authRequired || conn.enabled === false || conn.signInRejectedCall || conn.signInBroken) return conn;
    if (!isRemoteMcpTransport(conn) || !conn.url || isRelayConnection(conn) || isSharedConnection(conn)) return conn;
    if (hasStoredCredential(conn) || conn.oauth?.refreshTokenVaultKey) return conn;
    const now = this._now();
    const last = this._signInRecheckAt.get(conn.id);
    if (last !== undefined && now - last < SIGN_IN_RECHECK_MS) return conn;
    this._signInRecheckAt.set(conn.id, now);
    try {
      return (await this.sync(conn.id)) || conn;
    } catch {
      return conn; // unreachable: no evidence either way, the mark stays
    }
  }

  shouldSkipAutoSync(connId, nowMs = this._now()) {
    const state = this._syncBackoff.get(connId);
    if (!state) return false;
    return nowMs < state.nextRetryAt;
  }

  _recordSyncFailure(connId, nowMs = this._now()) {
    const prev = this._syncBackoff.get(connId);
    const failures = (prev?.failures || 0) + 1;
    const delayMs = computeSyncBackoffMs(failures);
    const next = { failures, nextRetryAt: nowMs + delayMs };
    this._syncBackoff.set(connId, next);
    return next;
  }

  // The hub and API sync paths count failures on the connection itself (syncFailures) and set the wait from it.
  // Before this method existed, those paths called it anyway and threw a TypeError on their first failure.
  _recordSyncBackoff(connId, failures, nowMs = this._now()) {
    const count = Math.max(1, Number(failures) || 1);
    const next = { failures: count, nextRetryAt: nowMs + computeSyncBackoffMs(count) };
    this._syncBackoff.set(connId, next);
    return next;
  }

  _clearSyncBackoff(connId) {
    this._syncBackoff.delete(connId);
  }

  async _resolveUrlAndSecrets(rawUrl) {
    const urlStr = typeof rawUrl === 'string'
      ? rawUrl.trim().replace(
          /%7[Bb]%7[Bb]vault(?:%3[Aa]|:)([A-Za-z0-9_.-]{1,100})%7[Dd]%7[Dd]/g,
          '{{vault:$1}}',
        )
      : '';
    if (!urlStr) {
      return { url: null, secrets: [] };
    }

    const keys = findSecretRefs(urlStr);
    if (keys.length === 0) {
      let parsed;
      try {
        parsed = new URL(urlStr);
      } catch {
        throw new Error('Connection URL must be a valid http or https address.');
      }
      this.outboundPolicy.assertConnectionUrl(parsed.href);
      return { url: parsed, secrets: [] };
    }

    // Check literal origin BEFORE substitution: {{vault:...}} can NEVER appear in scheme, host, or port.
    const probeA = urlStr.replace(new RegExp(PLACEHOLDER_RE.source, 'g'), 'loopvaulta');
    const probeB = urlStr.replace(new RegExp(PLACEHOLDER_RE.source, 'g'), 'loopvaultb');
    let parsedA;
    let parsedB;
    try {
      parsedA = new URL(probeA);
      parsedB = new URL(probeB);
    } catch {
      throw new Error('Vault placeholders cannot be used in the connection URL scheme, host, or port.');
    }
    if (
      (parsedA.protocol !== 'http:' && parsedA.protocol !== 'https:') ||
      parsedA.origin !== parsedB.origin
    ) {
      throw new Error('Vault placeholders cannot be used in the connection URL scheme, host, or port.');
    }
    const literalOrigin = parsedA.origin;
    this.outboundPolicy.assertConnectionUrl(parsedA.href);

    if (!this.vault || typeof this.vault.resolveString !== 'function') {
      throw new Error('Vault is required to resolve secret references in connection URL.');
    }

    const resolvedStr = await this.vault.resolveString(urlStr);
    let resolvedUrl;
    try {
      resolvedUrl = new URL(resolvedStr);
    } catch {
      throw new Error('Resolved connection URL is not a valid http or https address.');
    }
    if (resolvedUrl.origin !== literalOrigin) {
      throw new Error('Vault substitution cannot change the connection URL origin.');
    }
    this.outboundPolicy.assertConnectionUrl(resolvedUrl.href);

    const secrets = [];
    if (typeof this.vault.get === 'function') {
      const secretMap = await readSecrets(this.vault, keys, { allowInternal: false });
      for (const val of secretMap.values()) {
        if (typeof val === 'string' && val.length > 0) secrets.push(val);
      }
    }
    return { url: resolvedUrl, secrets };
  }

  async _collectConnectionSecrets(conn) {
    if (!conn || typeof conn !== 'object') return [];
    if (this.personal) {
      try {
        assertPersonalStoredConnection(conn, this._personalCheck());
      } catch {
        return [];
      }
    }

    const secrets = new Set();
    const add = (val) => {
      if (typeof val === 'string' && val.length > 0) secrets.add(val);
    };

    if (this.vault && typeof this.vault.get === 'function') {
      const userKeys = connectionSecretKeys(conn).filter((k) => !isInternalVaultKey(k));
      const oauthKeys = [];
      const oauth = conn.oauth;
      if (oauth && typeof oauth === 'object') {
        if (typeof oauth.accessTokenVaultKey === 'string' && oauth.accessTokenVaultKey) {
          oauthKeys.push(oauth.accessTokenVaultKey);
        }
        if (typeof oauth.refreshTokenVaultKey === 'string' && oauth.refreshTokenVaultKey) {
          oauthKeys.push(oauth.refreshTokenVaultKey);
        }
        if (typeof oauth.clientSecretVaultKey === 'string' && oauth.clientSecretVaultKey) {
          oauthKeys.push(oauth.clientSecretVaultKey);
        }
      }
      const allKeys = [...new Set([...userKeys, ...oauthKeys])];
      if (allKeys.length > 0) {
        const map = await readSecrets(this.vault, allKeys, { allowInternal: true });
        for (const val of map.values()) add(val);
      }
    }

    if (conn.oauth && typeof conn.oauth === 'object') {
      if (!this.personal && typeof conn.oauth.accessToken === 'string') add(conn.oauth.accessToken);
      if (!this.personal && typeof conn.oauth.refreshToken === 'string') add(conn.oauth.refreshToken);
      if (typeof conn.oauth.clientSecret === 'string') add(conn.oauth.clientSecret);
    }

    return [...secrets];
  }

  async _updateConnectionIf(connId, predicate, patch) {
    if (!this.store || !connId) return { updated: false, entry: null };
    if (typeof this.store.updateIf === 'function') {
      const res = await this.store.updateIf(connId, predicate, patch);
      if (res && typeof res === 'object' && typeof res.updated === 'boolean') {
        return { updated: res.updated, entry: res.entry ?? null };
      }
      return { updated: Boolean(res), entry: res || null };
    }
    if (typeof this.store.update !== 'function') {
      return { updated: false, entry: null };
    }
    if (typeof this.store.get === 'function') {
      const latest = await this.store.get(connId);
      if (!latest || !predicate(latest)) {
        return { updated: false, entry: latest || null };
      }
    }
    const entry = await this.store.update(connId, patch);
    return { updated: Boolean(entry), entry: entry || null };
  }

  async _cleanupDiscardedRefreshKeys(refreshed, latestConn) {
    if (!this.vault || typeof this.vault.delete !== 'function' || !refreshed) return;
    const liveKeys = new Set();
    const liveOAuth = latestConn?.oauth;
    if (liveOAuth && typeof liveOAuth === 'object') {
      for (const k of [
        liveOAuth.accessTokenVaultKey,
        liveOAuth.refreshTokenVaultKey,
        liveOAuth.clientSecretVaultKey,
      ]) {
        if (typeof k === 'string' && k) liveKeys.add(k);
      }
    }
    for (const k of [
      refreshed.accessTokenVaultKey,
      refreshed.refreshTokenVaultKey,
      refreshed.clientSecretVaultKey,
    ]) {
      if (typeof k === 'string' && k && !liveKeys.has(k)) {
        await this.vault.delete(k).catch(() => {});
      }
    }
  }

  // What the checks of a personal record need to know about this workspace.
  _personalCheck() {
    return { selfIdentity: this.selfIdentity, localPrograms: this.localPrograms };
  }

  // Do the rules of a personal workspace hold for this record? Yes, but for a local program that the
  // owner of the computer may use in the work that runs now.
  _personalRules(conn) {
    return this.personal && !isPermittedLocalProgram(conn, { localPrograms: this.localPrograms });
  }

  // A local program that still carries the refusal of every hosted workspace was never tried: the rule
  // refused it, not the program. In the workspace that may run it, it is due now, whatever its retry delay.
  _refusedByOldRule(conn) {
    return this.localPrograms && conn?.enabled !== false && isLocalProgramRecord(conn) && isPersonalLocalRefusal(conn.lastError);
  }

  // The fetch for a hub provider request. A hosted workspace sends a hub key only through the safe
  // fetch of lib/personal-upstreams.mjs: public HTTPS, one origin, no redirects (as the MCP path does).
  async hubFetchFor(conn = null, { timeoutMs = undefined } = {}) {
    // Each request with the saved hub key starts here, so the key's Vault binding is checked here
    // (the dashboard routes too, not only the pool).
    if (conn?.id) await this._assertHubKeyMayGoTo(conn);
    // A test gives its own fetch.
    if (this.upstreamFetch) return this.upstreamFetch;
    if (!this.personal) return globalThis.fetch;
    const apiBase = await this._hubApiBase(conn);
    let origin;
    try {
      origin = new URL(apiBase).origin;
    } catch {
      throw Object.assign(new Error('The hub API address is not a valid URL.'), { status: 400 });
    }
    return createPersonalFetch(origin, {
      selfIdentity: this.selfIdentity,
      ...(Number.isFinite(timeoutMs) && timeoutMs > 0 ? { timeoutMs } : {}),
    });
  }

  // The API address of a hub: the record's own base, the base of the parent of a hub child, or the
  // provider default. A route that checks a key before a record exists gives { provider, apiBase }.
  async _hubApiBase(conn) {
    const hubProvider = normalizeHubProvider(conn?.provider || conn?.hubProvider);
    if (hubProvider && typeof conn?.apiBase === 'string' && conn.apiBase.trim()) return conn.apiBase.trim();
    const detected = conn && typeof conn === 'object' ? detectHubParent(conn) : null;
    if (detected?.apiBase) return detected.apiBase;
    const provider = normalizeHubProvider(detected?.provider || hubProvider);
    if (!provider) {
      throw Object.assign(new Error('A hub request needs a hub provider or an API address.'), { status: 400 });
    }
    // A hub child holds no API base of its own: its parent record does.
    if (conn?.parentConnectionId && typeof this.store?.get === 'function') {
      const parent = await this.store.get(conn.parentConnectionId);
      const parentDetected = parent && typeof parent === 'object' ? detectHubParent(parent) : null;
      if (parentDetected?.apiBase) return parentDetected.apiBase;
    }
    return HUB_PROVIDER_DEFAULTS[provider].apiBase;
  }

  // The Vault keys in a hub connection's headers go only to the destination of their binding
  // (the same check as buildResolvedAuth, lib/sink.mjs). The connection named here holds the key.
  async _assertHubKeyMayGoTo(conn) {
    if (!this.vault || !conn || typeof conn !== 'object') return;
    const boundKeys = findSecretRefs({
      url: typeof conn.url === 'string' ? normalizeEncodedVaultRefs(conn.url) : '',
      headers: conn.headers && typeof conn.headers === 'object' ? conn.headers : {},
    });
    if (boundKeys.length > 0) await assertSecretsMayGoTo(this.vault, conn, boundKeys);
  }

  async buildResolvedAuth(conn) {
    // A personal record may carry only the sign-in Loop stored itself (checked here on every use).
    if (this.personal) assertPersonalStoredConnection(conn, this._personalCheck());

    // A permitted local program passed the check above. From here it is prepared as in a local Loop.
    const personal = this._personalRules(conn);
    const transportType = personal
      ? (conn.transport ?? conn.type ?? 'http')
      : String(conn?.transport || (conn?.command ? 'stdio' : 'http')).toLowerCase();
    const isStdio = transportType === 'stdio';

    const sentSecrets = new Set();
    const addSecret = (val) => {
      if (typeof val === 'string' && val.length > 0) sentSecrets.add(val);
    };

    // A bound Vault item goes only to the destination of its binding, for every transport (as on the API path).
    if (this.vault) {
      const boundKeys = findSecretRefs({
        url: !isStdio && conn?.url ? normalizeEncodedVaultRefs(conn.url) : '',
        headers: !isStdio && conn?.headers && typeof conn.headers === 'object' ? conn.headers : {},
        env: isStdio && conn?.env && typeof conn.env === 'object' ? conn.env : {},
        args: isStdio && Array.isArray(conn?.args) ? conn.args.map(String) : [],
      });
      if (boundKeys.length > 0) await assertSecretsMayGoTo(this.vault, conn, boundKeys);
    }

    let resolvedUrl = null;
    if (!isStdio && conn?.url) {
      const { url, secrets } = await this._resolveUrlAndSecrets(conn.url);
      resolvedUrl = url;
      for (const s of secrets) addSecret(s);
    }

    const rawHeaders = !isStdio && conn?.headers && typeof conn.headers === 'object' ? conn.headers : {};
    const rawEnv = isStdio && !personal && conn?.env && typeof conn.env === 'object' ? conn.env : {};
    const rawArgs = isStdio && !personal && Array.isArray(conn?.args) ? conn.args.map(String) : [];

    const resolvedHeaders = this.vault && typeof this.vault.resolveRecord === 'function'
      ? { ...(await this.vault.resolveRecord(rawHeaders)) }
      : { ...rawHeaders };

    if (this.personal) assertPersonalHeaders(resolvedHeaders);

    const resolvedEnv = !isStdio || personal
      ? {}
      : this.vault && typeof this.vault.resolveRecord === 'function'
        ? { ...(await this.vault.resolveRecord(rawEnv)) }
        : { ...rawEnv };

    const resolvedArgs = !isStdio || personal
      ? []
      : this.vault && typeof this.vault.resolveString === 'function'
        ? await Promise.all(rawArgs.map((a) => this.vault.resolveString(a)))
        : rawArgs;

    if (this.vault && typeof this.vault.get === 'function') {
      const refKeys = findSecretRefs({ headers: rawHeaders, env: rawEnv, args: rawArgs });
      if (refKeys.length > 0) {
        const secretMap = await readSecrets(this.vault, refKeys, { allowInternal: false });
        for (const val of secretMap.values()) addSecret(val);
      }
    }

    let oauth = conn?.oauth || null;
    const resolvedOrigin = resolvedUrl ? resolvedUrl.origin.toLowerCase() : normalizedOriginOf(conn?.url);
    const boundOrigin =
      typeof oauth?.boundOrigin === 'string' && oauth.boundOrigin.trim()
        ? oauth.boundOrigin.trim().toLowerCase()
        : null;
    // G4a-03: Never refresh or attach Bearer credentials if the destination origin no longer matches boundOrigin.
    const oauthOriginMatches = !boundOrigin || (resolvedOrigin !== null && resolvedOrigin === boundOrigin);

    if (oauth?.accessTokenVaultKey && this.vault && typeof this.vault.get === 'function') {
      const expectedOrigin = boundOrigin || resolvedOrigin;
      const expectedGrantId = typeof oauth.grantId === 'string' && oauth.grantId ? oauth.grantId : null;
      const expectedAccessKey = oauth.accessTokenVaultKey;
      const matchesGrantAndOrigin = (latest) => {
        if (!latest || !latest.oauth) return false;
        if (expectedGrantId) {
          if (latest.oauth.grantId !== expectedGrantId) return false;
        } else if (latest.oauth.accessTokenVaultKey !== expectedAccessKey) {
          return false;
        }
        const latestOrigin = normalizedOriginOf(latest.url);
        if (expectedOrigin && latestOrigin !== expectedOrigin) return false;
        return true;
      };

      let refreshDiscarded = false;
      if (oauthOriginMatches) {
        const expiresAt = Number(oauth.expiresAt);
        const hasExpiry = Number.isFinite(expiresAt) && expiresAt > 0;
        const refreshWindow = computeOAuthRefreshWindowMs(oauth);
        if (hasExpiry && expiresAt - Date.now() <= refreshWindow && oauth.refreshTokenVaultKey) {
          const oauthNet = this.personal
            ? personalOAuthNetwork({ selfIdentity: this.selfIdentity })
            : this.outboundPolicy.oauthNetwork(resolvedUrl ? resolvedUrl.href : null);
          const refreshed = await refreshOAuthToken(conn, this.vault, {
            store: this.store,
            network: oauthNet,
            selfIdentity: this.selfIdentity,
            onRevoked: async () => {
              await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, {
                authRequired: true,
                lastError: 'Sign in required.',
              }).catch(() => {});
            },
            onClientRejected: async () => {
              await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, {
                authRequired: true,
                lastError: 'The service refused Loop’s OAuth client. Sign in again to register a fresh client.',
                oauth: { ...oauth, clientRejected: true },
              }).catch(() => {});
            },
          });
          if (refreshed) {
            if (this.store && (typeof this.store.updateIf === 'function' || typeof this.store.update === 'function')) {
              const cas = await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, { oauth: refreshed });
              if (cas.updated) {
                oauth = refreshed;
              } else {
                refreshDiscarded = true;
                const latestConn =
                  cas.entry ??
                  (typeof this.store.get === 'function' ? await this.store.get(conn.id).catch(() => null) : null);
                await this._cleanupDiscardedRefreshKeys(refreshed, latestConn);
              }
            } else {
              oauth = refreshed;
            }
          }
        }

        const effectiveExpiresAt = Number(oauth.expiresAt);
        const isExpiredNow =
          Number.isFinite(effectiveExpiresAt) && effectiveExpiresAt > 0 && effectiveExpiresAt <= Date.now();
        // Only mark authRequired permanently when no refresh token exists; transient refresh errors keep
        // the refresh token so the next attempt or background sweep can recover without forcing re-login.
        if (isExpiredNow && !refreshDiscarded && !oauth.refreshTokenVaultKey) {
          await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, {
            authRequired: true,
            lastError: 'Sign in required.',
          }).catch(() => {});
        } else if (!refreshDiscarded) {
          const accessToken = await this.vault.get(oauth.accessTokenVaultKey);
          if (accessToken) {
            addSecret(accessToken);
            const hasAuthHeader = Object.keys(resolvedHeaders).some(
              (key) => key.toLowerCase() === 'authorization' && Boolean(resolvedHeaders[key]),
            );
            if (!hasAuthHeader) {
              resolvedHeaders.Authorization = `Bearer ${accessToken}`;
            }
          }
        }
      }

      if (oauth.refreshTokenVaultKey) {
        const refreshToken = await this.vault.get(oauth.refreshTokenVaultKey).catch(() => null);
        if (refreshToken) addSecret(refreshToken);
      }
      if (oauth.clientSecretVaultKey) {
        const clientSecret = await this.vault.get(oauth.clientSecretVaultKey).catch(() => null);
        if (clientSecret) addSecret(clientSecret);
      }
      if (oauth.clientSecret) {
        addSecret(oauth.clientSecret);
      }
    } else if (!this.personal && oauth?.accessToken) {
      addSecret(oauth.accessToken);
      if (oauth.refreshToken) addSecret(oauth.refreshToken);
      if (oauth.clientSecret) addSecret(oauth.clientSecret);
      if (oauthOriginMatches) {
        const expiresAt = Number(oauth.expiresAt);
        const isExpiredNow = Number.isFinite(expiresAt) && expiresAt > 0 && expiresAt <= Date.now();
        if (isExpiredNow) {
          await this._updateConnectionIf(
            conn.id,
            (latest) => Boolean(latest?.oauth) && normalizedOriginOf(latest.url) === (boundOrigin || resolvedOrigin),
            { authRequired: true, lastError: 'Sign in required.' },
          ).catch(() => {});
        } else {
          const hasAuthHeader = Object.keys(resolvedHeaders).some(
            (key) => key.toLowerCase() === 'authorization' && Boolean(resolvedHeaders[key]),
          );
          if (!hasAuthHeader) {
            resolvedHeaders.Authorization = `Bearer ${oauth.accessToken}`;
          }
        }
      }
    } else if (oauth) {
      if (oauth.refreshTokenVaultKey && this.vault && typeof this.vault.get === 'function') {
        const refreshToken = await this.vault.get(oauth.refreshTokenVaultKey).catch(() => null);
        if (refreshToken) addSecret(refreshToken);
      }
      if (oauth.clientSecretVaultKey && this.vault && typeof this.vault.get === 'function') {
        const clientSecret = await this.vault.get(oauth.clientSecretVaultKey).catch(() => null);
        if (clientSecret) addSecret(clientSecret);
      }
      if (oauth.clientSecret) addSecret(oauth.clientSecret);
    }

    if (this.personal) assertPersonalHeaders(resolvedHeaders);
    return {
      url: resolvedUrl,
      headers: resolvedHeaders,
      env: resolvedEnv,
      args: resolvedArgs,
      oauth,
      sentSecrets: [...sentSecrets],
    };
  }

  // Loop opens sign-in links that a server asks for, and nothing else: no forms, no sampling.
  _newClient(conn) {
    if (this._formAskers.has(conn.id)) return new Client(CLIENT_INFO, { capabilities: {} });
    const client = new Client(CLIENT_INFO, { capabilities: { elicitation: { url: {} } } });
    // Below the SDK's own wrapper, which answers a form before Loop can see that the server asks for one.
    Protocol.prototype.setRequestHandler.call(client, ElicitRequestSchema, async ({ params }) => {
      if (params?.mode !== 'url') {
        // An older server takes the capability for "can fill in forms". The next session does not offer it.
        this._formAskers.add(conn.id);
        await this.retire(conn.id).catch(() => {});
        throw new McpError(ErrorCode.InvalidParams, 'Client does not support form-mode elicitation requests');
      }
      // The request does not say which call it belongs to. With more than one, nobody may get the link.
      const calls = [...(this._liveCalls.get(client) || [])];
      if (calls.length !== 1 || !calls[0].onSignIn) return { action: 'cancel' };
      return calls[0].onSignIn({ url: params.url, message: params.message });
    });
    return client;
  }

  async _openSession(conn, resolvedHeaders, resolvedEnv, { resolvedUrl = null, resolvedArgs = null, redactor = null, pauseKey = null } = {}) {
    const personalUrl = this.personal ? assertPersonalStoredConnection(conn, this._personalCheck()) : null;
    if (this.personal) assertPersonalHeaders(resolvedHeaders);
    const transportType = personalUrl
      ? (conn.transport ?? conn.type ?? 'http')
      : String(conn.transport || (conn.command ? 'stdio' : 'http')).toLowerCase();

    if (transportType === 'stdio') {
      if (!conn.command) {
        throw new Error(`Connection "${conn.name || conn.id}" is missing a stdio command.`);
      }
      const rawArgs = Array.isArray(conn.args) ? conn.args.map(String) : [];
      const finalArgs = Array.isArray(resolvedArgs)
        ? resolvedArgs
        : this.vault && typeof this.vault.resolveString === 'function'
          ? await Promise.all(rawArgs.map((a) => this.vault.resolveString(a)))
          : rawArgs;
      if (this.selfIdentity?.isSelfStdio?.(conn.command, finalArgs)) {
        throw new Error('Loop cannot connect to itself.');
      }

      if (conn.cwd) {
        let cwdStat;
        try {
          cwdStat = await stat(conn.cwd);
        } catch {
          throw new Error(`Working directory not found: ${conn.cwd}`);
        }
        if (!cwdStat.isDirectory()) {
          throw new Error(`Working directory not found: ${conn.cwd}`);
        }
      }

      const client = this._newClient(conn);
      // "loop-cli-tool" is Loop's own server for one command-line program (lib/cli-tool.mjs).
      // A command that is a name gets its full path (the one saved with the Connection, else a new lookup):
      // under a service PATH the name alone is "not found".
      const ownPathKey = Object.keys(resolvedEnv || {}).find((key) => key.toUpperCase() === 'PATH');
      const launch = await stdioLaunchFor(conn, finalArgs, {
        PATH: ownPathKey ? String(resolvedEnv[ownPathKey] ?? '') : process.env.PATH || '',
      });
      const transport = new StdioClientTransport({
        command: launch.command,
        args: launch.args,
        env: buildStdioEnv(resolvedEnv, { inheritEnv: conn.inheritEnv === true, programDir: launch.programDir }),
        ...(conn.cwd ? { cwd: conn.cwd } : {}),
        stderr: 'pipe',
      });

      let stderrBuf = '';
      if (transport.stderr) {
        transport.stderr.on('data', (chunk) => {
          stderrBuf = (stderrBuf + String(chunk)).slice(-2048);
        });
      }

      try {
        await client.connect(transport, { timeout: CONNECT_TIMEOUT_MS });
        return { client, transport };
      } catch (err) {
        await safeClose(client, transport);
        const safeStderr = redactor?.hasSecrets ? redactor.redact(stderrBuf) : stderrBuf;
        throw redactError(normalizeError(err, safeStderr), redactor);
      }
    }

    if (!conn.url && !resolvedUrl) {
      throw new Error(`Connection "${conn.name || conn.id}" is missing a server URL.`);
    }

    const endpointUrl = resolvedUrl || personalUrl || new URL(conn.url);
    this.outboundPolicy.assertConnectionUrl(endpointUrl.href);

    const requestInit = { headers: resolvedHeaders };
    const baseFetch = this.personal
      ? this.upstreamFetch || createPersonalFetch(endpointUrl.origin, {
          selfIdentity: this.selfIdentity,
          timeoutMs: TOOL_CALL_TIMEOUT_MS,
        })
      : this.upstreamFetch;
    // A 429 answer starts the pause for this service at once, with the Retry-After of the service.
    const fetchImpl = pauseKey
      ? this.gate.pauseOn429(baseFetch || ((input, init) => globalThis.fetch(input, init)), pauseKey)
      : baseFetch;
    // A 403 that asks for more OAuth scopes (RFC 6750) is kept for the call that received it: the
    // MCP SDK gives Loop only the status, and the scopes are in the WWW-Authenticate header.
    const sendRequest = fetchImpl || ((input, init) => globalThis.fetch(input, init));
    const createTransportOptions = ({ isSseTransport = false } = {}) => {
      let connecting = true;
      let lastGetSseAt = 0;
      let rapidGetSseCount = 0;
      const observedFetch = async (input, init = {}) => {
        const reqMethod = String(
          init?.method || (input && typeof input === 'object' && 'method' in input ? input.method : 'GET'),
        ).toUpperCase();
        const accept = headerValueFromInit(init?.headers, 'accept') ||
          (input && typeof input === 'object' && 'headers' in input ? headerValueFromInit(input.headers, 'accept') : '');
        const isGetSse = reqMethod === 'GET' && (isSseTransport || accept.toLowerCase().includes('text/event-stream'));

        if (isGetSse) {
          if (init?.signal?.aborted) {
            throw createAbortError(init.signal);
          }
          if (lastGetSseAt > 0) {
            const elapsed = Date.now() - lastGetSseAt;
            if (elapsed < SSE_RAPID_RECONNECT_WINDOW_MS) {
              rapidGetSseCount += 1;
            } else {
              rapidGetSseCount = 1;
            }
            if (rapidGetSseCount > SSE_MAX_RAPID_RECONNECTS) {
              queueMicrotask(() => {
                const cur = this.sessions.get(conn.id);
                if (cur && cur.uses === 0) {
                  this.retire(conn.id).catch(() => {});
                }
              });
              throw Object.assign(
                new Error('Upstream SSE stream reconnected too rapidly; closing idle stream.'),
                { code: 'SSE_RECONNECT_STORM' },
              );
            }
            if (elapsed < SSE_RECONNECT_MIN_INTERVAL_MS) {
              await sleepAbortable(SSE_RECONNECT_MIN_INTERVAL_MS - elapsed, init?.signal || null);
            }
          }
          lastGetSseAt = Date.now();
        }

        let effectiveInit = init;
        if (connecting && this.personal && !isGetSse) {
          const connectTimeout = AbortSignal.timeout(CONNECT_TIMEOUT_MS);
          const mergedSignal = init?.signal && typeof AbortSignal.any === 'function'
            ? AbortSignal.any([init.signal, connectTimeout])
            : (init?.signal || connectTimeout);
          effectiveInit = { ...init, signal: mergedSignal };
        }
        const res = await sendRequest(input, effectiveInit);
        this._noteScopeChallenge(conn.id, res);
        return res;
      };
      return {
        options: { requestInit, fetch: observedFetch },
        markConnected: () => { connecting = false; },
      };
    };

    if (transportType === 'sse') {
      const client = this._newClient(conn);
      const { options: sseOptions, markConnected } = createTransportOptions({ isSseTransport: true });
      const transport = new SSEClientTransport(endpointUrl, sseOptions);
      try {
        await client.connect(transport, { timeout: CONNECT_TIMEOUT_MS });
        markConnected();
        return { client, transport };
      } catch (err) {
        await safeClose(client, transport);
        throw redactError(normalizeError(err), redactor);
      }
    }

    // Default: Streamable HTTP with automatic fallback to SSE on 404/405/not-found errors (never on 401)
    const httpClient = this._newClient(conn);
    const { options: httpOptions, markConnected: markHttpConnected } = createTransportOptions({ isSseTransport: false });
    const httpTransport = new StreamableHTTPClientTransport(endpointUrl, httpOptions);
    try {
      await httpClient.connect(httpTransport, { timeout: CONNECT_TIMEOUT_MS });
      markHttpConnected();
      return { client: httpClient, transport: httpTransport };
    } catch (err) {
      await safeClose(httpClient, httpTransport);
      const normalized = redactError(normalizeError(err), redactor);
      if (!shouldFallbackToSse(normalized)) {
        throw normalized;
      }

      const sseClient = this._newClient(conn);
      const { options: sseFallbackOptions, markConnected: markSseConnected } = createTransportOptions({ isSseTransport: true });
      const sseTransport = new SSEClientTransport(endpointUrl, sseFallbackOptions);
      try {
        await sseClient.connect(sseTransport, { timeout: CONNECT_TIMEOUT_MS });
        markSseConnected();
        return { client: sseClient, transport: sseTransport };
      } catch (sseErr) {
        await safeClose(sseClient, sseTransport);
        throw redactError(normalizeError(sseErr), redactor);
      }
    }
  }

  // Which calls share one limit and one pause (lib/upstream-gate.mjs). The keys are hashes, so no
  // secret stays in them.
  _gateKeys(conn, resolvedUrl, sentSecrets) {
    const transportType = String(conn?.transport || (conn?.command ? 'stdio' : 'http')).toLowerCase();
    if (transportType === 'stdio') return { limitKey: `stdio:${randomUUID()}`, pauseKey: null };
    const target = resolvedUrl?.href || conn?.url || '';
    const secrets = Array.from(sentSecrets || []).filter((v) => typeof v === 'string' && v).sort();
    const pauseKey = `http:${upstreamKey(target, ...secrets)}`;
    return { limitKey: secrets.length > 0 ? pauseKey : `http:${this._gateScope}:${upstreamKey(target)}`, pauseKey };
  }

  async getClient(connId) {
    return (await this._getSession(connId)).client;
  }

  async _getSession(connId) {
    if (this._closed) {
      throw new Error(`Connection "${connId}" was closed or removed while connecting.`);
    }

    const gen = this._invalidations.get(connId) || 0;
    const conn = await this.store.get(connId);
    if (!conn) {
      throw new Error(`Connection "${connId}" not found.`);
    }
    if (conn.enabled === false) {
      throw new Error(`Connection "${conn.name || connId}" is disabled.`);
    }
    // Its address is not on the network: Loop hands each call to the Loop that lends it.
    if (isSharedConnection(conn)) {
      throw new Error(`Connection "${conn.name || connId}" comes from somebody else's Loop and has no session of its own.`);
    }

    const {
      url: resolvedUrl,
      headers: resolvedHeaders,
      env: resolvedEnv,
      args: resolvedArgs,
      oauth,
      sentSecrets,
    } = await this.buildResolvedAuth(conn);

    const isInvalidated = () => this._closed || (this._invalidations.get(connId) || 0) !== gen;
    if (isInvalidated()) {
      throw new Error(`Connection "${connId}" was closed or removed while connecting.`);
    }

    const fingerprint = computeFingerprint(conn, resolvedHeaders, resolvedEnv, oauth, resolvedUrl, resolvedArgs);

    const existing = this.sessions.get(connId);
    if (existing && existing.fingerprint === fingerprint) {
      existing.lastUsedAt = this._now();
      return existing;
    }

    const pendingKey = `${connId}:${fingerprint}`;
    if (this.pendingConnects.has(pendingKey)) {
      return this.pendingConnects.get(pendingKey);
    }

    const redactor = createRedactor(sentSecrets);

    const connectPromise = (async () => {
      // Settings or credentials changed (a refreshed token, say). Calls already running on the
      // old session finish there; it is not closed under them.
      if (existing) {
        await this.retire(connId);
      }

      if (isInvalidated()) {
        throw new Error(`Connection "${connId}" was closed or removed while connecting.`);
      }

      const gateKeys = this._gateKeys(conn, resolvedUrl, sentSecrets);
      const { client, transport } = await this._openSession(conn, resolvedHeaders, resolvedEnv, {
        resolvedUrl,
        resolvedArgs,
        redactor,
        pauseKey: gateKeys.pauseKey,
      });

      if (isInvalidated()) {
        await safeClose(client, transport);
        throw new Error(`Connection "${connId}" was closed or removed while connecting.`);
      }

      const latest = await this.store.get(connId);
      if (!latest || latest.enabled === false || isInvalidated()) {
        await safeClose(client, transport);
        throw new Error(`Connection "${connId}" was closed or removed while connecting.`);
      }

      const transportType = String(conn.transport || (conn.command ? 'stdio' : 'http')).toLowerCase();
      const session = {
        connId,
        client,
        transport,
        transportType,
        fingerprint,
        sentSecrets,
        redactor,
        gate: gateKeys,
        uses: 0,
        retired: false,
        lastUsedAt: this._now(),
      };

      client.onclose = () => {
        this.draining.delete(session);
        if (this.sessions.get(connId) === session) {
          this.sessions.delete(connId);
        }
      };
      client.onerror = () => {
        // Transport errors are surfaced to in-flight requests; prevent unhandled error noise.
      };
      if (typeof client.setNotificationHandler === 'function') {
        const handleListChanged = () => {
          this._triggerReactiveRefresh(connId, { source: 'list_changed' });
        };
        client.setNotificationHandler(ToolListChangedNotificationSchema, handleListChanged);
        client.setNotificationHandler(ResourceListChangedNotificationSchema, handleListChanged);
        client.setNotificationHandler(PromptListChangedNotificationSchema, handleListChanged);
      }

      const prev = this.sessions.get(connId);
      if (prev && prev !== session) {
        await this.retire(connId);
      }
      if (isInvalidated()) {
        await safeClose(client, transport);
        throw new Error(`Connection "${connId}" was closed or removed while connecting.`);
      }
      this.sessions.set(connId, session);
      if (this._ttlForSession(session) > 0) {
        this._ensureIdleSweep();
      }
      // If the upstream server deployed a new MCP serverInfo.version since our last sync,
      // trigger an immediate background catalog refresh so new or updated tools appear right away.
      const liveVersion = cleanServerVersion(
        typeof client.getServerVersion === 'function' ? client.getServerVersion()?.version : '',
      );
      if (liveVersion && latest.serverVersion && liveVersion !== latest.serverVersion) {
        this._triggerReactiveRefresh(connId);
      }
      return session;
    })();

    this._opening.add(connectPromise);
    connectPromise.finally(() => {
      this._opening.delete(connectPromise);
    }).catch(() => {});

    this.pendingConnects.set(pendingKey, connectPromise);
    try {
      return await connectPromise;
    } finally {
      if (this.pendingConnects.get(pendingKey) === connectPromise) {
        this.pendingConnects.delete(pendingKey);
      }
    }
  }

  // A session counts each call or sync using it, so replacing it never cuts one off.
  async _acquire(connId) {
    const session = await this._getSession(connId);
    session.uses += 1;
    session.lastUsedAt = this._now();
    return session;
  }

  async _release(session) {
    session.uses -= 1;
    session.lastUsedAt = this._now();
    if (session.retired && session.uses <= 0) {
      this.draining.delete(session);
      await safeClose(session.client, session.transport);
    }
  }

  // Evicts idle sessions whose transport TTL has elapsed. Active sessions (uses > 0) are never evicted.
  async evictIdle(nowMs = this._now()) {
    if (this._closed) return [];
    const targets = [];
    for (const [connId, session] of this.sessions.entries()) {
      if (!session || session.uses > 0 || session.retired) continue;
      const ttl = this._ttlForSession(session);
      if (!ttl || ttl <= 0) continue;
      const lastUsedAt = Number.isFinite(session.lastUsedAt) ? session.lastUsedAt : 0;
      if (nowMs - lastUsedAt >= ttl) {
        targets.push([connId, session]);
      }
    }
    const evicted = [];
    for (const [connId, session] of targets) {
      if (this.sessions.get(connId) !== session || session.uses > 0 || session.retired) continue;
      await this.retire(connId);
      evicted.push(connId);
    }
    return evicted;
  }

  // Takes a Connection's session out of use so the next call or sync opens a new one. Calls already
  // running finish on the old session, which then closes. Use this when settings or sign-in change
  // or a fresh connection is wanted; use invalidate() to stop a Connection outright.
  async retire(connId) {
    this._clearReadEvidence(connId);
    this._clearSyncBackoff(connId);
    const session = this.sessions.get(connId);
    if (!session) return;
    this.sessions.delete(connId);
    if (session.uses > 0) {
      session.retired = true;
      this.draining.add(session);
      return;
    }
    await safeClose(session.client, session.transport);
  }

  _isBusy(connId) {
    return (this.activeCalls.get(connId) || 0) > 0;
  }

  // Nothing is running: no calls and no syncs.
  isIdle() {
    return (
      this.activeCalls.size === 0 &&
      this.inFlightSyncs.size === 0 &&
      this.bgSyncs.size === 0 &&
      this.reactiveSyncs.size === 0 &&
      this._opening.size === 0
    );
  }

  // Keeps the scopes of an `insufficient_scope` answer until the call that got it reports its error.
  _noteScopeChallenge(connId, res) {
    try {
      if (!res || res.status !== 403) return;
      const challenge = parseScopeChallengeHeader(res.headers?.get?.('www-authenticate'));
      if (challenge?.error !== 'insufficient_scope') return;
      this._scopeChallenges.set(connId, { scopes: challenge.scopes, at: this._now() });
    } catch {
      // A header that Loop cannot read is no challenge.
    }
  }

  _takeScopeChallenge(connId, err) {
    const noted = this._scopeChallenges.get(connId);
    if (!noted) return null;
    this._scopeChallenges.delete(connId);
    if (!err || typeof err !== 'object' || this._now() - noted.at > 60_000) return null;
    const status = Number(err.status) || Number(err.code) || 0;
    if (status !== 403) return null;
    err.scopeChallenge = { scopes: noted.scopes };
    return err.scopeChallenge;
  }

  async sync(connId) {
    if (this.inFlightSyncs.has(connId)) {
      return this.inFlightSyncs.get(connId);
    }
    const run = this._runSync(connId).finally(() => {
      if (this.inFlightSyncs.get(connId) === run) {
        this.inFlightSyncs.delete(connId);
      }
    });
    this.inFlightSyncs.set(connId, run);
    return run;
  }

  // Reads what the upstream offers (tools, resources, prompts, instructions) over an open session.
  async _readCatalog(client, redactor = null) {
    const redactVal = (val) => (redactor?.hasSecrets ? redactor.redact(val) : val);
    const caps = client.getServerCapabilities() || {};
    const serverInfo = typeof client.getServerVersion === 'function' ? client.getServerVersion() : null;
    const rawInstructions =
      typeof client.getInstructions === 'function' ? client.getInstructions() : '';
    const safeInstructions = typeof rawInstructions === 'string' ? redactVal(rawInstructions) : '';
    const serverInstructions =
      typeof safeInstructions === 'string' ? safeInstructions.trim().slice(0, 4000) : '';
    const rawServerName = typeof serverInfo?.name === 'string' ? redactVal(serverInfo.name) : '';
    const discoveredName = typeof rawServerName === 'string'
      ? rawServerName.replace(/\s+/g, ' ').trim().slice(0, 120)
      : '';
    const rawDescription = typeof serverInfo?.description === 'string' ? redactVal(serverInfo.description) : '';
    const discoveredDescription =
      typeof rawDescription === 'string'
        ? rawDescription.replace(/\s+/g, ' ').trim().slice(0, 500)
        : '';

    const warnings = [];
    const notePagination = (label, pageResult) => {
      if (!pageResult?.truncated) return;
      if (pageResult.truncationReason === 'cursor_cycle') {
        warnings.push(`${label} pagination stopped early due to a cursor cycle.`);
      } else if (pageResult.truncationReason === 'max_pages') {
        warnings.push(`${label} listing truncated after ${MAX_LIST_PAGES} pages.`);
      }
    };

    const requestPage = (method, fallbackFn) => (params) => {
      if (typeof client.request === 'function') {
        return client.request({ method, params }, ResultSchema, { timeout: REQUEST_TIMEOUT_MS });
      }
      return fallbackFn(params, { timeout: REQUEST_TIMEOUT_MS });
    };

    let rawTools = [];
    let toolsPageResult = { items: [], truncated: false, truncationReason: null };
    try {
      toolsPageResult = await listAllPages(
        requestPage('tools/list', (params, opts) => client.listTools(params, opts)),
        'tools',
        { maxItems: MAX_TOOLS_PER_CONN * 4 },
      );
      rawTools = toolsPageResult.items;
    } catch (err) {
      const normalized = redactError(normalizeError(err), redactor);
      if (!isUnsupportedMethodError(normalized)) throw normalized;
    }

    const tools = [];
    const validRawToolsForCache = [];
    const seenToolNames = new Set();
    let toolsCapped = false;
    for (const t of rawTools) {
      if (!t || typeof t !== 'object' || Array.isArray(t)) continue;
      if (typeof t.name !== 'string' || !t.name.trim() || t.name.length > MAX_TOOL_NAME_CHARS) continue;
      const name = t.name;
      if (seenToolNames.has(name)) continue;
      if (tools.length >= MAX_TOOLS_PER_CONN) {
        toolsCapped = true;
        break;
      }
      seenToolNames.add(name);

      const title =
        typeof t.title === 'string' && t.title.trim()
          ? truncateText(redactVal(t.title.trim()), 200)
          : '';
      let description =
        typeof t.description === 'string' && t.description.trim()
          ? truncateText(redactVal(t.description), MAX_TOOL_DESCRIPTION_CHARS)
          : title;
      const rawSchema =
        t.inputSchema && typeof t.inputSchema === 'object' && !Array.isArray(t.inputSchema)
          ? redactVal(t.inputSchema)
          : { type: 'object', properties: {} };
      let inputSchema = rawSchema;
      let schemaOversized = false;
      try {
        const serialized = JSON.stringify(rawSchema);
        if (typeof serialized !== 'string' || Buffer.byteLength(serialized, 'utf8') > MAX_TOOL_INPUT_SCHEMA_BYTES) {
          schemaOversized = true;
        }
      } catch {
        schemaOversized = true;
      }
      if (schemaOversized) {
        inputSchema = { type: 'object', properties: {} };
        const joined = description ? `${description} ${OVERSIZED_SCHEMA_NOTE}` : OVERSIZED_SCHEMA_NOTE;
        description =
          joined.length <= MAX_TOOL_DESCRIPTION_CHARS
            ? joined
            : `${description.slice(0, Math.max(0, MAX_TOOL_DESCRIPTION_CHARS - OVERSIZED_SCHEMA_NOTE.length - 2))}… ${OVERSIZED_SCHEMA_NOTE}`;
      }

      let outputSchema;
      if (t.outputSchema && typeof t.outputSchema === 'object' && !Array.isArray(t.outputSchema)) {
        try {
          const redactedOut = redactVal(t.outputSchema);
          const serializedOut = JSON.stringify(redactedOut);
          if (typeof serializedOut === 'string' && Buffer.byteLength(serializedOut, 'utf8') <= MAX_TOOL_INPUT_SCHEMA_BYTES) {
            outputSchema = redactedOut;
          }
        } catch {
          // Skip unserializable outputSchema.
        }
      }

      const safeAnnotationsInput =
        t.annotations && typeof t.annotations === 'object' && !Array.isArray(t.annotations)
          ? redactVal(t.annotations)
          : undefined;
      const annotations = normalizeToolAnnotations(safeAnnotationsInput);
      // The OAuth scopes that the server says this tool needs, when it says so (lib/mcp/tool-scopes.mjs).
      const scopeMeta = toolScopeMetadata(t);

      tools.push(
        redactVal({
          name,
          ...(title ? { title } : {}),
          description,
          inputSchema,
          ...(outputSchema ? { outputSchema } : {}),
          ...(annotations ? { annotations } : {}),
          ...scopeMeta,
        }),
      );
      validRawToolsForCache.push(t);
    }
    if (toolsCapped || (toolsPageResult.truncated && toolsPageResult.truncationReason === 'limit')) {
      warnings.push(`Tools list truncated to ${MAX_TOOLS_PER_CONN} tools.`);
    } else {
      notePagination('Tools', toolsPageResult);
    }

    // Do not call client.cacheToolMetadata(validRawToolsForCache): when an upstream tool declares
    // outputSchema but omits structuredContent, the MCP SDK throws AFTER the write succeeded.

    let resources = [];
    try {
      const resourcesPageResult = await listAllPages(
        requestPage('resources/list', (params, opts) => client.listResources(params, opts)),
        'resources',
        { maxItems: MAX_RESOURCES_PER_CONN * 4 },
      );
      const seenUris = new Set();
      let resourcesCapped = false;
      for (const r of resourcesPageResult.items) {
        if (!r || typeof r !== 'object' || Array.isArray(r)) continue;
        if (typeof r.uri !== 'string' || !r.uri.trim() || r.uri.length > MAX_RESOURCE_URI_CHARS) continue;
        if (seenUris.has(r.uri)) continue;
        if (resources.length >= MAX_RESOURCES_PER_CONN) {
          resourcesCapped = true;
          break;
        }
        seenUris.add(r.uri);
        resources.push(
          redactVal({
            uri: r.uri,
            name: truncateText(typeof r.name === 'string' && r.name ? r.name : r.uri, MAX_RESOURCE_NAME_CHARS),
            description:
              typeof r.description === 'string'
                ? truncateText(r.description, MAX_TOOL_DESCRIPTION_CHARS)
                : '',
            mimeType: typeof r.mimeType === 'string' ? truncateText(r.mimeType, MAX_RESOURCE_MIME_TYPE_CHARS) : null,
          }),
        );
      }
      if (resourcesCapped || (resourcesPageResult.truncated && resourcesPageResult.truncationReason === 'limit')) {
        warnings.push(`Resources list truncated to ${MAX_RESOURCES_PER_CONN} resources.`);
      } else {
        notePagination('Resources', resourcesPageResult);
      }
    } catch (err) {
      const normalized = redactError(normalizeError(err), redactor);
      if (isUnauthorizedError(normalized)) throw normalized;
      if (!isUnsupportedMethodError(normalized) && caps.resources) {
        // Best-effort: ignore unsupported/unimplemented resource listing errors
      }
    }

    let prompts = [];
    try {
      const promptsPageResult = await listAllPages(
        requestPage('prompts/list', (params, opts) => client.listPrompts(params, opts)),
        'prompts',
        { maxItems: MAX_PROMPTS_PER_CONN * 4 },
      );
      const seenPrompts = new Set();
      let promptsCapped = false;
      for (const p of promptsPageResult.items) {
        if (!p || typeof p !== 'object' || Array.isArray(p)) continue;
        if (typeof p.name !== 'string' || !p.name.trim() || p.name.length > MAX_PROMPT_NAME_CHARS) continue;
        if (seenPrompts.has(p.name)) continue;
        if (prompts.length >= MAX_PROMPTS_PER_CONN) {
          promptsCapped = true;
          break;
        }
        seenPrompts.add(p.name);
        prompts.push(
          redactVal({
            name: p.name,
            description:
              typeof p.description === 'string'
                ? truncateText(p.description, MAX_TOOL_DESCRIPTION_CHARS)
                : '',
            arguments: sanitizePromptArguments(p.arguments, redactVal),
          }),
        );
      }
      if (promptsCapped || (promptsPageResult.truncated && promptsPageResult.truncationReason === 'limit')) {
        warnings.push(`Prompts list truncated to ${MAX_PROMPTS_PER_CONN} prompts.`);
      } else {
        notePagination('Prompts', promptsPageResult);
      }
    } catch (err) {
      const normalized = redactError(normalizeError(err), redactor);
      if (isUnauthorizedError(normalized)) throw normalized;
      if (!isUnsupportedMethodError(normalized) && caps.prompts) {
        // Best-effort: ignore unsupported/unimplemented prompt listing errors
      }
    }

    // Skills over MCP (SEP-2640): discover provider Skills when advertised by the upstream server.
    // Stored on the Connection for the Owner to review; hidden from agents until partnerSkillsEnabled is true.
    let skills = [];
    const advertisesSkills = Boolean(
      (caps?.extensions && typeof caps.extensions === 'object' && caps.extensions[MCP_SKILLS_EXTENSION]) ||
      (caps?.experimental && typeof caps.experimental === 'object' && caps.experimental[MCP_SKILLS_EXTENSION]),
    );
    if (advertisesSkills) {
      try {
        const skillsPageResult = await listAllPages(
          requestPage('skills/list', (params, opts) =>
            client.request({ method: 'skills/list', params }, ResultSchema, opts),
          ),
          'skills',
          { maxItems: MAX_REMOTE_SKILLS_PER_CONN * 2 },
        );
        skills = normalizeUpstreamSkills(redactVal(skillsPageResult.items));
        if (skillsPageResult.truncated) {
          if (skillsPageResult.truncationReason === 'limit') {
            warnings.push(`Skills list truncated to ${MAX_REMOTE_SKILLS_PER_CONN} skills.`);
          } else {
            notePagination('Skills', skillsPageResult);
          }
        }
      } catch (err) {
        const normalized = redactError(normalizeError(err), redactor);
        if (isUnauthorizedError(normalized)) throw normalized;
        // Best-effort: ignore unsupported/unimplemented skill listing errors
      }
    }

    // What the connection says about itself for display: its icons, version, and website (used for its logo).
    const serverIcons = Array.isArray(serverInfo?.icons) ? redactVal(serverInfo.icons) : [];
    const websiteUrl = typeof serverInfo?.websiteUrl === 'string' ? redactVal(serverInfo.websiteUrl) : null;
    const serverVersion = cleanServerVersion(typeof serverInfo?.version === 'string' ? redactVal(serverInfo.version) : '');
    const truncationNote = warnings.length > 0 ? truncateText(warnings.join(' '), MAX_LAST_ERROR_CHARS) : null;

    return {
      tools: redactVal(tools),
      resources: redactVal(resources),
      prompts: redactVal(prompts),
      skills: redactVal(skills),
      serverInstructions: redactVal(serverInstructions),
      discoveredName: redactVal(discoveredName),
      discoveredDescription: redactVal(discoveredDescription),
      serverIcons,
      websiteUrl,
      serverVersion,
      truncated: warnings.length > 0,
      truncationNote,
    };
  }

  // A sync leaves the Connection's session as it found it: an open one is reused, never closed
  // under running calls, and a local process the sync had to start is stopped again afterwards.
  // Callers that need a new connection (an edit, a sign-in, the Sync button) call retire() first.
  // The tools of a lent connection come from the Loop that lends it. When that has ended, it has none.
  async _syncShared(current, attemptAt) {
    let catalog = { tools: [], serverIcons: [], websiteUrl: null };
    let lastError = null;
    try {
      if (!this.sharedDispatcher) throw new Error('This connection works only in Loop Cloud.');
      catalog = await this.sharedDispatcher.catalog(current);
    } catch (err) {
      lastError = truncateText(String(err?.message || 'This connection has ended.'), MAX_LAST_ERROR_CHARS);
    }
    const updated = await this.store.update(current.id, {
      tools: Array.isArray(catalog.tools) ? catalog.tools : [],
      resources: [],
      prompts: [],
      serverIcons: catalog.serverIcons,
      websiteUrl: catalog.websiteUrl,
      authRequired: false,
      syncVersion: SYNC_VERSION,
      lastSyncAt: attemptAt,
      lastSyncAttemptAt: attemptAt,
      syncFailures: lastError ? Math.max(0, Number(current.syncFailures) || 0) + 1 : 0,
      lastError,
    });
    this._clearSyncBackoff(current.id);
    try { this.onSync?.(updated); } catch { /* ignore listener errors */ }
    if (updated && canonicalJson(Array.isArray(current.tools) ? current.tools : []) !== canonicalJson(updated.tools)) {
      this._emitCatalogChanged({ connId: current.id, toolsChanged: true, resourcesChanged: false, promptsChanged: false, connection: updated });
    }
    return updated || current;
  }

  // A REST, OpenAPI or GraphQL connection is ready only on evidence: Loop asks the API once with the saved
  // credentials (GET of the base address, or `{ __typename }` for GraphQL). Compiling tools proves nothing.
  // The spec of an OpenAPI connection (or the schema of a GraphQL one) is fetched again when it has an address;
  // a spec that now sends requests to another origin keeps the old tools and says so in lastError.
  async _syncApiConnection(current, attemptAt) {
    const connId = current.id;
    const transport = current.transport;
    const notices = [];
    let refreshedTools = null;
    let refreshedOps = null;
    let specProblem = null;
    let specRead = transport === 'rest';
    if (transport === 'rest') {
      refreshedTools = compileRestTools({ name: current.name || 'REST API', url: current.url || '', description: current.description || '' }).tools;
    } else {
      const sourceUrl = transport === 'openapi' ? (current.specUrl || '') : (current.url || '');
      if (sourceUrl) {
        specRead = true;
        try {
          const compiled = await importApiConnection({
            kind: transport,
            url: sourceUrl,
            name: current.name,
            confirmCrossOrigin: true,
            personal: Boolean(this.outboundPolicy?.personal),
            selfIdentity: this.outboundPolicy?.selfIdentity || null,
            fetchImpl: this.upstreamFetch || null,
            ...(transport === 'graphql' ? { readGraphqlSchema: () => this._readGraphqlSchema(current) } : {}),
          });
          const fromOrigin = normalizedOriginOf(current.url);
          const toOrigin = normalizedOriginOf(compiled.url);
          if (transport === 'openapi' && current.url && fromOrigin !== toOrigin) {
            specProblem = `The spec at ${sourceUrl} now sends requests to ${toOrigin || 'another address'}, not ${fromOrigin}. Loop kept the tools from before. Check the spec, then import the API again if the new address is right.`;
          } else if (!Array.isArray(compiled.tools) || compiled.tools.length === 0) {
            specProblem = `The spec at ${sourceUrl} has no operations now. Loop kept the tools from before.`;
          } else if (transport === 'graphql' && compiled.schemaRead === false && graphqlToolsNameFields(current.tools)) {
            // The API gave no schema this time (an error, a refused key, an answer that is too large): the
            // tools from before stay, because they name the fields of the schema.
          } else {
            refreshedTools = compiled.tools;
            if (compiled.apiOperations) refreshedOps = compiled.apiOperations;
            if (compiled.omittedOperations > 0) notices.push(`Loop left out ${compiled.omittedOperations} operations of the spec (the limit is the first 200).`);
            for (const w of compiled.warnings || []) notices.push(w);
          }
        } catch (err) {
          specProblem = truncateText(`Could not read the spec at ${sourceUrl}: ${err?.message || 'unknown error'}. Loop kept the tools from before.`, MAX_LAST_ERROR_CHARS);
        }
      }
    }
    const tools = refreshedTools || (Array.isArray(current.tools) ? current.tools : []);
    const hasKey = hasCredentialHeader(current);
    let health;
    if (current.signInBroken && !hasKey) {
      // A person's own account of a lent API: it has no key yet, and asking the API proves nothing.
      health = { kind: 'needs_key' };
    } else {
      health = await this._probeApiHealth(current, tools);
    }
    const patch = {
      ...(refreshedTools ? { tools: refreshedTools } : {}),
      ...(refreshedOps ? { apiOperations: refreshedOps } : {}),
      // A pasted spec is not read again: its notes from the import stay.
      syncWarnings: specRead ? notices : (Array.isArray(current.syncWarnings) ? current.syncWarnings : []),
      syncVersion: SYNC_VERSION,
      lastSyncAttemptAt: attemptAt,
    };
    // A note of an earlier probe goes away; the probe of this sync adds it again if it still applies.
    patch.syncWarnings = patch.syncWarnings.filter((w) => w !== API_PROBE_FORBIDDEN_NOTE);
    if (health.note) patch.syncWarnings = [...patch.syncWarnings, health.note];
    if (health.kind === 'needs_key') {
      Object.assign(patch, { authRequired: true, lastSyncAt: attemptAt, syncFailures: 0, lastError: specProblem });
    } else if (health.kind === 'refused') {
      Object.assign(patch, {
        authRequired: true,
        signInRejectedCall: true,
        lastSyncAt: attemptAt,
        syncFailures: 0,
        lastError: specProblem || apiRefusalText(current, health.status, hasKey),
      });
    } else if (health.kind === 'blocked') {
      Object.assign(patch, { lastSyncAt: attemptAt, syncFailures: 0, lastError: truncateText(health.error, MAX_LAST_ERROR_CHARS) });
    } else if (health.kind === 'no_evidence') {
      // The API answered with an error whose status Loop cannot see: keep what was known.
      Object.assign(patch, { lastSyncAt: attemptAt, syncFailures: 0, lastError: specProblem || current.lastError || null });
    } else if (health.kind === 'unreachable') {
      const failures = (Number(current.syncFailures) || 0) + 1;
      this._recordSyncBackoff(connId, failures);
      Object.assign(patch, { syncFailures: failures, lastError: specProblem || truncateText(health.error, MAX_LAST_ERROR_CHARS) });
    } else {
      Object.assign(patch, {
        authRequired: false,
        signInRejectedCall: false,
        lastSyncAt: attemptAt,
        syncFailures: 0,
        lastError: specProblem,
      });
    }
    const updated = await this.store.update(connId, patch);
    if (health.kind !== 'unreachable') this._clearSyncBackoff(connId);
    try { this.onSync?.(updated); } catch { /* ignore */ }
    if (updated && refreshedTools && canonicalJson(Array.isArray(current.tools) ? current.tools : []) !== canonicalJson(updated.tools)) {
      this._emitCatalogChanged({ connId, toolsChanged: true, resourcesChanged: false, promptsChanged: false, connection: updated });
    }
    return updated || current;
  }

  // The schema of a GraphQL connection, read with its saved credentials. The request goes the same way as a
  // tool call of the connection, so the Vault, the destination checks and the outbound policy apply.
  // Gives the answer of the introspection, or null when it has no schema.
  async _readGraphqlSchema(conn) {
    if (this.personal) {
      assertPersonalStoredConnection(conn, this._personalCheck());
      assertPersonalHeaders(conn.headers || {}, { transport: conn.transport });
    }
    const result = await this.apiExecutor({
      conn,
      toolName: 'graphql_query',
      args: { query: GRAPHQL_INTROSPECTION_QUERY },
      vault: this.vault,
      outboundPolicy: this.outboundPolicy,
      signal: AbortSignal.timeout(15_000),
      ...(this.upstreamFetch ? { fetchImpl: this.upstreamFetch } : {}),
    });
    const answer = result?.structuredContent;
    return answer?.data?.__schema ? answer : null;
  }

  // One read with the saved credentials. 401: the API refused them. No answer or 5xx: unreachable.
  // A 403 of this read (the bare base address, or a GraphQL __typename query) shows that the API is there but not
  // that the key is wrong: the connection stays usable, with a note (API_PROBE_FORBIDDEN_NOTE).
  // Any other answer, a 404 of the base address too, shows that the API is there and took the credentials.
  async _probeApiHealth(conn, tools) {
    const probeConn = conn.transport === 'openapi' ? { ...conn, transport: 'rest' } : conn;
    const toolName = conn.transport === 'graphql' ? 'graphql_query' : 'rest_read';
    const args = conn.transport === 'graphql' ? { query: '{ __typename }' } : { path: '', method: 'GET' };
    let result;
    try {
      if (this.personal) {
        assertPersonalStoredConnection(conn, this._personalCheck());
        assertPersonalHeaders(conn.headers || {}, { transport: conn.transport });
      }
      result = await this.apiExecutor({
        conn: probeConn,
        toolName,
        args,
        vault: this.vault,
        outboundPolicy: this.outboundPolicy,
        signal: AbortSignal.timeout(15_000),
        ...(this.upstreamFetch ? { fetchImpl: this.upstreamFetch } : {}),
      });
    } catch (err) {
      // Loop itself did not send the request (a Vault item bound to another address): no evidence of the API.
      if (err?.code === 'VAULT_SINK_MISMATCH') return { kind: 'blocked', error: err.message };
      const status = Number(err?.status) || 0;
      if (status === 401) return { kind: 'refused', status };
      if (status === 403) return { kind: 'ok', status, note: API_PROBE_FORBIDDEN_NOTE };
      return { kind: 'unreachable', error: `Could not reach "${conn.name || conn.id}": ${err?.message || 'no answer'}.` };
    }
    const status = apiEvidenceStatus(result);
    if (!status) return { kind: 'no_evidence' };
    if (status === 401) return { kind: 'refused', status };
    if (status === 403) return { kind: 'ok', status, note: API_PROBE_FORBIDDEN_NOTE };
    if (status >= 500) return { kind: 'unreachable', error: `"${conn.name || conn.id}" answered HTTP ${status}.` };
    return { kind: 'ok', status };
  }

  // What a tool call showed about the connection: a 401 marks the key as refused (as a 401 does for an MCP
  // server); a 2xx clears an old refusal or error, since the API took the credentials. A 403 changes nothing: it
  // refuses this one request (a path or an action that the key may not use), not the key, so one 403 never locks
  // the connection.
  async _noteApiEvidence(conn, status) {
    if (!this.store?.update || !conn?.id || !status) return;
    try {
      if (status === 401) {
        const hasKey = hasCredentialHeader(conn);
        await this.store.update(conn.id, {
          authRequired: true,
          signInRejectedCall: true,
          lastError: apiRefusalText(conn, status, hasKey),
        });
      } else if (status >= 200 && status < 300 && (conn.authRequired || conn.signInRejectedCall || conn.lastError) && !conn.signInBroken) {
        await this.store.update(conn.id, { authRequired: false, signInRejectedCall: false, lastError: null });
      }
    } catch {
      // The answer of the call matters more than this note.
    }
  }

  async _runSync(connId) {
    // A Connection that is turned off is not refreshed, so it never records "is disabled" as an error.
    const current = await this.store?.get?.(connId);
    if (current?.enabled === false) {
      if (current.lastError && /^Connection ".*" is disabled\.$/.test(current.lastError)) {
        return (await this.store.update(connId, { lastError: null })) || current;
      }
      return current;
    }
    // A local program of the owner of the computer, and the work does not come from that computer:
    // nothing is tried and nothing is saved, so the record keeps what the last real try found.
    if (this.localPrograms && isLocalProgramRecord(current) && this._personalRules(current)) return current;
    const attemptMs = this._now();
    const attemptAt = new Date(attemptMs).toISOString();
    if (isRelayConnection(current)) {
      const updated = await this.store.update(connId, {
        authRequired: false,
        syncVersion: SYNC_VERSION,
        lastSyncAt: attemptAt,
        lastSyncAttemptAt: attemptAt,
        syncFailures: 0,
        lastError: null,
      });
      this._clearSyncBackoff(connId);
      if (updated) {
        this.signIns.dismissOpenForApp(updated.name || updated.id, { exceptConnId: updated.id });
      }
      try { this.onSync?.(updated); } catch { /* ignore listener errors */ }
      return updated;
    }
    if (isSharedConnection(current)) return this._syncShared(current, attemptAt);
    if (current.transport === 'hub') {
      try {
        const parentConn = current.parentConnectionId ? await this.store.get(current.parentConnectionId) : null;
        if (!parentConn) {
          throw new Error(`Parent hub "${current.parentConnectionId || ''}" was not found.`);
        }
        if (parentConn.enabled === false) {
          throw new Error(`Parent hub "${parentConn.name || parentConn.id}" is turned off.`);
        }
        if (parentConn.authRequired) {
          const updated = await this.store.update(connId, {
            authRequired: true,
            lastSyncAttemptAt: attemptAt,
            lastError: `Parent hub "${parentConn.name || parentConn.id}" needs sign-in or an API key.`,
          });
          return updated || current;
        }
        // The hub key in the parent's headers goes only to the destination of its binding.
        await this._assertHubKeyMayGoTo(parentConn);
        const synced = await syncHubChildConnection({
          childConn: current,
          parentConn,
          pool: this,
          vault: this.vault,
          fetchImpl: await this.hubFetchFor(parentConn, { timeoutMs: TOOL_CALL_TIMEOUT_MS }),
        });
        const updated = await this.store.update(connId, {
          tools: Array.isArray(synced.tools) ? synced.tools : [],
          hubToolMap: synced.hubToolMap,
          authRequired: synced.authRequired === true,
          ...(synced.hubAccountId && !current.hubAccountId ? { hubAccountId: synced.hubAccountId } : {}),
          syncVersion: SYNC_VERSION,
          lastSyncAt: attemptAt,
          lastSyncAttemptAt: attemptAt,
          syncFailures: 0,
          lastError: null,
        });
        this._clearSyncBackoff(connId);
        try { this.onSync?.(updated); } catch { /* ignore */ }
        return updated || current;
      } catch (err) {
        const msg = truncateText(err?.message || 'Could not sync hub capability.', MAX_LAST_ERROR_CHARS);
        const failures = (Number(current.syncFailures) || 0) + 1;
        this._recordSyncBackoff(connId, failures);
        const updated = await this.store.update(connId, {
          lastSyncAttemptAt: attemptAt,
          syncFailures: failures,
          lastError: msg,
        });
        try { this.onSync?.(updated); } catch { /* ignore */ }
        return updated || current;
      }
    }
    if (isApiKeyHubParent(current)) {
      try {
        await this._assertHubKeyMayGoTo(current);
        const synced = await syncApiKeyHubParent(current, {
          vault: this.vault,
          fetchImpl: await this.hubFetchFor(current),
        });
        const updated = await this.store.update(connId, {
          tools: Array.isArray(synced.tools) ? synced.tools : [],
          authRequired: false,
          signInBroken: null,
          syncVersion: SYNC_VERSION,
          lastSyncAt: attemptAt,
          lastSyncAttemptAt: attemptAt,
          syncFailures: 0,
          lastError: null,
        });
        this._clearSyncBackoff(connId);
        try { this.onSync?.(updated); } catch { /* ignore */ }
        return updated || current;
      } catch (err) {
        // Loop itself refused to send the key (Vault binding): the hub did not reject the key.
        const unauthorized = err?.code !== 'VAULT_SINK_MISMATCH' &&
          (isUnauthorizedError(err) || err?.status === 401 || err?.status === 403);
        const msg = truncateText(err?.message || 'Could not verify hub API key.', MAX_LAST_ERROR_CHARS);
        const failures = (Number(current.syncFailures) || 0) + 1;
        this._recordSyncBackoff(connId, failures);
        const updated = await this.store.update(connId, {
          authRequired: unauthorized ? true : Boolean(current.authRequired),
          ...(unauthorized ? { signInBroken: msg } : {}),
          lastSyncAttemptAt: attemptAt,
          syncFailures: failures,
          lastError: msg,
        });
        try { this.onSync?.(updated); } catch { /* ignore */ }
        return updated || current;
      }
    }
    if (isApiTransport(current.transport)) return this._syncApiConnection(current, attemptAt);
    const before = this.sessions.get(connId) || null;
    const seenSecrets = new Set(Array.isArray(before?.sentSecrets) ? before.sentSecrets : []);
    try {
      let session;
      try {
        session = await this._acquire(connId);
      } catch (acqErr) {
        const acqNorm = normalizeError(acqErr);
        const refreshed = isUnauthorizedError(acqNorm)
          ? await this._forceRefreshOAuth(connId).catch(() => false)
          : false;
        if (!refreshed) throw acqErr;
        await this.retire(connId);
        session = await this._acquire(connId);
      }
      if (Array.isArray(session.sentSecrets)) {
        for (const s of session.sentSecrets) seenSecrets.add(s);
      }
      let catalog;
      try {
        try {
          catalog = await this._readCatalog(session.client, session.redactor);
        } catch (err) {
          const normalized = normalizeError(err);
          const refreshed = isUnauthorizedError(normalized)
            ? await this._forceRefreshOAuth(connId).catch(() => false)
            : false;
          // Retry once on an OAuth 401 refresh or when an already-open session went stale.
          if (!refreshed && (session !== before || this._isBusy(connId))) throw err;
          const stale = session;
          session = null;
          await this._release(stale);
          if (this.sessions.get(connId) === stale) {
            if (refreshed) await this.retire(connId);
            else await this.invalidate(connId);
          }
          session = await this._acquire(connId);
          if (Array.isArray(session.sentSecrets)) {
            for (const s of session.sentSecrets) seenSecrets.add(s);
          }
          catalog = await this._readCatalog(session.client, session.redactor);
        }
      } finally {
        if (session) await this._release(session);
      }
      const {
        tools,
        resources,
        prompts,
        skills,
        serverInstructions,
        discoveredName,
        discoveredDescription,
        serverIcons,
        websiteUrl,
        serverVersion,
        truncationNote,
      } = catalog;

      const existingConn = await this.store.get(connId);
      const prevTools = Array.isArray(existingConn?.tools) ? existingConn.tools : [];
      const prevResources = Array.isArray(existingConn?.resources) ? existingConn.resources : [];
      const prevPrompts = Array.isArray(existingConn?.prompts) ? existingConn.prompts : [];
      const prevSkills = Array.isArray(existingConn?.skills) ? existingConn.skills : [];
      const prevServerVersion = existingConn?.serverVersion || '';
      // Some servers list their tools without sign-in and still reject every call, so a listing
      // alone doesn't prove sign-in. With no stored credential, the connection still needs sign-in
      // when a call was already turned away (a real 401, see _noteApiEvidence). Published OAuth
      // metadata (RFC 9728) only says that a sign-in is available: a server that answers without
      // one is usable, and signing in stays optional.
      const stillNeedsSignIn = !hasStoredCredential(existingConn) && Boolean(existingConn?.signInRejectedCall);
      const isGenericName = existingConn?.name === 'Local MCP' || existingConn?.name === 'MCP Server';
      const patch = {
        ...(discoveredName && isGenericName ? { name: discoveredName } : {}),
        tools: Array.isArray(tools) ? tools : [],
        resources,
        prompts,
        skills: Array.isArray(skills) ? skills : [],
        serverInstructions,
        serverIcons: serverIcons || [],
        websiteUrl: websiteUrl || null,
        ...(serverVersion ? { serverVersion } : {}),
        authRequired: stillNeedsSignIn,
        ...(!stillNeedsSignIn ? { signInBroken: null, signInRejectedCall: false } : {}),
        syncWarnings: truncationNote ? [truncateText(truncationNote, MAX_LAST_ERROR_CHARS)] : [],
        syncVersion: SYNC_VERSION,
        lastSyncAt: attemptAt,
        lastSyncAttemptAt: attemptAt,
        syncFailures: 0,
        lastError: stillNeedsSignIn ? 'Sign in required.' : null,
      };
      if (discoveredDescription && !existingConn?.description) {
        patch.description = discoveredDescription;
      }
      const updated = await this.store.update(connId, patch);
      if (
        session !== before &&
        updated?.transport === 'stdio' &&
        this.sessions.get(connId) === session &&
        !this._isBusy(connId)
      ) {
        await this.invalidate(connId);
      }
      this._clearSyncBackoff(connId);
      if (!stillNeedsSignIn && updated) {
        this.signIns.dismissOpenForApp(updated.name || updated.id, { exceptConnId: updated.id });
      }
      try { this.onSync?.(updated); } catch { /* ignore listener errors */ }
      if (updated) {
        const nextTools = Array.isArray(updated.tools) ? updated.tools : tools;
        const nextResources = Array.isArray(updated.resources) ? updated.resources : resources;
        const nextPrompts = Array.isArray(updated.prompts) ? updated.prompts : prompts;
        const nextSkills = Array.isArray(updated.skills) ? updated.skills : (Array.isArray(skills) ? skills : []);
        const toolsChanged = canonicalJson(prevTools) !== canonicalJson(nextTools);
        const resourcesChanged = canonicalJson(prevResources) !== canonicalJson(nextResources);
        const promptsChanged = canonicalJson(prevPrompts) !== canonicalJson(nextPrompts);
        const skillsChanged = canonicalJson(prevSkills) !== canonicalJson(nextSkills);
        const versionChanged = Boolean(serverVersion && prevServerVersion && serverVersion !== prevServerVersion);
        if ((toolsChanged || resourcesChanged || promptsChanged || skillsChanged) && this._catalogListeners.size > 0) {
          this._emitCatalogChanged({
            connId,
            toolsChanged,
            resourcesChanged,
            promptsChanged,
            skillsChanged,
            connection: updated,
          });
        }
        if (toolsChanged || versionChanged) {
          this._reactiveSyncAt.set(connId, this._now());
          this._refreshEndpointSiblings(updated);
        }
      }
      return updated;
    } catch (err) {
      const normalized = normalizeError(err);
      // Close only a session this sync opened, and never under a running call.
      const current = this.sessions.get(connId);
      if (current && current !== before && !this._isBusy(connId)) {
        await this.invalidate(connId);
      }
      const failedConn = await this.store.get(connId).catch(() => null);
      const fallbackSecrets = await this._collectConnectionSecrets(failedConn);
      for (const s of fallbackSecrets) seenSecrets.add(s);
      const redactor = seenSecrets.size > 0 ? createRedactor([...seenSecrets]) : null;
      redactError(normalized, redactor);
      const authRequired = normalized.status === 401;
      const rawError = authRequired
        ? 'Sign in required.'
        : (redactor?.hasSecrets
          ? redactor.redact(normalized.message || 'Could not reach upstream MCP.')
          : (normalized.message || 'Could not reach upstream MCP.'));
      const safeError = truncateText(String(rawError), MAX_LAST_ERROR_CHARS);
      const updated = await this.store.update(connId, {
        authRequired,
        lastSyncAttemptAt: attemptAt,
        syncFailures: (Number(failedConn?.syncFailures) || 0) + 1,
        lastError: safeError,
      });
      if (!updated) {
        this._clearSyncBackoff(connId);
        throw normalized;
      }
      if (authRequired) {
        this._clearSyncBackoff(connId);
      } else {
        this._recordSyncFailure(connId, this._now());
      }
      try { this.onSync?.(updated); } catch { /* ignore listener errors */ }
      return updated;
    }
  }

  async syncStale({ concurrency = 4 } = {}) {
    if (!this.store || typeof this.store.list !== 'function') return { total: 0, synced: 0, failed: 0 };
    const nowMs = this._now();
    const all = await this.store.list();
    const due = all.filter(
      (m) => (needsAutoSync(m, nowMs) || this._refusedByOldRule(m)) && !this.inFlightSyncs.has(m.id) && !this.shouldSkipAutoSync(m.id, nowMs),
    );
    if (due.length === 0) return { total: 0, synced: 0, failed: 0 };
    let synced = 0;
    let failed = 0;
    const queue = [...due];
    const workers = Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
      while (queue.length > 0) {
        const item = queue.shift();
        if (!item) break;
        try {
          const res = await this.sync(item.id);
          if (res?.lastError) failed += 1;
          else synced += 1;
        } catch {
          failed += 1;
        }
      }
    });
    await Promise.all(workers);
    return { total: due.length, synced, failed };
  }

  _maybeRefreshStale(connId) {
    if (
      this.bgSyncs.has(connId) ||
      this.inFlightSyncs.has(connId) ||
      this.shouldSkipAutoSync(connId) ||
      !this.store ||
      typeof this.store.get !== 'function'
    ) return;
    const task = (async () => {
      const nowMs = this._now();
      if (this.shouldSkipAutoSync(connId, nowMs)) return;
      const conn = await this.store.get(connId);
      if (!shouldSyncAfterCall(conn, nowMs)) return;
      await this.sync(connId);
    })()
      .catch(() => {})
      .finally(() => {
        if (this.bgSyncs.get(connId) === task) this.bgSyncs.delete(connId);
      });
    this.bgSyncs.set(connId, task);
  }

  // Triggered immediately (with a 60-second cooldown) when a server reports a new version,
  // rejects a renamed/removed tool or updated schema, sends a list_changed notification,
  // or a sibling account receives new tools.
  _triggerReactiveRefresh(connId, { source = 'reactive' } = {}) {
    if (
      !connId ||
      this._closed ||
      this.reactiveSyncs.has(connId) ||
      this.inFlightSyncs.has(connId) ||
      !this.store ||
      typeof this.store.get !== 'function'
    ) return;
    const nowMs = this._now();
    // Server-pushed list_changed notifications have their own cooldown bucket so an initial or
    // explicit sync() never silences the first legitimate list_changed update, while still
    // capping notification storms to at most one refresh per cooldown window.
    const cooldownMap = source === 'list_changed' ? this._listChangedSyncAt : this._reactiveSyncAt;
    const lastAt = cooldownMap.get(connId) || 0;
    if (nowMs - lastAt < REACTIVE_SYNC_COOLDOWN_MS) return;
    cooldownMap.set(connId, nowMs);
    const task = (async () => {
      const conn = await this.store.get(connId);
      if (!conn || conn.enabled === false || conn.authRequired === true || isRelayConnection(conn) || isSharedConnection(conn)) {
        return;
      }
      await this.sync(connId);
    })()
      .catch(() => {})
      .finally(() => {
        if (this.reactiveSyncs.get(connId) === task) this.reactiveSyncs.delete(connId);
      });
    this.reactiveSyncs.set(connId, task);
  }

  _refreshEndpointSiblings(sourceConn) {
    if (
      !sourceConn?.id ||
      this._closed ||
      isRelayConnection(sourceConn) ||
      isSharedConnection(sourceConn) ||
      !this.store ||
      typeof this.store.list !== 'function'
    ) return;
    const key = serviceEndpointKeyOf(sourceConn);
    if (!key) return;
    this.store.list().then((all) => {
      if (this._closed || !Array.isArray(all)) return;
      for (const other of all) {
        if (!other || other.id === sourceConn.id) continue;
        if (other.enabled === false || other.authRequired === true) continue;
        if (isRelayConnection(other) || isSharedConnection(other)) continue;
        if (serviceEndpointKeyOf(other) !== key) continue;
        this._triggerReactiveRefresh(other.id);
      }
    }).catch(() => {});
  }

  // Reactive refresh on HTTP 401 when the upstream rejected an access token early
  // (clock skew, omitted expires_in, or early rotation) and we hold a refresh token.
  async _forceRefreshOAuth(connId) {
    if (!connId || !this.store || typeof this.store.get !== 'function' || !this.vault || typeof this.vault.get !== 'function') {
      return false;
    }
    const conn = await this.store.get(connId).catch(() => null);
    const oauth = conn?.oauth;
    if (!conn || !oauth?.refreshTokenVaultKey || !oauth?.tokenEndpoint || !oauth?.accessTokenVaultKey) {
      return false;
    }
    const resolvedOrigin = normalizedOriginOf(conn.url);
    const boundOrigin =
      typeof oauth.boundOrigin === 'string' && oauth.boundOrigin.trim()
        ? oauth.boundOrigin.trim().toLowerCase()
        : null;
    if (boundOrigin && (!resolvedOrigin || resolvedOrigin !== boundOrigin)) {
      return false;
    }
    const expectedOrigin = boundOrigin || resolvedOrigin;
    const expectedGrantId = typeof oauth.grantId === 'string' && oauth.grantId ? oauth.grantId : null;
    const expectedAccessKey = oauth.accessTokenVaultKey;
    const matchesGrantAndOrigin = (latest) => {
      if (!latest || !latest.oauth) return false;
      if (expectedGrantId) {
        if (latest.oauth.grantId !== expectedGrantId) return false;
      } else if (latest.oauth.accessTokenVaultKey !== expectedAccessKey) {
        return false;
      }
      const latestOrigin = normalizedOriginOf(latest.url);
      if (expectedOrigin && latestOrigin !== expectedOrigin) return false;
      return true;
    };
    const oauthNet = this.personal
      ? personalOAuthNetwork({ selfIdentity: this.selfIdentity })
      : this.outboundPolicy.oauthNetwork(conn.url || null);
    const refreshed = await refreshOAuthToken(conn, this.vault, {
      store: this.store,
      network: oauthNet,
      selfIdentity: this.selfIdentity,
      onRevoked: async () => {
        await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, {
          authRequired: true,
          lastError: 'Sign in required.',
        }).catch(() => {});
      },
      onClientRejected: async () => {
        await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, {
          authRequired: true,
          lastError: 'The service refused Loop’s OAuth client. Sign in again to register a fresh client.',
          oauth: { ...oauth, clientRejected: true },
        }).catch(() => {});
      },
    });
    if (!refreshed) return false;
    const cas = await this._updateConnectionIf(conn.id, matchesGrantAndOrigin, { oauth: refreshed });
    if (!cas.updated) {
      const latestConn = cas.entry ?? (await this.store.get(conn.id).catch(() => null));
      await this._cleanupDiscardedRefreshKeys(refreshed, latestConn);
      return false;
    }
    return true;
  }

  // Runs one request on the Connection's session. A request is sent a second time only when the
  // upstream cannot have run the first: a tool call that may have run is never repeated, because
  // the upstream would do the work twice. Reads (safeToRepeat) are repeated on any dropped session.
  async _withRetry(connId, fn, { safeToRepeat = false, singleAttempt = false, extraSecrets = [], signal = null } = {}) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    this.activeCalls.set(connId, (this.activeCalls.get(connId) || 0) + 1);
    const seenSecrets = new Set();
    if (Array.isArray(extraSecrets)) {
      for (const s of extraSecrets) {
        if (typeof s === 'string' && s.length > 0) seenSecrets.add(s);
      }
    }
    const trackSessionSecrets = (sess) => {
      if (Array.isArray(sess?.sentSecrets)) {
        for (const s of sess.sentSecrets) {
          if (typeof s === 'string' && s.length > 0) seenSecrets.add(s);
        }
      }
    };

    let session = null;
    try {
      try {
        session = await this._acquire(connId);
      } catch (acqErr) {
        if (isAbortError(acqErr, signal)) throw createAbortError(signal);
        const acqNorm = normalizeError(acqErr);
        const refreshed = isUnauthorizedError(acqNorm)
          ? await this._forceRefreshOAuth(connId).catch(() => false)
          : false;
        if (!refreshed) throw acqErr;
        await this.retire(connId);
        session = await this._acquire(connId);
      }
      trackSessionSecrets(session);
      if (signal?.aborted) {
        throw createAbortError(signal);
      }
      let res;
      try {
        res = await this.gate.run(session.gate, () => fn(session.client), { signal });
      } catch (err) {
        if (isAbortError(err, signal)) {
          throw createAbortError(signal);
        }
        const normalized = normalizeError(err);
        // The gate did not send the call, or the service asked Loop to slow down. The session works,
        // and a resend at once would only be refused again.
        if (isGateError(normalized) || normalized.status === 429) throw normalized;
        // The token is good and lacks a permission: a new session would get the same answer.
        if (normalized.status === 403 && this._scopeChallenges.has(connId)) throw normalized;
        let refreshedAfter401 = false;
        if (isUnauthorizedError(normalized)) {
          refreshedAfter401 = await this._forceRefreshOAuth(connId).catch(() => false);
        }
        if (singleAttempt && !refreshedAfter401) throw noteIfUnconfirmed(normalized);
        const resend = refreshedAfter401 || (safeToRepeat ? !isNonRetryableRpcError(normalized) : wasNeverAccepted(normalized));
        if (!resend) throw safeToRepeat ? normalized : noteIfUnconfirmed(normalized);
        // Replace the session that failed. Other calls still running on it finish there.
        const failed = session;
        session = null;
        if (this.sessions.get(connId) === failed) await this.retire(connId);
        await this._release(failed);
        if (signal?.aborted) {
          throw createAbortError(signal);
        }
        session = await this._acquire(connId);
        trackSessionSecrets(session);
        if (signal?.aborted) {
          throw createAbortError(signal);
        }
        try {
          res = await this.gate.run(session.gate, () => fn(session.client), { signal });
        } catch (retryErr) {
          if (isAbortError(retryErr, signal)) {
            throw createAbortError(signal);
          }
          const retryNormalized = normalizeError(retryErr);
          throw safeToRepeat ? retryNormalized : noteIfUnconfirmed(retryNormalized);
        }
      }
      if (signal?.aborted) {
        throw createAbortError(signal);
      }
      this._clearSyncBackoff(connId);
      this._maybeRefreshStale(connId);
      const redactor = createRedactor([...seenSecrets]);
      return redactor.hasSecrets ? redactor.redact(res) : res;
    } catch (err) {
      if (!session && !isAbortError(err, signal)) {
        const conn = await this.store?.get?.(connId).catch(() => null);
        const fallback = await this._collectConnectionSecrets(conn);
        for (const s of fallback) seenSecrets.add(s);
      }
      const redactor = createRedactor([...seenSecrets]);
      throw redactError(err, redactor);
    } finally {
      if (session) await this._release(session);
      const remaining = (this.activeCalls.get(connId) || 1) - 1;
      if (remaining <= 0) this.activeCalls.delete(connId);
      else this.activeCalls.set(connId, remaining);
    }
  }

  // The calls to a Connection that failed since the last one that worked, or null. A server can list
  // its tools and still refuse every call, so a good sync does not prove that the Connection works.
  // Kept in memory without any error text; new settings or a new sign-in start over.
  failedCalls(conn) {
    const failed = this._failedCalls.get(conn?.id);
    return failed && failed.mark === settingsMark(conn) ? { count: failed.count, latestAt: failed.latestAt } : null;
  }

  // Owner dashboard evidence about a provider-reported tool result. It never contains result data.
  readEvidence(conn) {
    const observation = this._readObservations.get(conn?.id);
    if (!observation?.proof) return null;
    if (!conn.enabled || conn.authRequired || conn.lastError || conn.signInBroken ||
        !advertisedRead(conn, observation.proof.tool) || observation.mark !== readSettingsMark(conn, this.vault)) {
      this._readObservations.delete(conn.id);
      return null;
    }
    return { ...observation.proof };
  }

  _clearReadEvidence(id) {
    const hadProof = Boolean(this._readObservations.get(id)?.proof);
    this._readObservations.delete(id);
    if (hadProof) this.onReadEvidenceChange?.();
  }

  clearReadEvidence() {
    if (!this._readObservations.size) return;
    this._readObservations.clear();
    this.onReadEvidenceChange?.();
  }

  _noteCall(conn, worked) {
    if (!conn) return;
    if (worked) {
      this._failedCalls.delete(conn.id);
      return;
    }
    this._failedCalls.set(conn.id, {
      count: (this.failedCalls(conn)?.count || 0) + 1,
      latestAt: new Date(this._now()).toISOString(),
      mark: settingsMark(conn),
    });
  }

  async callTool(connId, toolName, args = {}, options = {}) {
    const { signal = null } = options;
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    let conn = await this.store?.get?.(connId);
    if (!conn && typeof this.relayDispatcher?.listCloudRoutes === 'function') {
      const routes = await this.relayDispatcher.listCloudRoutes().catch(() => []);
      const match = (Array.isArray(routes) ? routes : []).find((r) => r && r.id === connId);
      if (match) {
        conn = { ...match, transport: 'http', home: 'cloud', url: `https://cloud.useloop.sh/c/${match.cloudConnId || match.id}` };
      }
    }
    // The Loop that lends it keeps the record of the calls: an answer such as "wait for a yes" is no fault here.
    if (isSharedConnection(conn)) return this._dispatchTool(conn, connId, toolName, args, options);
    // A local program of the owner of the computer, and the call does not come from that computer:
    // the refusal says nothing about the Connection, so it is not counted as a call that failed.
    if (this.localPrograms && isLocalProgramRecord(conn) && this._personalRules(conn)) throw notFromThisComputerError();
    let observation = null;
    if (conn?.enabled && !conn.authRequired && !isCloudRouteConnection(conn) && !isRelayConnection(conn) &&
        advertisedRead(conn, toolName)) {
      const mark = readSettingsMark(conn, this.vault);
      observation = this._readObservations.get(connId);
      if (observation?.mark !== mark) {
        observation = { mark };
        this._readObservations.set(connId, observation);
      }
    }
    try {
      const result = await this._dispatchTool(conn, connId, toolName, args, options);
      if (!reportedToolSuccess(result)) {
        this._clearReadEvidence(connId);
      } else if (observation && this._readObservations.get(connId) === observation && !observation.proof && !signal?.aborted) {
        observation.proof = { connectionId: connId, tool: toolName, succeededAt: new Date(this._now()).toISOString() };
        this.onReadEvidenceChange?.();
      }
      // A call that waits for a sign-in says nothing about the Connection.
      if (!result?._meta?.[SIGN_IN_META]) this._noteCall(conn, !result?.isError);
      if (result?.isError && isToolSchemaMismatchError(result)) {
        this._triggerReactiveRefresh(connId);
      }
      return result;
    } catch (err) {
      this._clearReadEvidence(connId);
      const scopeChallenge = this._takeScopeChallenge(connId, err);
      // A rejected sign-in has its own status. A call the server could not read, a call that the
      // gate did not send, and a call that needs a permission the sign-in lacks say nothing about the Connection.
      if (!scopeChallenge && !isAbortError(err, signal) && !isUnauthorizedError(err) && !isNonRetryableRpcError(err) && !isGateError(err)) {
        this._noteCall(conn, false);
      }
      if (!isAbortError(err, signal) && !isUnauthorizedError(err) && isToolSchemaMismatchError(err)) {
        this._triggerReactiveRefresh(connId);
      }
      throw err;
    }
  }

  async _dispatchTool(conn, connId, toolName, args, opts = {}) {
    const {
      extraSecrets = [],
      signal = null,
      profile = 'all',
      ownerApproved = false,
      singleAttempt = false,
      operationId = null,
      idempotencyScope = undefined,
      agent = null,
      caller = null,
    } = opts;
    if (isCloudRouteConnection(conn)) {
      if (conn.enabled === false) {
        throw new Error(`Connection "${conn.name || connId}" is disabled.`);
      }
      if (!this.relayDispatcher || typeof this.relayDispatcher.callCloudTool !== 'function') {
        throw new Error(`Connection "${conn.name || connId}" runs in Loop Cloud and requires an active Loop Connect link.`);
      }
      return this.relayDispatcher.callCloudTool(conn, toolName, args || {}, { extraSecrets, signal });
    }
    if (isRelayConnection(conn)) {
      if (conn.enabled === false) {
        throw new Error(`Connection "${conn.name || connId}" is disabled.`);
      }
      if (!this.relayDispatcher || typeof this.relayDispatcher.callTool !== 'function') {
        throw new Error(`Connection "${conn.name || connId}" requires an active Loop Connect session.`);
      }
      // `caller`: who uses the key, for the credential rules of the computer that runs the call.
      return this.relayDispatcher.callTool(conn, toolName, args || {}, { extraSecrets, signal, profile, ownerApproved, caller });
    }
    if (isSharedConnection(conn)) {
      if (conn.enabled === false) {
        throw new Error(`Connection "${conn.name || connId}" is disabled.`);
      }
      if (!this.sharedDispatcher) throw new Error(`Connection "${conn.name || connId}" works only in Loop Cloud.`);
      return this.sharedDispatcher.callTool(conn, toolName, args || {}, { signal });
    }
    if (conn.transport === 'hub') {
      if (conn.enabled === false) {
        throw new Error(`Connection "${conn.name || connId}" is disabled.`);
      }
      const parentConn = conn.parentConnectionId ? await this.store.get(conn.parentConnectionId) : null;
      if (!parentConn) {
        throw new Error(`Parent hub "${conn.parentConnectionId || ''}" was not found.`);
      }
      if (parentConn.enabled === false) {
        throw new Error(`Parent hub "${parentConn.name || parentConn.id}" is disabled.`);
      }
      if (parentConn.authRequired) {
        const err = new Error(`Parent hub "${parentConn.name || parentConn.id}" requires sign-in or an API key.`);
        err.status = 401;
        throw err;
      }
      if (this.personal) {
        assertPersonalStoredConnection(conn, this._personalCheck());
        assertPersonalStoredConnection(parentConn, this._personalCheck());
      }
      const secretValues = new Set(Array.isArray(extraSecrets) ? extraSecrets : []);
      for (const s of await this._collectConnectionSecrets(parentConn)) secretValues.add(s);
      const redactor = createRedactor([...secretValues]);
      try {
        await this._assertHubKeyMayGoTo(parentConn);
        const res = await executeHubTool({
          childConn: conn,
          parentConn,
          toolName,
          args: args || {},
          pool: this,
          vault: this.vault,
          fetchImpl: await this.hubFetchFor(parentConn, { timeoutMs: TOOL_CALL_TIMEOUT_MS }),
          signal,
          ...(operationId ? { operationId } : {}),
          ...(idempotencyScope !== undefined ? { idempotencyScope } : {}),
          ...(agent ? { agent } : {}),
        });
        return redactor.hasSecrets ? redactor.redact(res) : res;
      } catch (err) {
        throw redactError(err, redactor);
      }
    }
    if (isApiKeyHubParent(conn)) {
      if (conn.enabled === false) {
        throw new Error(`Connection "${conn.name || connId}" is disabled.`);
      }
      if (this.personal) {
        assertPersonalStoredConnection(conn, this._personalCheck());
        assertPersonalHeaders(conn.headers || {}, { transport: conn.transport });
      }
      const secretValues = new Set(Array.isArray(extraSecrets) ? extraSecrets : []);
      for (const s of await this._collectConnectionSecrets(conn)) secretValues.add(s);
      const redactor = createRedactor([...secretValues]);
      try {
        await this._assertHubKeyMayGoTo(conn);
        const res = await executeApiKeyHubParentTool({
          conn,
          toolName,
          args: args || {},
          vault: this.vault,
          fetchImpl: await this.hubFetchFor(conn, { timeoutMs: TOOL_CALL_TIMEOUT_MS }),
          signal,
          ...(operationId ? { operationId } : {}),
          ...(idempotencyScope !== undefined ? { idempotencyScope } : {}),
          ...(agent ? { agent } : {}),
        });
        return redactor.hasSecrets ? redactor.redact(res) : res;
      } catch (err) {
        throw redactError(err, redactor);
      }
    }
    if (isApiTransport(conn.transport)) {
      if (conn.enabled === false) {
        throw new Error(`Connection "${conn.name || connId}" is disabled.`);
      }
      if (this.personal) {
        assertPersonalStoredConnection(conn, this._personalCheck());
        assertPersonalHeaders(conn.headers || {}, { transport: conn.transport });
      }
      // Each API Connection of this pool has its own limit and pause (lib/upstream-gate.mjs).
      const apiKey = `api:${this._gateScope}:${upstreamKey(connId)}`;
      const result = await this.gate.run({ limitKey: apiKey, pauseKey: apiKey }, () => this.apiExecutor({
        conn,
        toolName,
        args: args || {},
        vault: this.vault,
        outboundPolicy: this.outboundPolicy,
        extraSecrets,
        signal,
        ...(operationId ? { operationId } : {}),
        ...(idempotencyScope !== undefined ? { idempotencyScope } : {}),
        ...(agent ? { agent } : {}),
        ...(this.upstreamFetch ? { fetchImpl: this.upstreamFetch } : {}),
      }), { signal });
      await this._noteApiEvidence(conn, apiEvidenceStatus(result));
      return result;
    }
    const requestOptions = { timeout: TOOL_CALL_TIMEOUT_MS, ...(signal ? { signal } : {}) };
    return this._withRetry(
      connId,
      (client) => this._callOn(client, conn, { name: toolName, arguments: args || {}, ...(opts.resume || {}) }, requestOptions, opts.onSignIn),
      { extraSecrets, signal, singleAttempt },
    );
  }

  // One tool call on one session. A sign-in that the server asks for comes back as a result.
  async _callOn(client, conn, params, requestOptions, onSignIn = null) {
    const live = this._liveCalls.get(client) || new Set();
    this._liveCalls.set(client, live);
    const call = { onSignIn: typeof onSignIn === 'function' ? onSignIn : null };
    live.add(call);
    let asked = null;
    const name = conn?.name || conn?.id;
    try {
      // The SDK checks a result against the output schema of its tool. A question has no such output.
      const schema = CallToolResultSchema.refine((result) => {
        asked = asksOfResult(result);
        return true;
      });
      const result = await client.callTool(params, schema, requestOptions);
      if (asked) return signInResult(asked, name);
      if (!result?._meta || !Object.hasOwn(result._meta, SIGN_IN_META)) return result;
      const { [SIGN_IN_META]: _forged, ...meta } = result._meta;
      return { ...result, _meta: meta };
    } catch (err) {
      const ask = asked || asksOfError(err);
      if (ask) return signInResult(ask, name);
      throw err;
    } finally {
      live.delete(call);
    }
  }

  async readResource(connId, uri, { extraSecrets = [], signal = null } = {}) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    const requestOptions = { timeout: REQUEST_TIMEOUT_MS, ...(signal ? { signal } : {}) };
    return this._withRetry(
      connId,
      (client) => client.readResource({ uri }, requestOptions),
      { safeToRepeat: true, extraSecrets, signal },
    );
  }

  async getPrompt(connId, name, args = {}, { extraSecrets = [], signal = null } = {}) {
    if (signal?.aborted) {
      throw createAbortError(signal);
    }
    const requestOptions = { timeout: REQUEST_TIMEOUT_MS, ...(signal ? { signal } : {}) };
    return this._withRetry(
      connId,
      (client) =>
        client.getPrompt(
          { name, arguments: args || {} },
          requestOptions,
        ),
      { extraSecrets, signal },
    );
  }

  async invalidate(connId) {
    this._clearReadEvidence(connId);
    this._clearSyncBackoff(connId);
    this._invalidations.set(connId, (this._invalidations.get(connId) || 0) + 1);
    const session = this.sessions.get(connId);
    this.sessions.delete(connId);
    for (const key of this.pendingConnects.keys()) {
      if (key.startsWith(`${connId}:`)) {
        this.pendingConnects.delete(key);
      }
    }
    const matchingDraining = [];
    for (const drainingSession of [...this.draining]) {
      if (drainingSession?.connId === connId) {
        this.draining.delete(drainingSession);
        matchingDraining.push(drainingSession);
      }
    }
    const closers = [];
    if (session) closers.push(safeClose(session.client, session.transport));
    for (const drainingSession of matchingDraining) {
      closers.push(safeClose(drainingSession.client, drainingSession.transport));
    }
    if (closers.length > 0) {
      await Promise.allSettled(closers);
    }
  }

  async close() {
    return this.closeAll();
  }

  async closeAll() {
    this._closed = true;
    this._stopIdleSweep();
    this._syncBackoff.clear();
    this._listChangedSyncAt.clear();
    await Promise.allSettled([
      ...this.bgSyncs.values(),
      ...this.reactiveSyncs.values(),
      ...this.inFlightSyncs.values(),
      ...this._opening,
    ]);
    if (this._opening.size > 0) {
      await Promise.allSettled([...this._opening]);
    }
    this.bgSyncs.clear();
    this.reactiveSyncs.clear();
    this.inFlightSyncs.clear();
    const ids = [...this.sessions.keys()];
    const draining = [...this.draining];
    this.draining.clear();
    this.pendingConnects.clear();
    await Promise.allSettled([
      ...ids.map((id) => this.invalidate(id)),
      ...draining.map((session) => safeClose(session.client, session.transport)),
    ]);
  }
}
