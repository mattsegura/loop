// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared server helpers for Loop: OAuth HTML/error mapping, connection sanitization/decoration,
// backup export/redaction, profile aggregation, and identity/query parsing.
import {
  extractUrlSecrets,
  isSecretEnv,
  isSecretHeader,
  looksLikeSecretValue,
  secretArgs,
} from '../connection-admission.mjs';
import { connectionReadiness } from '../connection-readiness.mjs';
import { accountPlaceFields } from '../connection-place.mjs';
import { isNamePending, normalizeAddedBy } from '../context-names.mjs';
import { escapeHtml, isPlainObject } from '../http/transport.mjs';
import { detectHubParent } from '../hubs/index.mjs';
import { isCloudRouteConnection, isRelayConnection } from '../loop-connect.mjs';
import { isLoopbackHost } from '../mcp-oauth.mjs';
import { connectionAuthInfo, isTokenRejected } from '../mcp-server.mjs';
import {
  PROFILE_CONTROL_RE,
  connectionMatchesProfile,
  itemMatchesProfile,
  normalizeProfileTag,
} from '../profiles.mjs';
import { explicitServiceKeyOf, normalizeSavedServices, serviceKeyOf } from '../services.mjs';
import { isSharedConnection } from '../shared-connection.mjs';
import { effectivePinnedTools, isToolEnabled } from '../store.mjs';
import { analyzeStdioPortability, defaultRemoteAccessFor } from '../tool-setups.mjs';
import { isApiTransport } from '../transports.mjs';

export function sendOAuthErrorHtml(res, status, error, description, headOnly = false) {
  const safeCode = escapeHtml(error || 'invalid_request');
  const safeDesc = escapeHtml(description || 'The authorization request could not be completed.');
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Loop — Authorization Error</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f1115; color: #f1f3f5; margin: 0; padding: 3rem 1.25rem; display: flex; justify-content: center; }
  main { max-width: 34rem; width: 100%; background: #171a21; border: 1px solid #2b303b; border-radius: 12px; padding: 1.75rem; }
  h1 { margin: 0 0 0.75rem; font-size: 1.2rem; }
  p { margin: 0 0 0.75rem; line-height: 1.5; color: #c7ccd6; }
  code { background: #232834; padding: 0.15rem 0.4rem; border-radius: 4px; color: #ffb4b4; font-size: 0.9rem; }
</style>
</head>
<body>
  <main>
    <h1>Sign-in request rejected</h1>
    <p>${safeDesc}</p>
    <p>Error code: <code>${safeCode}</code></p>
  </main>
</body>
</html>`;
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
  });
  res.end(headOnly ? '' : html);
}

export const ALLOWED_OAUTH_ERROR_CODES = new Set([
  'expired',
  'denied',
  'issuer_mismatch',
  'state_mismatch',
  'token_exchange_failed',
  'callback_failed',
  'oauth_failed',
]);

// Maps upstream OAuth callback errors to fixed allowlisted opaque codes (G7-11).
export function mapOAuthCallbackErrorCode({ errorParam = '', errorDescription = '', err = null, missingParams = false } = {}) {
  const rawCode = String(errorParam || '').trim().toLowerCase();
  if (rawCode === 'access_denied' || rawCode === 'denied' || rawCode === 'user_cancelled' || rawCode === 'canceled') {
    return 'denied';
  }
  if (ALLOWED_OAUTH_ERROR_CODES.has(rawCode)) return rawCode;

  if (err) {
    const msg = String(err?.message || '').toLowerCase();
    if (msg.includes('issuer')) return 'issuer_mismatch';
    if (msg.includes('expired')) return 'expired';
    if (msg.includes('state')) return 'state_mismatch';
    if (msg.includes('denied') || msg.includes('cancel')) return 'denied';
    if (msg.includes('token')) return 'token_exchange_failed';
    if (msg.includes('callback')) return 'callback_failed';
    return 'oauth_failed';
  }

  if (rawCode === 'invalid_request' || rawCode === 'invalid_state') {
    return 'callback_failed';
  }
  if (rawCode || errorDescription) {
    const desc = String(errorDescription || '').toLowerCase();
    if (desc.includes('denied') || desc.includes('cancel')) return 'denied';
    if (desc.includes('expired')) return 'expired';
    return 'oauth_failed';
  }
  if (missingParams) {
    return 'callback_failed';
  }
  return 'oauth_failed';
}

// A sign-in page sends the browser back from another site, so the callback itself never touches
// sessions or exchanges codes: it hands code and state to Loop's own page in the fragment, where
// the signed-in dashboard finishes via POST /api/mcps/oauth/finish.
export function bounceSignInCallback(res, url) {
  const params = new URLSearchParams();
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const iss = url.searchParams.get('iss');
  const errorParam = url.searchParams.get('error') || '';
  const errorDescription = url.searchParams.get('error_description') || '';
  if (errorParam || errorDescription || !code || !state) {
    params.set(
      'oauth_error',
      mapOAuthCallbackErrorCode({
        errorParam,
        errorDescription,
        missingParams: !code || !state,
      }),
    );
  } else {
    params.set('oauth_code', code);
    params.set('oauth_state', state);
    if (iss) params.set('oauth_iss', iss);
  }
  res.writeHead(302, { Location: `/#connections?${params}` });
  res.end();
}

// Upstream sign-in pages must be https, or http on this computer.
export function isSafeAuthorizeUrl(raw) {
  let parsed;
  try {
    parsed = new URL(String(raw || ''));
  } catch {
    return false;
  }
  if (parsed.protocol === 'https:') return true;
  return parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname);
}

const PUBLIC_API_HEADER_VALUE_RE = /^(?:[A-Za-z][A-Za-z-]{0,23} )?(?:\{\{vault:[A-Za-z0-9_.-]{1,100}\}\}[ :]?)+$/;
const PLAIN_API_SETTING_HEADERS = new Set(['accept', 'content-type', 'stripe-version', 'notion-version', 'x-github-api-version', 'anthropic-version', 'openai-beta', 'linear-version']);

export function publicApiHeaders(headers) {
  if (!headers || typeof headers !== 'object') return [];
  return Object.entries(headers).map(([name, value]) => {
    const text = String(value ?? '');
    const shown = PUBLIC_API_HEADER_VALUE_RE.test(text.trim()) ||
      (PLAIN_API_SETTING_HEADERS.has(name.toLowerCase()) && !text.includes('{{') && text.length <= 120);
    return { name, value: shown ? text : '••••', masked: !shown };
  });
}

// `devices`: the paired devices Loop knows ([{ id, name, online }]), for the place of a relay connection.
// `hubOnComputer`: this Loop is not hosted (legacy mode, the local device workspace), so the hub runs on this
// computer (lib/connection-place.mjs). `cloudLinked`: it is linked to Loop Cloud (for `canCopyToLoop`).
// Both default to false: a caller that does not know them gets the rule of a hosted workspace.
export function sanitizeMcp(mcp, { personal = false, localPrograms = false, devices = null, hubOnComputer = false, cloudLinked = false } = {}) {
  const disabledTools = Array.isArray(mcp.disabledTools) ? mcp.disabledTools : [];
  const pinnedTools = effectivePinnedTools(mcp);
  const pinnedSet = new Set(pinnedTools);
  const { headerKeys, hasOAuth, hasAuth } = connectionAuthInfo(mcp);
  const envKeys = mcp.env && typeof mcp.env === 'object' ? Object.keys(mcp.env) : [];

  const transport = mcp.transport || (mcp.command ? 'stdio' : 'http');
  const isStdio = transport === 'stdio';
  const portability = isStdio
    ? analyzeStdioPortability({
        name: mcp.name,
        command: mcp.command,
        args: mcp.args,
        env: mcp.env,
        cwd: mcp.cwd,
        installSpec: mcp.installSpec || null,
      })
    : null;
  const home =
    mcp.home ||
    (isCloudRouteConnection(mcp) ? 'cloud' : isStdio ? 'local' : isRelayConnection(mcp) ? 'local' : null);
  const remoteAccess = isStdio || isRelayConnection(mcp)
    ? (mcp.remoteAccess || defaultRemoteAccessFor(mcp))
    : (mcp.remoteAccess || null);

  const detectedHub = detectHubParent(mcp);
  return {
    id: mcp.id,
    name: mcp.name,
    serviceKey: serviceKeyOf(mcp),
    ...(mcp.accountLabel ? { accountLabel: mcp.accountLabel } : {}),
    ...(mcp.defaultAccount === true ? { defaultAccount: true } : {}),
    ...(mcp.explicitAgentsOnly ? { explicitAgentsOnly: true } : {}),
    ...(mcp.connectLinkNotice ? { connectLinkNotice: true } : {}),
    ...(mcp.agentNote ? { agentNote: mcp.agentNote } : {}),
    description: mcp.description || '',
    serverInstructions: mcp.serverInstructions || '',
    transport,
    ...(mcp.parentConnectionId ? { parentConnectionId: mcp.parentConnectionId } : {}),
    ...(mcp.hubProvider ? { hubProvider: mcp.hubProvider } : {}),
    ...(mcp.hubApp ? { hubApp: mcp.hubApp } : {}),
    ...(mcp.hubAccountId ? { hubAccountId: mcp.hubAccountId } : {}),
    ...(mcp.hubMaxCostUsd !== undefined ? { hubMaxCostUsd: mcp.hubMaxCostUsd } : {}),
    ...(detectedHub ? { isHubParent: true, hubProvider: detectedHub.provider, hubMode: detectedHub.mode } : {}),
    url: mcp.url ?? null,
    command: mcp.command ?? null,
    args: Array.isArray(mcp.args) ? mcp.args : [],
    cwd: mcp.cwd ?? null,
    envKeys,
    headerKeys,
    // A web API's headers for the owner to read and edit: a Vault placeholder shows as it is saved (it names
    // the item, not its value), and any other value that could be a key is masked.
    ...(isApiTransport(transport) ? { apiHeaders: publicApiHeaders(mcp.headers) } : {}),
    ...(isApiTransport(transport) && mcp.specUrl ? { specUrl: redactUrlForExport(mcp.specUrl) } : {}),
    ...(Array.isArray(mcp.syncWarnings) && mcp.syncWarnings.length ? { syncWarnings: mcp.syncWarnings } : {}),
    profiles: Array.isArray(mcp.profiles) ? mcp.profiles : ['all'],
    enabled: Boolean(mcp.enabled),
    ...(home ? { home } : {}),
    ...(isSharedConnection(mcp) ? { lent: true } : {}),
    ...(mcp.cloudRouted || isCloudRouteConnection(mcp) ? { cloudRouted: true } : {}),
    ...(remoteAccess ? { remoteAccess } : {}),
    // Who may use the account of the connection (lib/credential-modes.mjs). No value: everyone in this Loop.
    ...(mcp.credential?.mode ? { credential: mcp.credential } : {}),
    // Old row rules close the connection to guests and limited agents until the owner removes them
    // (lib/mcp/access-control.mjs: legacyRowRulesClose).
    ...(mcp.rowRules !== undefined && mcp.rowRules !== null ? { rowRulesLegacy: true } : {}),
    ...(mcp.toolSetupId ? { toolSetupId: mcp.toolSetupId } : {}),
    ...(mcp.installSpec ? { installSpec: mcp.installSpec } : {}),
    ...(portability
      ? {
          portable: portability.portable,
          versionPinned: portability.versionPinned,
          nonPortableReason: portability.reason,
        }
      : {}),
    hasAuth,
    hasOAuth,
    authRequired: Boolean(mcp.authRequired),
    tokenRejected: isTokenRejected(mcp),
    readiness: connectionReadiness(mcp, { tokenRejected: isTokenRejected(mcp), personal, localPrograms }),
    disabledTools,
    pinnedTools,
    tools: (Array.isArray(mcp.tools) ? mcp.tools : []).map((t) => ({
      ...t,
      enabled: isToolEnabled(mcp, t.name),
      pinned: pinnedSet.has(t.name),
    })),
    ...(mcp.scopeChallenge ? { scopeChallenge: mcp.scopeChallenge } : {}),
    ...(Array.isArray(mcp.oauth?.grantedScopes) ? { grantedScopes: mcp.oauth.grantedScopes } : {}),
    resources: Array.isArray(mcp.resources) ? mcp.resources : [],
    prompts: Array.isArray(mcp.prompts) ? mcp.prompts : [],
    skills: Array.isArray(mcp.skills) ? mcp.skills : [],
    partnerSkillsEnabled: mcp.partnerSkillsEnabled === true,
    lastSyncAt: mcp.lastSyncAt ?? null,
    lastError: mcp.lastError ?? null,
    ...(mcp.stoppedAt ? { stoppedAt: mcp.stoppedAt } : {}),
    signInBroken: mcp.signInBroken ?? null,
    agentLogin: mcp.agentLogin ?? null,
    websiteUrl: mcp.websiteUrl ?? null,
    ...(mcp.serverVersion ? { serverVersion: mcp.serverVersion } : {}),
    createdAt: mcp.createdAt ?? null,
    addedBy: normalizeAddedBy(mcp.addedBy),
    namePending: isNamePending(mcp),
    // kind ("mcp" | "api" | "app"), place ("computer" | "loop"), placeName, placeOnline, source ({ agent, path } | null),
    // canCopyToLoop (boolean).
    ...accountPlaceFields(mcp, {
      serverComputer: !personal || localPrograms === true,
      hubOnComputer: hubOnComputer === true,
      cloudLinked: cloudLinked === true,
      devices,
    }),
  };
}

export function decorateMcp(mcp, policies = null, { personal = false, localPrograms = false, devices = null, hubOnComputer = false, cloudLinked = false } = {}) {
  return {
    ...sanitizeMcp(mcp, { personal, localPrograms, devices, hubOnComputer, cloudLinked }),
    approval: policies?.connections?.[mcp.id] || 'inherit',
  };
}

// Syncs freshly imported connections a few at a time without blocking the response.
export function syncInBackground(pool, ids, concurrency = 4) {
  const queue = [...ids];
  const worker = async () => {
    while (queue.length) {
      const id = queue.shift();
      await pool.sync(id).catch(() => {});
    }
  };
  return Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
}

// Key prefix of an Agents-page row that stands for a sign-in an app started and never finished.
export const SIGN_IN_ROW_PREFIX = 'signin:';
export const AGENT_FIELDS = ['name', 'kind', 'profile', 'project', 'mode', 'toolMode', 'modules', 'canManage', 'memoryAccess', 'memoryOff', 'noPersonalCredentials', 'secrets', 'allowedConnections', 'allowedSkills', 'pinnedSkills', 'instructions', 'accessSet', 'approvalMode', 'approvalTtlSeconds', 'hostApprovalDelegation', 'accountChoice', 'mounts', 'rateLimitPerMin', 'enabled'];
export const AGENT_STRING_FIELDS = new Set(['name', 'kind', 'profile', 'project', 'mode', 'toolMode', 'memoryAccess', 'accessSet', 'approvalMode', 'hostApprovalDelegation']);

export function pickAgentFields(body) {
  const out = {};
  for (const field of AGENT_FIELDS) {
    if (body?.[field] !== undefined) {
      const value = body[field];
      const nullableString = (field === 'project' || field === 'accessSet' || field === 'approvalMode' || field === 'hostApprovalDelegation') && value === null;
      if (AGENT_STRING_FIELDS.has(field) && !nullableString) {
        if (typeof value !== 'string' || /[\r\n\0]/.test(value)) {
          throw Object.assign(new Error(`Invalid agent field "${field}".`), { status: 400 });
        }
      }
      if (field === 'instructions' && value !== null && (typeof value !== 'string' || value.includes('\0'))) {
        throw Object.assign(new Error('Invalid agent field "instructions".'), { status: 400 });
      }
      out[field] = value;
    }
  }
  return out;
}

const VALID_VAULT_PLACEHOLDER_RE = /\{\{vault:(?!__)[A-Za-z0-9_.-]{1,100}\}\}/g;
const INTERNAL_VAULT_PLACEHOLDER_RE =
  /(?:%7[Bb]|\{)(?:%7[Bb]|\{)vault(?:%3[Aa]|:)__[A-Za-z0-9_.-]{0,100}(?:%7[Dd]|\})(?:%7[Dd]|\})|\{\{vault:__[^}]*\}\}|%7[Bb]%7[Bb]vault(?:%3[Aa]|:)__[^%]*%7[Dd]%7[Dd]/gi;

function stripValidVaultPlaceholders(str) {
  return String(str).replace(VALID_VAULT_PLACEHOLDER_RE, '');
}

function containsSecretLikeText(text, extraCheck = null) {
  const clean = String(text || '').replace(/\{\{vault:/g, '').trim();
  if (!clean) return false;
  if (looksLikeSecretValue(clean) || (extraCheck && extraCheck(clean))) return true;
  for (const part of clean.split(/[\s,;]+/)) {
    if (!part) continue;
    if (looksLikeSecretValue(part) || (extraCheck && extraCheck(part))) return true;
    const eqIdx = part.indexOf('=');
    if (eqIdx > 0 && eqIdx < part.length - 1) {
      const rhs = part.slice(eqIdx + 1);
      if (looksLikeSecretValue(rhs) || (extraCheck && extraCheck(rhs))) return true;
    }
    const colonIdx = part.indexOf(':');
    if (colonIdx > 0 && colonIdx < part.length - 1) {
      const rhs = part.slice(colonIdx + 1);
      if (looksLikeSecretValue(rhs) || (extraCheck && extraCheck(rhs))) return true;
    }
  }
  return false;
}

export function hasInternalVaultPlaceholder(str) {
  if (typeof str !== 'string') return false;
  INTERNAL_VAULT_PLACEHOLDER_RE.lastIndex = 0;
  return INTERNAL_VAULT_PLACEHOLDER_RE.test(str);
}

export function redactUrlForExport(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return null;
  let cleaned = rawUrl.replace(
    /%7[Bb]%7[Bb]vault(?:%3[Aa]|:)([A-Za-z0-9_.-]{1,100})%7[Dd]%7[Dd]/g,
    '{{vault:$1}}',
  );
  cleaned = cleaned.replace(INTERNAL_VAULT_PLACEHOLDER_RE, 'REDACTED');
  return extractUrlSecrets(cleaned).maskUrl('REDACTED');
}

export function redactArgsForExport(rawArgs) {
  const args = Array.isArray(rawArgs) ? rawArgs.map(String) : [];
  if (!args.length) return [];
  const out = args.map((val) =>
    hasInternalVaultPlaceholder(val) ? val.replace(INTERNAL_VAULT_PLACEHOLDER_RE, '[REDACTED]') : val,
  );
  const probe = out.map((val) => {
    const eq = val.match(/^(--?[A-Za-z0-9][\w-]*)=(.*)$/);
    if (eq) {
      const rhs = eq[2];
      const strippedRhs = stripValidVaultPlaceholders(rhs);
      if (strippedRhs !== rhs && (PUBLIC_API_HEADER_VALUE_RE.test(rhs.trim()) || !strippedRhs.trim())) {
        return `${eq[1]}={{vault:SAFE}}`;
      }
      return `${eq[1]}=${strippedRhs.replace(/\{\{vault:/g, '')}`;
    }
    const stripped = stripValidVaultPlaceholders(val);
    if (stripped !== val && (PUBLIC_API_HEADER_VALUE_RE.test(val.trim()) || !stripped.trim())) {
      return '{{vault:SAFE}}';
    }
    return stripped.replace(/\{\{vault:/g, '');
  });
  for (const hit of secretArgs(probe)) {
    out[hit.index] = `${hit.prefix}[REDACTED]`;
  }
  for (let i = 0; i < out.length; i += 1) {
    const val = out[i];
    if (val === '[REDACTED]' || /=\[REDACTED\]$/.test(val)) continue;
    const stripped = stripValidVaultPlaceholders(val).replaceAll('[REDACTED]', '');
    if (stripped !== val && !stripped.trim()) continue;
    if (containsSecretLikeText(stripped, (part) => isSecretHeader('x', part))) {
      const eq = val.match(/^(--?[A-Za-z0-9][\w-]*)=/);
      out[i] = eq ? `${eq[1]}=[REDACTED]` : '[REDACTED]';
    }
  }
  return out;
}

export function redactHeadersForExport(rawHeaders) {
  const out = {};
  if (!rawHeaders || typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) return out;
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (typeof v !== 'string') continue;
    if (hasInternalVaultPlaceholder(v)) {
      out[k] = '[REDACTED]';
      continue;
    }
    const stripped = stripValidVaultPlaceholders(v);
    if (stripped !== v && (PUBLIC_API_HEADER_VALUE_RE.test(v.trim()) || !stripped.trim())) {
      out[k] = v;
      continue;
    }
    if (containsSecretLikeText(stripped, (part) => isSecretHeader(k, part))) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function redactEnvForExport(rawEnv) {
  const out = {};
  if (!rawEnv || typeof rawEnv !== 'object' || Array.isArray(rawEnv)) return out;
  for (const [k, v] of Object.entries(rawEnv)) {
    if (typeof v !== 'string') continue;
    if (hasInternalVaultPlaceholder(v)) {
      out[k] = '[REDACTED]';
      continue;
    }
    const stripped = stripValidVaultPlaceholders(v);
    if (stripped !== v && (PUBLIC_API_HEADER_VALUE_RE.test(v.trim()) || !stripped.trim())) {
      out[k] = v;
      continue;
    }
    if (containsSecretLikeText(stripped, (part) => isSecretEnv(k, part) || isSecretHeader('x', part))) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = v;
    }
  }
  return out;
}

// `savedServices`: the saved connections of the workspace (store.listSavedServices()), the names the owner
// made, also the ones with no account. They and the `serviceKey` of each account go in the backup, so a
// restore (/api/restore) puts each account back in its connection.
export function buildExportPayload(settings, mcps, { savedServices = [] } = {}) {
  const exportedSavedServices = normalizeSavedServices(savedServices);
  const exportedConnections = [];
  const mcpServers = {};
  const exportedMcps = [];

  for (const m of mcps) {
    const transport = m.transport || (m.command ? 'stdio' : 'http');
    const isStdio = transport === 'stdio';
    const isHub = transport === 'hub';
    const safeUrl = isStdio || isHub ? null : redactUrlForExport(m.url);
    const safeHeaders = isStdio || isHub ? {} : redactHeadersForExport(m.headers);
    const safeArgs = isStdio ? redactArgsForExport(m.args) : [];
    const safeEnv = isStdio ? redactEnvForExport(m.env) : {};
    const profiles = Array.isArray(m.profiles) ? [...m.profiles] : ['all'];
    const disabledTools = Array.isArray(m.disabledTools) ? [...m.disabledTools] : [];
    const pinnedTools = effectivePinnedTools(m);
    const allowedTools = Array.isArray(m.allowedTools) ? [...m.allowedTools] : null;

    exportedConnections.push({
      id: m.id,
      name: m.name,
      ...(m.accountLabel ? { accountLabel: m.accountLabel } : {}),
      ...(m.agentNote ? { agentNote: m.agentNote } : {}),
      description: m.description || '',
      transport,
      ...(isStdio
        ? { command: m.command ?? null, args: safeArgs, env: safeEnv, cwd: m.cwd ?? null }
        : isHub
          ? {
              parentConnectionId: m.parentConnectionId || null,
              hubProvider: m.hubProvider || null,
              hubApp: m.hubApp || null,
              ...(m.hubAccountId ? { hubAccountId: m.hubAccountId } : {}),
              ...(m.hubMaxCostUsd !== undefined ? { hubMaxCostUsd: m.hubMaxCostUsd } : {}),
              ...(m.hubToolMap ? { hubToolMap: m.hubToolMap } : {}),
            }
          : {
              url: safeUrl,
              headers: safeHeaders,
              ...(m.specUrl ? { specUrl: redactUrlForExport(m.specUrl) } : {}),
              ...(m.apiOperations ? { apiOperations: m.apiOperations } : {}),
              // The compiled tools of an OpenAPI or GraphQL API: a spec that was pasted, or that is not
              // reachable at restore time, cannot make them again.
              ...(isApiTransport(transport) && transport !== 'rest' && Array.isArray(m.tools) && m.tools.length ? { tools: m.tools } : {}),
              ...(m.hubProvider ? { hubProvider: m.hubProvider } : {}),
            }),
      profiles,
      enabled: Boolean(m.enabled),
      disabledTools,
      ...(allowedTools ? { allowedTools } : {}),
      pinnedTools,
      ...(m.credential?.mode ? { credential: m.credential } : {}),
      // A friend's account (Connect Link): only the agents that the owner selects use it. The mark goes with the
      // backup, or the account would come back open to each agent that is set to "Any account".
      ...(m.explicitAgentsOnly === true ? { explicitAgentsOnly: true } : {}),
      // The connection the owner put the account in: a saved connection (`svc:<id>`) or the connection of
      // another account. An account with no such key gets its connection from its address, also at restore.
      ...(explicitServiceKeyOf(m) ? { serviceKey: explicitServiceKeyOf(m) } : {}),
    });

    let serverKey = String(m.name || m.id || 'mcp').trim() || m.id;
    if (Object.hasOwn(mcpServers, serverKey)) {
      serverKey = `${serverKey} (${m.id})`;
    }
    // mcpServers is for other MCP clients, which cannot call a REST, OpenAPI or GraphQL API directly.
    // Those stay in `connections`, the part of the backup that Loop restores.
    if (!isApiTransport(transport)) mcpServers[serverKey] = isStdio
      ? {
          transport: 'stdio',
          command: m.command ?? null,
          args: safeArgs,
          ...(Object.keys(safeEnv).length ? { env: safeEnv } : {}),
          ...(m.cwd ? { cwd: m.cwd } : {}),
          enabled: Boolean(m.enabled),
          profiles,
          ...(disabledTools.length ? { disabledTools } : {}),
          ...(allowedTools ? { allowedTools } : {}),
          ...(m.credential?.mode ? { credential: m.credential } : {}),
        }
      : {
          transport,
          url: safeUrl,
          ...(Object.keys(safeHeaders).length ? { headers: safeHeaders } : {}),
          enabled: Boolean(m.enabled),
          profiles,
          ...(disabledTools.length ? { disabledTools } : {}),
          ...(allowedTools ? { allowedTools } : {}),
          ...(m.credential?.mode ? { credential: m.credential } : {}),
        };

    exportedMcps.push({
      ...sanitizeMcp(m),
      url: safeUrl,
      args: safeArgs,
    });
  }

  return {
    version: 2,
    exportedAt: new Date().toISOString(),
    settings,
    mcpServers,
    connections: exportedConnections,
    ...(exportedSavedServices.length ? { savedServices: exportedSavedServices } : {}),
    mcps: exportedMcps,
  };
}

export function stripRedactedRecord(record) {
  const out = {};
  if (!isPlainObject(record)) return out;
  for (const [k, v] of Object.entries(record)) {
    if (typeof v === 'string' && v.trim() === '[REDACTED]') continue;
    out[k] = v;
  }
  return out;
}

export async function deleteConnectionOAuthKeys(vault, id, mcp = null) {
  const keys = new Set([
    `__oauth_access_${id}`,
    `__oauth_refresh_${id}`,
    `__oauth_client_secret_${id}`,
  ]);
  if (mcp?.oauth?.accessTokenVaultKey) keys.add(mcp.oauth.accessTokenVaultKey);
  if (mcp?.oauth?.refreshTokenVaultKey) keys.add(mcp.oauth.refreshTokenVaultKey);
  if (mcp?.oauth?.clientSecretVaultKey) keys.add(mcp.oauth.clientSecretVaultKey);
  for (const key of keys) {
    await vault.delete(key).catch(() => {});
  }
}

export function parseProfileQueryParam(url) {
  const raw = url.searchParams.get('project') ?? url.searchParams.get('profile');
  if (raw === null || raw === '') return 'all';
  if (PROFILE_CONTROL_RE.test(raw)) {
    throw Object.assign(new Error('Invalid profile filter.'), { status: 400 });
  }
  return normalizeProfileTag(raw) || 'all';
}

export async function buildProfileRecords({
  store,
  skillStore,
  memoryStore,
  vault,
  persistedRecords = null,
  mcps = null,
  skills = null,
  memories = null,
  secrets = null,
  agents = null,
} = {}) {
  const [rawRecords, rawMcps, rawSkills, rawMemories, rawSecrets, rawAgents] = await Promise.all([
    persistedRecords !== null ? persistedRecords : store.listProfileRecords(),
    mcps !== null ? mcps : store.list(),
    skills !== null ? skills : skillStore.list().catch(() => []),
    memories !== null ? memories : memoryStore.list().catch(() => []),
    secrets !== null ? secrets : vault.list().catch(() => []),
    agents !== null ? agents : store.listAgents(),
  ]);

  const byId = new Map();
  for (const rec of Array.isArray(rawRecords) ? rawRecords : []) {
    const id = normalizeProfileTag(rec?.id);
    if (!id || id === 'all') continue;
    byId.set(id, {
      id,
      name: rec.name || id,
      description: rec.description || '',
      ...(rec.repositoryUrl ? { repositoryUrl: rec.repositoryUrl } : {}),
      ...(Array.isArray(rec.repositoryUrls) && rec.repositoryUrls.length
        ? { repositoryUrls: rec.repositoryUrls }
        : rec.repositoryUrl
          ? { repositoryUrls: [rec.repositoryUrl] }
          : {}),
      icon: rec.icon, color: rec.color,
      persisted: true,
      createdAt: rec.createdAt || null,
      updatedAt: rec.updatedAt || null,
    });
  }

  const addReferenced = (rawTag) => {
    const id = normalizeProfileTag(rawTag);
    if (!id || id === 'all' || byId.has(id)) return;
    byId.set(id, {
      id,
      name: id,
      description: '',
      persisted: false,
      createdAt: null,
      updatedAt: null,
    });
  };

  for (const c of rawMcps) {
    for (const p of Array.isArray(c?.profiles) ? c.profiles : []) addReferenced(p);
  }
  for (const sk of rawSkills) {
    for (const p of Array.isArray(sk?.profiles) ? sk.profiles : []) addReferenced(p);
  }
  // A note of lib/memory.mjs has one `profile` ('' = global) and `alsoIn`; an old row has the list `profiles`.
  const memoryProfilesOf = (mem) => (typeof mem?.profile === 'string'
    ? [mem.profile, ...(Array.isArray(mem.alsoIn) ? mem.alsoIn : [])]
    : Array.isArray(mem?.profiles) ? mem.profiles : []).map((p) => normalizeProfileTag(p)).filter(Boolean);
  for (const mem of rawMemories) {
    for (const p of memoryProfilesOf(mem)) addReferenced(p);
  }
  for (const sec of rawSecrets) {
    for (const p of Array.isArray(sec?.profiles) ? sec.profiles : []) addReferenced(p);
  }
  for (const ag of rawAgents) {
    addReferenced(ag?.profile);
  }

  const profileRecords = [];
  for (const [id, meta] of byId.entries()) {
    const counts = {
      connections: rawMcps.filter((c) => connectionMatchesProfile(c, id, { requireEnabled: false })).length,
      skills: rawSkills.filter((sk) => itemMatchesProfile(sk, id)).length,
      memories: rawMemories.filter((mem) => memoryProfilesOf(mem).includes(id)).length,
      secrets: rawSecrets.filter((sec) => itemMatchesProfile(sec, id)).length,
      agents: rawAgents.filter((ag) => normalizeProfileTag(ag?.profile) === id || ag?.project === id).length,
    };
    profileRecords.push({
      id: meta.id,
      name: meta.name,
      description: meta.description,
      icon: meta.icon, color: meta.color,
      persisted: meta.persisted,
      createdAt: meta.createdAt,
      updatedAt: meta.updatedAt,
      counts,
    });
  }

  profileRecords.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  const sortedIds = [...byId.keys()].sort((a, b) => a.localeCompare(b));
  const profiles = ['all', ...sortedIds];
  const totals = {
    connections: rawMcps.length,
    skills: rawSkills.length,
    memories: rawMemories.length,
    secrets: rawSecrets.length,
    agents: rawAgents.length,
  };

  return { profileRecords, profiles, totals };
}

export function deriveInviteIdentity(identity, isLocal) {
  if (!identity) {
    return {
      inviterName: isLocal ? 'Loop user' : 'A friend',
      preferredSlug: '',
    };
  }
  const firstName = typeof identity.firstName === 'string' ? identity.firstName.trim()
    : typeof identity.first_name === 'string' ? identity.first_name.trim()
    : '';
  const lastName = typeof identity.lastName === 'string' ? identity.lastName.trim()
    : typeof identity.last_name === 'string' ? identity.last_name.trim()
    : '';
  const fullName = typeof identity.name === 'string' ? identity.name.trim()
    : typeof identity.fullName === 'string' ? identity.fullName.trim()
    : typeof identity.full_name === 'string' ? identity.full_name.trim()
    : [firstName, lastName].filter(Boolean).join(' ').trim();
  const email = typeof identity.email === 'string' ? identity.email.trim() : '';
  const emailPrefix = email.includes('@') ? email.split('@')[0].trim() : '';
  const username = typeof identity.username === 'string' ? identity.username.trim() : '';

  const inviterName = firstName || fullName || username || emailPrefix || (isLocal ? 'Loop user' : 'A friend');
  const preferredSlug = fullName || username || emailPrefix || firstName || '';
  return { inviterName, preferredSlug };
}
