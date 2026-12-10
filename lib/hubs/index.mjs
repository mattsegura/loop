// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Unified Hub Adapter facade for Loop (`Composio` and `treg`).
// Handles hub detection, key validation, app/tool discovery, extraction normalization,
// and pinned server-side tool execution.

import { fillSecretRefs, findSecretRefs, readSecrets } from '../secret-refs.mjs';
import {
  COMPOSIO_API_BASE,
  COMPOSIO_CONNECT_MCP_URL,
  authorizeComposioApp,
  composioAccountsOfTool,
  composioAppCalls,
  detectComposioHub,
  executeComposioHubTool,
  isValidComposioToolSlug,
  listComposioAppTools,
  listComposioApps,
  normalizeToolkitSlug,
  validateComposioApiKey,
} from './composio.mjs';
import {
  TREG_API_BASE,
  detectTregHub,
  executeTregHubTool,
  isValidTregEndpointId,
  listTregAppTools,
  listTregApps,
  validateTregApiKey,
} from './treg.mjs';

export const HUB_PROVIDERS = Object.freeze(['composio', 'treg']);
export const HUB_PROVIDER_DEFAULTS = Object.freeze({
  composio: Object.freeze({
    id: 'composio',
    name: 'Composio',
    apiBase: COMPOSIO_API_BASE,
    mcpUrl: COMPOSIO_CONNECT_MCP_URL,
    keyHeader: 'x-api-key',
    keyPlaceholder: 'ak_...',
    description: '1,500+ connected apps (Gmail, Calendar, Slack, Notion, Linear, CRM) via project key or OAuth Connect.',
  }),
  treg: Object.freeze({
    id: 'treg',
    name: 'treg',
    apiBase: TREG_API_BASE,
    keyHeader: 'X-Treg-Token',
    keyPlaceholder: 'treg_...',
    description: '4,100+ live API endpoints across X, TikTok, Instagram, YouTube, LinkedIn, SEO, and generative models.',
  }),
});

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_HUB_TOOLS = 150;

export function detectHubParent(conn) {
  return detectComposioHub(conn) || detectTregHub(conn);
}

export function normalizeHubProvider(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  return HUB_PROVIDERS.includes(clean) ? clean : '';
}

export function normalizeHubApp(raw, provider = '') {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  if (provider === 'composio') return normalizeToolkitSlug(s);
  return s.replace(/[^a-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 120);
}

const ALLOWED_TREG_METHODS = Object.freeze(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);

export function normalizeHubMaxCostUsd(raw) {
  if (raw === undefined || raw === null || raw === '' || typeof raw === 'boolean') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0 || n > 1000) return null;
  return Math.round(n * 10000) / 10000;
}

export function normalizeHubToolMap(raw, provider = '', opts = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const expectedToolkit = normalizeToolkitSlug(typeof opts === 'string' ? opts : opts?.hubApp || '');
  const out = {};
  let count = 0;
  for (const [toolName, spec] of Object.entries(raw)) {
    if (count >= MAX_HUB_TOOLS) break;
    if (FORBIDDEN_KEYS.has(toolName)) continue;
    const cleanName = String(toolName || '').trim().slice(0, 100);
    if (!cleanName || !spec || typeof spec !== 'object' || Array.isArray(spec)) continue;

    if (provider === 'composio' || (!provider && typeof spec.slug === 'string')) {
      const slug = String(spec.slug || '').trim();
      if (!isValidComposioToolSlug(slug)) continue;
      const specToolkit = typeof spec.toolkit === 'string' && spec.toolkit.trim()
        ? normalizeToolkitSlug(spec.toolkit)
        : '';
      if (expectedToolkit) {
        if (specToolkit) {
          if (specToolkit !== expectedToolkit) continue;
        } else if (!slug.toLowerCase().startsWith(`${expectedToolkit}_`)) {
          continue;
        }
      }
      const effectiveToolkit = specToolkit || expectedToolkit;
      out[cleanName] = {
        slug,
        ...(effectiveToolkit ? { toolkit: effectiveToolkit } : {}),
      };
      count += 1;
      continue;
    }

    if (provider === 'treg' || (!provider && typeof spec.endpointId === 'string')) {
      const endpointId = String(spec.endpointId || '').trim();
      if (!isValidTregEndpointId(endpointId)) continue;
      const method = String(spec.method || 'POST').trim().toUpperCase();
      const hasEst = spec.estimatedCostUsd !== undefined && spec.estimatedCostUsd !== null &&
        spec.estimatedCostUsd !== '' && typeof spec.estimatedCostUsd !== 'boolean';
      const est = hasEst ? Number(spec.estimatedCostUsd) : NaN;
      out[cleanName] = {
        endpointId,
        method: ALLOWED_TREG_METHODS.includes(method) ? method : 'POST',
        ...(Number.isFinite(est) && est >= 0 && est <= 10000 ? { estimatedCostUsd: est } : {}),
      };
      count += 1;
    }
  }
  return out;
}

export async function validateHubApiKey(provider, rawKey, opts = {}) {
  const p = normalizeHubProvider(provider);
  if (p === 'composio') return validateComposioApiKey(rawKey, opts);
  if (p === 'treg') return validateTregApiKey(rawKey, opts);
  return { ok: false, error: `Unsupported hub provider "${provider}".` };
}

export async function listHubApps(parentConn, opts = {}) {
  const detected = detectHubParent(parentConn);
  if (!detected) return { provider: null, mode: null, apps: [], error: 'Connection is not a supported hub.' };
  if (detected.provider === 'composio') {
    const res = await listComposioApps({ conn: parentConn, ...opts });
    return { provider: 'composio', ...res };
  }
  if (detected.provider === 'treg') {
    const res = await listTregApps({ conn: parentConn, ...opts });
    return { provider: 'treg', ...res };
  }
  return { provider: null, mode: null, apps: [] };
}

// The exact calls for one app of a hub ({ search, signIn }, lib/hubs/composio.mjs), or null for a hub without
// app sign-ins (treg).
export function hubAppCalls(parentConn, opts = {}) {
  return detectHubParent(parentConn)?.provider === 'composio' ? composioAppCalls(parentConn, opts) : null;
}

export async function listHubAppTools(parentConn, opts = {}) {
  const detected = detectHubParent(parentConn);
  if (!detected) {
    throw Object.assign(new Error('Connection is not a supported hub.'), { status: 400 });
  }
  if (detected.provider === 'composio') {
    return listComposioAppTools({ conn: parentConn, ...opts });
  }
  if (detected.provider === 'treg') {
    return listTregAppTools({ conn: parentConn, ...opts });
  }
  throw Object.assign(new Error(`Unsupported hub provider "${detected.provider}".`), { status: 400 });
}

export async function authorizeHubApp(parentConn, opts = {}) {
  const detected = detectHubParent(parentConn);
  if (!detected) {
    throw Object.assign(new Error('Connection is not a supported hub.'), { status: 400 });
  }
  if (detected.provider === 'composio') {
    return authorizeComposioApp({ conn: parentConn, ...opts });
  }
  throw Object.assign(new Error(`App sign-in is not needed for ${detected.provider}.`), { status: 400 });
}

// `operationId`, `idempotencyScope`, `agent`: the operation that the agent named for this call, for a hub that
// has repeat protection (treg).
export async function executeHubTool({ childConn, parentConn, toolName, args, pool, vault, fetchImpl, signal, operationId = null, idempotencyScope = undefined, agent = null }) {
  const provider = normalizeHubProvider(childConn?.hubProvider) || detectHubParent(parentConn)?.provider;
  if (provider === 'composio') {
    return executeComposioHubTool({ childConn, parentConn, toolName, args, pool, vault, fetchImpl, signal });
  }
  if (provider === 'treg') {
    return executeTregHubTool({ childConn, parentConn, toolName, args, pool, vault, fetchImpl, signal, operationId, idempotencyScope, agent });
  }
  throw Object.assign(new Error(`Unsupported hub provider "${childConn?.hubProvider || ''}".`), { status: 400 });
}

export async function syncHubChildConnection({ childConn, parentConn, pool, vault, fetchImpl }) {
  if (!parentConn || parentConn.enabled === false) {
    throw Object.assign(new Error(`Parent hub "${childConn?.parentConnectionId || ''}" is unavailable or disabled.`), { status: 400 });
  }
  const provider = normalizeHubProvider(childConn?.hubProvider) || detectHubParent(parentConn)?.provider;
  if (!provider) {
    throw Object.assign(new Error('Parent connection is not a supported hub.'), { status: 400 });
  }
  const existingMap = normalizeHubToolMap(childConn?.hubToolMap, provider, { hubApp: childConn?.hubApp });
  const explicitEndpoints = provider === 'treg'
    ? Object.values(existingMap).map((s) => s.endpointId).filter(Boolean)
    : null;
  const discovered = await listHubAppTools(parentConn, {
    pool,
    vault,
    app: childConn.hubApp,
    ...(explicitEndpoints && explicitEndpoints.length > 0 ? { endpoints: explicitEndpoints } : {}),
    fetchImpl,
  });
  const accounts = Array.isArray(discovered.accounts) ? discovered.accounts : [];
  const activeAccounts = accounts.filter((a) => String(a?.status || '').toUpperCase() === 'ACTIVE');
  const resolvedAccountId =
    !childConn.hubAccountId && activeAccounts.length === 1 && activeAccounts[0]?.id
      ? String(activeAccounts[0].id)
      : null;
  // With a key, Composio lists the accounts one by one: this one must be signed in, not only another account of the app.
  const pinned = detectHubParent(parentConn)?.mode === 'api_key' && accounts.length > 0 ? childConn.hubAccountId : '';
  const authRequired =
    provider === 'composio' && typeof discovered.connected === 'boolean'
      ? !(pinned ? activeAccounts.some((a) => a.id === pinned) : discovered.connected || activeAccounts.length > 0)
      : false;

  // If live discovery returned nothing (e.g. offline MCP fallback), preserve existing valid tools.
  if (discovered.tools.length === 0 && Array.isArray(childConn.tools) && childConn.tools.length > 0) {
    return {
      tools: childConn.tools,
      hubToolMap: existingMap,
      authRequired,
      ...(resolvedAccountId ? { hubAccountId: resolvedAccountId } : {}),
    };
  }
  return {
    tools: discovered.tools,
    hubToolMap: discovered.hubToolMap,
    authRequired,
    ...(resolvedAccountId ? { hubAccountId: resolvedAccountId } : {}),
  };
}

const HUB_ALT_NOISE_TOKENS = new Set([
  'mcp', 'api', 'app', 'com', 'cloud', 'dev', 'hub', 'ai', 'io', 'net', 'org', 'co', 'sh',
  'www', 'http', 'https', 'oauth', 'server', 'service', 'client', 'tool', 'tools',
  'connector', 'integration', 'dynamic', 'remote', 'hosted', 'official',
]);

function extractServiceMatchTokens(conn) {
  const tokens = [];
  const seen = new Set();
  const addToken = (raw) => {
    const clean = String(raw || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
    if (clean.length < 3 || HUB_ALT_NOISE_TOKENS.has(clean) || seen.has(clean)) return;
    seen.add(clean);
    tokens.push(clean);
  };

  if (typeof conn?.url === 'string' && conn.url.trim()) {
    try {
      const hostParts = new URL(conn.url.trim()).hostname.toLowerCase().split('.').filter(Boolean);
      const coreParts = hostParts.length > 1 ? hostParts.slice(0, -1) : hostParts;
      for (let i = coreParts.length - 1; i >= 0; i -= 1) {
        for (const piece of coreParts[i].split(/[-_]+/)) addToken(piece);
      }
    } catch {
      // Ignore malformed URL.
    }
  }

  for (const piece of String(conn?.name || '').split(/[^a-zA-Z0-9]+/)) {
    addToken(piece);
  }
  return tokens;
}

function scoreHubAppAlternative(item, tokens) {
  const slug = String(item?.app || '').toLowerCase();
  if (!slug) return 0;
  const strippedSlug = slug.replace(/(?:^|[_.-])mcp(?:$|[_.-])/g, '').replace(/^[_.-]+|[_.-]+$/g, '');
  const slugParts = slug.split(/[^a-z0-9]+/).filter(Boolean);
  const nameParts = String(item?.name || '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);

  let best = 0;
  for (const token of tokens) {
    if (slug === token || strippedSlug === token) {
      best = Math.max(best, 100);
    } else if (slugParts[0] === token || slug.startsWith(`${token}_`) || slug.startsWith(`${token}.`) || slug.startsWith(`${token}-`)) {
      best = Math.max(best, 85);
    } else if (slugParts.includes(token) || nameParts.includes(token)) {
      best = Math.max(best, 65);
    }
  }
  return best;
}

export async function findHubAlternativesForConnection(
  conn,
  { connections = [], pool = null, vault = null, fetchImplFor = null, timeoutMs = 6000 } = {},
) {
  if (!conn || conn.transport === 'hub' || conn.transport === 'stdio' || detectHubParent(conn)) {
    return [];
  }
  const tokens = extractServiceMatchTokens(conn);
  if (tokens.length === 0) return [];
  const primaryQuery = tokens[0];

  const hubParents = (Array.isArray(connections) ? connections : [])
    .filter((c) => c && c.id !== conn.id && c.enabled !== false && !c.authRequired && detectHubParent(c))
    .sort((a, b) => {
      const pa = detectHubParent(a)?.provider === 'composio' ? 0 : 1;
      const pb = detectHubParent(b)?.provider === 'composio' ? 0 : 1;
      return pa - pb;
    });
  if (hubParents.length === 0) return [];

  const existingChildren = (Array.isArray(connections) ? connections : []).filter((c) => c?.transport === 'hub');
  const results = [];

  await Promise.all(
    hubParents.map(async (parentConn) => {
      const detected = detectHubParent(parentConn);
      if (!detected) return;
      try {
        const fetchImpl = typeof fetchImplFor === 'function'
          ? await fetchImplFor(parentConn)
          : undefined;
        const listed = await Promise.race([
          listHubApps(parentConn, {
            pool,
            vault,
            query: primaryQuery,
            limit: 8,
            ...(fetchImpl ? { fetchImpl } : {}),
          }),
          new Promise((resolve) => setTimeout(() => resolve({ apps: [] }), timeoutMs)),
        ]);
        const apps = Array.isArray(listed?.apps) ? listed.apps : [];
        let topMatch = null;
        for (const item of apps) {
          const score = scoreHubAppAlternative(item, tokens);
          if (score < 65) continue;
          if (!topMatch || score > topMatch.score || (score === topMatch.score && item.connected && !topMatch.item.connected)) {
            topMatch = { score, item };
          }
        }
        if (!topMatch) return;
        const item = topMatch.item;
        const existingChild = existingChildren.find(
          (ch) =>
            ch.parentConnectionId === parentConn.id &&
            String(ch.hubApp || '').toLowerCase() === String(item.app || '').toLowerCase(),
        );
        results.push({
          parentConnectionId: parentConn.id,
          hubProvider: detected.provider,
          hubName: parentConn.name || (detected.provider === 'composio' ? 'Composio' : 'treg'),
          app: item.app,
          appName: item.name || item.app,
          description: item.description || '',
          connected: Boolean(item.connected),
          supportsOAuth: detected.provider === 'composio',
          alreadyExtractedId: existingChild?.id || null,
          score: topMatch.score,
        });
      } catch {
        // Hub discovery is best-effort; never block the connection popup.
      }
    }),
  );

  results.sort(
    (a, b) =>
      Number(b.supportsOAuth) - Number(a.supportsOAuth) ||
      b.score - a.score ||
      Number(b.connected) - Number(a.connected),
  );
  return results.map(({ score: _score, ...rest }) => rest);
}

export const API_KEY_HUB_TOOLS = Object.freeze({
  composio: Object.freeze([
    {
      name: 'composio_search_tools',
      description: 'Search Composio apps and tools by app name or job description.',
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'App name or job description (for example "googlecalendar" or "send email").' },
          app: { type: 'string', description: 'Optional exact Composio toolkit slug to list tools for.' },
          limit: { type: 'integer', minimum: 1, maximum: 60 },
        },
      },
    },
    {
      name: 'composio_manage_connections',
      description: 'Create an OAuth sign-in link for a Composio app (supports multiple accounts with accountLabel).',
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          app: { type: 'string', description: 'Composio toolkit slug (for example "googlecalendar" or "gmail").' },
          accountLabel: { type: 'string', description: 'Optional account label such as "Work" or "Personal".' },
        },
        required: ['app'],
      },
    },
    {
      name: 'composio_execute_tool',
      description: 'Run a Composio tool slug with arguments. When the app has more than one connected account, give connected_account_id: Loop does not guess the account.',
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          tool_slug: { type: 'string', description: 'Exact Composio tool slug (for example "GOOGLECALENDAR_EVENTS_LIST").' },
          connected_account_id: { type: 'string', description: 'Composio connected account ID. Necessary when the app has more than one connected account; composio_search_tools with "app" lists them.' },
          arguments: { type: 'object', description: 'JSON arguments for the tool.' },
        },
        required: ['tool_slug'],
      },
    },
  ]),
  treg: Object.freeze([
    {
      name: 'treg_search',
      description: 'Search the treg API catalog by job description to find endpoints, params, and prices.',
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Plain job description (for example "search X posts" or "YouTube transcript").' },
          limit: { type: 'integer', minimum: 1, maximum: 50 },
        },
        required: ['query'],
      },
    },
    {
      name: 'treg_endpoint',
      description: 'Inspect the full parameter schema and price of one treg endpoint.',
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Exact treg endpoint ID (for example "anyapi.x.search.posts").' },
        },
        required: ['id'],
      },
    },
    {
      name: 'treg_call',
      description: 'Run a treg API endpoint by ID with parameters and optional maxCostUsd spend cap. Pass operationId in loop__run on paid calls so retries do not double-charge.',
      annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Exact treg endpoint ID.' },
          params: { type: 'object', description: 'Parameters or JSON body for the endpoint.' },
          method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] },
          maxCostUsd: { type: 'number', description: 'Optional max USD cost cap for this call.' },
        },
        required: ['id'],
      },
    },
  ]),
});

async function resolveParentApiKey(conn, vault, provider) {
  const headers = conn?.headers && typeof conn.headers === 'object' ? conn.headers : {};
  const wanted = provider === 'treg' ? ['x-treg-token', 'x-api-key', 'authorization'] : ['x-api-key', 'authorization'];
  let raw = '';
  for (const name of wanted) {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === name && typeof v === 'string' && v.trim()) {
        raw = name === 'authorization' ? v.trim().replace(/^Bearer\s+/i, '') : v.trim();
        break;
      }
    }
    if (raw) break;
  }
  if (!raw) return '';
  const refs = findSecretRefs(raw);
  if (refs.length === 0) return raw;
  if (!vault) return '';
  const secrets = await readSecrets(vault, refs, { forConnection: true });
  return fillSecretRefs(raw, secrets);
}

export function isApiKeyHubParent(conn) {
  const detected = detectHubParent(conn);
  return Boolean(detected && detected.mode === 'api_key');
}

export async function syncApiKeyHubParent(conn, { vault = null, fetchImpl = globalThis.fetch } = {}) {
  const detected = detectHubParent(conn);
  if (!detected || detected.mode !== 'api_key') {
    throw Object.assign(new Error('Connection is not an API-key hub.'), { status: 400 });
  }
  const key = await resolveParentApiKey(conn, vault, detected.provider);
  if (!key) {
    const err = new Error(`Add your ${HUB_PROVIDER_DEFAULTS[detected.provider]?.name || detected.provider} API key to connect.`);
    err.status = 401;
    throw err;
  }
  const check = await validateHubApiKey(detected.provider, key, { fetchImpl, apiBase: detected.apiBase });
  if (!check.ok) {
    const err = new Error(check.error || 'Hub API key validation failed.');
    err.status = check.status || 401;
    throw err;
  }
  const tools = (API_KEY_HUB_TOOLS[detected.provider] || []).map((t) => structuredClone(t));
  return {
    provider: detected.provider,
    tools,
    account: check.account || '',
    orgId: check.orgId || '',
  };
}

export async function executeApiKeyHubParentTool({ conn, toolName, args = {}, vault = null, fetchImpl = globalThis.fetch, signal = null, operationId = null, idempotencyScope = undefined, agent = null }) {
  const detected = detectHubParent(conn);
  if (!detected || detected.mode !== 'api_key') {
    throw Object.assign(new Error('Connection is not an API-key hub.'), { status: 400 });
  }
  const input = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
  if (detected.provider === 'composio') {
    if (toolName === 'composio_search_tools') {
      if (typeof input.app === 'string' && input.app.trim()) {
        const res = await listComposioAppTools({ conn, vault, app: input.app, limit: input.limit || 40, fetchImpl });
        return { content: [{ type: 'text', text: JSON.stringify(res) }], structuredContent: res };
      }
      const res = await listComposioApps({ conn, vault, query: input.query || '', limit: input.limit || 25, fetchImpl });
      return { content: [{ type: 'text', text: JSON.stringify(res) }], structuredContent: res };
    }
    if (toolName === 'composio_manage_connections') {
      const res = await authorizeComposioApp({ conn, vault, app: input.app, accountLabel: input.accountLabel || '', fetchImpl });
      return { content: [{ type: 'text', text: JSON.stringify(res) }], structuredContent: res };
    }
    if (toolName === 'composio_execute_tool') {
      const slug = String(input.tool_slug || '').trim();
      if (!isValidComposioToolSlug(slug)) {
        throw Object.assign(new Error('Invalid or blocked Composio tool_slug.'), { status: 400 });
      }
      const accountId = typeof input.connected_account_id === 'string' ? input.connected_account_id.trim() : '';
      // Loop does not guess an account (GLOSSARY.md: Account). With no connected_account_id, Composio picks one
      // of the accounts of the app itself: the mail then goes from the account that the user did not mean. So
      // when the app has more than one account, name them and stop. One account or an unknown count: go on.
      if (!accountId) {
        const accounts = await composioAccountsOfTool({ conn, vault, slug, fetchImpl });
        if (accounts.length > 1) {
          const rows = accounts.slice(0, 8).map((a) => `${JSON.stringify(a.label || a.id)} (${a.id})`);
          const more = accounts.length > rows.length ? ` and ${accounts.length - rows.length} more` : '';
          return {
            content: [{
              type: 'text',
              text: `The Composio app "${accounts[0].toolkit}" has ${accounts.length} connected accounts: ${rows.join(', ')}${more}. Loop does not guess the account. Call again with connected_account_id: "<id>". If the request does not say which account, ask the user.`,
            }],
            isError: true,
          };
        }
      }
      const tempChild = {
        id: conn.id,
        name: conn.name,
        hubProvider: 'composio',
        hubAccountId: accountId,
        hubToolMap: { [slug]: { slug } },
      };
      return executeComposioHubTool({
        childConn: tempChild,
        parentConn: conn,
        toolName: slug,
        args: input.arguments && typeof input.arguments === 'object' ? input.arguments : {},
        vault,
        fetchImpl,
        signal,
      });
    }
  }

  if (detected.provider === 'treg') {
    if (toolName === 'treg_search') {
      const res = await listTregApps({ conn, vault, query: input.query || '', limit: input.limit || 20, fetchImpl });
      return { content: [{ type: 'text', text: JSON.stringify(res) }], structuredContent: res };
    }
    if (toolName === 'treg_endpoint') {
      const epId = String(input.id || '').trim();
      if (!isValidTregEndpointId(epId)) throw Object.assign(new Error('Invalid treg endpoint ID.'), { status: 400 });
      const res = await listTregAppTools({ conn, vault, app: epId, endpoints: [epId], fetchImpl });
      return { content: [{ type: 'text', text: JSON.stringify(res) }], structuredContent: res };
    }
    if (toolName === 'treg_call') {
      const epId = String(input.id || '').trim();
      if (!isValidTregEndpointId(epId)) throw Object.assign(new Error('Invalid treg endpoint ID.'), { status: 400 });
      const method = String(input.method || 'POST').trim().toUpperCase();
      if (!ALLOWED_TREG_METHODS.includes(method)) {
        throw Object.assign(new Error(`Unsupported HTTP method "${method}" for treg_call.`), { status: 400 });
      }
      const ownerCap = normalizeHubMaxCostUsd(conn?.hubMaxCostUsd);
      const hasExplicitInputCap = input.maxCostUsd !== undefined && input.maxCostUsd !== null && input.maxCostUsd !== '';
      let validInputCap = null;
      if (hasExplicitInputCap) {
        validInputCap = normalizeHubMaxCostUsd(input.maxCostUsd);
        if (validInputCap === null) {
          throw Object.assign(
            new Error('maxCostUsd must be a finite number greater than 0 and at most 1000.'),
            { status: 400 },
          );
        }
      }
      const maxCostUsd = ownerCap !== null && validInputCap !== null
        ? Math.min(ownerCap, validInputCap)
        : (ownerCap ?? validInputCap);
      const tempChild = {
        id: conn.id,
        name: conn.name,
        hubProvider: 'treg',
        ...(maxCostUsd !== null ? { hubMaxCostUsd: maxCostUsd } : {}),
        hubToolMap: { [epId]: { endpointId: epId, method } },
      };
      return executeTregHubTool({
        childConn: tempChild,
        parentConn: conn,
        toolName: epId,
        args: input.params && typeof input.params === 'object' ? input.params : {},
        vault,
        fetchImpl,
        signal,
        operationId,
        idempotencyScope,
        agent,
      });
    }
  }

  throw Object.assign(new Error(`Unknown tool "${toolName}" on ${detected.provider} hub.`), { status: 404 });
}

export {
  COMPOSIO_API_BASE,
  COMPOSIO_CONNECT_MCP_URL,
  TREG_API_BASE,
};
