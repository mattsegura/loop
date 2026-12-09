// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Verified Service Catalog, OpenAPI/GraphQL import, Access Sets CRUD, Services view,
// and Guided Setup status routes (v3 hybrid contract).

import { importApiConnection } from './api-transports.mjs';
import { memoryConnectionOfScope } from './memory-provider.mjs';
import { admitConnectionWrite } from './connection-admission.mjs';
import { cloud } from './cloud.mjs';
import { createOutboundPolicy } from './outbound-policy.mjs';
import { classifyErrorCode } from './posthog.mjs';
import { vaultDestinationFields } from './http/transport.mjs';
import {
  BUILTIN_ACCESS_SET_IDS,
  buildServicesView,
  cleanSavedServiceCategory,
  cleanSavedServiceName,
  derivedServiceKeyOf,
  listAllAccessSets,
  normalizeAccessSet,
  normalizeAccessSets,
  serviceKeyOf,
} from './services.mjs';
import { accountPlaceDescriber, thisComputerName } from './connection-place.mjs';
import { localProgramsAllowed } from './owner-computer.mjs';

// `keywords`: more words for a match of a search for a catalog item.
export const VERIFIED_CATALOG = Object.freeze([
  Object.freeze({
    id: 'linear',
    keywords: Object.freeze(['issue', 'ticket', 'bug', 'tracker', 'sprint', 'roadmap', 'backlog']),
    name: 'Linear',
    logo: 'L',
    description: 'Issues, projects, cycles, and team workflows.',
    url: 'https://mcp.linear.app/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'notion',
    keywords: Object.freeze(['page', 'doc', 'document', 'wiki', 'note', 'database', 'knowledge']),
    name: 'Notion',
    logo: 'N',
    description: 'Pages, databases, and workspace knowledge.',
    url: 'https://mcp.notion.com/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'github',
    keywords: Object.freeze(['repo', 'repository', 'code', 'pull request', 'issue', 'commit', 'git', 'branch']),
    name: 'GitHub',
    logo: 'GH',
    description: 'Repositories, pull requests, issues, and code search.',
    url: 'https://api.githubcopilot.com/mcp/',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'stripe',
    keywords: Object.freeze(['payment', 'invoice', 'subscription', 'customer', 'billing', 'charge', 'refund']),
    name: 'Stripe',
    logo: 'S',
    description: 'Customers, invoices, subscriptions, and payments.',
    url: 'https://mcp.stripe.com',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'supabase',
    keywords: Object.freeze(['postgres', 'database', 'sql', 'table', 'edge function', 'auth', 'storage']),
    name: 'Supabase',
    logo: 'SB',
    description: 'Postgres databases, edge functions, and project logs.',
    url: 'https://mcp.supabase.com/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'vercel',
    keywords: Object.freeze(['deploy', 'deployment', 'hosting', 'domain', 'website', 'preview', 'build']),
    name: 'Vercel',
    logo: '▲',
    description: 'Deployments, projects, domains, and runtime logs.',
    url: 'https://mcp.vercel.com',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'sentry',
    keywords: Object.freeze(['error', 'crash', 'exception', 'bug', 'performance', 'monitoring', 'alert']),
    name: 'Sentry',
    logo: 'Se',
    description: 'Error tracking, releases, and performance issues.',
    url: 'https://mcp.sentry.dev/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'cloudflare',
    keywords: Object.freeze(['dns', 'worker', 'cdn', 'domain', 'kv', 'bucket', 'firewall']),
    name: 'Cloudflare',
    logo: 'CF',
    description: 'Workers, KV, D1, R2, and DNS management.',
    url: 'https://docs.mcp.cloudflare.com/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'composio',
    name: 'Composio',
    logo: 'C',
    description: '1,500+ apps (Gmail, Calendar, Slack, Notion, CRM) via project key or OAuth Connect.',
    url: 'https://connect.composio.dev/mcp',
    auth: 'oauth',
    hubProvider: 'composio',
  }),
  Object.freeze({
    id: 'treg',
    name: 'treg',
    logo: 't',
    description: '4,100+ live API endpoints (X, TikTok, YouTube, SEO, generative models) via API key.',
    url: 'https://treg.to',
    auth: 'key',
    hubProvider: 'treg',
  }),
  // Memory services (category "memory"): Loop can keep the notes of General or of one Profile there
  // (lib/memory.mjs externalConnectionId and externalProfileConnections). `memory.banks`: "path" = one bank for each
  // scope, chosen by the address (Hindsight /mcp/<bank>/); "account" = one memory for each account.
  Object.freeze({
    id: 'hindsight',
    category: 'memory',
    keywords: Object.freeze(['memory', 'remember', 'recall', 'retain', 'reflect', 'bank', 'long-term']),
    name: 'Hindsight',
    logo: 'H',
    description: 'Long-term memory for agents: retain, recall and reflect. One memory bank for each Profile.',
    url: 'https://api.hindsight.ai/mcp',
    auth: 'oauth',
    memory: Object.freeze({ banks: 'path' }),
  }),
  Object.freeze({
    id: 'mem0',
    category: 'memory',
    keywords: Object.freeze(['memory', 'remember', 'recall', 'memories', 'long-term']),
    name: 'Mem0',
    logo: 'M0',
    description: 'Memory layer for agents: add, search and list memories. One memory for each account.',
    url: 'https://mcp.mem0.ai/mcp',
    auth: 'oauth',
    memory: Object.freeze({ banks: 'account' }),
  }),
  Object.freeze({
    id: 'supermemory',
    category: 'memory',
    keywords: Object.freeze(['memory', 'remember', 'recall', 'memories', 'knowledge', 'long-term']),
    name: 'Supermemory',
    logo: 'SM',
    description: 'Universal memory for agents: add and search memories. One memory for each account.',
    url: 'https://mcp.supermemory.ai/mcp',
    auth: 'oauth',
    memory: Object.freeze({ banks: 'account' }),
  }),
  Object.freeze({
    id: 'google',
    keywords: Object.freeze(['email', 'mail', 'inbox', 'gmail', 'calendar', 'event', 'meeting', 'drive', 'file', 'document', 'spreadsheet']),
    name: 'Google Workspace',
    logo: 'G',
    description: 'Gmail, Google Calendar, and Google Drive with granular read/write scopes.',
    url: 'https://accounts.google.com',
    auth: 'google',
    parts: Object.freeze([
      Object.freeze({ id: 'gmail-read', label: 'Gmail (Read)', kind: 'read', product: 'gmail', scopes: ['https://www.googleapis.com/auth/gmail.readonly'] }),
      Object.freeze({ id: 'gmail-write', label: 'Gmail (Send & Draft)', kind: 'write', product: 'gmail', scopes: ['https://www.googleapis.com/auth/gmail.compose', 'https://www.googleapis.com/auth/gmail.send'] }),
      Object.freeze({ id: 'calendar-read', label: 'Calendar (Read)', kind: 'read', product: 'calendar', scopes: ['https://www.googleapis.com/auth/calendar.readonly'] }),
      Object.freeze({ id: 'calendar-write', label: 'Calendar (Events)', kind: 'write', product: 'calendar', scopes: ['https://www.googleapis.com/auth/calendar.events'] }),
      Object.freeze({ id: 'drive-read', label: 'Drive (Read)', kind: 'read', product: 'drive', scopes: ['https://www.googleapis.com/auth/drive.readonly'] }),
    ]),
  }),
]);

export function buildCatalogItems(env = process.env, { personal = false, outboundPolicy = null } = {}) {
  const googleMcpUrl = String(env.GOOGLE_MCP_URL || '').trim();
  const googleConfigured = Boolean(
    googleMcpUrl &&
    String(env.GOOGLE_OAUTH_CLIENT_ID || '').trim() &&
    String(env.GOOGLE_OAUTH_CLIENT_SECRET || '').trim(),
  );
  return VERIFIED_CATALOG.map((item) => {
    if (item.auth === 'google') {
      return {
        ...item,
        url: googleMcpUrl || item.url,
        available: googleConfigured,
        ...(!googleConfigured
          ? { reason: 'Set GOOGLE_MCP_URL, GOOGLE_OAUTH_CLIENT_ID, and GOOGLE_OAUTH_CLIENT_SECRET on the server to enable managed Google Workspace MCP.' }
          : {}),
      };
    }
    if (personal && outboundPolicy && typeof outboundPolicy.assertConnectionUrl === 'function') {
      try {
        outboundPolicy.assertConnectionUrl(item.url);
      } catch (err) {
        return { ...item, available: false, reason: err?.message || 'Blocked by LOOP_TRUSTED_MCP_ORIGINS.' };
      }
    }
    return { ...item, available: true };
  });
}

// The bank of a memory scope ("all" = General): letters, digits and "-" only.
export function memoryBankOf(scope) {
  const clean = String(scope || 'all').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'all';
  return clean === 'all' ? 'loop-general' : `loop-${clean}`;
}

// The address of a memory item for one scope: a bank in the path when the service has banks there.
export function memoryAddressOf(item, scope) {
  if (item?.memory?.banks !== 'path' || !scope) return item?.url;
  return `${String(item.url).replace(/\/+$/, '')}/${memoryBankOf(scope)}/`;
}

// True when a connection is an account of a Catalog item: the same origin, and its path in the item's path.
export function connectionOfCatalogItem(item, conn) {
  if (!item?.url || typeof conn?.url !== 'string') return false;
  try {
    const a = new URL(item.url);
    const b = new URL(conn.url);
    const base = a.pathname.replace(/\/+$/, '');
    return a.origin === b.origin && (b.pathname.replace(/\/+$/, '') === base || b.pathname.startsWith(`${base}/`));
  } catch {
    return false;
  }
}

// The memory scopes ("all" or a Profile id) whose notes go to a connection of this item.
function memoryScopesOf(item, config, connsById) {
  if (!item?.memory || !config || config.mode !== 'external') return [];
  const scopes = [];
  const uses = (connId) => Boolean(connId) && connectionOfCatalogItem(item, connsById.get(connId));
  if (uses(config.externalConnectionId)) scopes.push('all');
  for (const [profileId, connId] of Object.entries(config.externalProfileConnections || {})) {
    if (uses(connId)) scopes.push(profileId);
  }
  return scopes;
}

// useAsMemory of an add: "all" or the id of a Profile of this workspace. Null when it is not given; an error text
// when it is wrong.
async function memoryScopeOfBody(body, item, store) {
  if (body?.useAsMemory === undefined || body?.useAsMemory === null || body?.useAsMemory === '') return { scope: null };
  if (!item?.memory) return { error: `${item?.name || 'This app'} is not a memory service.` };
  const raw = String(body.useAsMemory).trim().toLowerCase();
  if (raw === 'all' || raw === 'general') return { scope: 'all', label: '' };
  const records = typeof store.listProfileRecords === 'function' ? await store.listProfileRecords().catch(() => []) : [];
  const found = records.find((p) => String(p?.id || '').toLowerCase() === raw);
  if (!found) return { error: `There is no Profile "${raw}".` };
  return { scope: found.id, label: String(found.name || found.id).slice(0, 60) };
}

// A new API connection at the address of one that is already there is another account of that service.
// Agents stay on the first account until the owner picks another for them, so the answer says so.
async function sameServiceNote(store, conn) {
  const key = serviceKeyOf(conn);
  const all = await store.list({ clone: false }).catch(() => []);
  const siblings = all.filter((c) => c?.id && c.id !== conn.id && serviceKeyOf(c) === key);
  if (!siblings.length) return {};
  const first = siblings[0];
  const label = (c) => `"${c.name || c.id}"${c.accountLabel ? ` (${c.accountLabel})` : ''}`;
  return {
    sameService: {
      firstAccount: { id: first.id, name: first.name || first.id, ...(first.accountLabel ? { accountLabel: first.accountLabel } : {}) },
      otherAccounts: siblings.map((c) => c.id),
      note: `${label(conn)} has the same address as ${label(first)}, so Loop keeps it as another account of that service. Agents stay on ${label(first)} until you choose ${label(conn)} for them in each agent's settings.`,
    },
  };
}

// The Services view of the dashboard (GET /api/services and the saved-connection routes): every service
// with its accounts, the saved connections (blank ones too), and where each account runs.
// `localPrograms`: this workspace may run programs on the computer of this server (lib/owner-computer.mjs).
// `listDevices()`: the paired devices Loop knows ([{ id, name, online }]), or null.
// `copyToLoopLinked()`: this Loop is not hosted and is linked to Loop Cloud (no network call), or null.
async function servicesView({ store, personal, localPrograms = false, listDevices = null, copyToLoopLinked = null }) {
  const [connections, agents, savedServices, devices, cloudLinked] = await Promise.all([
    store.list({ clone: false }),
    store.listAgents(),
    typeof store.listSavedServices === 'function' ? store.listSavedServices() : [],
    typeof listDevices === 'function' ? Promise.resolve().then(listDevices).catch(() => null) : null,
    !personal && typeof copyToLoopLinked === 'function' ? Promise.resolve().then(copyToLoopLinked).catch(() => false) : false,
  ]);
  // A local Loop runs on the owner's computer; a hosted one only for the workspace of the owner of the computer.
  const serverComputer = !personal || localPrograms === true;
  // The routes of this request that need this computer: local programs, and import from its agents
  // (the rule in server.mjs, before the workspace routes).
  const thisComputerAsked = !personal || localProgramsAllowed(localPrograms === true);
  const view = buildServicesView({
    connections,
    agents,
    catalog: VERIFIED_CATALOG,
    savedServices,
    describeAccount: accountPlaceDescriber({
      serverComputer,
      // A Loop that is not hosted runs the hub itself on this computer (lib/connection-place.mjs).
      hubOnComputer: !personal,
      cloudLinked: cloudLinked === true,
      devices: Array.isArray(devices) ? devices : null,
    }),
  });
  return {
    ...view,
    computer: {
      name: serverComputer ? thisComputerName() : null,
      canRunLocal: serverComputer && thisComputerAsked,
      canImportAgents: thisComputerAsked,
    },
  };
}

export async function handleCatalogAndV3Routes({
  req,
  res,
  url,
  pathname,
  method,
  store,
  vault,
  pool,
  activity,
  personal,
  selfIdentity,
  outboundPolicy = null,
  sanitizeMcp = null,
  origin,
  startUpstreamOAuth,
  readJsonBody,
  sendJson,
  broadcast,
  // Tells the open agent sessions that the tool list changed (notifications/tools/list_changed).
  toolsChanged = null,
  scheduleSearchReindex,
  peopleCheckHandler = null,
  posthog = null,
  workspaceId = 'local',
  localPrograms = false,
  // Connect Links (lib/connect-links.mjs): someone else signs in to a new app from the Catalog.
  connectLinks = null,
  ownerName = 'Owner',
  // The workspace id of the links (`workspaceId` above is the analytics key).
  linkWorkspaceId = 'local',
  listDevices = null,
  copyToLoopLinked = null,
  // lib/memory.mjs MemoryStore: which scopes use a memory service of the Catalog.
  memoryStore = null,
}) {
  const effectivePolicy = outboundPolicy || createOutboundPolicy({ personal, selfIdentity });

  // 1. GET /api/catalog
  if (pathname === '/api/catalog' && method === 'GET') {
    const existing = await store.list({ clone: false });
    // An account that the owner put in another connection still connects its address.
    const connectedKeys = new Set(existing.flatMap((c) => [serviceKeyOf(c), derivedServiceKeyOf(c)]));
    const memoryConfig = memoryStore ? await memoryStore.getConfig().catch(() => null) : null;
    const connsById = new Map(existing.map((c) => [c.id, c]));
    const items = buildCatalogItems(process.env, { personal, outboundPolicy: effectivePolicy }).map((item) => ({
      ...item,
      connected: item.memory
        ? existing.some((c) => connectionOfCatalogItem(item, c))
        : connectedKeys.has(serviceKeyOf({ transport: 'http', url: item.url })),
      ...(item.memory ? { memoryInUse: memoryScopesOf(item, memoryConfig, connsById) } : {}),
    }));
    return sendJson(res, 200, { items }), true;
  }

  // 2b. POST /api/catalog/:id/connect-link { accountLabel?, agentIds?, ttlMinutes? }
  // Someone else signs in to a new app: Loop makes the account for the link and gives a one-use link. The account
  // has no credential until the person signs in; it goes away when the link ends unused
  // (cleanUnusedLinkAccounts, GET /api/connect-links/pending and the revoke of the link).
  const catalogLinkMatch = pathname.match(/^\/api\/catalog\/([^/]+)\/connect-link$/);
  if (catalogLinkMatch && method === 'POST') {
    if (!connectLinks || !cloud?.connectLinks) return sendJson(res, 404, { error: 'Connect Links are not on in this Loop.' }), true;
    const id = decodeURIComponent(catalogLinkMatch[1]).trim().toLowerCase();
    const item = buildCatalogItems(process.env, { personal, outboundPolicy: effectivePolicy }).find((c) => c.id === id);
    if (!item) return sendJson(res, 404, { error: `Unknown catalog item "${id}".` }), true;
    if (!item.available) return sendJson(res, 400, { error: item.reason || `${item.name} is unavailable.` }), true;
    let body = {};
    try { body = await readJsonBody(req); } catch { body = {}; }
    const accountLabel = typeof body?.accountLabel === 'string' ? body.accountLabel.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60) : '';
    const agentIds = Array.isArray(body?.agentIds) ? body.agentIds.filter((a) => typeof a === 'string').slice(0, 200) : [];
    const linkMemory = await memoryScopeOfBody(body, item, store);
    if (linkMemory.error) return sendJson(res, 400, { error: linkMemory.error }), true;
    await cloud.connectLinks.cleanUnusedLinkAccounts({ connectLinks, workspaceId: linkWorkspaceId || 'local', store, pool }).catch(() => []);

    let conn;
    try {
      const { entry: admitted } = await admitConnectionWrite({
        actor: { kind: 'owner' },
        policy: effectivePolicy,
        input: {
          name: (accountLabel || linkMemory.label) ? `${item.name} (${accountLabel || linkMemory.label})` : item.name,
          description: item.description,
          transport: 'http',
          url: memoryAddressOf(item, linkMemory.scope),
          accountLabel: accountLabel || linkMemory.label || '',
        },
        allowVaultRefs: false,
        store,
        vault,
      });
      conn = (await store.update(admitted.id, {
        authRequired: item.auth === 'oauth' || item.auth === 'google',
      })) || admitted;
    } catch (err) {
      return sendJson(res, err?.status || 400, { error: err?.message || 'Could not add catalog connection.' }), true;
    }
    let result;
    try {
      result = await cloud.connectLinks.createConnectLinkForConnection({
        source: conn,
        accountLabel: '',
        ttlMinutes: body?.ttlMinutes,
        agentIds,
        ownerName,
        workspaceId: linkWorkspaceId || 'local',
        origin,
        store,
        vault,
        pool,
        connectLinks,
        policy: effectivePolicy,
      });
      connectLinks.markCreatedConnection(result.link.id);
      if (linkMemory.scope && memoryStore && typeof connectLinks.setMemoryScope === 'function') {
        const config = await memoryStore.getConfig().catch(() => null);
        connectLinks.setMemoryScope(result.link.id, linkMemory.scope, memoryConnectionOfScope(config, linkMemory.scope));
      }
    } catch (err) {
      // No link: the account that was made for it goes away again.
      await store.remove(conn.id).catch(() => {});
      return sendJson(res, err?.status || 400, { error: err?.message || 'Could not create Connect Link.' }), true;
    }
    activity?.record({
      agentId: null,
      agentName: 'Owner (dashboard)',
      method: 'connect_link/create',
      target: conn.id,
      connectionId: conn.id,
      account: accountLabel,
      ok: true,
    });
    broadcast?.('connections', { id: conn.id });
    return sendJson(res, 201, {
      ok: true,
      connectUrl: result.connectUrl,
      expiresAt: result.link.expiresAt,
      connectionId: conn.id,
      link: { ...result.link, createdConnection: true },
    }), true;
  }

  // 2. POST /api/catalog/:id/add
  const catalogAddMatch = pathname.match(/^\/api\/catalog\/([^/]+)\/add$/);
  if (catalogAddMatch && method === 'POST') {
    const id = decodeURIComponent(catalogAddMatch[1]).trim().toLowerCase();
    const item = buildCatalogItems(process.env, { personal, outboundPolicy: effectivePolicy }).find((c) => c.id === id);
    if (!item) return sendJson(res, 404, { error: `Unknown catalog item "${id}".` }), true;
    if (!item.available) return sendJson(res, 400, { error: item.reason || `${item.name} is unavailable.` }), true;

    let body = {};
    try { body = await readJsonBody(req); } catch { body = {}; }
    const addMemory = await memoryScopeOfBody(body, item, store);
    if (addMemory.error) return sendJson(res, 400, { error: addMemory.error }), true;
    // A memory bank for one Profile is named after the Profile, when the owner gave no other name.
    const accountLabel = (typeof body?.accountLabel === 'string' ? body.accountLabel.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60) : '')
      || (addMemory.scope && item.memory?.banks === 'path' ? addMemory.label : '');
    const agentNote = typeof body?.agentNote === 'string' ? body.agentNote.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 280) : '';
    const displayName = accountLabel ? `${item.name} (${accountLabel})` : item.name;
    const profiles = Array.isArray(body?.profiles) ? body.profiles : undefined;
    const defaultAccount = typeof body?.defaultAccount === 'boolean' ? body.defaultAccount : undefined;

    let conn;
    try {
      const { entry: admitted } = await admitConnectionWrite({
        actor: { kind: 'owner' },
        policy: effectivePolicy,
        input: {
          name: displayName,
          description: item.description,
          transport: 'http',
          url: memoryAddressOf(item, addMemory.scope),
          accountLabel,
          agentNote,
          ...(profiles !== undefined ? { profiles } : {}),
          ...(defaultAccount !== undefined ? { defaultAccount } : {}),
          // The connection the owner adds this account to (lib/store.mjs checks it).
          ...(typeof body?.serviceKey === 'string' && body.serviceKey.trim() ? { serviceKey: body.serviceKey } : {}),
        },
        allowVaultRefs: false,
        store,
        vault,
      });
      conn = (await store.update(admitted.id, {
        authRequired: item.auth === 'oauth' || item.auth === 'google',
      })) || admitted;
    } catch (err) {
      return sendJson(res, err?.status || 400, { error: err?.message || 'Could not add catalog connection.' }), true;
    }

    let signIn = null;
    if (typeof startUpstreamOAuth === 'function' && (item.auth === 'oauth' || item.auth === 'google')) {
      try {
        const started = await startUpstreamOAuth(conn);
        if (started?.authorizeUrl) signIn = { url: started.authorizeUrl };
      } catch {
        // Connection saved; user can complete sign-in from Home.
      }
    }
    broadcast?.('connections', { id: conn.id });
    // A Connection that still waits for its sign-in has no tools, so the sync sends nothing: say it here.
    toolsChanged?.();
    scheduleSearchReindex?.();
    posthog?.capture('connection_created', {
      workspaceId: workspaceId || 'local',
      props: {
        source: 'catalog',
        catalog_id: item.id,
        auth_type: String(item.auth || 'oauth'),
        ...(item.hubProvider ? { hub_provider: String(item.hubProvider) } : {}),
        transport: 'http',
      },
    });
    return sendJson(res, 201, {
      connection: typeof sanitizeMcp === 'function' ? sanitizeMcp(conn) : conn,
      signIn,
      // After the sign-in, the page sets the scope with POST /api/memory/provider.
      ...(addMemory.scope ? { memory: { scope: addMemory.scope, ...(item.memory?.banks === 'path' ? { bank: memoryBankOf(addMemory.scope) } : {}) } } : {}),
    }), true;
  }

  // 3. POST /api/mcps/import-api (OpenAPI / GraphQL)
  if (pathname === '/api/mcps/import-api' && method === 'POST') {
    let body;
    try { body = await readJsonBody(req); }
    catch (err) { return sendJson(res, err?.code === 'BODY_TOO_LARGE' ? 413 : 400, { error: 'Invalid JSON body.' }), true; }

    try {
      const compiled = await importApiConnection({
        kind: body?.kind || body?.transport,
        url: body?.url || body?.specUrl,
        specText: typeof body?.specText === 'string' ? body.specText : null,
        name: body?.name,
        description: body?.description,
        authHeader: body?.authHeader,
        authValue: body?.authValue,
        confirmCrossOrigin: body?.confirmCrossOrigin === true,
        personal,
        selfIdentity,
      });

      const effectivePolicy = outboundPolicy || createOutboundPolicy({ personal, selfIdentity });
      const { entry: admitted } = await admitConnectionWrite({
        actor: { kind: 'owner' },
        policy: effectivePolicy,
        input: {
          name: compiled.name,
          description: compiled.description,
          transport: compiled.transport,
          url: compiled.url,
          ...(compiled.specUrl ? { specUrl: compiled.specUrl } : {}),
          ...(compiled.apiOperations ? { apiOperations: compiled.apiOperations } : {}),
          headers: compiled.headers || {},
          accountLabel: typeof body?.accountLabel === 'string' ? body.accountLabel : '',
          agentNote: typeof body?.agentNote === 'string' ? body.agentNote : '',
          ...(typeof body?.serviceKey === 'string' && body.serviceKey.trim() ? { serviceKey: body.serviceKey } : {}),
        },
        allowVaultRefs: true,
        // The owner confirmed (after a 409 VAULT_BINDING_MISMATCH) that a bound Vault item may go to this API.
        rebindSecrets: body?.rebindSecrets === true,
        store,
        vault,
      });
      const notes = {
        omittedOperations: compiled.omittedOperations || 0,
        warnings: Array.isArray(compiled.warnings) ? compiled.warnings : [],
        securityHints: Array.isArray(compiled.securityHints) ? compiled.securityHints : [],
      };
      const syncWarnings = [
        ...(notes.omittedOperations > 0 ? [`Loop left out ${notes.omittedOperations} operations of the spec (the limit is the first 200).`] : []),
        ...notes.warnings,
      ];
      let conn =
        (await store.update(admitted.id, {
          tools: compiled.tools,
          syncWarnings,
        })) || admitted;
      // Ready only on evidence: one read with the saved credentials (lib/mcp-client.mjs _syncApiConnection).
      if (pool && typeof pool.sync === 'function') {
        conn = (await pool.sync(conn.id).catch(() => null)) || (await store.get(conn.id)) || conn;
      }
      broadcast?.('connections', { id: conn.id });
      toolsChanged?.();
      scheduleSearchReindex?.();
      const publicConn = typeof sanitizeMcp === 'function' ? sanitizeMcp(conn) : conn;
      posthog?.capture('connection_api_imported', {
        workspaceId: workspaceId || 'local',
        props: {
          transport: String(compiled.transport || 'openapi'),
          from_spec_text: typeof body?.specText === 'string' && body.specText.trim().length > 0,
          tool_count: Array.isArray(conn.tools) ? conn.tools.length : 0,
          omitted_operations: Number(notes.omittedOperations) || 0,
          ok: true,
        },
      });
      return sendJson(res, 201, {
        connection: publicConn,
        toolCount: Array.isArray(conn.tools) ? conn.tools.length : 0,
        ...notes,
        ...(await sameServiceNote(store, conn)),
      }), true;
    } catch (err) {
      posthog?.capture('connection_api_imported', {
        workspaceId: workspaceId || 'local',
        props: {
          transport: String(body?.kind || body?.transport || 'openapi'),
          from_spec_text: typeof body?.specText === 'string' && body.specText.trim().length > 0,
          ok: false,
          error_code: classifyErrorCode(err),
        },
      });
      return sendJson(res, err?.status || 400, {
        error: err?.message || 'Could not import API.',
        ...(err?.code ? { code: err.code } : {}),
        ...vaultDestinationFields(err),
      }), true;
    }
  }

  // 4. GET / POST /api/access-sets
  if (pathname === '/api/access-sets') {
    if (method === 'GET') {
      const [settings, agents] = await Promise.all([store.getSettings(), store.listAgents()]);
      return sendJson(res, 200, { sets: listAllAccessSets(settings.accessSets, agents) }), true;
    }
    if (method === 'POST') {
      let body;
      try { body = await readJsonBody(req); }
      catch { return sendJson(res, 400, { error: 'Invalid JSON body.' }), true; }
      const settings = await store.getSettings();
      const existing = normalizeAccessSets(settings.accessSets);
      const takenIds = new Set(existing.map((s) => s.id));
      const created = normalizeAccessSet(body, takenIds);
      if (!created) return sendJson(res, 400, { error: 'Access set name is required.' }), true;
      if (takenIds.has(created.id)) {
        return sendJson(res, 409, { error: `Access set "${created.id}" already exists.` }), true;
      }
      await store.updateSettings({ accessSets: [...existing, created] });
      broadcast?.('settings', { accessSets: true });
      return sendJson(res, 201, { set: { ...created, builtin: false, kind: 'custom', agents: [] } }), true;
    }
    return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, POST' }), true;
  }

  // 5. PATCH / DELETE /api/access-sets/:id
  const setMatch = pathname.match(/^\/api\/access-sets\/([^/]+)$/);
  if (setMatch) {
    const setId = decodeURIComponent(setMatch[1]).trim().toLowerCase();
    if (BUILTIN_ACCESS_SET_IDS.includes(setId)) {
      return sendJson(res, 400, { error: `Built-in access set "${setId}" cannot be edited or deleted.` }), true;
    }
    const [settings, agents] = await Promise.all([store.getSettings(), store.listAgents()]);
    const existing = normalizeAccessSets(settings.accessSets);
    const idx = existing.findIndex((s) => s.id === setId);
    if (idx === -1) return sendJson(res, 404, { error: `Access set "${setId}" not found.` }), true;

    if (method === 'PATCH') {
      let body;
      try { body = await readJsonBody(req); }
      catch { return sendJson(res, 400, { error: 'Invalid JSON body.' }), true; }
      const merged = normalizeAccessSet({
        ...existing[idx],
        ...(body?.name !== undefined ? { name: body.name } : {}),
        ...(body?.connections !== undefined ? { connections: body.connections } : {}),
        ...(body?.services !== undefined ? { services: body.services } : {}),
        ...(body?.skills !== undefined ? { skills: body.skills } : {}),
        id: setId,
      });
      if (!merged) return sendJson(res, 400, { error: 'Invalid access set payload.' }), true;
      const next = [...existing];
      next[idx] = merged;
      await store.updateSettings({ accessSets: next });
      broadcast?.('settings', { accessSets: true });
      const users = agents.filter((a) => a.accessSet === setId).map((a) => ({ id: a.id, name: a.name }));
      return sendJson(res, 200, { set: { ...merged, builtin: false, kind: 'custom', agents: users } }), true;
    }

    if (method === 'DELETE') {
      const users = agents.filter((a) => a.accessSet === setId).map((a) => ({ id: a.id, name: a.name }));
      if (users.length > 0) {
        return sendJson(res, 409, {
          error: `Access set "${existing[idx].name}" is in use by ${users.length} agent(s).`,
          agents: users,
        }), true;
      }
      const next = existing.filter((s) => s.id !== setId);
      await store.updateSettings({ accessSets: next });
      broadcast?.('settings', { accessSets: true });
      return sendJson(res, 200, { deleted: true, id: setId }), true;
    }
    return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'PATCH, DELETE' }), true;
  }

  // 6. GET /api/services
  const viewContext = { store, personal, localPrograms, listDevices, copyToLoopLinked };
  if (pathname === '/api/services' && method === 'GET') {
    return sendJson(res, 200, await servicesView(viewContext)), true;
  }

  // 6b. POST /api/services: a saved connection, a name with no account yet. { name, category? }
  if (pathname === '/api/services' && method === 'POST') {
    if (typeof store.addSavedService !== 'function') return sendJson(res, 404, { error: 'Not found.' }), true;
    let body;
    try { body = await readJsonBody(req); }
    catch { return sendJson(res, 400, { error: 'Invalid JSON body.' }), true; }
    const name = cleanSavedServiceName(body?.name);
    if (!name) return sendJson(res, 400, { error: 'Name is required.' }), true;
    if (body?.category !== undefined && body.category !== null && typeof body.category !== 'string') {
      return sendJson(res, 400, { error: 'category must be a string or null.' }), true;
    }
    // A connection of that name (any case) is already there, saved or made by its accounts: that one.
    const before = await servicesView(viewContext);
    const same = before.services.find((s) => String(s.name || '').toLowerCase() === name.toLowerCase());
    if (same) return sendJson(res, 200, { service: same, existing: true }), true;
    const category = cleanSavedServiceCategory(body?.category) || null;
    let added;
    try {
      added = await store.addSavedService({ name, category });
    } catch (err) {
      return sendJson(res, err?.status || 400, { error: err?.message || 'Could not save the connection.' }), true;
    }
    const after = await servicesView(viewContext);
    const service = after.services.find((s) => s.key === added.service.key) || null;
    if (!added.existing) broadcast?.('connections', { service: added.service.key });
    return sendJson(res, added.existing ? 200 : 201, { service, ...(added.existing ? { existing: true } : {}) }), true;
  }

  // 6c. PATCH / DELETE /api/services/:id (a saved connection)
  const savedServiceMatch = pathname.match(/^\/api\/services\/([^/]+)$/);
  if (savedServiceMatch) {
    if (typeof store.updateSavedService !== 'function') return sendJson(res, 404, { error: 'Not found.' }), true;
    let savedId = '';
    try { savedId = decodeURIComponent(savedServiceMatch[1]).trim().toLowerCase(); }
    catch { return sendJson(res, 400, { error: 'Invalid connection id.' }), true; }
    if (method === 'PATCH') {
      let body;
      try { body = await readJsonBody(req); }
      catch { return sendJson(res, 400, { error: 'Invalid JSON body.' }), true; }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return sendJson(res, 400, { error: 'Send { name?, category? }.' }), true;
      }
      const patch = {};
      if (body.name !== undefined) patch.name = body.name;
      if (body.category !== undefined) patch.category = body.category;
      let result;
      try {
        result = await store.updateSavedService(savedId, patch);
      } catch (err) {
        return sendJson(res, err?.status || 400, { error: err?.message || 'Could not change the connection.' }), true;
      }
      if (!result) return sendJson(res, 404, { error: 'Connection not found.' }), true;
      const updated = result.service;
      const after = await servicesView(viewContext);
      // The same name and category as before: nothing was written, so no event.
      if (result.changed) broadcast?.('connections', { service: updated.key });
      return sendJson(res, 200, { service: after.services.find((s) => s.key === updated.key) || null }), true;
    }
    if (method === 'DELETE') {
      let removed;
      try {
        removed = await store.removeSavedService(savedId);
      } catch (err) {
        return sendJson(res, err?.status || 400, { error: err?.message || 'Could not delete the connection.' }), true;
      }
      if (!removed) return sendJson(res, 404, { error: 'Connection not found.' }), true;
      broadcast?.('connections', { service: `svc:${savedId}` });
      return sendJson(res, 200, { deleted: true }), true;
    }
    return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'PATCH, DELETE' }), true;
  }

  // 7. GET /api/setup/status
  if (pathname === '/api/setup/status' && method === 'GET') {
    const sinceParam = url.searchParams.get('since') || '';
    const sinceMs = sinceParam ? Date.parse(sinceParam) : 0;
    const [agents, connections, recent] = await Promise.all([
      store.listAgents(),
      store.list({ clone: false }),
      activity.list({ limit: 100 }),
    ]);
    const lastSeen = typeof activity.lastSeenMap === 'function' ? activity.lastSeenMap() : activity.lastSeen;
    const agentRows = agents.map((a) => ({
      id: a.id,
      name: a.name,
      kind: a.kind,
      createdAt: a.createdAt,
      lastSeenAt: lastSeen?.get?.(a.id) || null,
    }));
    const firstCallEntry = recent.find((e) => {
      if (!e || (e.method !== 'tools/call' && e.method !== 'run')) return false;
      if (Number.isFinite(sinceMs) && sinceMs > 0) {
        const atMs = Date.parse(e.at || '');
        if (!Number.isFinite(atMs) || atMs < sinceMs) return false;
      }
      return true;
    }) || null;
    const firstCall = firstCallEntry
      ? {
          at: firstCallEntry.at,
          agentName: firstCallEntry.agentName || 'Agent',
          target: firstCallEntry.target || firstCallEntry.tool || '',
          ms: firstCallEntry.ms ?? null,
          ok: Boolean(firstCallEntry.ok),
        }
      : null;
    const userConnections = connections.length;
    const readyConnections = connections.filter((c) => c.enabled !== false && !c.authRequired && !c.lastError).length;
    return sendJson(res, 200, { agents: agentRows, firstCall, connections: userConnections, readyConnections }), true;
  }

  return false;
}
