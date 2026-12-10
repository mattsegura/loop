// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Composio hub adapter for Loop.
// Supports both:
//   1. Self-hosted Composio project API key (`ak_...`, stored in Loop Vault as `x-api-key`)
//   2. Connected Composio Connect OAuth MCP hub (`https://connect.composio.dev/mcp` or any
//      MCP connection exposing COMPOSIO_SEARCH_TOOLS / COMPOSIO_MULTI_EXECUTE_TOOL).
//
// Security invariants:
// - Sandbox/code-execution meta-tools are always blocked on extracted child connections.
// - Extracted child calls pin tool_slug and connected_account_id server-side; callers cannot override them.
// - Personal `uak_` keys are rejected for project API-key mode with clear guidance to use OAuth Connect.

import { createHash } from 'node:crypto';
import { fillSecretRefs, findSecretRefs, readSecrets } from '../secret-refs.mjs';
import { linkMetadataIn, linksIn } from '../app-sign-ins.mjs';

export const COMPOSIO_API_BASE = 'https://backend.composio.dev/api/v3';
export const COMPOSIO_CONNECT_MCP_URL = 'https://connect.composio.dev/mcp';

export const COMPOSIO_MULTI_ACCOUNT_CONFIG = Object.freeze({
  enable: true,
  max_accounts_per_toolkit: 10,
  require_explicit_selection: true,
});

export const COMPOSIO_BLOCKED_TOOLS = new Set([
  'COMPOSIO_REMOTE_WORKBENCH',
  'COMPOSIO_REMOTE_BASH_TOOL',
  'COMPOSIO_PROXY_EXECUTE',
  'COMPOSIO_MANAGE_CONNECTIONS',
  'COMPOSIO_SEARCH_TOOLS',
  'COMPOSIO_GET_TOOL_SCHEMAS',
  'COMPOSIO_WAIT_FOR_CONNECTIONS',
  'COMPOSIO_MULTI_EXECUTE_TOOL',
  'COMPOSIO_EXECUTE_TOOL',
  'COMPOSIO_CREATE_PLAN',
]);

const COMPOSIO_SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{1,120}$/;
const TOOLKIT_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const CATALOG_CACHE_TTL_MS = 5 * 60_000;
const MAX_TOOLKIT_CACHE_ENTRIES = 200;
const READ_VERB_RE = /(?:^|_)(?:get|list|fetch|search|find|read|lookup|retrieve|query|count|check|describe|inspect|show|view)(?:_|$)/i;
const DESTRUCTIVE_VERB_RE = /(?:^|_)(?:delete|remove|destroy|purge|revoke|drop|archive|trash|wipe)(?:_|$)/i;
const WRITE_VERB_RE = /(?:^|_)(?:create|send|post|update|patch|put|edit|add|insert|write|set|reply|forward|invite|cancel|move|assign|publish|draft|upload|schedule)(?:_|$)/i;

export const CURATED_COMPOSIO_APPS = Object.freeze([
  { slug: 'gmail', name: 'Gmail', description: 'Read, search, draft, and send emails.' },
  { slug: 'googlecalendar', name: 'Google Calendar', description: 'List, create, and manage calendar events.' },
  { slug: 'googledrive', name: 'Google Drive', description: 'Search, read, and organize Drive files.' },
  { slug: 'googlesheets', name: 'Google Sheets', description: 'Read and update spreadsheets.' },
  { slug: 'slack', name: 'Slack', description: 'Search channels, read threads, and send messages.' },
  { slug: 'notion', name: 'Notion', description: 'Search, read, and update Notion pages and databases.' },
  { slug: 'linear', name: 'Linear', description: 'Track issues, projects, and cycles.' },
  { slug: 'github', name: 'GitHub', description: 'Manage repositories, issues, and pull requests.' },
  { slug: 'hubspot', name: 'HubSpot', description: 'Manage CRM contacts, companies, and deals.' },
  { slug: 'jira', name: 'Jira', description: 'Track engineering tickets and sprints.' },
  { slug: 'discord', name: 'Discord', description: 'Read channels and post messages.' },
  { slug: 'airtable', name: 'Airtable', description: 'Query and update Airtable bases and records.' },
  { slug: 'figma', name: 'Figma', description: 'Inspect Figma files, frames, and comments.' },
  { slug: 'stripe', name: 'Stripe', description: 'Inspect customers, invoices, and charges.' },
  { slug: 'shopify', name: 'Shopify', description: 'Read and manage products and orders.' },
  { slug: 'salesforce', name: 'Salesforce', description: 'Query and update Salesforce CRM objects.' },
  { slug: 'asana', name: 'Asana', description: 'Manage tasks, sections, and projects.' },
  { slug: 'outlook', name: 'Microsoft Outlook', description: 'Read and send Outlook email and calendar events.' },
  { slug: 'zoom', name: 'Zoom', description: 'Create and manage Zoom meetings.' },
  { slug: 'calendly', name: 'Calendly', description: 'Inspect scheduling links and booked events.' },
]);

const toolkitCache = new Map();

function cleanStr(val, max = 120) {
  return String(val ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

export function normalizeToolkitSlug(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '')
    .slice(0, 64);
}

export function isValidComposioToolSlug(slug) {
  if (typeof slug !== 'string') return false;
  const trimmed = slug.trim();
  if (!COMPOSIO_SLUG_RE.test(trimmed)) return false;
  return !COMPOSIO_BLOCKED_TOOLS.has(trimmed.toUpperCase());
}

export function inferComposioAnnotations(rawTool) {
  if (rawTool?.annotations && typeof rawTool.annotations === 'object') {
    return {
      ...(typeof rawTool.annotations.readOnlyHint === 'boolean' ? { readOnlyHint: rawTool.annotations.readOnlyHint } : {}),
      ...(typeof rawTool.annotations.destructiveHint === 'boolean' ? { destructiveHint: rawTool.annotations.destructiveHint } : {}),
      ...(typeof rawTool.annotations.idempotentHint === 'boolean' ? { idempotentHint: rawTool.annotations.idempotentHint } : {}),
      openWorldHint: true,
    };
  }
  const slug = String(rawTool?.slug || rawTool?.name || '');
  const tags = Array.isArray(rawTool?.tags) ? rawTool.tags.map((t) => String(t).toLowerCase()) : [];
  if (rawTool?.is_read_only === true || tags.includes('read_only') || tags.includes('readonly')) {
    return { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };
  }
  if (rawTool?.is_destructive === true || tags.includes('destructive') || DESTRUCTIVE_VERB_RE.test(slug)) {
    return { readOnlyHint: false, destructiveHint: true, openWorldHint: true };
  }
  if (WRITE_VERB_RE.test(slug)) {
    return { readOnlyHint: false, destructiveHint: false, openWorldHint: true };
  }
  if (READ_VERB_RE.test(slug)) {
    return { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };
  }
  // Leave unknown tools unmarked so Loop read-only and approval guards fail safe.
  return { openWorldHint: true };
}

function shortToolNameFor(slug, toolkitSlug) {
  const lower = String(slug || '').trim().toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
  const prefix = `${normalizeToolkitSlug(toolkitSlug)}_`;
  const stripped = prefix.length > 1 && lower.startsWith(prefix) ? lower.slice(prefix.length) : lower;
  const candidate = stripped || lower || 'action';
  return candidate.slice(0, 80);
}

function normalizeInputSchema(raw) {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    return {
      type: 'object',
      properties: raw.properties && typeof raw.properties === 'object' ? raw.properties : {},
      ...(Array.isArray(raw.required) ? { required: raw.required.filter((k) => typeof k === 'string') } : {}),
      ...(typeof raw.additionalProperties === 'boolean' ? { additionalProperties: raw.additionalProperties } : {}),
    };
  }
  return { type: 'object', properties: {} };
}

function findHeaderValue(headers, headerName) {
  if (!headers || typeof headers !== 'object') return '';
  const target = headerName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}

async function resolveComposioApiKey(conn, vault) {
  const raw = findHeaderValue(conn?.headers, 'x-api-key') || findHeaderValue(conn?.headers, 'authorization').replace(/^Bearer\s+/i, '');
  if (!raw) return '';
  const refs = findSecretRefs(raw);
  if (refs.length === 0) return raw;
  if (!vault) return '';
  const secrets = await readSecrets(vault, refs, { forConnection: true });
  return fillSecretRefs(raw, secrets);
}

export function detectComposioHub(conn) {
  if (!conn || typeof conn !== 'object' || conn.transport === 'hub') return null;
  const url = String(conn.url || '').trim();
  const tools = Array.isArray(conn.tools) ? conn.tools : [];
  const toolByLower = new Map(tools.filter((t) => t?.name).map((t) => [t.name.toLowerCase(), t.name]));

  const multiExec = toolByLower.get('composio_multi_execute_tool') || null;
  const singleExec = toolByLower.get('composio_execute_tool') || null;
  const searchTool = toolByLower.get('composio_search_tools') || null;
  const schemasTool = toolByLower.get('composio_get_tool_schemas') || null;
  const manageTool = toolByLower.get('composio_manage_connections') || null;

  const isApiBaseUrl = /^https?:\/\/[^/]*composio\.dev\/api\/v3(?:\/|$)/i.test(url)
    || (conn.hubProvider === 'composio' && Boolean(findHeaderValue(conn.headers, 'x-api-key')));

  if (isApiBaseUrl) {
    const apiBase = url ? url.replace(/\/+$/, '') : COMPOSIO_API_BASE;
    return {
      provider: 'composio',
      mode: 'api_key',
      apiBase,
    };
  }

  const isConnectMcp = Boolean(
    multiExec ||
    singleExec ||
    searchTool ||
    /^https?:\/\/connect\.composio\.dev(?:\/|$)/i.test(url) ||
    /^https?:\/\/backend\.composio\.dev\/v3\/mcp(?:\/|$)/i.test(url) ||
    conn.hubProvider === 'composio',
  );

  if (isConnectMcp) {
    return {
      provider: 'composio',
      mode: 'mcp',
      searchTool,
      schemasTool,
      executeTool: multiExec || singleExec || null,
      executeMode: multiExec ? 'multi' : singleExec ? 'single' : null,
      manageTool,
    };
  }

  return null;
}

export async function validateComposioApiKey(rawKey, { fetchImpl = globalThis.fetch, apiBase = COMPOSIO_API_BASE } = {}) {
  const key = String(rawKey || '').trim();
  if (!key) {
    return { ok: false, error: 'Enter your Composio API key.' };
  }
  if (/^uak_/i.test(key)) {
    return {
      ok: false,
      code: 'PERSONAL_KEY_UNSUPPORTED',
      error: 'That is a personal Composio Connect key (uak_). Use Composio Connect sign-in, or enter a project API key that starts with ak_.',
    };
  }
  const base = String(apiBase || COMPOSIO_API_BASE).replace(/\/+$/, '');
  try {
    const res = await fetchImpl(`${base}/toolkits?limit=1`, {
      method: 'GET',
      headers: { 'x-api-key': key, accept: 'application/json' },
    });
    // Only the status is used: release the body so the connection does not stay open.
    await res.body?.cancel?.().catch(() => {});
    if (res.status === 401 || res.status === 403) {
      return { ok: false, status: res.status, error: 'Composio rejected that API key. Check the key and try again.' };
    }
    if (!res.ok) {
      return { ok: false, status: res.status, error: `Composio API returned HTTP ${res.status}.` };
    }
    return { ok: true, apiBase: base };
  } catch (err) {
    return { ok: false, error: err?.message || 'Could not reach Composio API.' };
  }
}

async function composioFetchJson(url, { apiKey, method = 'GET', body = null, fetchImpl = globalThis.fetch, signal = null } = {}) {
  const headers = {
    'x-api-key': apiKey,
    accept: 'application/json',
    ...(body !== null ? { 'content-type': 'application/json' } : {}),
  };
  const res = await fetchImpl(url, {
    method,
    headers,
    ...(body !== null ? { body: JSON.stringify(body) } : {}),
    ...(signal ? { signal } : {}),
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) {
    const msg = json?.error?.message || json?.message || json?.detail || `Composio API returned HTTP ${res.status}.`;
    const err = new Error(String(msg).slice(0, 300));
    err.status = res.status;
    throw err;
  }
  return json;
}

function parseMcpResultObjects(result) {
  const out = [];
  if (result?.structuredContent && typeof result.structuredContent === 'object') {
    out.push(result.structuredContent);
  }
  for (const part of Array.isArray(result?.content) ? result.content : []) {
    if (typeof part?.text !== 'string') continue;
    const trimmed = part.text.trim();
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) continue;
    try {
      out.push(JSON.parse(trimmed));
    } catch {
      // Ignore non-JSON text blocks.
    }
  }
  return out;
}

function extractComposioToolsFromMcpResult(result, toolkitFilter = '') {
  const filterSlug = normalizeToolkitSlug(toolkitFilter);
  const found = [];
  const seen = new Set();

  const noteTool = (item) => {
    if (!item || typeof item !== 'object') return;
    const rawSlug = String(item.tool_slug || item.slug || item.name || item.action || '').trim();
    if (!isValidComposioToolSlug(rawSlug)) return;
    const toolkit = normalizeToolkitSlug(
      item.toolkit || item.toolkit_slug || item.app || item.appName || rawSlug.split('_')[0] || '',
    );
    if (filterSlug && toolkit && toolkit !== filterSlug && !rawSlug.toLowerCase().startsWith(`${filterSlug}_`)) {
      return;
    }
    const key = rawSlug.toUpperCase();
    if (seen.has(key)) return;
    seen.add(key);
    found.push({
      slug: rawSlug,
      toolkit: toolkit || filterSlug || rawSlug.split('_')[0].toLowerCase(),
      description: cleanStr(item.description || item.summary || rawSlug, 1000),
      inputSchema: normalizeInputSchema(item.input_schema || item.inputSchema || item.input_parameters || item.parameters),
      annotations: inferComposioAnnotations(item),
    });
  };

  const walk = (node, depth = 0) => {
    if (depth > 8 || node === null || node === undefined) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node === 'object') {
      if (node.tool_slug || (node.slug && (node.input_schema || node.input_parameters || node.description))) {
        noteTool(node);
      }
      for (const val of Object.values(node)) {
        if (val && typeof val === 'object') walk(val, depth + 1);
      }
    }
  };

  for (const obj of parseMcpResultObjects(result)) walk(obj, 0);
  return found;
}

function buildManageToolArgs(conn, manageToolName, slug, alias = '') {
  const toolDef = (Array.isArray(conn?.tools) ? conn.tools : []).find((t) => t?.name === manageToolName);
  const itemsType = toolDef?.inputSchema?.properties?.toolkits?.items?.type;
  if (itemsType === 'object') {
    return {
      toolkits: [{
        name: slug,
        action: 'add',
        ...(alias ? { alias } : {}),
      }],
    };
  }
  return { toolkits: [slug] };
}

function extractComposioMcpConnectionActive(result, toolkitSlug) {
  const target = normalizeToolkitSlug(toolkitSlug);
  if (!target) return null;
  let found = null;
  const walk = (node, depth = 0) => {
    if (found !== null || depth > 8 || node === null || node === undefined) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node === 'object') {
      if (Array.isArray(node.toolkit_connection_statuses)) {
        for (const entry of node.toolkit_connection_statuses) {
          if (normalizeToolkitSlug(entry?.toolkit || entry?.toolkit_slug || '') === target) {
            if (typeof entry?.has_active_connection === 'boolean') {
              found = entry.has_active_connection;
              return;
            }
          }
        }
      }
      for (const val of Object.values(node)) {
        if (val && typeof val === 'object') walk(val, depth + 1);
      }
    }
  };
  for (const obj of parseMcpResultObjects(result)) walk(obj, 0);
  return found;
}

// The exact calls for one app of a Composio hub, for the answer of loop__search (lib/mcp/handlers/search.mjs):
// `search` finds the tools of the app, `signIn` gives the sign-in link of an app that is not connected. Tool names
// are the names on the hub Connection, without its id.
export function composioAppCalls(conn, { app = '', query = '' } = {}) {
  const tools = Array.isArray(conn?.tools) ? conn.tools : [];
  const byLower = new Map(tools.filter((t) => t?.name).map((t) => [t.name.toLowerCase(), t.name]));
  const slug = normalizeToolkitSlug(app);
  const goodSlug = TOOLKIT_SLUG_RE.test(slug);
  const searchName = byLower.get('composio_search_tools') || null;
  const manageName = byLower.get('composio_manage_connections') || null;
  const apiKeyMode = detectComposioHub(conn)?.mode === 'api_key';
  const text = cleanStr(query, 200) || slug;
  return {
    search: searchName && text
      ? { tool: searchName, arguments: apiKeyMode ? { query: text, ...(goodSlug ? { app: slug } : {}) } : buildSearchToolArgs(conn, searchName, text) }
      : null,
    signIn: manageName && goodSlug
      ? { tool: manageName, arguments: apiKeyMode ? { app: slug } : buildManageToolArgs(conn, manageName, slug) }
      : null,
  };
}

function buildSearchToolArgs(conn, searchToolName, queryText) {
  const toolDef = (Array.isArray(conn?.tools) ? conn.tools : []).find((t) => t?.name === searchToolName);
  const props = toolDef?.inputSchema?.properties || {};
  if (Object.hasOwn(props, 'queries')) {
    return { queries: [{ use_case: queryText }] };
  }
  if (Object.hasOwn(props, 'use_case')) {
    return { use_case: queryText };
  }
  if (Object.hasOwn(props, 'query')) {
    return { query: queryText };
  }
  return { queries: [{ use_case: queryText }] };
}

export async function listComposioConnectedAccounts({ conn, vault, toolkit = '', userId = '', fetchImpl = globalThis.fetch } = {}) {
  const detected = detectComposioHub(conn);
  if (!detected || detected.mode !== 'api_key') return [];
  const apiKey = await resolveComposioApiKey(conn, vault);
  if (!apiKey) return [];
  const params = new URLSearchParams();
  if (toolkit) params.set('toolkit_slugs', normalizeToolkitSlug(toolkit));
  const resolvedUser = userId || conn?.hubMeta?.userId || 'loop_owner';
  if (resolvedUser) params.set('user_ids', resolvedUser);
  params.set('limit', '100');
  try {
    const data = await composioFetchJson(`${detected.apiBase}/connected_accounts?${params.toString()}`, { apiKey, fetchImpl });
    const items = Array.isArray(data?.items) ? data.items : Array.isArray(data) ? data : [];
    return items
      .filter((a) => a && typeof a === 'object')
      .map((a) => ({
        id: cleanStr(a.id || a.connected_account_id, 120),
        toolkit: normalizeToolkitSlug(a.toolkit?.slug || a.toolkit_slug || a.appName || toolkit),
        label: cleanStr(a.alias || a.label || a.email || a.id, 60),
        status: cleanStr(a.status || 'ACTIVE', 32).toUpperCase(),
      }))
      .filter((a) => a.id);
  } catch {
    return [];
  }
}

const COMPOSIO_QUERY_STOP_WORDS = new Set([
  'a', 'an', 'the', 'to', 'of', 'in', 'on', 'for', 'with', 'from', 'by', 'at', 'as',
  'into', 'out', 'over', 'under', 'then', 'than', 'off', 'down', 'up', 'about',
  'is', 'are', 'was', 'were', 'be', 'been', 'being', 'have', 'has', 'had',
  'my', 'me', 'i', 'we', 'our', 'you', 'your', 'yours', 'their', 'theirs', 'its', 'it',
  'and', 'or', 'but', 'not', 'no', 'so', 'if', 'do', 'does', 'did', 'can', 'could',
  'would', 'should', 'will', 'shall', 'may', 'might', 'must', 'please', 'just',
  'all', 'any', 'some', 'this', 'that', 'these', 'those', 'what', 'how', 'why',
  'who', 'where', 'when', 'which', 'want', 'need', 'help', 'like', 'check', 'show',
  'tell', 'give', 'find', 'get', 'use', 'using', 'via', 'make', 'take', 'see',
  'today', 'tomorrow', 'yesterday', 'now', 'recent', 'latest', 'new', 'next', 'last',
  'app', 'apps', 'tool', 'tools', 'service', 'services', 'account', 'accounts',
  'connected', 'connection', 'connections', 'composio', 'loop', 'something',
]);

const COMPOSIO_GENERIC_ACTION_VERBS = new Set([
  'send', 'read', 'write', 'list', 'search', 'create', 'update', 'delete', 'remove',
  'add', 'edit', 'manage', 'post', 'fetch', 'pull', 'push', 'open', 'close', 'start',
  'stop', 'run', 'call', 'query', 'track', 'organize', 'inspect', 'view', 'draft',
]);

const COMPOSIO_SYNONYMS = Object.freeze({
  inbox: ['email', 'gmail', 'outlook'],
  mail: ['email', 'gmail', 'outlook'],
  emails: ['email', 'gmail', 'outlook'],
  email: ['gmail', 'outlook'],
  dm: ['message', 'slack', 'discord'],
  chat: ['message', 'slack', 'discord'],
  meeting: ['calendar', 'zoom', 'calendly'],
  event: ['calendar', 'googlecalendar', 'outlook'],
  spreadsheet: ['sheet', 'googlesheets', 'airtable'],
  sheet: ['spreadsheet', 'googlesheets'],
  doc: ['file', 'googledrive', 'notion'],
  drive: ['googledrive'],
  ticket: ['issue', 'jira', 'linear'],
  repo: ['repository', 'github'],
  crm: ['hubspot', 'salesforce'],
  invoice: ['stripe'],
  payment: ['stripe'],
});

const KNOWN_SHORT_ACRONYMS = new Set([
  'crm', 'seo', 'sql', 'api', 'sms', 'ssh', 'aws', 'gcp', 'pdf', 'csv', 'dns', 'mcp', 'llm', 'ugc', 'ads', 'pr', 'dm', 'hr', 'qa', 'ci', 'cd', 'ui', 'ux', 'db', 's3',
]);

function stemComposioWord(raw) {
  const w = String(raw || '').toLowerCase();
  if (w.length <= 3 || /^\d+$/.test(w)) return w;
  if (w.endsWith('ies') && w.length > 4) return `${w.slice(0, -3)}y`;
  if (/(?:sses|xes|ches|shes)$/.test(w) && w.length > 4) return w.slice(0, -2);
  if (w.endsWith('s') && !/(?:ss|us|is)$/.test(w) && w.length > 3) return w.slice(0, -1);
  if (w.endsWith('ing') && w.length >= 7) return w.slice(0, -3);
  if (w.endsWith('ed') && w.length >= 6) return w.slice(0, -2);
  return w;
}

function tokenizeComposioText(text) {
  return String(text || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 2)
    .map(stemComposioWord);
}

function parseComposioQuery(rawQuery) {
  const q = cleanStr(rawQuery, 100).toLowerCase();
  const qCompact = q.replace(/[^a-z0-9]+/g, '');
  const rawWords = q.split(/[^a-z0-9]+/).filter(Boolean);
  const filtered = rawWords.filter((w) => w.length >= 2 && !COMPOSIO_QUERY_STOP_WORDS.has(w));
  const stems = [...new Set(filtered.map(stemComposioWord))];
  const specificStems = stems.filter((w) => !COMPOSIO_GENERIC_ACTION_VERBS.has(w));
  const actionStems = stems.filter((w) => COMPOSIO_GENERIC_ACTION_VERBS.has(w));
  const expandedSpecific = new Set(specificStems);
  for (const w of specificStems) {
    const syns = COMPOSIO_SYNONYMS[w];
    if (syns) for (const s of syns) expandedSpecific.add(stemComposioWord(s));
  }
  const hasExplicitNonexistent = /\b(?:nonexistent|non_existent|doesnotexist|not_a_real|fake_tool|dummy_tool)\b/i.test(q);
  const singleOpaqueToken = !/\s/.test(q) && /_/.test(q) && /\d{2,}/.test(q);
  const isOpaqueToken = (w) =>
    /^\d+$/.test(w) ||
    (w.length >= 3 && !/[aeiouy]/.test(w) && !KNOWN_SHORT_ACRONYMS.has(w));
  const allOpaque = specificStems.length > 0 && specificStems.every(isOpaqueToken);
  const requireLiteralOverlap = hasExplicitNonexistent || singleOpaqueToken || allOpaque;
  return {
    q,
    qCompact,
    stems,
    specificStems,
    actionStems,
    expandedSpecific: [...expandedSpecific],
    requireLiteralOverlap,
  };
}

function scoreComposioApp(item, qInfo) {
  if (!qInfo.q) return 1;
  const slug = String(item.slug || item.app || '').toLowerCase();
  const slugCompact = slug.replace(/[^a-z0-9]+/g, '');
  const nameLower = String(item.name || '').toLowerCase();
  const nameCompact = nameLower.replace(/[^a-z0-9]+/g, '');
  const descLower = String(item.description || '').toLowerCase();

  // Exact full-query match against slug or name.
  if (slug === qInfo.q || nameLower === qInfo.q) return 40;
  if (qInfo.qCompact.length >= 3 && (slugCompact === qInfo.qCompact || nameCompact === qInfo.qCompact)) return 35;

  const slugTokens = new Set(tokenizeComposioText(slug));
  const nameTokens = new Set(tokenizeComposioText(nameLower));
  const descTokens = new Set(tokenizeComposioText(descLower));

  if (qInfo.specificStems.length === 0) {
    // Only stop words or generic verbs left: do not match arbitrary unrelated apps.
    return 0;
  }

  let score = 0;
  let specificHits = 0;
  let literalHits = 0;

  for (const w of qInfo.specificStems) {
    let matched = false;
    if (slug === w || slugCompact === w || slugTokens.has(w)) {
      score += 14;
      matched = true;
    } else if (w.length >= 4 && slugCompact.includes(w)) {
      score += 10;
      matched = true;
    }
    if (nameTokens.has(w)) {
      score += 10;
      matched = true;
    } else if (w.length >= 4 && nameCompact.includes(w)) {
      score += 7;
      matched = true;
    }
    if (descTokens.has(w)) {
      score += 4;
      matched = true;
    }
    if (matched) {
      specificHits += 1;
      literalHits += 1;
    }
  }

  if (qInfo.requireLiteralOverlap && literalHits === 0) return 0;

  if (!qInfo.requireLiteralOverlap) {
    for (const syn of qInfo.expandedSpecific) {
      if (qInfo.specificStems.includes(syn)) continue;
      let matched = false;
      if (slug === syn || slugCompact === syn || slugTokens.has(syn)) {
        score += 8;
        matched = true;
      } else if (nameTokens.has(syn)) {
        score += 6;
        matched = true;
      } else if (descTokens.has(syn)) {
        score += 3;
        matched = true;
      }
      if (matched) specificHits += 1;
    }
  }

  if (specificHits === 0) return 0;

  // Generic action verbs only boost candidates that already matched a specific domain/app word.
  for (const v of qInfo.actionStems) {
    if (descTokens.has(v) || nameTokens.has(v)) score += 1;
  }

  return score;
}

// The apps of Composio, the most used ones first: 500, or all of them.
async function fetchToolkits(apiBase, { all, apiKey, fetchImpl }) {
  const items = [];
  let cursor = '';
  for (let page = 0; page < (all ? 6 : 1); page += 1) {
    const data = await composioFetchJson(`${apiBase}/toolkits?limit=500&sort_by=usage${cursor && `&cursor=${encodeURIComponent(cursor)}`}`, { apiKey, fetchImpl })
      .catch((err) => { if (!page) throw err; });
    items.push(...(Array.isArray(data?.items) ? data.items : Array.isArray(data) ? data : []));
    cursor = typeof data?.next_cursor === 'string' ? data.next_cursor : '';
    if (!cursor) break;
  }
  return items;
}

// `all`: every app that Composio tells, in few words, for the page that shows them all (only with an API key).
export async function listComposioApps({ conn, pool = null, vault = null, query = '', limit = 40, all = false, fetchImpl = globalThis.fetch } = {}) {
  const detected = detectComposioHub(conn);
  if (!detected) return { apps: [], mode: null };
  const qInfo = parseComposioQuery(query);
  const { q } = qInfo;
  const maxItems = Math.max(1, Math.min(Number(limit) || 40, 200));

  if (detected.mode === 'api_key') {
    const apiKey = await resolveComposioApiKey(conn, vault);
    if (!apiKey) return { apps: [], mode: 'api_key', error: 'Composio API key is missing.' };

    const apiKeyHash = createHash('sha256').update(apiKey).digest('hex');
    const cacheKey = `${detected.apiBase}:${conn.id || ''}:${apiKeyHash}`;
    const cached = toolkitCache.get(cacheKey);
    const nowMs = Date.now();
    let allToolkits = null;
    if (cached && nowMs - cached.at < CATALOG_CACHE_TTL_MS && (cached.all || !all)) {
      // Refresh LRU position.
      toolkitCache.delete(cacheKey);
      toolkitCache.set(cacheKey, cached);
      allToolkits = cached.items;
    } else {
      if (cached) toolkitCache.delete(cacheKey);
      try {
        allToolkits = (await fetchToolkits(detected.apiBase, { all, apiKey, fetchImpl }))
          .map((item) => ({
            slug: normalizeToolkitSlug(item?.slug || item?.key || item?.name),
            name: cleanStr(item?.name || item?.slug, 80),
            description: cleanStr(item?.meta?.description || item?.description || '', 240),
            logo: typeof item?.meta?.logo === 'string' ? item.meta.logo.slice(0, 512) : '',
            toolsCount: Number(item?.meta?.tools_count || item?.tools_count || 0) || 0,
            category: cleanStr(item?.meta?.categories?.[0]?.name, 40),
          }))
          .filter((t) => TOOLKIT_SLUG_RE.test(t.slug));
        if (allToolkits.length > 0) {
          for (const [k, entry] of toolkitCache) {
            if (nowMs - entry.at >= CATALOG_CACHE_TTL_MS) toolkitCache.delete(k);
          }
          while (toolkitCache.size >= MAX_TOOLKIT_CACHE_ENTRIES) {
            const oldestKey = toolkitCache.keys().next().value;
            if (oldestKey === undefined) break;
            toolkitCache.delete(oldestKey);
          }
          toolkitCache.set(cacheKey, { at: nowMs, items: allToolkits, all });
        }
      } catch {
        allToolkits = null;
      }
    }
    const baseList = allToolkits && allToolkits.length > 0
      ? allToolkits
      : CURATED_COMPOSIO_APPS.map((a) => ({ ...a, logo: '', toolsCount: 0 }));

    const connected = await listComposioConnectedAccounts({ conn, vault, fetchImpl });
    const accountsBySlug = new Map();
    for (const acc of connected) {
      if (!acc.toolkit) continue;
      if (!accountsBySlug.has(acc.toolkit)) accountsBySlug.set(acc.toolkit, []);
      accountsBySlug.get(acc.toolkit).push(acc);
    }

    const scored = [];
    for (const item of baseList) {
      const score = scoreComposioApp(item, qInfo);
      if (q && score <= 0) continue;
      const accounts = accountsBySlug.get(item.slug) || [];
      const isConnected = accounts.some((a) => a.status === 'ACTIVE');
      scored.push({
        score,
        entry: {
          provider: 'composio',
          app: item.slug,
          name: item.name,
          description: all ? item.description.slice(0, 100) : item.description,
          ...(all && item.category ? { category: item.category } : {}),
          ...(!all && item.logo ? { logo: item.logo } : {}),
          ...(!all && item.toolsCount ? { toolsCount: item.toolsCount } : {}),
          connected: isConnected,
          accounts,
        },
      });
    }

    if (q) {
      scored.sort((a, b) => (b.score + (b.entry.connected ? 2 : 0)) - (a.score + (a.entry.connected ? 2 : 0)) || Number(b.entry.connected) - Number(a.entry.connected));
    } else {
      scored.sort((a, b) => Number(b.entry.connected) - Number(a.entry.connected));
    }
    const filtered = scored.map((s) => s.entry);
    return { apps: all ? filtered : filtered.slice(0, maxItems), mode: 'api_key', total: filtered.length };
  }

  // MCP mode (Composio Connect OAuth): combine signed-in apps, curated list, and live search hits.
  const bySlug = new Map();
  const poolSignIns = typeof pool?.signIns?.list === 'function' ? pool.signIns.list(conn) : [];
  const signIns = poolSignIns.length > 0 ? poolSignIns : (Array.isArray(conn?.appSignIns) ? conn.appSignIns : []);
  for (const s of signIns) {
    const slug = normalizeToolkitSlug(s.app);
    if (!slug) continue;
    const prev = bySlug.get(slug) || {
      provider: 'composio',
      app: slug,
      name: cleanStr(s.app, 80) || slug,
      description: `Connected in ${conn.name || 'Composio'}.`,
      _defaultDescription: true,
      connected: false,
      accounts: [],
    };
    if (s.state === 'ready') prev.connected = true;
    prev.accounts.push({
      id: s.accountId || s.id || slug,
      label: s.accountLabel || s.app || 'Default',
      status: s.state === 'ready' ? 'ACTIVE' : 'PENDING',
    });
    bySlug.set(slug, prev);
  }

  for (const item of CURATED_COMPOSIO_APPS) {
    const existing = bySlug.get(item.slug);
    if (!existing) {
      bySlug.set(item.slug, {
        provider: 'composio',
        app: item.slug,
        name: item.name,
        description: item.description,
        connected: false,
        accounts: [],
      });
    } else if (existing._defaultDescription) {
      existing.name = item.name;
      existing.description = item.description;
      delete existing._defaultDescription;
    }
  }

  const liveSlugs = new Set();
  if (q && qInfo.specificStems.length > 0 && detected.searchTool && pool && typeof pool.callTool === 'function') {
    try {
      const searchArgs = buildSearchToolArgs(conn, detected.searchTool, q);
      const res = await pool.callTool(conn.id, detected.searchTool, searchArgs);
      const discovered = extractComposioToolsFromMcpResult(res);
      for (const tool of discovered) {
        if (!tool.toolkit) continue;
        liveSlugs.add(tool.toolkit);
        if (bySlug.has(tool.toolkit)) continue;
        bySlug.set(tool.toolkit, {
          provider: 'composio',
          app: tool.toolkit,
          name: tool.toolkit.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
          description: tool.description || `App from ${conn.name || 'Composio'}.`,
          connected: false,
          accounts: [],
        });
      }
    } catch {
      // Fall back to sign-ins + curated apps when live MCP search fails.
    }
  }

  const scoredMcp = [];
  for (const rawItem of bySlug.values()) {
    const { _defaultDescription: _, ...item } = rawItem;
    if (!q) {
      scoredMcp.push({ score: 0, live: false, entry: item });
      continue;
    }
    const isLive = liveSlugs.has(item.app);
    const lexicalScore = scoreComposioApp(item, qInfo);
    if (isLive) {
      if (qInfo.requireLiteralOverlap && lexicalScore <= 0) continue;
      scoredMcp.push({ score: lexicalScore + 15, live: true, entry: item });
    } else if (lexicalScore > 0) {
      scoredMcp.push({ score: lexicalScore, live: false, entry: item });
    }
  }

  if (q) {
    scoredMcp.sort((a, b) =>
      (b.score + (b.entry.connected ? 2 : 0)) - (a.score + (a.entry.connected ? 2 : 0)) ||
      Number(b.live) - Number(a.live) ||
      Number(b.entry.connected) - Number(a.entry.connected),
    );
  } else {
    scoredMcp.sort((a, b) => Number(b.entry.connected) - Number(a.entry.connected));
  }
  const apps = scoredMcp.map((s) => s.entry);
  return { apps: apps.slice(0, maxItems), mode: 'mcp', total: apps.length };
}

export async function listComposioAppTools({
  conn,
  pool = null,
  vault = null,
  app,
  limit = 60,
  fetchImpl = globalThis.fetch,
} = {}) {
  const detected = detectComposioHub(conn);
  if (!detected) throw Object.assign(new Error('Parent connection is not a Composio hub.'), { status: 400 });
  const slug = normalizeToolkitSlug(app);
  if (!TOOLKIT_SLUG_RE.test(slug)) {
    throw Object.assign(new Error('Invalid Composio app slug.'), { status: 400 });
  }
  const maxTools = Math.max(1, Math.min(Number(limit) || 60, 150));

  let rawTools = [];
  let accounts = [];
  let mcpActiveConnection = null;

  if (detected.mode === 'api_key') {
    const apiKey = await resolveComposioApiKey(conn, vault);
    if (!apiKey) throw Object.assign(new Error('Composio API key is not configured.'), { status: 400 });
    const data = await composioFetchJson(
      `${detected.apiBase}/tools?toolkit_slug=${encodeURIComponent(slug)}&limit=${maxTools}`,
      { apiKey, fetchImpl },
    );
    const items = Array.isArray(data?.items) ? data.items : Array.isArray(data) ? data : [];
    rawTools = items
      .map((item) => ({
        slug: String(item?.slug || item?.name || '').trim(),
        toolkit: slug,
        description: cleanStr(item?.description || item?.display_name || item?.slug || '', 1000),
        inputSchema: normalizeInputSchema(item?.input_parameters || item?.input_schema || item?.parameters),
        annotations: inferComposioAnnotations(item),
      }))
      .filter((t) => isValidComposioToolSlug(t.slug));
    accounts = await listComposioConnectedAccounts({ conn, vault, toolkit: slug, fetchImpl });
  } else {
    if (detected.searchTool && pool && typeof pool.callTool === 'function') {
      const searchArgs = buildSearchToolArgs(conn, detected.searchTool, `${slug} actions list get create update search`);
      const res = await pool.callTool(conn.id, detected.searchTool, searchArgs);
      rawTools = extractComposioToolsFromMcpResult(res, slug).slice(0, maxTools);
      mcpActiveConnection = extractComposioMcpConnectionActive(res, slug);
    }
    const signIns = typeof pool?.signIns?.list === 'function' ? pool.signIns.list(conn) : [];
    accounts = signIns
      .filter((s) => normalizeToolkitSlug(s.app) === slug)
      .map((s) => ({
        id: s.accountId || s.id,
        label: s.accountLabel || s.app || 'Default',
        status: s.state === 'ready' ? 'ACTIVE' : 'PENDING',
      }));
  }

  const tools = [];
  const hubToolMap = {};
  const usedNames = new Set();

  for (const item of rawTools) {
    let name = shortToolNameFor(item.slug, slug);
    if (usedNames.has(name)) {
      name = item.slug.toLowerCase().replace(/[^a-z0-9_]+/g, '_').slice(0, 80);
    }
    if (usedNames.has(name)) continue;
    usedNames.add(name);
    tools.push({
      name,
      description: item.description || item.slug,
      inputSchema: item.inputSchema,
      annotations: item.annotations,
    });
    hubToolMap[name] = {
      slug: item.slug,
      toolkit: slug,
    };
  }

  const curated = CURATED_COMPOSIO_APPS.find((a) => a.slug === slug);
  const hasActiveAccount = accounts.some((a) => String(a?.status || '').toUpperCase() === 'ACTIVE');
  const connected = mcpActiveConnection !== null ? (mcpActiveConnection || hasActiveAccount) : hasActiveAccount;
  return {
    provider: 'composio',
    app: slug,
    name: curated?.name || slug.replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
    description: curated?.description || `Tools for ${slug} through ${conn.name || 'Composio'}.`,
    tools,
    hubToolMap,
    accounts,
    connected,
  };
}

export async function authorizeComposioApp({
  conn,
  pool = null,
  vault = null,
  app,
  accountLabel = '',
  callbackUrl = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  const detected = detectComposioHub(conn);
  if (!detected) throw Object.assign(new Error('Parent connection is not a Composio hub.'), { status: 400 });
  const slug = normalizeToolkitSlug(app);
  if (!TOOLKIT_SLUG_RE.test(slug)) {
    throw Object.assign(new Error('Invalid Composio app slug.'), { status: 400 });
  }
  const cleanAlias = cleanStr(accountLabel, 60);

  if (detected.mode === 'api_key') {
    const apiKey = await resolveComposioApiKey(conn, vault);
    if (!apiKey) throw Object.assign(new Error('Composio API key is not configured.'), { status: 400 });
    const userId = conn?.hubMeta?.userId || 'loop_owner';
    const session = await composioFetchJson(`${detected.apiBase}/tool_router/session`, {
      apiKey,
      method: 'POST',
      body: {
        user_id: userId,
        multi_account: COMPOSIO_MULTI_ACCOUNT_CONFIG,
      },
      fetchImpl,
    });
    const sessionId = session?.session_id || session?.id;
    if (!sessionId) {
      throw Object.assign(new Error('Composio did not return a Tool Router session ID.'), { status: 502 });
    }
    const linked = await composioFetchJson(`${detected.apiBase}/tool_router/session/${encodeURIComponent(sessionId)}/link`, {
      apiKey,
      method: 'POST',
      body: {
        toolkit: slug,
        ...(cleanAlias ? { alias: cleanAlias } : {}),
        ...(callbackUrl ? { callback_url: callbackUrl } : {}),
      },
      fetchImpl,
    });
    const signInUrl = linked?.redirect_url || linked?.url || linked?.link || '';
    if (!signInUrl) {
      throw Object.assign(new Error('Composio did not return a sign-in link for this app.'), { status: 502 });
    }
    return {
      signInUrl,
      accountId: cleanStr(linked?.connected_account_id || linked?.account_id || '', 120),
      sessionId: cleanStr(sessionId, 120),
    };
  }

  if (!detected.manageTool || !pool || typeof pool.callTool !== 'function') {
    throw Object.assign(new Error('This Composio connection does not expose COMPOSIO_MANAGE_CONNECTIONS.'), { status: 400 });
  }
  const manageArgs = buildManageToolArgs(conn, detected.manageTool, slug, cleanAlias);
  const result = await pool.callTool(conn.id, detected.manageTool, manageArgs);
  const urls = [...linksIn(result)];
  const metaMap = linkMetadataIn(result);
  const firstUrl = urls[0] || '';
  const meta = firstUrl ? metaMap.get(firstUrl) : null;
  return {
    signInUrl: firstUrl,
    accountId: meta?.accountId || '',
    accountLabel: cleanAlias || meta?.accountLabel || '',
  };
}

// The ACTIVE accounts of the app that a tool slug belongs to. Composio runs a tool that gets no
// connected_account_id on an account that it picks itself, so Loop needs the count before such a call
// (lib/hubs/index.mjs: composio_execute_tool). An app name can have "_" (ONE_DRIVE_LIST_FILES is one_drive), so
// the app is the longest app name of an account that starts the slug. The list is kept for a short time, by the
// key and the user and not by the id of the Connection: two workspaces can each have a Connection "composio".
// A list with no account is not kept: a failed request also gives it.
const ACCOUNTS_OF_TOOL_TTL_MS = 30_000;
const ACCOUNTS_OF_TOOL_MAX = 200;
const accountsOfToolCache = new Map();

export async function composioAccountsOfTool({ conn, vault = null, slug, fetchImpl = globalThis.fetch, now = Date.now() } = {}) {
  const lower = String(slug || '').trim().toLowerCase();
  const detected = detectComposioHub(conn);
  if (!lower || !detected || detected.mode !== 'api_key') return [];
  const apiKey = await resolveComposioApiKey(conn, vault);
  if (!apiKey) return [];
  const userId = conn?.hubMeta?.userId || 'loop_owner';
  const cacheKey = createHash('sha256').update(`${detected.apiBase}\n${userId}\n${apiKey}`).digest('hex');
  let hit = accountsOfToolCache.get(cacheKey);
  if (!hit || now < hit.at || now - hit.at > ACCOUNTS_OF_TOOL_TTL_MS) {
    hit = { at: now, all: await listComposioConnectedAccounts({ conn, vault, userId, fetchImpl }) };
    if (hit.all.length > 0) {
      if (accountsOfToolCache.size >= ACCOUNTS_OF_TOOL_MAX) accountsOfToolCache.clear();
      accountsOfToolCache.set(cacheKey, hit);
    }
  }
  const appOf = (account) => String(account.toolkit || '').replace(/-/g, '_');
  const active = hit.all.filter((a) => a.status === 'ACTIVE' && appOf(a) && lower.startsWith(`${appOf(a)}_`));
  const longest = Math.max(0, ...active.map((a) => appOf(a).length));
  return active.filter((a) => appOf(a).length === longest);
}

export async function executeComposioHubTool({
  childConn,
  parentConn,
  toolName,
  args = {},
  pool = null,
  vault = null,
  fetchImpl = globalThis.fetch,
  signal = null,
}) {
  const detected = detectComposioHub(parentConn);
  if (!detected) {
    throw Object.assign(new Error(`Parent connection "${parentConn?.id || ''}" is not a Composio hub.`), { status: 400 });
  }
  const spec = childConn?.hubToolMap && Object.hasOwn(childConn.hubToolMap, toolName)
    ? childConn.hubToolMap[toolName]
    : null;
  const slug = typeof spec?.slug === 'string' ? spec.slug.trim() : '';
  if (!isValidComposioToolSlug(slug)) {
    throw Object.assign(new Error(`Tool "${toolName}" is not mapped on "${childConn?.name || childConn?.id}".`), { status: 403 });
  }
  const pinnedToolkit = normalizeToolkitSlug(childConn?.hubApp || '');
  if (pinnedToolkit) {
    const specToolkit = typeof spec?.toolkit === 'string' && spec.toolkit.trim()
      ? normalizeToolkitSlug(spec.toolkit)
      : '';
    if (specToolkit) {
      if (specToolkit !== pinnedToolkit) {
        throw Object.assign(
          new Error(`Tool "${toolName}" does not belong to pinned app "${pinnedToolkit}".`),
          { status: 403 },
        );
      }
    } else if (!slug.toLowerCase().startsWith(`${pinnedToolkit}_`)) {
      throw Object.assign(
        new Error(`Tool "${toolName}" is not scoped to pinned app "${pinnedToolkit}".`),
        { status: 403 },
      );
    }
  }

  // Strip routing fields so an agent cannot escape its pinned app or connected account.
  const cleanArgs = {};
  if (args && typeof args === 'object' && !Array.isArray(args)) {
    for (const [k, v] of Object.entries(args)) {
      const lower = k.toLowerCase();
      if (lower === 'tool_slug' || lower === 'toolslug' || lower === 'connected_account_id' || lower === 'connectedaccountid') {
        continue;
      }
      cleanArgs[k] = v;
    }
  }
  const pinnedAccountId = typeof childConn?.hubAccountId === 'string' ? childConn.hubAccountId.trim() : '';

  if (detected.mode === 'api_key') {
    const apiKey = await resolveComposioApiKey(parentConn, vault);
    if (!apiKey) {
      throw Object.assign(new Error(`Composio API key is missing on "${parentConn.name || parentConn.id}".`), { status: 401 });
    }
    const userId = parentConn?.hubMeta?.userId || 'loop_owner';
    const payload = {
      user_id: userId,
      ...(pinnedAccountId ? { connected_account_id: pinnedAccountId } : {}),
      arguments: cleanArgs,
    };
    const data = await composioFetchJson(`${detected.apiBase}/tools/execute/${encodeURIComponent(slug)}`, {
      apiKey,
      method: 'POST',
      body: payload,
      fetchImpl,
      signal,
    });
    const text = typeof data === 'string' ? data : JSON.stringify(data);
    return {
      content: [{ type: 'text', text }],
      ...(data && typeof data === 'object' && !Array.isArray(data) ? { structuredContent: data } : {}),
      isError: data?.successful === false,
    };
  }

  if (!detected.executeTool || !pool || typeof pool.callTool !== 'function') {
    throw Object.assign(new Error(`Parent Composio hub "${parentConn.name || parentConn.id}" has no enabled execute tool.`), { status: 400 });
  }
  const wrappedArgs = detected.executeMode === 'multi'
    ? {
        tools: [
          {
            tool_slug: slug,
            ...(pinnedAccountId ? { connected_account_id: pinnedAccountId } : {}),
            arguments: cleanArgs,
          },
        ],
        sync_response_to_workbench: false,
      }
    : {
        tool_slug: slug,
        ...(pinnedAccountId ? { connected_account_id: pinnedAccountId } : {}),
        arguments: cleanArgs,
      };
  return pool.callTool(parentConn.id, detected.executeTool, wrappedArgs, { signal });
}
