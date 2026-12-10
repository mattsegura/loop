// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// treg hub adapter for Loop.
// Supports both:
//   1. Direct treg API key (`X-Treg-Token`, stored in Loop Vault, calling https://treg.to)
//   2. Connected treg MCP hub connection (catalog search + execute tools).
//
// Security invariants:
// - Endpoint IDs are strictly validated against TREG_ENDPOINT_ID_RE (no URLs or path traversal).
// - Optional per-connection spend cap (`hubMaxCostUsd`) is enforced both client-side and via
//   `X-Treg-Route-Max-Cost` header so an agent cannot drain a prepaid balance in one call.

import { randomUUID } from 'node:crypto';
import { buildIdempotencyKey } from '../idempotency-key.mjs';
import { fillSecretRefs, findSecretRefs, readSecrets } from '../secret-refs.mjs';

export const TREG_API_BASE = 'https://treg.to';
const TREG_ENDPOINT_ID_RE = /^[a-z0-9][a-z0-9._-]{1,120}$/i;
const ALLOWED_TREG_METHODS = Object.freeze(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);

export const TREG_CURATED_PACKS = Object.freeze([
  { app: 'x', name: 'X (Twitter)', query: 'x twitter posts search profile', description: 'Search X posts, user timelines, threads, and profiles.' },
  { app: 'tiktok', name: 'TikTok', query: 'tiktok trending videos profile', description: 'Pull TikTok videos, creator profiles, and trend data.' },
  { app: 'instagram', name: 'Instagram', query: 'instagram reels profile posts', description: 'Fetch Instagram profiles, posts, and reels.' },
  { app: 'youtube', name: 'YouTube', query: 'youtube video transcript channel', description: 'Read YouTube transcripts, channel stats, and video metadata.' },
  { app: 'linkedin', name: 'LinkedIn', query: 'linkedin profile company jobs', description: 'Look up LinkedIn people, companies, and job postings.' },
  { app: 'seo', name: 'SEO & SERP', query: 'serp keyword volume backlinks', description: 'Query search rankings, keyword volume, and backlinks.' },
  { app: 'reddit', name: 'Reddit', query: 'reddit posts comments search', description: 'Search Reddit threads, subreddits, and comments.' },
]);

function cleanStr(val, max = 160) {
  return String(val ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

export function isValidTregEndpointId(id) {
  if (typeof id !== 'string') return false;
  const trimmed = id.trim();
  if (!TREG_ENDPOINT_ID_RE.test(trimmed)) return false;
  if (trimmed.includes('..') || trimmed.includes('/') || trimmed.includes('\\')) return false;
  return true;
}

function findHeaderValue(headers, headerName) {
  if (!headers || typeof headers !== 'object') return '';
  const target = headerName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}

async function resolveTregToken(conn, vault) {
  const raw = findHeaderValue(conn?.headers, 'x-treg-token')
    || findHeaderValue(conn?.headers, 'x-api-key')
    || findHeaderValue(conn?.headers, 'authorization').replace(/^Bearer\s+/i, '');
  if (!raw) return '';
  const refs = findSecretRefs(raw);
  if (refs.length === 0) return raw;
  if (!vault) return '';
  const secrets = await readSecrets(vault, refs, { forConnection: true });
  return fillSecretRefs(raw, secrets);
}

export function detectTregHub(conn) {
  if (!conn || typeof conn !== 'object' || conn.transport === 'hub') return null;
  const url = String(conn.url || '').trim();
  const hay = `${conn.id || ''} ${conn.name || ''} ${url}`.toLowerCase();
  const tools = Array.isArray(conn.tools) ? conn.tools : [];
  const findTool = (re) => tools.find((t) => t?.name && re.test(t.name))?.name || null;

  const isApiBase = Boolean(
    /^https?:\/\/(?:www\.)?treg\.to(?:\/api)?(?:\/)?$/i.test(url) ||
    (conn.hubProvider === 'treg' && Boolean(findHeaderValue(conn.headers, 'x-treg-token'))) ||
    (Boolean(findHeaderValue(conn.headers, 'x-treg-token')) && tools.length === 0),
  );
  if (isApiBase) {
    return {
      provider: 'treg',
      mode: 'api_key',
      apiBase: url ? url.replace(/\/+$/, '') : TREG_API_BASE,
    };
  }

  const isTregMcp = Boolean(
    conn.hubProvider === 'treg' ||
    /\btreg\b/.test(hay),
  );
  if (isTregMcp && tools.length > 0) {
    const searchTool = findTool(/(?:^|[_-])(?:search|catalog_search|find_tools|discover)(?:$|[_-])/i) || findTool(/search/i);
    const describeTool = findTool(/(?:^|[_-])(?:endpoint|describe|inspect|schema|get_tool)(?:$|[_-])/i);
    const executeTool = findTool(/(?:^|[_-])(?:call|execute|run|invoke)(?:$|[_-])/i);
    return {
      provider: 'treg',
      mode: 'mcp',
      searchTool,
      describeTool,
      executeTool,
    };
  }

  return null;
}

export async function validateTregApiKey(rawKey, { fetchImpl = globalThis.fetch, apiBase = TREG_API_BASE } = {}) {
  const token = String(rawKey || '').trim();
  if (!token) {
    return { ok: false, error: 'Enter your treg API key.' };
  }
  const base = String(apiBase || TREG_API_BASE).replace(/\/+$/, '');
  try {
    const res = await fetchImpl(`${base}/auth/me`, {
      method: 'GET',
      headers: { 'X-Treg-Token': token, accept: 'application/json' },
    });
    if (res.status === 401 || res.status === 403) {
      await res.body?.cancel?.().catch(() => {});
      return { ok: false, status: res.status, error: 'treg rejected that API key. Check the key and try again.' };
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {});
      return { ok: false, status: res.status, error: `treg returned HTTP ${res.status}.` };
    }
    // The account data is optional, but a transfer that fails (too large, timeout) is not a valid key.
    const raw = await res.text();
    let me = null;
    try { me = JSON.parse(raw); } catch { me = null; }
    return {
      ok: true,
      apiBase: base,
      orgId: cleanStr(me?.org_id || me?.orgId || me?.org?.id || '', 120),
      account: cleanStr(me?.email || me?.name || me?.user?.email || '', 120),
    };
  } catch (err) {
    return { ok: false, error: err?.message || 'Could not reach treg.' };
  }
}

async function tregFetchJson(url, { token, method = 'GET', body = null, headers = {}, fetchImpl = globalThis.fetch, signal = null } = {}) {
  const res = await fetchImpl(url, {
    method,
    headers: {
      'X-Treg-Token': token,
      accept: 'application/json',
      ...(body !== null ? { 'content-type': 'application/json' } : {}),
      ...headers,
    },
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
    const msg = json?.error?.message || json?.error || json?.message || `treg returned HTTP ${res.status}.`;
    const err = new Error(String(msg).slice(0, 300));
    err.status = res.status;
    throw err;
  }
  return json;
}

function annotationsForMethod(method) {
  const m = String(method || 'GET').trim().toUpperCase();
  if (m === 'GET' || m === 'HEAD') {
    return { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };
  }
  if (m === 'DELETE') {
    return { readOnlyHint: false, destructiveHint: true, openWorldHint: true };
  }
  return { readOnlyHint: false, destructiveHint: false, openWorldHint: true };
}

function schemaFromTregEndpoint(ep) {
  const raw = ep?.input_schema || ep?.inputSchema || ep?.schema || ep?.parameters;
  if (raw && typeof raw === 'object' && !Array.isArray(raw) && raw.properties) {
    return {
      type: 'object',
      properties: raw.properties,
      ...(Array.isArray(raw.required) ? { required: raw.required.filter((k) => typeof k === 'string') } : {}),
    };
  }
  const params = Array.isArray(ep?.params) ? ep.params : Array.isArray(ep?.parameters) ? ep.parameters : [];
  const properties = {};
  const required = [];
  for (const p of params) {
    if (!p || typeof p !== 'object') continue;
    const name = typeof p.name === 'string' ? p.name.trim() : '';
    if (!name) continue;
    properties[name] = {
      type: typeof p.type === 'string' && ['string', 'number', 'integer', 'boolean', 'array', 'object'].includes(p.type) ? p.type : 'string',
      ...(p.description ? { description: cleanStr(p.description, 300) } : {}),
    };
    if (p.required === true) required.push(name);
  }
  return {
    type: 'object',
    properties,
    ...(required.length ? { required } : {}),
  };
}

function parseMcpJsonBlocks(result) {
  const out = [];
  if (result?.structuredContent && typeof result.structuredContent === 'object') out.push(result.structuredContent);
  for (const part of Array.isArray(result?.content) ? result.content : []) {
    if (typeof part?.text !== 'string') continue;
    const s = part.text.trim();
    if (!s.startsWith('{') && !s.startsWith('[')) continue;
    try { out.push(JSON.parse(s)); } catch { /* ignore */ }
  }
  return out;
}

function normalizeTregEndpointRow(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const id = String(raw.id || raw.endpoint_id || raw.endpointId || raw.tool_id || '').trim();
  if (!isValidTregEndpointId(id)) return null;
  const method = String(raw.method || raw.http_method || 'POST').trim().toUpperCase();
  const rawCost = raw.estimated_cost_usd ?? raw.estimatedCostUsd ?? raw.price_usd ?? raw.priceUsd ?? raw.cost;
  const hasCost = rawCost !== undefined && rawCost !== null && rawCost !== '' && typeof rawCost !== 'boolean';
  const cost = hasCost ? Number(rawCost) : NaN;
  return {
    id,
    name: cleanStr(raw.name || raw.title || id, 100),
    description: cleanStr(raw.summary || raw.description || id, 600),
    method: ALLOWED_TREG_METHODS.includes(method) ? method : 'POST',
    ...(Number.isFinite(cost) && cost >= 0 && cost <= 10000 ? { estimatedCostUsd: cost } : {}),
    inputSchema: schemaFromTregEndpoint(raw),
    annotations: annotationsForMethod(method),
  };
}

function extractTregEndpointsFromMcp(result) {
  const found = [];
  const seen = new Set();
  const walk = (node, depth = 0) => {
    if (depth > 8 || !node) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    if (typeof node === 'object') {
      const row = normalizeTregEndpointRow(node);
      if (row && !seen.has(row.id)) {
        seen.add(row.id);
        found.push(row);
      }
      for (const val of Object.values(node)) {
        if (val && typeof val === 'object') walk(val, depth + 1);
      }
    }
  };
  for (const obj of parseMcpJsonBlocks(result)) walk(obj, 0);
  return found;
}

function buildMcpArgsForProp(conn, toolName, candidates, fallbackKey, value, extra = {}) {
  const def = (Array.isArray(conn?.tools) ? conn.tools : []).find((t) => t?.name === toolName);
  const props = def?.inputSchema?.properties || {};
  const key = candidates.find((k) => Object.hasOwn(props, k)) || fallbackKey;
  return { [key]: value, ...extra };
}

export async function listTregApps({ conn, pool = null, vault = null, query = '', limit = 30, fetchImpl = globalThis.fetch } = {}) {
  const detected = detectTregHub(conn);
  if (!detected) return { apps: [], mode: null };
  const q = cleanStr(query, 120);
  const maxItems = Math.max(1, Math.min(Number(limit) || 30, 100));

  if (!q) {
    return {
      apps: TREG_CURATED_PACKS.map((p) => ({
        provider: 'treg',
        app: p.app,
        name: p.name,
        description: p.description,
        kind: 'pack',
        connected: true,
        accounts: [],
      })),
      mode: detected.mode,
      total: TREG_CURATED_PACKS.length,
    };
  }

  let endpoints = [];
  if (detected.mode === 'api_key') {
    const token = await resolveTregToken(conn, vault);
    if (!token) return { apps: [], mode: 'api_key', error: 'treg API key is missing.' };
    try {
      const data = await tregFetchJson(
        `${detected.apiBase}/catalog/search?q=${encodeURIComponent(q)}&limit=${maxItems}`,
        { token, fetchImpl },
      );
      const rawItems = Array.isArray(data?.endpoints) ? data.endpoints
        : Array.isArray(data?.items) ? data.items
          : Array.isArray(data?.results) ? data.results
            : Array.isArray(data) ? data : [];
      endpoints = rawItems.map(normalizeTregEndpointRow).filter(Boolean);
    } catch (err) {
      return { apps: [], mode: 'api_key', error: err?.message || 'Could not search treg catalog.' };
    }
  } else if (detected.searchTool && pool && typeof pool.callTool === 'function') {
    try {
      const searchArgs = buildMcpArgsForProp(conn, detected.searchTool, ['query', 'q', 'job'], 'query', q);
      const res = await pool.callTool(conn.id, detected.searchTool, searchArgs);
      endpoints = extractTregEndpointsFromMcp(res);
    } catch {
      endpoints = [];
    }
  }

  const apps = endpoints.slice(0, maxItems).map((ep) => ({
    provider: 'treg',
    app: ep.id,
    name: ep.name,
    description: ep.description,
    kind: 'endpoint',
    method: ep.method,
    ...(ep.estimatedCostUsd !== undefined ? { estimatedCostUsd: ep.estimatedCostUsd } : {}),
    connected: true,
    accounts: [],
  }));

  return { apps, mode: detected.mode, total: apps.length };
}

function shortTregToolName(endpointId) {
  return String(endpointId || 'call')
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 80) || 'treg_call';
}

export async function listTregAppTools({
  conn,
  pool = null,
  vault = null,
  app,
  endpoints: explicitEndpointIds = null,
  limit = 15,
  fetchImpl = globalThis.fetch,
} = {}) {
  const detected = detectTregHub(conn);
  if (!detected) throw Object.assign(new Error('Parent connection is not a treg hub.'), { status: 400 });

  const cleanApp = cleanStr(app, 120);
  if (!cleanApp) throw Object.assign(new Error('Specify a treg endpoint ID or capability name.'), { status: 400 });
  const curatedPack = TREG_CURATED_PACKS.find((p) => p.app === cleanApp.toLowerCase());
  const isSingleEndpoint = !curatedPack && isValidTregEndpointId(cleanApp) && cleanApp.includes('.');

  let rows = [];
  if (detected.mode === 'api_key') {
    const token = await resolveTregToken(conn, vault);
    if (!token) throw Object.assign(new Error('treg API key is not configured.'), { status: 400 });
    const idsToFetch = Array.isArray(explicitEndpointIds) && explicitEndpointIds.length > 0
      ? explicitEndpointIds.filter(isValidTregEndpointId).slice(0, 30)
      : isSingleEndpoint ? [cleanApp] : [];

    if (idsToFetch.length > 0) {
      for (const epId of idsToFetch) {
        const data = await tregFetchJson(`${detected.apiBase}/catalog/endpoints/${encodeURIComponent(epId)}`, { token, fetchImpl });
        const row = normalizeTregEndpointRow(data?.endpoint || data);
        if (row) rows.push(row);
      }
    } else {
      const searchQ = curatedPack ? curatedPack.query : cleanApp;
      const data = await tregFetchJson(
        `${detected.apiBase}/catalog/search?q=${encodeURIComponent(searchQ)}&limit=${Math.max(1, Math.min(limit, 25))}`,
        { token, fetchImpl },
      );
      const rawItems = Array.isArray(data?.endpoints) ? data.endpoints
        : Array.isArray(data?.items) ? data.items
          : Array.isArray(data?.results) ? data.results
            : Array.isArray(data) ? data : [];
      rows = rawItems.map(normalizeTregEndpointRow).filter(Boolean);
    }
  } else {
    if (isSingleEndpoint && detected.describeTool && pool && typeof pool.callTool === 'function') {
      const descArgs = buildMcpArgsForProp(conn, detected.describeTool, ['id', 'endpoint_id', 'endpointId'], 'id', cleanApp);
      const res = await pool.callTool(conn.id, detected.describeTool, descArgs);
      rows = extractTregEndpointsFromMcp(res);
    }
    if (rows.length === 0 && detected.searchTool && pool && typeof pool.callTool === 'function') {
      const searchQ = curatedPack ? curatedPack.query : cleanApp;
      const searchArgs = buildMcpArgsForProp(conn, detected.searchTool, ['query', 'q', 'job'], 'query', searchQ);
      const res = await pool.callTool(conn.id, detected.searchTool, searchArgs);
      rows = extractTregEndpointsFromMcp(res).slice(0, Math.max(1, Math.min(limit, 25)));
    }
    if (rows.length === 0 && isSingleEndpoint) {
      rows = [
        {
          id: cleanApp,
          name: cleanApp,
          description: `Run treg endpoint ${cleanApp}.`,
          method: 'POST',
          inputSchema: { type: 'object', properties: {}, additionalProperties: true },
          annotations: { openWorldHint: true },
        },
      ];
    }
  }

  const tools = [];
  const hubToolMap = {};
  const seenNames = new Set();

  for (const row of rows) {
    let toolName = shortTregToolName(row.id);
    if (seenNames.has(toolName)) continue;
    seenNames.add(toolName);
    const costNote = row.estimatedCostUsd !== undefined ? ` (est. $${row.estimatedCostUsd})` : '';
    tools.push({
      name: toolName,
      description: `${row.description}${costNote}`,
      inputSchema: row.inputSchema,
      annotations: row.annotations,
    });
    hubToolMap[toolName] = {
      endpointId: row.id,
      method: row.method,
      ...(row.estimatedCostUsd !== undefined ? { estimatedCostUsd: row.estimatedCostUsd } : {}),
    };
  }

  return {
    provider: 'treg',
    app: cleanApp.toLowerCase(),
    name: curatedPack?.name || (rows.length === 1 ? rows[0].name : cleanApp),
    description: curatedPack?.description || (rows.length === 1 ? rows[0].description : `treg capability pack for ${cleanApp}.`),
    tools,
    hubToolMap,
    accounts: [],
  };
}

export async function executeTregHubTool({
  childConn,
  parentConn,
  toolName,
  args = {},
  pool = null,
  vault = null,
  fetchImpl = globalThis.fetch,
  signal = null,
  // The operation that the agent named (loop__run operationId) and whose operation it is: see `idempotencyKey`.
  operationId = null,
  idempotencyScope = undefined,
  agent = null,
}) {
  const detected = detectTregHub(parentConn);
  if (!detected) {
    throw Object.assign(new Error(`Parent connection "${parentConn?.id || ''}" is not a treg hub.`), { status: 400 });
  }
  // treg keeps the answer of a key for 24 hours: a call with the same key gets that answer, treg does not call
  // the provider again and charges nothing. One operation of an agent keeps one key across its attempts (the
  // same key as an API connection gets, lib/api-transports.mjs). A call with no operationId is new work.
  const cleanOperationId = typeof operationId === 'string' && operationId.trim() ? operationId.trim() : null;
  const idempotencyKey = cleanOperationId
    ? buildIdempotencyKey(idempotencyScope ?? (agent?.id || 'owner'), cleanOperationId)
    : null;
  const spec = childConn?.hubToolMap && Object.hasOwn(childConn.hubToolMap, toolName)
    ? childConn.hubToolMap[toolName]
    : null;
  const endpointId = typeof spec?.endpointId === 'string' ? spec.endpointId.trim() : '';
  if (!isValidTregEndpointId(endpointId)) {
    throw Object.assign(new Error(`Tool "${toolName}" is not mapped on "${childConn?.name || childConn?.id}".`), { status: 403 });
  }

  const parseCap = (rawCap) => {
    if (rawCap === undefined || rawCap === null || rawCap === '' || typeof rawCap === 'boolean') return null;
    const n = Number(rawCap);
    return Number.isFinite(n) && n > 0 && n <= 1000 ? Math.round(n * 10000) / 10000 : null;
  };
  const childCap = parseCap(childConn?.hubMaxCostUsd);
  const parentCap = parseCap(parentConn?.hubMaxCostUsd);
  const maxCost = childCap !== null && parentCap !== null
    ? Math.min(childCap, parentCap)
    : (childCap ?? parentCap);
  const hasMaxCost = maxCost !== null;
  const rawEst = spec?.estimatedCostUsd;
  const estCost = rawEst !== undefined && rawEst !== null && rawEst !== '' && typeof rawEst !== 'boolean'
    ? Number(rawEst)
    : NaN;
  if (hasMaxCost && Number.isFinite(estCost) && estCost > maxCost) {
    throw Object.assign(
      new Error(`Stopped: estimated treg cost ($${estCost}) exceeds this connection's max cost limit ($${maxCost}).`),
      { status: 403 },
    );
  }

  const cleanArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};

  if (detected.mode === 'api_key') {
    const token = await resolveTregToken(parentConn, vault);
    if (!token) {
      throw Object.assign(new Error(`treg API key is missing on "${parentConn.name || parentConn.id}".`), { status: 401 });
    }
    const method = String(spec?.method || 'POST').trim().toUpperCase();
    if (!ALLOWED_TREG_METHODS.includes(method)) {
      throw Object.assign(new Error(`Unsupported HTTP method "${method}" for treg endpoint "${endpointId}".`), { status: 400 });
    }
    const isQueryMethod = method === 'GET' || method === 'HEAD' || method === 'DELETE';
    let targetUrl = `${detected.apiBase}/call/${encodeURIComponent(endpointId)}`;
    if (isQueryMethod && Object.keys(cleanArgs).length > 0) {
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(cleanArgs)) {
        if (v === undefined || v === null) continue;
        qs.set(k, typeof v === 'object' ? JSON.stringify(v) : String(v));
      }
      targetUrl = `${targetUrl}?${qs.toString()}`;
    }
    const headers = {
      'Idempotency-Key': idempotencyKey || randomUUID(),
      ...(hasMaxCost ? { 'X-Treg-Route-Max-Cost': String(maxCost) } : {}),
    };
    const data = await tregFetchJson(targetUrl, {
      token,
      method,
      body: isQueryMethod ? null : cleanArgs,
      headers,
      fetchImpl,
      signal,
    });
    const text = typeof data === 'string' ? data : JSON.stringify(data);
    return {
      content: [{ type: 'text', text }],
      ...(data && typeof data === 'object' && !Array.isArray(data) ? { structuredContent: data } : {}),
    };
  }

  if (!detected.executeTool || !pool || typeof pool.callTool !== 'function') {
    throw Object.assign(new Error(`Parent treg hub "${parentConn.name || parentConn.id}" has no enabled execute tool.`), { status: 400 });
  }
  const execDef = (Array.isArray(parentConn.tools) ? parentConn.tools : []).find((t) => t?.name === detected.executeTool);
  const props = execDef?.inputSchema?.properties || {};
  const idKey = ['id', 'endpoint_id', 'endpointId', 'tool_id', 'tool'].find((k) => Object.hasOwn(props, k)) || 'id';
  const paramsKey = ['params', 'arguments', 'input', 'body'].find((k) => Object.hasOwn(props, k)) || 'params';
  const costKey = hasMaxCost ? ['max_cost_usd', 'maxCostUsd'].find((k) => Object.hasOwn(props, k)) : null;
  // The MCP server of treg takes the key as an argument, when its execute tool has one.
  const idempotencyArg = idempotencyKey ? ['idempotency_key', 'idempotencyKey'].find((k) => Object.hasOwn(props, k)) : null;
  const wrappedArgs = {
    [idKey]: endpointId,
    [paramsKey]: cleanArgs,
    ...(costKey ? { [costKey]: maxCost } : {}),
    ...(idempotencyArg ? { [idempotencyArg]: idempotencyKey } : {}),
  };
  return pool.callTool(parentConn.id, detected.executeTool, wrappedArgs, { signal });
}
