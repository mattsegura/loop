// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Universal `loop expose <thing>` auto-prober, `loop import` scanner,
// and additive config merging for built-in adapters (`mcp`, `a2a`, `cmd`).

import { existsSync, statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import YAML from 'yaml';
import { readA2aEndpoint } from '../addons/a2a/upstream.mjs';
import { agentInstallTargets, parseJsoncLoose } from '../agents/installer.mjs';

const PROBE_TIMEOUT_MS = 2_000;
const SKIP_IMPORT_NAMES = new Set(['loop', 'loop-dev', 'loop-connect', 'loop-core', 'agentmesh']);

function cleanSlug(raw, fallback = 'service') {
  const s = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^@[^/]+\//, '')
    .replace(/^server-/, '')
    .replace(/^mcp-/, '')
    .replace(/\.(mjs|cjs|js|ts|sh|py|rb|exe)$/i, '')
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return s || fallback;
}

function upsertByName(existing = [], incoming = []) {
  const out = [];
  const idxByName = new Map();
  for (const item of [...existing, ...incoming]) {
    if (!item || typeof item !== 'object') continue;
    const key = String(item.name || '').trim().toLowerCase();
    if (!key) {
      out.push(item);
      continue;
    }
    if (idxByName.has(key)) {
      out[idxByName.get(key)] = item;
    } else {
      idxByName.set(key, out.length);
      out.push(item);
    }
  }
  return out;
}

/** Merges add-on configs additively for multi-item built-in add-ons (`mcp`, `a2a`, `cmd`, `skills`). */
export function mergeAddonConfig(addonId, prev = {}, next = {}) {
  const p = prev && typeof prev === 'object' ? prev : {};
  const n = next && typeof next === 'object' ? next : {};

  if (addonId === 'mcp') {
    const prevList = [
      ...(Array.isArray(p.servers) ? p.servers : []),
      ...(p.name && (p.command || p.url) ? [{ name: p.name, command: p.command, args: p.args, url: p.url, headers: p.headers, env: p.env, description: p.description, remoteAccess: p.remoteAccess }] : []),
    ];
    const nextList = [
      ...(Array.isArray(n.servers) ? n.servers : []),
      ...(n.name && (n.command || n.url) ? [{ name: n.name, command: n.command, args: n.args, url: n.url, headers: n.headers, env: n.env, description: n.description, remoteAccess: n.remoteAccess }] : []),
    ];
    if (prevList.length > 0 || nextList.length > 0) {
      return { servers: upsertByName(prevList, nextList) };
    }
  }

  if (addonId === 'cmd') {
    const prevList = [
      ...(Array.isArray(p.commands) ? p.commands : []),
      ...(p.name && p.command ? [{ name: p.name, command: p.command, args: p.args, cwd: p.cwd, env: p.env, description: p.description, timeoutMs: p.timeoutMs, remoteAccess: p.remoteAccess, allowExtraArgs: p.allowExtraArgs }] : []),
    ];
    const nextList = [
      ...(Array.isArray(n.commands) ? n.commands : []),
      ...(n.name && n.command ? [{ name: n.name, command: n.command, args: n.args, cwd: n.cwd, env: n.env, description: n.description, timeoutMs: n.timeoutMs, remoteAccess: n.remoteAccess, allowExtraArgs: n.allowExtraArgs }] : []),
    ];
    if (prevList.length > 0 || nextList.length > 0) {
      return { commands: upsertByName(prevList, nextList) };
    }
  }

  if (addonId === 'a2a') {
    const prevList = [
      ...(Array.isArray(p.agents) ? p.agents : []),
      ...(p.name || p.url ? [{ name: p.name || 'local', url: p.url || '', agentName: p.agentName, description: p.description, skills: p.skills, remoteAccess: p.remoteAccess }] : []),
    ];
    const nextList = [
      ...(Array.isArray(n.agents) ? n.agents : []),
      ...(n.name || n.url ? [{ name: n.name || 'local', url: n.url || '', agentName: n.agentName, description: n.description, skills: n.skills, remoteAccess: n.remoteAccess }] : []),
    ];
    if (prevList.length > 0 || nextList.length > 0) {
      return { agents: upsertByName(prevList, nextList) };
    }
  }

  return { ...p, ...n };
}

/**
 * Removes a single named item from a multi-item built-in adapter (`mcp`, `cmd`, `a2a`).
 * Returns `{ matched, remaining, nextConfig }` so callers can hot-reload or remove cleanly.
 */
export function removeExposedItem(addonId, prev = {}, rawName = '') {
  const p = prev && typeof prev === 'object' ? prev : {};
  const needle = String(rawName || '').trim().toLowerCase();
  if (!needle) return { matched: false, remaining: 0, nextConfig: p };

  if (addonId === 'mcp') {
    const list = [
      ...(Array.isArray(p.servers) ? p.servers : []),
      ...(p.name && (p.command || p.url) ? [{ name: p.name, command: p.command, args: p.args, url: p.url, headers: p.headers, env: p.env, description: p.description, remoteAccess: p.remoteAccess }] : []),
    ];
    const stripped = needle.replace(/^mcp\./, '');
    const kept = list.filter((s) => {
      const k = String(s?.name || '').trim().toLowerCase();
      return k !== needle && k !== stripped;
    });
    return { matched: kept.length < list.length, remaining: kept.length, nextConfig: { servers: kept } };
  }

  if (addonId === 'cmd') {
    const list = [
      ...(Array.isArray(p.commands) ? p.commands : []),
      ...(p.name && p.command ? [{ name: p.name, command: p.command, args: p.args, cwd: p.cwd, env: p.env, description: p.description, timeoutMs: p.timeoutMs, remoteAccess: p.remoteAccess, allowExtraArgs: p.allowExtraArgs }] : []),
    ];
    const stripped = needle.replace(/^cmd\//, '');
    const kept = list.filter((c) => {
      const k = String(c?.name || '').trim().toLowerCase();
      return k !== needle && k !== stripped;
    });
    return { matched: kept.length < list.length, remaining: kept.length, nextConfig: { commands: kept } };
  }

  if (addonId === 'a2a') {
    const list = [
      ...(Array.isArray(p.agents) ? p.agents : []),
      ...(p.name || p.url ? [{ name: p.name || 'local', url: p.url || '', agentName: p.agentName, description: p.description, skills: p.skills, remoteAccess: p.remoteAccess }] : []),
    ];
    const stripped = needle.replace(/^a2a\./, '');
    const kept = list.filter((a) => {
      const k = String(a?.name || '').trim().toLowerCase();
      return k !== needle && k !== stripped;
    });
    return { matched: kept.length < list.length, remaining: kept.length, nextConfig: { agents: kept } };
  }

  return { matched: false, remaining: 1, nextConfig: p };
}

const SECRET_KEY_RE = /(token|secret|key|pass|pwd|auth|bearer|cookie|credential|pat|jwt|api|private)/i;
const SECRET_VAL_RE = /^(Bearer\s+|Basic\s+|ghp_|gho_|github_pat_|sk-|xox[baprs]-|AIza|glpat-|npm_|eyJ[A-Za-z0-9_-]{10,}\.)/;
const ALREADY_VAULT_RE = /\{\{\s*vault:[A-Za-z0-9_.-]+\s*\}\}/;

function makeImportVaultKey(serverName, fieldName) {
  const srv = String(serverName || 'mcp').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  const fld = String(fieldName || 'SECRET').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  const combined = fld.startsWith(`${srv}_`) ? `IMPORT_${fld}` : `IMPORT_${srv}_${fld}`;
  return combined.slice(0, 64);
}

/**
 * Extracts literal secret values from an imported MCP server's `env` and `headers`,
 * returning Vault entries to store encrypted plus a sanitized spec using `{{vault:KEY}}`.
 */
export function extractSecretsForVault(spec, serverName) {
  const vaultEntries = [];
  const next = { ...spec };

  if (spec?.env && typeof spec.env === 'object') {
    const nextEnv = {};
    for (const [k, raw] of Object.entries(spec.env)) {
      const val = String(raw ?? '');
      if (!val || ALREADY_VAULT_RE.test(val) || (!SECRET_KEY_RE.test(k) && !SECRET_VAL_RE.test(val))) {
        nextEnv[k] = val;
        continue;
      }
      const vaultKey = makeImportVaultKey(serverName, k);
      vaultEntries.push({
        key: vaultKey,
        value: val,
        description: `Imported from MCP "${serverName}" env.${k}`,
      });
      nextEnv[k] = `{{vault:${vaultKey}}}`;
    }
    next.env = nextEnv;
  }

  if (spec?.headers && typeof spec.headers === 'object') {
    const nextHeaders = {};
    for (const [k, raw] of Object.entries(spec.headers)) {
      const val = String(raw ?? '');
      if (!val || ALREADY_VAULT_RE.test(val) || (!SECRET_KEY_RE.test(k) && !SECRET_VAL_RE.test(val))) {
        nextHeaders[k] = val;
        continue;
      }
      const vaultKey = makeImportVaultKey(serverName, k);
      const bearer = /^(Bearer|Basic)\s+(.+)$/i.exec(val);
      if (bearer) {
        vaultEntries.push({
          key: vaultKey,
          value: bearer[2],
          description: `Imported from MCP "${serverName}" header.${k}`,
        });
        nextHeaders[k] = `${bearer[1]} {{vault:${vaultKey}}}`;
      } else {
        vaultEntries.push({
          key: vaultKey,
          value: val,
          description: `Imported from MCP "${serverName}" header.${k}`,
        });
        nextHeaders[k] = `{{vault:${vaultKey}}}`;
      }
    }
    next.headers = nextHeaders;
  }

  return { sanitizedSpec: next, vaultEntries };
}

async function fetchJsonWithTimeout(url, { method = 'GET', headers = {}, body = null, timeoutMs = PROBE_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const res = await fetch(url, {
      method,
      headers,
      ...(body !== null ? { body: typeof body === 'string' ? body : JSON.stringify(body) } : {}),
      signal: controller.signal,
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { ok: res.ok, status: res.status, headers: res.headers, text, json };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function normalizeUrlInput(raw) {
  const s = String(raw || '').trim();
  if (/^:\d{1,5}(\/.*)?$/.test(s)) return `http://127.0.0.1${s}`;
  if (/^localhost(:\d{1,5})?(\/.*)?$/i.test(s)) return `http://${s}`;
  if (/^127\.0\.0\.1(:\d{1,5})?(\/.*)?$/.test(s)) return `http://${s}`;
  if (/^https?:\/\//i.test(s)) return s;
  return null;
}

function inferNameFromCommand(cmdArr) {
  const [bin, ...args] = cmdArr;
  const baseBin = path.basename(String(bin || ''));
  if (['npx', 'uvx', 'bunx', 'node', 'python', 'python3', 'sh', 'bash'].includes(baseBin)) {
    const interesting = args.find((a) => a && !a.startsWith('-'));
    if (interesting) {
      const cleaned = interesting.replace(/@[^@/]+$/, '');
      return cleanSlug(path.basename(cleaned), baseBin);
    }
  }
  return cleanSlug(baseBin, 'tool');
}

function inferNameFromUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const segs = u.pathname.split('/').filter((s) => s && s !== 'mcp' && s !== 'v1');
    if (segs.length) return cleanSlug(segs[segs.length - 1], 'service');
    if (u.hostname === '127.0.0.1' || u.hostname === 'localhost') {
      return cleanSlug(`port-${u.port || '80'}`, 'local');
    }
    return cleanSlug(u.hostname.replace(/^www\./, '').split('.')[0], 'service');
  } catch {
    return 'service';
  }
}

async function resolveA2aShare(url, { name, description, remoteAccess }) {
  const { card, cardUrl } = await readA2aEndpoint(url, PROBE_TIMEOUT_MS);
  const label = cleanSlug(name || card.name, 'agent');
  return {
    addonId: 'a2a',
    source: 'a2a',
    detectedAs: 'a2a (Agent Card detected)',
    config: {
      agents: [{
        name: label,
        url: cardUrl,
        agentName: card.name,
        description: description || card.description,
        ...(remoteAccess ? { remoteAccess } : {}),
      }],
    },
    remoteAccess,
    summary: `A2A agent "${label}" -> ${cardUrl}`,
  };
}

async function probeHttpTarget(urlStr, { name = null, remoteAccess = null } = {}) {
  const base = urlStr.replace(/\/+$/, '');

  // A pasted card is an explicit A2A target. Preserve its discovery error.
  if (/\/(agent-card|agent)\.json$/i.test(new URL(base).pathname)) {
    return resolveA2aShare(base, { name, remoteAccess });
  }
  try {
    return await resolveA2aShare(base, { name, remoteAccess });
  } catch {
    // Other HTTP services may be MCP endpoints.
  }

  // 2. Streamable HTTP MCP server probe
  const mcpEndpoints = base.endsWith('/mcp') ? [base] : [base, `${base}/mcp`];
  for (const endpoint of mcpEndpoints) {
    const r = await fetchJsonWithTimeout(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'loop-connect-probe', version: '1.0.0' },
        },
      },
    });
    const isMcpJson = r?.ok && r.json?.jsonrpc === '2.0' && (r.json.result || r.json.error);
    const isMcpSse = r?.ok && String(r.headers?.get('content-type') || '').includes('text/event-stream') && r.text.includes('"jsonrpc"');
    if (isMcpJson || isMcpSse) {
      const serverName = cleanSlug(name || r.json?.result?.serverInfo?.name || inferNameFromUrl(endpoint), 'mcp');
      return {
        addonId: 'mcp',
        source: 'mcp',
        detectedAs: 'mcp (Streamable HTTP MCP detected)',
        config: {
          servers: [{
            name: serverName,
            url: endpoint,
            ...(remoteAccess ? { remoteAccess } : {}),
          }],
        },
        remoteAccess,
        summary: `MCP server "${serverName}" -> ${endpoint}`,
      };
    }
  }

  throw new Error(
    `Could not auto-detect protocol at "${urlStr}". Pass --as mcp|a2a to specify explicitly.`,
  );
}

/**
 * Inspects a user-supplied URL, path, or command and compiles the exact `installAddon` payload.
 */
export async function resolveExposeSpec({
  target = '',
  command = [],
  as = null,
  name = null,
  description = '',
  remoteAccess = null,
  cwd = null,
} = {}) {
  const mode = as ? String(as).trim().toLowerCase() : null;

  // 1. Command array (`loop connect expose -- npx ...` or `--cmd ...`)
  if (Array.isArray(command) && command.length > 0) {
    const cmdList = command.map(String).filter(Boolean);
    const label = cleanSlug(name || inferNameFromCommand(cmdList), 'tool');
    if (mode === 'cmd') {
      return {
        addonId: 'cmd',
        source: 'cmd',
        detectedAs: 'cmd (allowlisted command)',
        config: {
          commands: [{
            name: label,
            command: cmdList,
            ...(cwd ? { cwd: path.resolve(cwd) } : {}),
            ...(description ? { description } : {}),
            remoteAccess: remoteAccess || 'ask_approval',
          }],
        },
        remoteAccess: remoteAccess || 'ask_approval',
        summary: `Command "cmd/${label}" -> ${cmdList.join(' ')}`,
      };
    }
    return {
      addonId: 'mcp',
      source: 'mcp',
      detectedAs: 'mcp (stdio server)',
      config: {
        servers: [{
          name: label,
          command: cmdList,
          ...(description ? { description } : {}),
          ...(remoteAccess ? { remoteAccess } : {}),
        }],
      },
      remoteAccess,
      summary: `MCP stdio server "${label}" -> ${cmdList.join(' ')}`,
    };
  }

  const raw = String(target || '').trim();
  if (!raw) {
    throw new Error(
      'Usage: loop expose <url|:port|./script> [--as mcp|a2a|cmd] [--name <label>]\n'
      + '   or: loop expose [--cmd] [--name <label>] -- <command> [args...]',
    );
  }

  // 2. URL or `:port` shorthand
  const urlStr = normalizeUrlInput(raw);
  if (urlStr) {
    if (mode === 'mcp') {
      const label = cleanSlug(name || inferNameFromUrl(urlStr), 'mcp');
      return {
        addonId: 'mcp',
        source: 'mcp',
        detectedAs: 'mcp (HTTP)',
        config: { servers: [{ name: label, url: urlStr, ...(description ? { description } : {}), ...(remoteAccess ? { remoteAccess } : {}) }] },
        remoteAccess,
        summary: `MCP server "${label}" -> ${urlStr}`,
      };
    }
    if (mode === 'a2a') {
      return resolveA2aShare(urlStr, { name, description, remoteAccess });
    }
    return probeHttpTarget(urlStr, { name, remoteAccess });
  }

  // 3. Local file
  const absPath = path.resolve(raw);
  if (!existsSync(absPath)) {
    throw new Error(`Target "${raw}" is neither a URL nor an existing local path.`);
  }
  const st = statSync(absPath);

  if (st.isDirectory()) {
    throw new Error(`"${raw}" is a directory. Pass an MCP/A2A URL, :port, local script file, or -- <command>.`);
  }

  if (st.isFile()) {
    const ext = path.extname(absPath).toLowerCase();
    const label = cleanSlug(name || path.basename(absPath), 'script');
    let cmdList;
    if (ext === '.mjs' || ext === '.cjs' || ext === '.js') cmdList = [process.execPath, absPath];
    else if (ext === '.py') cmdList = ['python3', absPath];
    else if (ext === '.sh') cmdList = ['bash', absPath];
    else cmdList = [absPath];

    return {
      addonId: 'cmd',
      source: 'cmd',
      detectedAs: 'cmd (local script)',
      config: {
        commands: [{
          name: label,
          command: cmdList,
          ...(cwd ? { cwd: path.resolve(cwd) } : {}),
          ...(description ? { description } : {}),
          remoteAccess: remoteAccess || 'ask_approval',
        }],
      },
      remoteAccess: remoteAccess || 'ask_approval',
      summary: `Script "cmd/${label}" -> ${absPath}`,
    };
  }

  throw new Error(`Unsupported target "${raw}".`);
}

function parseTomlMcpServers(rawText) {
  const servers = {};
  let current = null;
  for (const rawLine of String(rawText || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const hdr = /^\[mcp_servers\.("([^"]+)"|([A-Za-z0-9._-]+))\]$/.exec(line);
    if (hdr) {
      current = hdr[2] || hdr[3];
      servers[current] = servers[current] || {};
      continue;
    }
    if (line.startsWith('[')) {
      current = null;
      continue;
    }
    if (!current) continue;
    const kv = /^([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(line);
    if (!kv) continue;
    const [, key, rawVal] = kv;
    const val = rawVal.trim();
    if (val.startsWith('"') && val.endsWith('"')) {
      try {
        servers[current][key] = JSON.parse(val);
      } catch {
        servers[current][key] = val.slice(1, -1);
      }
    } else if (val.startsWith('[') && val.endsWith(']')) {
      try {
        servers[current][key] = JSON.parse(val);
      } catch {
        // Ignore complex inline arrays
      }
    }
  }
  return servers;
}

function isSelfManagedServer(name, entry) {
  const lower = String(name || '').trim().toLowerCase();
  if (SKIP_IMPORT_NAMES.has(lower)) return true;
  const cmdStr = `${entry?.command || ''} ${Array.isArray(entry?.args) ? entry.args.join(' ') : ''}`.toLowerCase();
  if (cmdStr.includes('loop.mjs') || cmdStr.includes('agentmesh-node') || cmdStr.includes('loop-connect')) return true;
  const urlStr = String(entry?.url || entry?.serverUrl || '').toLowerCase();
  if (urlStr.includes('useloop.sh') || urlStr.includes('127.0.0.1:8799')) return true;
  return false;
}

/**
 * Scans existing local agent MCP configs (Claude Code, Claude Desktop, Codex, Cursor, OpenCode,
 * Hermes, etc.) plus local Ollama/LM Studio endpoints so users can import what they already use
 * in one command. Never returns raw secret values in display summaries.
 */
export async function discoverLocalImports({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
} = {}) {
  const targets = agentInstallTargets({ home, platform, env });
  const mcpByName = new Map(); // normalizedName -> item

  for (const agent of targets) {
    for (const filePath of agent.files || []) {
      if (!existsSync(filePath)) continue;
      let rawText;
      try {
        rawText = await readFile(filePath, 'utf8');
      } catch {
        continue;
      }
      let container = null;
      try {
        if (agent.format === 'toml') {
          container = parseTomlMcpServers(rawText);
        } else if (agent.format === 'yaml') {
          const parsed = YAML.parse(rawText);
          container = parsed?.[agent.containerKey || 'mcp_servers'] || null;
        } else {
          const parsed = parseJsoncLoose(rawText);
          container = parsed?.[agent.containerKey || 'mcpServers'] || parsed?.mcpServers || parsed?.servers || null;
        }
      } catch {
        continue;
      }

      if (!container || typeof container !== 'object' || Array.isArray(container)) continue;

      for (const [srvName, entry] of Object.entries(container)) {
        if (!entry || typeof entry !== 'object' || isSelfManagedServer(srvName, entry)) continue;
        const url = entry.url || entry.serverUrl || entry.httpUrl || null;
        const command = entry.command || null;
        if (!url && !command) continue;

        const cleanName = cleanSlug(srvName, 'mcp');
        if (mcpByName.has(cleanName)) {
          mcpByName.get(cleanName).sources.push(agent.name);
          continue;
        }

        const spec = url
          ? {
            name: cleanName,
            url: String(url),
            ...(entry.headers && typeof entry.headers === 'object' ? { headers: entry.headers } : {}),
          }
          : {
            name: cleanName,
            command: Array.isArray(command) ? command.map(String) : String(command),
            ...(Array.isArray(entry.args) ? { args: entry.args.map(String) } : {}),
            ...(entry.env && typeof entry.env === 'object' ? { env: entry.env } : {}),
          };

        mcpByName.set(cleanName, {
          id: cleanName,
          kind: 'mcp',
          addonId: 'mcp',
          sources: [agent.name],
          transport: url ? 'http' : 'stdio',
          preview: url ? String(url) : `${Array.isArray(command) ? command.join(' ') : command}${Array.isArray(entry.args) && entry.args.length ? ` ${entry.args.join(' ')}` : ''}`,
          envKeys: entry.env && typeof entry.env === 'object' ? Object.keys(entry.env) : [],
          headerKeys: entry.headers && typeof entry.headers === 'object' ? Object.keys(entry.headers) : [],
          spec,
        });
      }
    }
  }

  return {
    mcp: [...mcpByName.values()].sort((a, b) => a.id.localeCompare(b.id)),
  };
}
