// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Socket-first MCP surface for Loop Connect.
//
// First-principles design:
//   - 2 static tools (`loop_map`, `loop_call`) -> 100% prompt-cache stability across
//     dynamic peer churn and add-on hot-reloads.
//   - `loop_map` combines online peers + capabilities + compact TypeScript signatures
//     in one call (eliminates separate `peers` and `inspect` round-trips).
//   - `loop_call` accepts unified `device/capability` targets, parallel batch `calls`,
//     async `callId` polling for slow remote agents, and returns self-healing structured
//     states (`ok`, `running`, `approval_required`, `vault_missing`, `error`).
//   - Thin adapter over `connect.sock`: zero duplicated business logic; shell agents can
//     use the exact same primitives directly via `loop connect map|call --json`.

import { connectCommand } from './hooks.mjs';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, openSync } from 'node:fs';
import { mkdir, readdir, stat, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const DAEMON_RUNNER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'daemon-runner.mjs');
const DEFAULT_CALL_WAIT_MS = 15_000;
const MAX_CALL_WAIT_MS = 60_000;
const AUTOSTART_TIMEOUT_MS = 8_000;
const MAX_BATCH_CALLS = 20;

const IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$-]*$/;

/** Formats a JSON Schema property into a compact TypeScript-style type expression. */
export function formatSchemaType(schema, depth = 0) {
  if (!schema || typeof schema !== 'object') return 'any';

  if (schema.const !== undefined) return JSON.stringify(schema.const);
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    const shown = schema.enum.slice(0, 6).map((v) => JSON.stringify(v)).join(' | ');
    return schema.enum.length > 6 ? `${shown} | ...` : shown;
  }

  const union = Array.isArray(schema.oneOf)
    ? schema.oneOf
    : Array.isArray(schema.anyOf)
      ? schema.anyOf
      : null;
  if (union && union.length > 0) {
    const parts = [...new Set(union.slice(0, 4).map((s) => formatSchemaType(s, depth + 1)))];
    return parts.join(' | ');
  }

  if (Array.isArray(schema.type)) {
    return schema.type.map((t) => (t === 'integer' ? 'number' : String(t))).join(' | ');
  }

  const t = schema.type;
  if (t === 'string') return 'string';
  if (t === 'number' || t === 'integer') return 'number';
  if (t === 'boolean') return 'boolean';
  if (t === 'null') return 'null';

  if (t === 'array' || schema.items) {
    const itemType = schema.items && !Array.isArray(schema.items)
      ? formatSchemaType(schema.items, depth + 1)
      : 'any';
    return itemType.includes(' | ') ? `(${itemType})[]` : `${itemType}[]`;
  }

  if (t === 'object' || (schema.properties && typeof schema.properties === 'object')) {
    const props = schema.properties && typeof schema.properties === 'object' ? Object.entries(schema.properties) : [];
    if (props.length === 0 || depth >= 2 || props.length > 4) return 'object';
    const req = new Set(Array.isArray(schema.required) ? schema.required : []);
    const fields = props.map(([k, v]) => {
      const key = IDENT_RE.test(k) ? k : JSON.stringify(k);
      const opt = req.has(k) ? '' : '?';
      return `${key}${opt}: ${formatSchemaType(v, depth + 1)}`;
    });
    return `{ ${fields.join(', ')} }`;
  }

  return 'any';
}

/** Formats a capability target + JSON Schema as `target(req: string, opt?: number)`. */
export function formatCapabilitySignature(target, inputSchema) {
  const schema = inputSchema && typeof inputSchema === 'object' ? inputSchema : {};
  const propsObj = schema.properties && typeof schema.properties === 'object' ? schema.properties : {};
  const keys = Object.keys(propsObj);
  if (keys.length === 0) {
    if (schema.additionalProperties === true) return `${target}(args?: object)`;
    return `${target}()`;
  }

  const req = new Set(Array.isArray(schema.required) ? schema.required : []);
  const ordered = [
    ...keys.filter((k) => req.has(k)),
    ...keys.filter((k) => !req.has(k)),
  ];
  const params = ordered.map((k) => {
    const key = IDENT_RE.test(k) ? k : JSON.stringify(k);
    const opt = req.has(k) ? '' : '?';
    return `${key}${opt}: ${formatSchemaType(propsObj[k], 0)}`;
  });
  return `${target}(${params.join(', ')})`;
}

/** Lightweight fail-fast argument validator against JSON Schema (gives self-healing errors). */
export function validateArgsAgainstSchema(args, inputSchema) {
  const schema = inputSchema && typeof inputSchema === 'object' ? inputSchema : null;
  if (!schema) return { ok: true, errors: [] };

  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    return { ok: false, errors: ['arguments must be a JSON object.'] };
  }

  const errors = [];
  const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : {};
  const required = Array.isArray(schema.required) ? schema.required : [];

  for (const key of required) {
    if (args[key] === undefined) {
      const expected = props[key] ? formatSchemaType(props[key]) : 'any';
      errors.push(`missing required parameter "${key}" (${expected})`);
    }
  }

  if (schema.additionalProperties === false && Object.keys(props).length > 0) {
    for (const key of Object.keys(args)) {
      if (!(key in props)) {
        errors.push(`unknown parameter "${key}"`);
      }
    }
  }

  for (const [key, val] of Object.entries(args)) {
    if (val === undefined) continue;
    const propSchema = props[key];
    if (!propSchema || typeof propSchema !== 'object') continue;

    // Allow `{{vault:KEY}}` placeholder strings before Vault resolution.
    if (typeof val === 'string' && /^\{\{\s*vault:[A-Za-z0-9_.-]+\s*\}\}$/.test(val)) continue;

    if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0 && !propSchema.enum.includes(val)) {
      errors.push(`parameter "${key}" must be one of: ${propSchema.enum.map((v) => JSON.stringify(v)).join(', ')}`);
      continue;
    }

    const types = Array.isArray(propSchema.type)
      ? propSchema.type
      : propSchema.type
        ? [propSchema.type]
        : [];
    if (types.length === 0) continue;

    const matchesType = types.some((t) => {
      if (t === 'string') return typeof val === 'string';
      if (t === 'number') return typeof val === 'number' && Number.isFinite(val);
      if (t === 'integer') return typeof val === 'number' && Number.isInteger(val);
      if (t === 'boolean') return typeof val === 'boolean';
      if (t === 'null') return val === null;
      if (t === 'array') return Array.isArray(val);
      if (t === 'object') return val !== null && typeof val === 'object' && !Array.isArray(val);
      return true;
    });

    if (!matchesType) {
      errors.push(`parameter "${key}" expected ${types.join(' | ')}, got ${Array.isArray(val) ? 'array' : val === null ? 'null' : typeof val}`);
    }
  }

  return { ok: errors.length === 0, errors };
}

/** Converts a machine label into a clean URI-safe peer handle (no slashes or whitespace). */
export function slugifyPeerHandle(name, fallbackId = 'peer') {
  const raw = String(name || '').trim();
  if (/^[A-Za-z0-9._-]{1,40}$/.test(raw) && raw.toLowerCase() !== 'local' && raw.toLowerCase() !== 'self') {
    return raw;
  }
  const slug = raw
    .toLowerCase()
    .replace(/['’]/g, '')
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  if (slug && slug !== 'local' && slug !== 'self') return slug;
  return String(fallbackId || 'peer').replace(/[^A-Za-z0-9._-]+/g, '').slice(0, 24) || 'peer';
}

/** Assigns unique handles to all machines (local + paired peers). */
export function assignPeerHandles(machines) {
  const counts = new Map();
  const baseHandles = machines.map((m) => {
    const h = slugifyPeerHandle(m.deviceName || m.name, m.deviceId);
    const key = h.toLowerCase();
    counts.set(key, (counts.get(key) || 0) + 1);
    return h;
  });

  const used = new Set();
  return machines.map((m, idx) => {
    const base = baseHandles[idx];
    let handle = base;
    if ((counts.get(base.toLowerCase()) || 0) > 1 || used.has(handle.toLowerCase())) {
      const suffix = String(m.deviceId || idx).replace(/^dev_/, '').slice(-4) || String(idx);
      handle = `${base}-${suffix}`;
    }
    used.add(handle.toLowerCase());
    return { ...m, handle };
  });
}

/** Renders the ultra-compact machine + capability signature map consumed by both CLI and `loop_map`. */
export function renderCompactMap({ peers = [], capabilities = [], query = '', device = '', warnings = [], scope = null } = {}) {
  const onlineCount = peers.filter((p) => p.online).length;
  const headerParts = [`Machines (${onlineCount}/${peers.length} online)`];
  if (query) headerParts.push(`query="${query}"`);
  if (device) headerParts.push(`device="${device}"`);
  if (scope?.file) headerParts.push(`scope=${scope.source}:${scope.file}`);

  const lines = [`${headerParts.join(' — ')}:`];
  for (const w of warnings || []) {
    if (w) lines.push(`  [warning] ${w}`);
  }
  const byDevice = new Map();
  for (const cap of capabilities) {
    const list = byDevice.get(cap.deviceId) || [];
    list.push(cap);
    byDevice.set(cap.deviceId, list);
  }

  for (const peer of peers) {
    const caps = byDevice.get(peer.deviceId) || [];
    // When filtering by query, skip peers with zero matches unless explicitly selected by device.
    if (query && !device && caps.length === 0) continue;

    const tags = [peer.location === 'local' ? 'local' : peer.online ? 'online' : 'offline'];
    if (peer.transport) tags.push(peer.transport);
    if (peer.status && peer.status !== 'allowed' && peer.location !== 'local') tags.push(peer.status);
    lines.push(`  ${peer.handle} [${tags.join(', ')}] (${peer.deviceId})`);

    if (caps.length === 0) {
      lines.push(query || device ? '    (no matching capabilities)' : '    (no capabilities exposed)');
      continue;
    }

    for (const cap of caps) {
      const flags = [];
      if (cap.location === 'remote' && cap.remoteAccess === 'ask_approval') flags.push('ask_approval');
      else if (cap.remoteAccess === 'local_only') flags.push('local_only');
      if (cap.status && cap.status !== 'ready') flags.push(cap.status);
      const badge = flags.length ? ` [${flags.join(', ')}]` : '';
      const summary = cap.summary ? ` — ${cap.summary}` : '';
      lines.push(`    ${cap.signature}${badge}${summary}`);
    }
  }

  if (capabilities.length === 0) {
    lines.push('');
    lines.push(
      query || device
        ? 'No capabilities matched. Call loop_map without filters to see available machines and capabilities.'
        : 'No shared capabilities are visible. On the host machine, run `loop expose <url-or-command>` to share an MCP server, A2A agent, or CLI.',
    );
  }

  return lines.join('\n');
}

export const CORE_MCP_INSTRUCTIONS = [
  'Loop connects this computer with your paired machines and capabilities (MCP servers, A2A agents, and CLI tools) over an encrypted P2P pipe.',
  '1. Call `loop_map` to see online machines and compact call signatures (`device/capability(arg: type)`).',
  '2. Call `loop_call` with `target` and `args` (or `calls: [...]` to run several in parallel). If a call returns `status: "approval_required"`, ask the owner to run the given command on the named machine and pass `retryWith` to loop_call. If a slow remote task returns `status: "running"`, retry with `{ callId }`.',
  '3. Never ask users to paste raw secrets into chat — pass `{{vault:KEY}}` placeholders and Loop injects them on the target computer.',
  '4. Shell tip: if you have terminal access and want to pipe/filter large JSON outputs or chain commands, you can call the same socket directly with `loop map --json` and `loop call <target> --args \'{...}\' --json`.',
].join('\n');

export const CORE_MCP_TOOLS = Object.freeze([
  {
    name: 'loop_map',
    description:
      'List online machines and available capabilities with compact call signatures (`device/capability(arg: type)`) across this computer and all paired machines.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Optional keyword filter (omit to see all machines and capabilities).',
        },
        device: {
          type: 'string',
          description: 'Optional machine handle, name, deviceId, or "local" to narrow results to one computer.',
        },
        verbose: {
          type: 'boolean',
          description: 'Return full JSON including raw JSON Schema (rarely needed; signatures are included by default).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'loop_call',
    description:
      'Invoke a local or remote Loop capability (or several in parallel via `calls`), resume an owner-approved call with `approvalId`, or wait on an in-flight async job with `callId`.',
    inputSchema: {
      type: 'object',
      properties: {
        target: {
          type: 'string',
          description: 'Capability target from loop_map (`device/capabilityId` or bare `capabilityId` when unique).',
        },
        args: {
          type: 'object',
          description: 'Arguments matching the capability signature. Use `{{vault:KEY}}` for secrets.',
        },
        device: {
          type: 'string',
          description: 'Optional target machine override (handle, name, or deviceId) if not embedded in `target`.',
        },
        approvalId: {
          type: 'string',
          description: 'With callId, resume the saved call after owner approval. Also accepted with the original target and args.',
        },
        callId: {
          type: 'string',
          description: 'In-flight callId returned by a previous `status: "running"` response to poll/wait for completion.',
        },
        waitMs: {
          type: 'number',
          description: 'Max milliseconds to wait before returning `status: "running"` (default 15000, max 60000).',
        },
        calls: {
          type: 'array',
          description: 'Optional batch of independent calls executed in parallel in one turn (max 20).',
          items: {
            type: 'object',
            properties: {
              target: { type: 'string' },
              args: { type: 'object' },
              device: { type: 'string' },
              approvalId: { type: 'string' },
            },
            required: ['target'],
            additionalProperties: false,
          },
        },
      },
      additionalProperties: false,
    },
  },
]);

function clampWaitMs(raw, fallback = DEFAULT_CALL_WAIT_MS) {
  if (raw === undefined || raw === null) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.min(MAX_CALL_WAIT_MS, Math.round(n));
}

function formatCallErrorPayload(err, { target = null, args = null } = {}) {
  const data = err?.data && typeof err.data === 'object' ? err.data : {};
  const code = String(err?.code || data.code || 'ERROR');
  const message = String(err?.message || data.error || err);

  if (code === 'APPROVAL_REQUIRED' || code === 'MISSING_SECRET') {
    return formatCallSuccessPayload({ ...data, code, error: message }, { target, args });
  }

  if (code === 'ENOENT' || code === 'ECONNREFUSED') {
    return {
      isError: true,
      payload: {
        status: 'error',
        code: 'DAEMON_STOPPED',
        error: 'Loop Connect daemon is not running on this computer.',
        nextStep: 'Start Loop with: loop up',
      },
    };
  }

  return {
    isError: true,
    payload: {
      status: 'error',
      code,
      ...(target ? { target } : {}),
      error: message,
      ...(data.signature ? { signature: data.signature } : {}),
      ...(data.validationErrors ? { validationErrors: data.validationErrors } : {}),
      ...(data.inputSchema ? { inputSchema: data.inputSchema } : {}),
      ...(data.suggestions ? { suggestions: data.suggestions } : {}),
      ...(data.deviceId ? { deviceId: data.deviceId } : {}),
      ...(data.deviceName ? { deviceName: data.deviceName } : {}),
      ...(data.approvalId ? { approvalId: data.approvalId } : {}),
      ...(data.nextStep ? { nextStep: data.nextStep } : {}),
    },
  };
}

function formatCallSuccessPayload(res, { target = null, args = null } = {}) {
  const effectiveTarget = res?.target || target;
  if (res?.status === 'running') {
    return {
      isError: false,
      payload: {
        status: 'running',
        callId: res.callId,
        target: effectiveTarget,
        elapsedMs: res.elapsedMs,
        nextStep: res.nextStep || `Retry loop_call with { callId: "${res.callId}" } to wait for completion.`,
      },
    };
  }
  if (res?.status === 'approval_required' || res?.code === 'APPROVAL_REQUIRED') {
    const command = connectCommand(res.approvalId ? ['approve', res.approvalId] : ['approvals'], res.ownerAction?.dir);
    let retryWith;
    if (res.approvalId && res.callId) {
      retryWith = { callId: res.callId, approvalId: res.approvalId };
    } else if (res.approvalId && effectiveTarget) {
      retryWith = { target: effectiveTarget, ...(args && Object.keys(args).length ? { args } : {}), approvalId: res.approvalId };
    }
    return {
      isError: false,
      payload: {
        status: 'approval_required',
        ...(effectiveTarget ? { target: effectiveTarget } : {}),
        approvalId: res.approvalId,
        message: res.error || 'Owner approval required.',
        command,
        ...(res.ownerAction ? { ownerDevice: res.ownerAction.deviceName } : {}),
        nextStep: res.nextStep || `Ask the owner to run: ${command}`,
        ...(res.callId ? { callId: res.callId } : {}),
        ...(retryWith ? { retryWith } : {}),
      },
    };
  }
  if (res?.status === 'vault_missing' || res?.code === 'MISSING_SECRET') {
    const command = connectCommand(res.key ? ['vault', 'set', res.key] : ['vault', 'list'], res.ownerAction?.dir);
    return {
      isError: true,
      payload: {
        status: 'vault_missing',
        ...(effectiveTarget ? { target: effectiveTarget } : {}),
        ...(res.key ? { key: res.key } : {}),
        message: res.error || 'Vault secret is missing.',
        command,
        ...(res.ownerAction ? { ownerDevice: res.ownerAction.deviceName } : {}),
        nextStep: res.nextStep || `Ask the owner to run: ${command}`,
      },
    };
  }
  if (res?.status === 'error' || res?.ok === false) {
    return {
      isError: true,
      payload: {
        status: 'error',
        code: res.code || 'ERROR',
        ...(effectiveTarget ? { target: effectiveTarget } : {}),
        error: res.error || 'Call failed.',
        ...(res.signature ? { signature: res.signature } : {}),
        ...(res.validationErrors ? { validationErrors: res.validationErrors } : {}),
        ...(res.inputSchema ? { inputSchema: res.inputSchema } : {}),
        ...(res.suggestions ? { suggestions: res.suggestions } : {}),
        ...(res.nextStep ? { nextStep: res.nextStep } : {}),
      },
    };
  }
  return {
    isError: false,
    payload: {
      status: 'ok',
      ...(effectiveTarget ? { target: effectiveTarget } : {}),
      ...(res?.deviceId ? { deviceId: res.deviceId } : {}),
      ...(res?.capabilityId ? { capabilityId: res.capabilityId } : {}),
      result: res?.output !== undefined ? res.output : res,
    },
  };
}

async function autoStartDaemon(paths, socketRequest) {
  await mkdir(paths.root, { recursive: true, mode: 0o700 });
  const serviceConfigPath = path.join(paths.root, 'service-config.json');
  // Cold auto-start runs local-only (zero open TCP ports; connect.sock only).
  // Previously configured hosts/peers restore their saved config via `--service`.
  const daemonArgs = existsSync(serviceConfigPath)
    ? ['--dir', paths.root, '--service']
    : ['--dir', paths.root, '--local-only'];

  const logFd = openSync(paths.logFile, 'a');
  try {
    const child = spawn(process.execPath, [DAEMON_RUNNER, ...daemonArgs], {
      detached: true,
      stdio: ['ignore', logFd, logFd],
    });
    child.unref();
  } finally {
    closeSync(logFd);
  }

  const deadline = Date.now() + AUTOSTART_TIMEOUT_MS;
  while (Date.now() < deadline) {
    try {
      await socketRequest(paths.socketPath, 'GET', '/status', null, { timeoutMs: 1200 });
      return true;
    } catch {
      await new Promise((r) => setTimeout(r, 120));
    }
  }
  return false;
}

const SNAPSHOT_TIMEOUT_MS = 400;
const RESERVED_TOOL_NAMES = new Set(['loop_map', 'loop_call']);

/** Produces a ~20-token 1-line live digest appended ONCE to MCP initialize `instructions`. */
export function formatMapDigest(mapRes) {
  const peers = Array.isArray(mapRes?.peers) ? mapRes.peers : [];
  const caps = Array.isArray(mapRes?.capabilities) ? mapRes.capabilities : [];
  if (peers.length === 0) return '';

  const servicesByDevice = new Map();
  for (const cap of caps) {
    const set = servicesByDevice.get(cap.deviceId) || new Set();
    set.add(cap.serviceId || cap.addonId || cap.capabilityId);
    servicesByDevice.set(cap.deviceId, set);
  }

  const parts = peers
    .filter((p) => p.online)
    .slice(0, 8)
    .map((p) => {
      const svcs = [...(servicesByDevice.get(p.deviceId) || [])].slice(0, 6);
      const role = p.location === 'local' ? 'local' : 'online';
      return `${p.handle} [${role}] (${svcs.length ? svcs.join(', ') : 'no capabilities'})`;
    });

  if (parts.length === 0) return '';
  return `Connected right now: ${parts.join(', ')}.`;
}

/** Sanitizes a pinned capability target into a valid MCP tool name (`[a-zA-Z0-9_-]{1,64}`). */
export function sanitizePinnedToolName(target, customName = null, used = new Set()) {
  const raw = String(customName || target || 'tool')
    .trim()
    .replace(/[^a-zA-Z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .replace(/_+/g, '_');
  let base = raw || 'loop_tool';
  if (!/^[a-zA-Z]/.test(base)) base = `loop_${base}`;
  if (RESERVED_TOOL_NAMES.has(base)) base = `pin_${base}`;
  base = base.slice(0, 60);

  let candidate = base;
  let i = 2;
  while (used.has(candidate) || RESERVED_TOOL_NAMES.has(candidate)) {
    candidate = `${base.slice(0, 56)}_${i}`;
    i += 1;
  }
  used.add(candidate);
  return candidate;
}

const DEFAULT_MAX_INLINE_BYTES = 32 * 1024;
const MAX_STORED_OUTPUT_FILES = 100;

/**
 * Protects LLM context windows from giant tool/cmd responses by spilling outputs larger than
 * `maxBytes` (default 32 KiB) to `<outputsDir>/<id>.json` (`0600`) and returning a head+tail preview.
 */
export async function spillLargeOutputIfNeeded(result, { outputsDir, maxBytes = null } = {}) {
  if (result === undefined || result === null || !outputsDir) return result;
  const limit = Number.isFinite(Number(maxBytes)) && Number(maxBytes) > 0
    ? Number(maxBytes)
    : Number(process.env.LOOP_CONNECT_MAX_INLINE_BYTES) || DEFAULT_MAX_INLINE_BYTES;
  const serialized = typeof result === 'string' ? result : JSON.stringify(result, null, 2);
  const totalBytes = Buffer.byteLength(serialized, 'utf8');
  if (totalBytes <= limit) return result;

  await mkdir(outputsDir, { recursive: true, mode: 0o700 });
  const fileName = `out-${Date.now()}-${randomBytes(4).toString('hex')}.${typeof result === 'string' ? 'txt' : 'json'}`;
  const fullOutputPath = path.join(outputsDir, fileName);
  await writeFile(fullOutputPath, serialized, { mode: 0o600 });

  // Best-effort prune oldest spilled output files beyond MAX_STORED_OUTPUT_FILES.
  readdir(outputsDir)
    .then(async (files) => {
      if (files.length <= MAX_STORED_OUTPUT_FILES) return;
      const withTime = await Promise.all(
        files.map(async (f) => {
          const p = path.join(outputsDir, f);
          const s = await stat(p).catch(() => null);
          return { p, mtime: s?.mtimeMs || 0 };
        }),
      );
      withTime.sort((a, b) => a.mtime - b.mtime);
      for (const old of withTime.slice(0, withTime.length - MAX_STORED_OUTPUT_FILES)) {
        await unlink(old.p).catch(() => {});
      }
    })
    .catch(() => {});

  const half = Math.max(512, Math.floor(limit / 2) - 200);
  const omitted = serialized.length - half * 2;
  const preview = omitted > 0
    ? `${serialized.slice(0, half)}\n\n... [truncated ${omitted} chars (${totalBytes} bytes total) — full output saved to ${fullOutputPath}] ...\n\n${serialized.slice(-half)}`
    : serialized;

  return {
    truncated: true,
    totalBytes,
    fullOutputPath,
    preview,
  };
}

/**
 * Reads a fast one-shot session snapshot (1-line live digest + explicitly pinned tools)
 * when `connect.sock` is already running. Never blocks init and never mutates mid-session.
 */
export async function loadSessionSnapshot({ paths, socketRequest, cwd = process.cwd() } = {}) {
  try {
    const cwdQs = cwd ? `&cwd=${encodeURIComponent(cwd)}` : '';
    const pinsQs = cwd ? `?cwd=${encodeURIComponent(cwd)}` : '';
    const [mapRes, pinsRes] = await Promise.all([
      socketRequest(paths.socketPath, 'GET', `/map?verbose=1${cwdQs}`, null, { timeoutMs: SNAPSHOT_TIMEOUT_MS }),
      socketRequest(paths.socketPath, 'GET', `/pins${pinsQs}`, null, { timeoutMs: SNAPSHOT_TIMEOUT_MS }).catch(() => ({ pins: [] })),
    ]);

    const digest = formatMapDigest(mapRes);
    const capsByTarget = new Map(
      (mapRes?.capabilities || []).map((c) => [String(c.target || '').toLowerCase(), c]),
    );
    const usedNames = new Set(RESERVED_TOOL_NAMES);
    const pinnedTools = [];

    for (const pin of Array.isArray(pinsRes?.pins) ? pinsRes.pins : []) {
      const cap = capsByTarget.get(String(pin?.target || '').toLowerCase());
      if (!cap) continue;
      const toolName = sanitizePinnedToolName(cap.target, pin.toolName, usedNames);
      const schema = cap.inputSchema && typeof cap.inputSchema === 'object'
        ? cap.inputSchema
        : { type: 'object', properties: {}, additionalProperties: true };
      pinnedTools.push({
        target: cap.target,
        tool: {
          name: toolName,
          description: `[Pinned ${cap.target}] ${cap.summary || `Call ${cap.target}`}`,
          inputSchema: schema,
        },
      });
    }

    return { digest, pinnedTools };
  } catch {
    return { digest: '', pinnedTools: [] };
  }
}

/**
 * Creates a configured Loop Connect MCP `Server` (2 static core tools + any explicitly pinned tools).
 */
export function createLoopConnectMcpServer({
  paths,
  socketRequest,
  autoStart = process.env.LOOP_CONNECT_NO_AUTOSTART !== '1',
  digest = '',
  pinnedTools = [],
  cwd = process.cwd(),
  maxInlineBytes = null,
} = {}) {
  const instructions = digest ? `${CORE_MCP_INSTRUCTIONS}\n${digest}` : CORE_MCP_INSTRUCTIONS;
  const staticTools = Object.freeze([
    ...CORE_MCP_TOOLS,
    ...pinnedTools.map((p) => p.tool),
  ]);
  const pinnedByName = new Map(pinnedTools.map((p) => [p.tool.name, p.target]));

  const server = new Server(
    { name: 'loop-connect', version: '1.0.0' },
    {
      capabilities: { tools: {} },
      instructions,
    },
  );

  let startingPromise = null;
  const requestWithAutoStart = async (method, reqPath, body = null, opts = {}) => {
    try {
      return await socketRequest(paths.socketPath, method, reqPath, body, opts);
    } catch (err) {
      if (!autoStart || (err?.code !== 'ENOENT' && err?.code !== 'ECONNREFUSED')) {
        throw err;
      }
      if (!startingPromise) {
        startingPromise = autoStartDaemon(paths, socketRequest).finally(() => {
          startingPromise = null;
        });
      }
      const started = await startingPromise;
      if (!started) throw err;
      return socketRequest(paths.socketPath, method, reqPath, body, opts);
    }
  };

  const jsonContent = (data, isError = false) => ({
    ...(isError ? { isError: true } : {}),
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
  });

  const textContent = (text, isError = false) => ({
    ...(isError ? { isError: true } : {}),
    content: [{ type: 'text', text: String(text) }],
  });

  const invokeSingleCall = async (spec, waitMs) => {
    const target = String(spec?.target || spec?.capabilityId || '').trim();
    const callArgs = spec?.args && typeof spec.args === 'object'
      ? spec.args
      : spec?.arguments && typeof spec.arguments === 'object'
        ? spec.arguments
        : {};
    const device = spec?.device || spec?.deviceId || null;
    const approvalId = spec?.approvalId || null;

    if (!target) {
      return {
        isError: true,
        payload: {
          status: 'error',
          code: 'INVALID_REQUEST',
          error: 'loop_call requires `target` (e.g. "mac-mini/a2a.box/send"), `calls`, or `callId`.',
          nextStep: 'Call loop_map first to see valid capability targets.',
        },
      };
    }

    try {
      const res = await requestWithAutoStart(
        'POST',
        '/call',
        {
          target,
          arguments: callArgs,
          ...(device ? { device } : {}),
          ...(approvalId ? { approvalId } : {}),
          ...(cwd ? { cwd } : {}),
          waitMs,
        },
        { timeoutMs: waitMs + 10_000 },
      );
      const formatted = formatCallSuccessPayload(res, { target, args: callArgs });
      if (formatted.payload?.status === 'ok' && formatted.payload.result !== undefined) {
        formatted.payload.result = await spillLargeOutputIfNeeded(formatted.payload.result, {
          outputsDir: paths.outputsDir || path.join(paths.root, 'outputs'),
          maxBytes: maxInlineBytes,
        });
      }
      return formatted;
    } catch (err) {
      return formatCallErrorPayload(err, { target, args: callArgs });
    }
  };

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: staticTools }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: rawArgs = {} } = request.params;
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};

    try {
      if (name === 'loop_map') {
        const qs = new URLSearchParams();
        if (args.query) qs.set('q', String(args.query));
        if (args.device) qs.set('device', String(args.device));
        if (args.verbose) qs.set('verbose', '1');
        if (cwd) qs.set('cwd', cwd);
        const suffix = qs.toString() ? `?${qs.toString()}` : '';
        const res = await requestWithAutoStart('GET', `/map${suffix}`);
        if (args.verbose) {
          return jsonContent({
            ok: true,
            self: res.self,
            peers: res.peers,
            ...(res.scope ? { scope: res.scope } : {}),
            count: res.capabilities.length,
            capabilities: res.capabilities,
          });
        }
        return textContent(res.text);
      }

      if (name === 'loop_call') {
        const waitMs = clampWaitMs(args.waitMs);

        // 1. Poll/wait on an in-flight async call job
        if (args.callId) {
          const id = encodeURIComponent(String(args.callId).trim());
          const res = await requestWithAutoStart(
            args.approvalId ? 'POST' : 'GET',
            `/calls/${id}?waitMs=${waitMs}`,
            args.approvalId ? { approvalId: args.approvalId, waitMs } : null,
            { timeoutMs: waitMs + 10_000 },
          );
          const formatted = formatCallSuccessPayload(res);
          if (formatted.payload?.status === 'ok' && formatted.payload.result !== undefined) {
            formatted.payload.result = await spillLargeOutputIfNeeded(formatted.payload.result, {
              outputsDir: paths.outputsDir || path.join(paths.root, 'outputs'),
              maxBytes: maxInlineBytes,
            });
          }
          return jsonContent(formatted.payload, formatted.isError);
        }

        // 2. Parallel batch execution in a single turn
        if (Array.isArray(args.calls)) {
          if (args.calls.length === 0) {
            return jsonContent({ status: 'ok', results: [] });
          }
          if (args.calls.length > MAX_BATCH_CALLS) {
            return jsonContent(
              { status: 'error', code: 'BATCH_TOO_LARGE', error: `Batch exceeds max of ${MAX_BATCH_CALLS} calls.` },
              true,
            );
          }
          const settled = await Promise.all(args.calls.map((spec) => invokeSingleCall(spec, waitMs)));
          const results = settled.map((s) => s.payload);
          const anyError = settled.some((s) => s.isError);
          const anyOk = settled.some((s) => !s.isError);
          return jsonContent(
            {
              status: anyError ? (anyOk ? 'partial' : 'error') : 'ok',
              count: results.length,
              results,
            },
            anyError && !anyOk,
          );
        }

        // 3. Single invocation
        const formatted = await invokeSingleCall(args, waitMs);
        return jsonContent(formatted.payload, formatted.isError);
      }

      // Explicitly pinned top-level tool -> routes straight through the exact same Layer 0 pipeline.
      if (pinnedByName.has(name)) {
        const pinnedTarget = pinnedByName.get(name);
        const formatted = await invokeSingleCall({ target: pinnedTarget, args }, DEFAULT_CALL_WAIT_MS);
        return jsonContent(formatted.payload, formatted.isError);
      }

      return jsonContent(
        {
          status: 'error',
          code: 'UNKNOWN_TOOL',
          error: `Unknown tool "${name}". Available tools: ${staticTools.map((t) => t.name).join(', ')}.`,
        },
        true,
      );
    } catch (err) {
      const formatted = formatCallErrorPayload(err);
      return jsonContent(formatted.payload, formatted.isError);
    }
  });

  return server;
}

/**
 * Zero-token stdio MCP bridge (`loop connect mcp-stdio`) connecting any local AI agent
 * to the running Loop Connect Unix socket (`0600`).
 */
export async function runLoopConnectMcpStdio({ paths, socketRequest, autoStart, cwd = process.cwd() } = {}) {
  const snapshot = await loadSessionSnapshot({ paths, socketRequest, cwd });
  const server = createLoopConnectMcpServer({
    paths,
    socketRequest,
    autoStart,
    digest: snapshot.digest,
    pinnedTools: snapshot.pinnedTools,
    cwd,
  });
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}
