// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Built-in Layer 1 Add-On: Allowlisted Commands & Scripts (`cmd`).
//
// Exposes ONLY explicitly configured local commands or scripts via `execFile(..., { shell: false })`
// — never an arbitrary shell. Default `remoteAccess` is `ask_approval`, and all output passes
// through Layer 0 Vault floor redaction.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 120_000;
const MAX_OUTPUT_BYTES = 1024 * 1024;

function normalizeCommands(config) {
  const list = [];
  if (Array.isArray(config?.commands)) {
    for (const c of config.commands) {
      if (c && typeof c === 'object' && c.name && c.command) list.push(c);
    }
  }
  if (config?.name && config?.command) {
    list.push({
      name: config.name,
      command: config.command,
      args: config.args,
      cwd: config.cwd,
      env: config.env,
      description: config.description,
      timeoutMs: config.timeoutMs,
      remoteAccess: config.remoteAccess,
      allowExtraArgs: config.allowExtraArgs,
    });
  }
  return list;
}

export default async function setupCmdAddon(loop) {
  const specs = normalizeCommands(loop.config);
  const registered = [];

  loop.registerCapability({
    id: 'cmd/list',
    serviceId: 'cmd',
    summary: 'List allowlisted local commands exposed on this computer.',
    remoteAccess: 'remote_auto',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    run: async () => ({
      count: registered.length,
      commands: registered.map((c) => ({
        name: c.name,
        capabilityId: c.capabilityId,
        description: c.description,
        allowExtraArgs: c.allowExtraArgs,
        remoteAccess: c.remoteAccess,
      })),
    }),
  });

  for (const spec of specs) {
    const cleanName = String(spec.name).trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
    if (!cleanName) continue;

    const cmdArr = Array.isArray(spec.command)
      ? spec.command.map(String)
      : [String(spec.command), ...(Array.isArray(spec.args) ? spec.args.map(String) : [])];
    const [bin, ...baseArgs] = cmdArr.filter(Boolean);
    if (!bin) continue;

    const allowExtraArgs = spec.allowExtraArgs !== false;
    const remoteAccess = spec.remoteAccess || 'ask_approval';
    const timeoutMs = Math.max(1000, Math.min(MAX_TIMEOUT_MS, Number(spec.timeoutMs) || DEFAULT_TIMEOUT_MS));
    const description = String(spec.description || `Run allowlisted command "${cleanName}" (${bin})`).slice(0, 240);
    const capabilityId = `cmd/${cleanName}`;

    registered.push({ name: cleanName, capabilityId, description, allowExtraArgs, remoteAccess });

    loop.registerCapability({
      id: capabilityId,
      serviceId: 'cmd',
      summary: description,
      remoteAccess,
      inputSchema: allowExtraArgs
        ? {
          type: 'object',
          properties: {
            args: {
              type: 'array',
              items: { type: 'string' },
              description: 'Optional extra CLI arguments appended safely (no shell interpolation).',
            },
            stdin: { type: 'string', description: 'Optional stdin text.' },
          },
          additionalProperties: false,
        }
        : {
          type: 'object',
          properties: {
            stdin: { type: 'string', description: 'Optional stdin text.' },
          },
          additionalProperties: false,
        },
      run: async (args = {}, ctx) => {
        const extraArgs = allowExtraArgs && Array.isArray(args.args) ? args.args.map(String) : [];
        const env = { ...process.env };
        for (const [k, v] of Object.entries(spec.env || {})) {
          const m = /^\{\{\s*vault:([A-Za-z0-9_.-]+)\s*\}\}$/.exec(String(v));
          if (m) {
            const secret = await loop.vault.get(m[1]);
            if (secret !== null) {
              env[k] = secret;
              ctx?.trackSecret?.(secret);
            }
          } else {
            env[k] = String(v);
          }
        }

        try {
          const { stdout, stderr } = await execFileAsync(bin, [...baseArgs, ...extraArgs], {
            cwd: spec.cwd || undefined,
            env,
            shell: false,
            timeout: timeoutMs,
            maxBuffer: MAX_OUTPUT_BYTES,
            ...(typeof args.stdin === 'string' ? { input: args.stdin } : {}),
          });
          return { exitCode: 0, stdout, stderr };
        } catch (err) {
          return {
            exitCode: typeof err?.code === 'number' ? err.code : 1,
            stdout: String(err?.stdout || ''),
            stderr: String(err?.stderr || err?.message || err),
            ...(err?.killed ? { timedOut: true } : {}),
          };
        }
      },
    });
  }
}
