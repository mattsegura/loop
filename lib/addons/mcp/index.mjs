// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Built-in Layer 1 Add-On: MCP Server Bridge (`mcp`).
//
// Bridges configured local `stdio` or HTTP MCP servers into Loop Connect using ONLY
// the public LoopExtensionAPI. Each configured MCP server is exposed both as a
// raw `LoopNet` HTTP service (`mcp.<name>`) and as searchable capabilities
// (`mcp.<name>/<tool>`) immediately usable from any paired computer.

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

function normalizeServers(config) {
  const list = [];
  if (Array.isArray(config?.servers)) {
    for (const s of config.servers) {
      if (s && typeof s === 'object' && s.name) list.push(s);
    }
  }
  // Shorthand single-server config (`--config '{"name":"fs","command":["npx",...]}'`)
  if (config?.name && (config.command || config.url)) {
    list.push({
      name: config.name,
      command: config.command,
      args: config.args,
      url: config.url,
      headers: config.headers,
      env: config.env,
      description: config.description,
      remoteAccess: config.remoteAccess,
    });
  }
  return list;
}

async function resolveVaultTemplate(rawVal, vault) {
  const str = String(rawVal ?? '');
  const exact = /^\{\{\s*vault:([A-Za-z0-9_.-]+)\s*\}\}$/.exec(str);
  if (exact) {
    const secret = await vault.get(exact[1]);
    return secret !== null ? secret : str;
  }
  const matches = [...str.matchAll(/\{\{\s*vault:([A-Za-z0-9_.-]+)\s*\}\}/g)];
  if (matches.length === 0) return str;
  let out = str;
  for (const m of matches) {
    const secret = await vault.get(m[1]);
    if (secret !== null) out = out.replace(m[0], secret);
  }
  return out;
}

async function connectMcpServer(spec, vault) {
  const client = new Client({ name: `loop-addon-mcp:${spec.name}`, version: '1.0.0' }, { capabilities: {} });
  let transport;

  if (spec.url) {
    const headers = {};
    for (const [k, v] of Object.entries(spec.headers || {})) {
      headers[k] = await resolveVaultTemplate(v, vault);
    }
    transport = new StreamableHTTPClientTransport(new URL(spec.url), {
      requestInit: { headers },
    });
  } else {
    const cmdArr = Array.isArray(spec.command)
      ? spec.command
      : [String(spec.command || ''), ...(Array.isArray(spec.args) ? spec.args : [])];
    const [command, ...args] = cmdArr.filter(Boolean);
    if (!command) throw new Error(`MCP server "${spec.name}" needs either "url" or "command".`);
    const env = { ...process.env };
    for (const [k, v] of Object.entries(spec.env || {})) {
      env[k] = await resolveVaultTemplate(v, vault);
    }
    transport = new StdioClientTransport({ command, args, env });
  }

  await client.connect(transport);
  return { client, transport };
}

export default async function setupMcpAddon(loop) {
  const servers = normalizeServers(loop.config);
  const active = new Map(); // name -> { spec, client, transport, tools }

  loop.registerCapability({
    id: 'mcp/servers',
    serviceId: 'mcp',
    summary: 'List MCP servers bridged by this machine.',
    remoteAccess: 'remote_auto',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    run: async () => ({
      servers: [...active.entries()].map(([name, entry]) => ({
        name,
        serviceId: `mcp.${name}`,
        transport: entry.spec.url ? 'http' : 'stdio',
        connected: Boolean(entry.client),
        toolCount: entry.tools.length,
        error: entry.error || null,
      })),
    }),
  });

  for (const spec of servers) {
    const cleanName = String(spec.name).trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
    if (!cleanName) continue;
    const serviceId = `mcp.${cleanName}`;
    const entry = { spec, client: null, transport: null, tools: [], error: null };
    active.set(cleanName, entry);

    const ensureConnected = async () => {
      if (entry.client) return entry.client;
      const conn = await connectMcpServer(spec, loop.vault);
      entry.client = conn.client;
      entry.transport = conn.transport;
      entry.error = null;
      return entry.client;
    };

    try {
      const client = await ensureConnected();
      const listed = await client.listTools();
      entry.tools = Array.isArray(listed?.tools) ? listed.tools : [];
    } catch (err) {
      entry.error = String(err?.message || err);
      loop.log(`MCP server "${cleanName}" failed initial probe: ${entry.error}`);
    }

    // Expose raw JSON-RPC over LoopNet HTTP stream (`peer://<device>/mcp.<name>`).
    loop.registerService({
      id: serviceId,
      protocol: 'http',
      description: spec.description || `Bridged MCP server "${cleanName}"`,
      ...(spec.remoteAccess ? { remoteAccess: spec.remoteAccess } : {}),
      healthCheck: async () => {
        try {
          const client = await ensureConnected();
          await client.listTools();
          return { ok: true };
        } catch (err) {
          entry.error = String(err?.message || err);
          return { ok: false, error: entry.error };
        }
      },
      handleStream: async (req, res) => {
        if (req.method === 'GET' && req.url === '/tools') {
          const client = await ensureConnected();
          const listed = await client.listTools();
          return res.json({ ok: true, tools: listed.tools || [] });
        }
        if (req.method === 'POST') {
          const msg = req.json();
          const client = await ensureConnected();
          if (msg.method === 'tools/list') {
            const listed = await client.listTools();
            return res.json({ jsonrpc: '2.0', id: msg.id ?? 1, result: listed });
          }
          if (msg.method === 'tools/call') {
            const result = await client.callTool({
              name: msg.params?.name,
              arguments: msg.params?.arguments || {},
            });
            return res.json({ jsonrpc: '2.0', id: msg.id ?? 1, result });
          }
          return res.json({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32601, message: `Unsupported method "${msg.method}".` } }, 400);
        }
        return res.json({ ok: false, error: 'Unsupported request.' }, 405);
      },
    });

    // Register every discovered tool into Loop Connect's compact discovery index!
    for (const tool of entry.tools) {
      loop.registerCapability({
        id: `${serviceId}/${tool.name}`,
        serviceId,
        summary: String(tool.description || `Call ${tool.name} on MCP server ${cleanName}`).slice(0, 220),
        inputSchema: tool.inputSchema || { type: 'object', properties: {}, additionalProperties: true },
        ...(spec.remoteAccess ? { remoteAccess: spec.remoteAccess } : {}),
        run: async (args) => {
          const client = await ensureConnected();
          return client.callTool({ name: tool.name, arguments: args || {} });
        },
      });
    }
  }

  loop.onStop(async () => {
    for (const entry of active.values()) {
      try {
        await entry.client?.close();
      } catch {
        // Ignore teardown errors
      }
    }
    active.clear();
  });
}
