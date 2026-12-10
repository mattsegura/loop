#!/usr/bin/env node
// Launches an isolated local Loop revamp preview server on a free localhost port
// (using an APFS-cloned copy of local Loop data) and opens an interactive Codex CLI
// session wired ONLY to that preview's MCP server and skill.
// Never modifies ~/Library/Application Support/Loop Hub, port 8799, or ~/.codex/config.toml.

import { execFileSync, spawn } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { LoopStore } from '../lib/store.mjs';
import { generateAgentToken, hashAgentToken, tokenHint } from '../lib/agents.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';

const worktreeDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const worktreeName = path.basename(worktreeDir).replace(/[^A-Za-z0-9._-]+/g, '-') || 'loop-revamp';
const sandboxRoot = path.join(os.platform() === 'darwin' ? '/private/tmp' : os.tmpdir(), `loop-codex-preview-${worktreeName}`);
const previewDataDir = path.join(sandboxRoot, 'data');
const codexHomeDir = path.join(sandboxRoot, 'codex-home');
const liveDataDir = process.env.LOOP_LIVE_DATA || path.join(os.homedir(), 'Library', 'Application Support', 'Loop Hub');
const realCodexHome = process.env.CODEX_HOME || path.join(os.homedir(), '.codex');

const reuseData = process.argv.includes('--reuse-data');
const checkOnly = process.argv.includes('--check-only');

function parsePortArg() {
  for (let i = 2; i < process.argv.length; i += 1) {
    const arg = process.argv[i];
    if (arg === '--port' && process.argv[i + 1]) return Number(process.argv[i + 1]);
    if (arg.startsWith('--port=')) return Number(arg.slice('--port='.length));
  }
  return Number(process.env.LOOP_PREVIEW_PORT || 8810);
}

function isPortFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', () => resolve(false));
    srv.listen({ host: '127.0.0.1', port }, () => srv.close(() => resolve(true)));
  });
}

async function pickPort(startPort) {
  const base = Number.isInteger(startPort) && startPort > 0 ? startPort : 8810;
  for (let port = base; port < base + 40; port += 1) {
    if (await isPortFree(port)) return port;
  }
  throw new Error(`No free port found in range ${base}-${base + 39}.`);
}

function ensureSymlink(target, linkPath) {
  if (!existsSync(target)) return;
  try {
    lstatSync(linkPath);
    unlinkSync(linkPath);
  } catch {
    // Link does not exist yet.
  }
  symlinkSync(target, linkPath);
}

function readSafeCodexPrefs() {
  const allowed = new Set(['model', 'model_reasoning_effort', 'service_tier', 'personality']);
  const out = [];
  const cfgPath = path.join(realCodexHome, 'config.toml');
  if (!existsSync(cfgPath)) return out;
  const lines = readFileSync(cfgPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    if (/^\s*\[/.test(line)) break;
    const m = /^([a-zA-Z0-9_-]+)\s*=\s*(.+)$/.exec(line.trim());
    if (!m || !allowed.has(m[1])) continue;
    const val = m[2].trim();
    if (val.startsWith('"""') || val.startsWith("'''") || val.startsWith('[')) continue;
    out.push(`${m[1]} = ${val}`);
  }
  return out;
}

async function waitForHealth(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  const url = `http://127.0.0.1:${port}/health?detail=1`;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return await res.json();
    } catch {
      // Wait for server startup.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Preview server did not become healthy on port ${port} within ${timeoutMs}ms.`);
}

async function verifyMcpHandshake(port, token) {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 'codex-preview-check', version: '1.0.0' } },
    }),
  });
  if (!res.ok) {
    throw new Error(`MCP initialize failed with HTTP ${res.status}: ${await res.text()}`);
  }
  const body = await res.json();
  if (body?.error) {
    throw new Error(`MCP initialize error: ${body.error.message || JSON.stringify(body.error)}`);
  }
  return body.result;
}

function stripPreviewConnectState(dataDir) {
  rmSync(path.join(dataDir, 'loop-connect.json'), { force: true });
  const wsRoot = path.join(dataDir, 'user-workspaces');
  if (!existsSync(wsRoot)) return;
  for (const ent of readdirSync(wsRoot, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    rmSync(path.join(wsRoot, ent.name, 'loop-connect.json'), { force: true });
  }
}

// 1. Prepare isolated APFS-cloned Loop data directory.
mkdirSync(sandboxRoot, { recursive: true, mode: 0o700 });
if (!reuseData || !existsSync(previewDataDir)) {
  rmSync(previewDataDir, { recursive: true, force: true });
  if (existsSync(liveDataDir)) {
    const cpArgs = os.platform() === 'darwin' ? ['-cRp', liveDataDir, previewDataDir] : ['-Rp', liveDataDir, previewDataDir];
    execFileSync('cp', cpArgs, { stdio: 'inherit' });
    chmodSync(previewDataDir, 0o700);
  } else {
    mkdirSync(previewDataDir, { recursive: true, mode: 0o700 });
  }
}
stripPreviewConnectState(previewDataDir);

// 2. Provision a dedicated test agent + bearer token inside the cloned store.
const token = generateAgentToken();
const store = new LoopStore(previewDataDir);
const existingAgents = await store.listAgents().catch(() => []);
const agentName = `Codex (${worktreeName})`;
const prevAgent = existingAgents.find((a) => a?.name === agentName);
if (prevAgent) {
  await store.updateAgent(prevAgent.id, {
    enabled: true,
    canManage: true,
    memoryAccess: 'read_write',
    memoryEnabled: true,
    profile: 'all',
    tokenHash: hashAgentToken(token),
    tokenHashes: [],
    tokenHint: tokenHint(token),
  });
} else {
  await store.addAgent({
    name: agentName,
    kind: 'codex',
    profile: 'all',
    canManage: true,
    memoryAccess: 'read_write',
    memoryEnabled: true,
    enabled: true,
    tokenHash: hashAgentToken(token),
    tokenHint: tokenHint(token),
  });
}
closeWorkspaceDbsInDir(previewDataDir);

// 3. Start isolated Loop revamp preview server in standalone local mode.
const port = await pickPort(parsePortArg());
const serverLogPath = path.join(sandboxRoot, 'server.log');
const serverEnv = {
  ...process.env,
  LOOP_HUB_PORT: String(port),
  LOOP_HUB_DATA: previewDataDir,
  LOOP_HOSTED: '0',
  LOOP_AUTH_MODE: 'local',
  LOOP_PREVIEW: '1',
  LOOP_PREVIEW_WORKTREE: worktreeName,
  LOOP_NO_SKILL_STUBS: '1',
  LOOP_SERVICES: 'gateway,web',
};

const serverChild = spawn(process.execPath, ['server.mjs'], {
  cwd: worktreeDir,
  env: serverEnv,
  stdio: ['ignore', 'pipe', 'pipe'],
});
const logChunks = [];
const logStream = (chunk) => {
  logChunks.push(chunk);
  if (logChunks.length > 200) logChunks.shift();
};
serverChild.stdout.on('data', logStream);
serverChild.stderr.on('data', logStream);

const stopServer = () => {
  if (!serverChild.killed && serverChild.exitCode === null) {
    serverChild.kill('SIGTERM');
  }
};
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(sig, () => {
    stopServer();
    process.exit(0);
  });
}
process.on('exit', stopServer);

let health;
let initResult;
try {
  health = await waitForHealth(port);
  initResult = await verifyMcpHandshake(port, token);
} catch (err) {
  writeFileSync(serverLogPath, Buffer.concat(logChunks));
  stopServer();
  console.error(err.message);
  console.error(`Server log written to: ${serverLogPath}`);
  process.exit(1);
}

// 4. Prepare isolated CODEX_HOME wired ONLY to this loop-revamp preview server.
mkdirSync(path.join(codexHomeDir, 'skills'), { recursive: true, mode: 0o700 });
ensureSymlink(path.join(realCodexHome, 'auth.json'), path.join(codexHomeDir, 'auth.json'));
ensureSymlink(path.join(realCodexHome, 'models_cache.json'), path.join(codexHomeDir, 'models_cache.json'));
ensureSymlink(path.join(worktreeDir, 'skills', 'loop'), path.join(codexHomeDir, 'skills', 'loop'));

const prefs = readSafeCodexPrefs();
const configToml = [
  ...prefs,
  '',
  '[mcp_servers.loop]',
  `url = "http://127.0.0.1:${port}/mcp"`,
  'bearer_token_env_var = "LOOP_REVAMP_TOKEN"',
  'default_tools_approval_mode = "approve"',
  '',
].join('\n');
writeFileSync(path.join(codexHomeDir, 'config.toml'), configToml, { mode: 0o600 });

const surfaceTools = initResult?._meta?.loop?.surface?.tools || health?.surface?.tools || [];
console.log('');
console.log(`Loop revamp preview ready (${health.mode}, ${health.branch || worktreeName})`);
console.log(`  Dashboard: http://127.0.0.1:${port}/`);
console.log(`  Health:    http://127.0.0.1:${port}/health?detail=1`);
console.log(`  MCP:       http://127.0.0.1:${port}/mcp`);
console.log(`  Tools:     ${surfaceTools.join(', ')}`);
console.log(`  Data dir:  ${previewDataDir} (isolated clone)`);
console.log(`  Codex dir: ${codexHomeDir} (isolated — ~/.codex untouched)`);
console.log('');

if (checkOnly) {
  stopServer();
  process.exit(0);
}

// 5. Launch interactive Codex CLI in this terminal against the isolated loop-revamp MCP.
const codexEnv = {
  ...process.env,
  CODEX_HOME: codexHomeDir,
  LOOP_REVAMP_TOKEN: token,
};
const codexArgs = ['--no-daemon', '-C', worktreeDir];
const codexChild = spawn('codex', codexArgs, {
  cwd: worktreeDir,
  env: codexEnv,
  stdio: 'inherit',
});
codexChild.on('exit', (code, signal) => {
  stopServer();
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 0);
});
