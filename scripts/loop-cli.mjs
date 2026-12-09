#!/usr/bin/env node
// Loop CLI: manage Local Loop, computer pairing, and agent connections cleanly.
//
// Commands:
//   loop connect [options]     Sign in via OAuth, link local agents, or pair this computer (--pair <CODE>)
//   loop install [options]     Install Loop MCP, canonical skill, and hooks across local AI agents
//   loop version               Show installed version and path
//   loop status                Show version, running health, and agent hooks/skills
//   loop check [--url ...]     Check for a newer release (explicit, never silent)
//   loop update [--url ...]    Download, verify SHA-256, smoke-test, swap, and restart
//   loop update --agents-only  Refresh hosted agent skill and hook without re-login
//   loop rollback              Switch back to the previous installed release
//   loop start | restart       Start or gracefully restart Local Loop
//   loop pair <CODE> [args...] Pair Local Loop with Loop Cloud (and optionally import)
//   loop hooks [args...]       Install, check, or remove agent hooks
//   loop profile export|import Export or import a portable Loop Profile bundle (loop.profile.v1)
//   loop defaults [list|set|delete] Manage Job Defaults (job -> connection/tool)
//   loop capability-map        Inspect the startup Capability Map for a Profile or agent
//   loop policy check <connectionId> <tool> [--args JSON] [--json]   What the policy rules decide for one call
//   loop activity [callId] [--agent <id>] [--outcome <v>] [--filter <v>] [--limit <n>] [--json]   30-day activity log

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createWriteStream, existsSync, realpathSync } from 'node:fs';
import {
  chmod,
  lstat,
  mkdir,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  MIN_NODE_VERSION,
  currentLoopVersion,
  isNodeVersionSupported,
  parseReleaseFile,
  sha256File,
} from '../lib/release.mjs';
import {
  agentHookStatus,
  installAgentHooks,
  installCanonicalLoopSkill,
  refreshAgentHooks,
  releaseAgentFilesDir,
  uninstallAgentHooks,
} from '../lib/agent-hooks.mjs';
import {
  detectInstallableAgents,
  installLoopIntoAgent,
  normalizeEndpointForMatch,
  planMultiAgentInstall,
  removeLoopFromAgent,
} from '../lib/agent-installer.mjs';
import { SkillStore } from '../lib/skills.mjs';
import { syncLocalSkillStubs, syncPinnedSkillStubs } from '../lib/skill-stubs.mjs';
import { defaultDataDir } from '../lib/data-dir.mjs';
import { runConnectCli, syncStandaloneAgentFiles } from './connect-agents.mjs';

const DEFAULT_ORIGIN = process.env.LOOP_ORIGIN || 'https://useloop.sh';
const MAX_KEPT_RELEASES = 5;
const SAFE_TAG_RE = /[^a-zA-Z0-9._-]+/g;

function isLoopbackHost(hostname) {
  const host = String(hostname || '').toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
}

export function validateReleaseOrigin(raw) {
  const value = String(raw || '').trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`Invalid update URL "${raw}". Use https://useloop.sh.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Update URL must not contain embedded credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new Error('Update URL must use https:// (or http:// on loopback).');
  }
  return parsed.origin;
}

function validateDownloadUrl(raw, origin) {
  const value = String(raw || '').trim();
  let parsed;
  try {
    parsed = new URL(value, origin);
  } catch {
    throw new Error('Release manifest contains an invalid tarball URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Tarball URL must not contain embedded credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new Error('Tarball URL must use https://.');
  }
  if (parsed.origin !== origin) {
    throw new Error(`Tarball URL origin "${parsed.origin}" does not match "${origin}".`);
  }
  return parsed.href;
}

function safeReleaseFolderName(release) {
  const clean = String(release || '').trim().replace(/\//g, '-').replace(SAFE_TAG_RE, '-').replace(/^-+|-+$/g, '');
  return clean.slice(0, 80) || `release-${Date.now()}`;
}

async function atomicSymlink(target, linkPath) {
  await mkdir(path.dirname(linkPath), { recursive: true });
  const isWin = process.platform === 'win32';
  const linkTarget = isWin ? path.resolve(target) : target;
  const tmpLink = `${linkPath}.tmp-${process.pid}-${Date.now()}`;
  await rm(tmpLink, { force: true }).catch(() => {});
  await symlink(linkTarget, tmpLink, isWin ? 'junction' : 'dir');
  try {
    await rename(tmpLink, linkPath);
  } catch (err) {
    if (isWin && (err?.code === 'EEXIST' || err?.code === 'EPERM' || err?.code === 'ENOTEMPTY' || err?.code === 'EACCES')) {
      const existing = await lstat(linkPath).catch(() => null);
      if (existing?.isSymbolicLink()) {
        await rm(linkPath, { recursive: false, force: true }).catch(() => {});
        try {
          await rename(tmpLink, linkPath);
          return;
        } catch (retryErr) {
          await rm(tmpLink, { force: true }).catch(() => {});
          throw retryErr;
        }
      }
    }
    await rm(tmpLink, { force: true }).catch(() => {});
    throw err;
  }
}

async function readSymlinkTarget(linkPath) {
  try {
    const info = await lstat(linkPath);
    if (!info.isSymbolicLink()) return null;
    return await realpath(linkPath);
  } catch {
    return null;
  }
}

export function smokeTestReleaseDir(releaseDir, { nodePath = process.execPath } = {}) {
  const serverUrl = pathToFileURL(path.join(releaseDir, 'server.mjs')).href;
  const res = spawnSync(
    nodePath,
    ['--input-type=module', '-e', `await import(${JSON.stringify(serverUrl)}); process.exit(0);`],
    {
      cwd: releaseDir,
      encoding: 'utf8',
      timeout: 30_000,
      env: { ...process.env, LOOP_NO_AGENT_HOOKS: '1' },
    },
  );
  if (res.status === 0) return { ok: true };
  const detail = (res.stderr || res.stdout || res.error?.message || 'unknown error').trim().split('\n').slice(0, 8).join('\n');
  return { ok: false, detail };
}

async function downloadFileTo(url, destPath, fetchImpl) {
  const res = await fetchImpl(url);
  if (!res.ok) {
    throw new Error(`Download failed (HTTP ${res.status}) for ${url}.`);
  }
  if (!res.body) {
    const buf = Buffer.from(await res.arrayBuffer());
    await writeFile(destPath, buf);
    return;
  }
  await pipeline(Readable.fromWeb(res.body), createWriteStream(destPath));
}

async function pruneOldReleases(releasesDir, keepPaths) {
  const keepSet = new Set(keepPaths.filter(Boolean));
  let entries;
  try {
    entries = await readdir(releasesDir, { withFileTypes: true });
  } catch {
    return;
  }
  const dirs = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
    const full = path.join(releasesDir, entry.name);
    const resolved = await realpath(full).catch(() => full);
    dirs.push({ name: entry.name, full, resolved });
  }
  dirs.sort((a, b) => b.name.localeCompare(a.name));
  let keptCount = 0;
  for (const d of dirs) {
    if (keepSet.has(d.resolved) || keepSet.has(d.full)) {
      keptCount += 1;
      continue;
    }
    if (keptCount < MAX_KEPT_RELEASES) {
      keptCount += 1;
      continue;
    }
    await rm(d.full, { recursive: true, force: true }).catch(() => {});
  }
}

function shellSingleQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

/**
 * Throws when this Node.js cannot run Loop (lib/release.mjs: MIN_NODE_VERSION). scripts/loop.mjs says the
 * same before this file loads. This file must load on an old Node.js too, so that the message can show:
 * keep `node:sqlite` (lib/vault.mjs and what imports it) out of its static imports.
 */
export function assertNodeVersion(actual = process.versions.node, execPath = process.execPath) {
  if (isNodeVersionSupported(actual)) return;
  throw new Error(
    `Loop needs Node.js ${MIN_NODE_VERSION} or newer. This "node" is ${actual} (${execPath}). Install a newer Node.js, or put it first in PATH, then run the command again.`,
  );
}

/** True for the /health answer of Loop. `app` is how a Loop of an earlier release says it. */
export function isLoopHealth(body) {
  return Boolean(body && typeof body === 'object' && (body.service === 'loop' || body.app === 'loop-hub'));
}

/** The program that listens on a local TCP port: `{ pid, command }`, or null when the system cannot tell. */
export function portOwner(port) {
  if (process.platform === 'win32') return null;
  try {
    const check = spawnSync('lsof', ['-nP', `-iTCP:${Number(port)}`, '-sTCP:LISTEN', '-F', 'pc'], { encoding: 'utf8', timeout: 1500 });
    const lines = String(check.stdout || '').split('\n');
    const pid = lines.find((l) => l.startsWith('p'))?.slice(1).trim() || '';
    const command = lines.find((l) => l.startsWith('c'))?.slice(1).trim() || '';
    return pid || command ? { pid, command } : null;
  } catch {
    return null;
  }
}

/**
 * What answers on the port of the Local Loop:
 *   'loop'   Loop itself; `health` is its /health answer (`health.ok` false: it runs but cannot use its data).
 *   'other'  another program holds the port; `owner` names it when the system can tell.
 *   'down'   nothing listens there.
 * A 200 alone is not Loop: another local program (a bot, a development server) can hold the port.
 */
export async function probeLocalLoop(fetchImpl, port, { detail = false, timeoutMs = 2000, findOwner = portOwner } = {}) {
  const base = `http://127.0.0.1:${port}`;
  let res;
  try {
    res = await fetchImpl(`${base}/health${detail ? '?detail=1' : ''}`, { signal: AbortSignal.timeout(timeoutMs) });
  } catch {
    // Refused: nothing listens. A timeout or an answer that is not HTTP: a program holds the port.
    const owner = findOwner(port);
    return owner ? { state: 'other', base, status: 0, owner } : { state: 'down', base };
  }
  const body = await res.json().catch(() => null);
  if (isLoopHealth(body)) return { state: 'loop', base, status: res.status, health: body };
  return { state: 'other', base, status: res.status, owner: findOwner(port) };
}

/** What to tell the user when another program holds the port of the Local Loop. */
export function portConflictMessage(port, probe) {
  const who = probe?.owner
    ? ` by ${[probe.owner.command, probe.owner.pid ? `pid ${probe.owner.pid}` : ''].filter(Boolean).join(', ')}`
    : ' by another program';
  return `Port ${port} is in use${who}, and it does not answer as Loop. Stop that program, or run Loop on another port: LOOP_HUB_PORT=<port> loop start (then give the same port to this command with --port).`;
}

async function writeCliShim(binDir, currentLink) {
  if (!binDir) return null;
  await mkdir(binDir, { recursive: true });
  const shimPath = path.join(binDir, 'loop');
  // scripts/loop.mjs checks the Node.js version before it loads the CLI. A release from before that file
  // has only the CLI.
  const gateEntry = path.join(currentLink, 'scripts', 'loop.mjs');
  const cliEntry = existsSync(gateEntry) ? gateEntry : path.join(currentLink, 'scripts', 'loop-cli.mjs');
  const script = `#!/bin/sh\nexec node ${shellSingleQuote(cliEntry)} "$@"\n`;
  const tmpPath = `${shimPath}.tmp-${process.pid}`;
  await writeFile(tmpPath, script, { mode: 0o755 });
  await chmod(tmpPath, 0o755);
  await rename(tmpPath, shimPath);
  return shimPath;
}

function tryRestartLaunchd(releaseDir) {
  if (process.platform !== 'darwin') return { restarted: false, reason: 'not-macos' };
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid === null) return { restarted: false, reason: 'no-uid' };
  const check = spawnSync('launchctl', ['print', `gui/${uid}/local.loop-gateway`], { stdio: 'ignore' });
  if (check.status !== 0) return { restarted: false, reason: 'service-not-loaded' };
  const script = path.join(releaseDir, 'scripts', 'restart-loop.sh');
  if (!existsSync(script)) return { restarted: false, reason: 'no-restart-script' };
  const res = spawnSync('sh', [script, '--when-idle'], { cwd: releaseDir, encoding: 'utf8', timeout: 90_000 });
  if (res.status === 0) return { restarted: true };
  return { restarted: false, reason: (res.stderr || res.stdout || 'restart failed').trim() };
}

export function parseLoopCliArgs(argv) {
  const args = Array.isArray(argv) ? [...argv] : [];
  const command = args[0] && !args[0].startsWith('-') ? args.shift().toLowerCase() : 'help';
  const opts = {
    command,
    help: false,
    rest: [],
    url: DEFAULT_ORIGIN,
    urlSpecified: false,
    token: null,
    actor: null,
    role: null,
    argsJson: null,
    agents: null,
    agentsOnly: false,
    checkOnly: false,
    force: false,
    json: false,
    noRestart: false,
    noHooks: false,
    noFiles: false,
    noOpen: false,
    oauth: false,
    unifyScopes: false,
    remove: false,
    pair: null,
    profile: null,
    note: null,
    name: null,
    serverName: null,
    all: false,
    dryRun: false,
    dataDir: null,
    cloud: null,
    importToCloud: false,
    startLocal: false,
    port: null,
    agent: null,
    limit: null,
    outcome: null,
    callId: null,
    filter: null,
    before: null,
  };
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      if (command !== 'connect' && command !== 'add' && command !== 'hooks' && command !== 'install') {
        opts.command = 'help';
      }
    } else if (arg === '--url' && args[i + 1]) { opts.url = args[++i]; opts.urlSpecified = true; }
    else if (arg.startsWith('--url=')) { opts.url = arg.slice(6); opts.urlSpecified = true; }
    else if (arg === '--token' && args[i + 1]) opts.token = args[++i];
    else if (arg.startsWith('--token=')) opts.token = arg.slice(8);
    else if (arg === '--actor' && args[i + 1]) opts.actor = args[++i];
    else if (arg.startsWith('--actor=')) opts.actor = arg.slice(8);
    else if (arg === '--role' && args[i + 1]) opts.role = args[++i];
    else if (arg.startsWith('--role=')) opts.role = arg.slice(7);
    else if (arg === '--args' && args[i + 1]) opts.argsJson = args[++i];
    else if (arg.startsWith('--args=')) opts.argsJson = arg.slice(7);
    else if (arg === '--agents' && args[i + 1]) { opts.agents = args[++i].split(',').map((s) => s.trim().toLowerCase()).filter(Boolean); }
    else if (arg.startsWith('--agents=')) { opts.agents = arg.slice(9).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean); }
    else if (arg === '--agents-only') opts.agentsOnly = true;
    else if (arg === '--check') opts.checkOnly = true;
    else if (arg === '--force') opts.force = true;
    else if (arg === '--json') {
      if (command === 'call' && args[i + 1] && args[i + 1].trim().startsWith('{')) {
        opts.argsJson = args[++i];
      } else {
        opts.json = true;
      }
    } else if (arg.startsWith('--json=')) opts.argsJson = arg.slice(7);
    else if (arg === '--pair' && args[i + 1]) opts.pair = args[++i];
    else if (arg.startsWith('--pair=')) opts.pair = arg.slice(7);
    else if (arg === '--profile' && args[i + 1]) opts.profile = args[++i];
    else if (arg.startsWith('--profile=')) opts.profile = arg.slice(10);
    else if (arg === '--note' && args[i + 1]) opts.note = args[++i];
    else if (arg.startsWith('--note=')) opts.note = arg.slice(7);
    else if (arg === '--name' && args[i + 1]) opts.name = args[++i];
    else if (arg.startsWith('--name=')) opts.name = arg.slice(7);
    else if (arg === '--server-name' && args[i + 1]) opts.serverName = args[++i];
    else if (arg.startsWith('--server-name=')) opts.serverName = arg.slice(14);
    else if (arg === '--no-restart') opts.noRestart = true;
    else if (arg === '--no-hooks') opts.noHooks = true;
    else if (arg === '--no-files') opts.noFiles = true;
    else if (arg === '--no-open') opts.noOpen = true;
    else if (arg === '--oauth') opts.oauth = true;
    else if (arg === '--unify-scopes') opts.unifyScopes = true;
    else if (arg === '--remove') opts.remove = true;
    else if (arg === '--all') opts.all = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--import') opts.importToCloud = true;
    else if (arg === '--start') opts.startLocal = true;
    else if (arg === '--cloud' && args[i + 1]) opts.cloud = args[++i];
    else if (arg.startsWith('--cloud=')) opts.cloud = arg.slice(8);
    else if (arg === '--port' && args[i + 1]) opts.port = args[++i];
    else if (arg.startsWith('--port=')) opts.port = arg.slice(7);
    else if (arg === '--data-dir' && args[i + 1]) opts.dataDir = args[++i];
    else if (arg.startsWith('--data-dir=')) opts.dataDir = arg.slice(11);
    else if (arg === '--agent' && args[i + 1]) opts.agent = args[++i];
    else if (arg.startsWith('--agent=')) opts.agent = arg.slice(8);
    else if (arg === '--limit' && args[i + 1]) opts.limit = args[++i];
    else if (arg.startsWith('--limit=')) opts.limit = arg.slice(8);
    else if (arg === '--outcome' && args[i + 1]) opts.outcome = args[++i];
    else if (arg.startsWith('--outcome=')) opts.outcome = arg.slice(10);
    else if ((arg === '--call-id' || arg === '--ref') && args[i + 1]) opts.callId = args[++i];
    else if (arg.startsWith('--call-id=')) opts.callId = arg.slice(10);
    else if (arg.startsWith('--ref=')) opts.callId = arg.slice(6);
    else if (arg === '--filter' && args[i + 1]) opts.filter = args[++i];
    else if (arg.startsWith('--filter=')) opts.filter = arg.slice(9);
    else if (arg === '--before' && args[i + 1]) opts.before = args[++i];
    else if (arg.startsWith('--before=')) opts.before = arg.slice(9);
    else opts.rest.push(arg);
  }
  return opts;
}

function clientSignInHint(agentId, serverName = 'loop') {
  const name = String(serverName || 'loop').trim() || 'loop';
  switch (agentId) {
    case 'claude-code':
      return `/mcp (${name} -> Authenticate)`;
    case 'codex':
      return `codex mcp login ${name}`;
    case 'muse':
      return `muse mcp login ${name}`;
    case 'prime-agent':
      return '/login';
    case 'antigravity':
      return `/mcp (${name} -> Authenticate)`;
    case 'cursor':
    case 'vscode':
    case 'windsurf':
    case 'opencode':
    case 'gemini':
    case 'pi':
    case 'kimi-code':
    case 'zed':
      return `sign in to "${name}" inside client`;
    default:
      return null;
  }
}

function agentConnectionSummary(agent, serverName = 'loop') {
  const signInCommand = clientSignInHint(agent?.id, serverName);
  if (agent?.parseError) {
    return {
      authMode: 'error',
      status: `config error (${agent.parseError})`,
      signInCommand: null,
    };
  }
  if (!agent?.configuredUrl) {
    return {
      authMode: 'unconfigured',
      status: 'not configured',
      signInCommand: null,
    };
  }
  if (agent.endpointMismatch) {
    return {
      authMode: agent.connected ? 'token' : 'oauth',
      status: `different endpoint (${agent.configuredUrl})`,
      signInCommand: agent.connected ? null : signInCommand,
    };
  }
  if (agent.connected) {
    return {
      authMode: 'token',
      status: 'connected (bearer token)',
      signInCommand: null,
    };
  }
  if (agent.oauthConfigured || agent.configuredWithoutToken) {
    return {
      authMode: 'oauth',
      status: 'configured (OAuth — sign in inside client)',
      signInCommand,
    };
  }
  return {
    authMode: 'unknown',
    status: 'configured',
    signInCommand,
  };
}

export async function runLoopCli(argv = process.argv.slice(2), deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const log = deps.log || ((line) => console.log(line));
  const home = deps.home || os.homedir();
  const env = deps.env || process.env;
  const currentRepoRoot = deps.appDir || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const installRoot = deps.installRoot || path.join(env.LOOP_HOME || path.join(home, '.loop'), 'app');
  const currentLink = path.join(installRoot, 'current');
  const previousLink = path.join(installRoot, 'previous');
  const releasesDir = path.join(installRoot, 'releases');
  const binDir = deps.binDir !== undefined ? deps.binDir : (env.LOOP_BIN_DIR || path.join(home, '.local', 'bin'));

  const opts = parseLoopCliArgs(argv);
  // Each command that reads the data of Loop or starts it needs the Node.js that Loop needs. `help`,
  // `version` and `status` run on an older one: `status` says what is wrong.
  const nodeVersion = deps.nodeVersion || process.versions.node;
  if (!opts.help && !['help', 'version', 'status'].includes(opts.command)) assertNodeVersion(nodeVersion);
  // With a `fetch` of the caller (a test), no system lookup: the answer must come from that `fetch` only.
  const findPortOwner = deps.portOwner || (deps.fetch ? () => null : portOwner);
  let port = Number(env.LOOP_HUB_PORT) || 8799;
  if (opts.port !== null && opts.port !== undefined) {
    const parsedPort = Number(opts.port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      throw new Error(`Invalid --port "${opts.port}". Use a number from 1 to 65535.`);
    }
    port = parsedPort;
  }
  // True when the user stated where the Local Loop is (--port or $LOOP_HUB_PORT), not the built-in default.
  const portStated = (opts.port !== null && opts.port !== undefined) || Boolean(Number(env.LOOP_HUB_PORT));

  if (opts.command === 'help') {
    log('Loop CLI — manage Local Loop, computer pairing, and agent connections.');
    log('');
    log('Usage: loop <command> [options]');
    log('  add | connect [options]     Sign in via OAuth, link local agents, or pair this computer');
    log('                              [--oauth] [--claim <CODE>] [--pair <CODE>] [--url <url>] [--agents <a,b>] [--profile <id>]');
    log('                              [--name <device-or-server>] [--import] [--no-files] [--no-open] [--dry-run] [--json]');
    log('  install [options]           Configure Loop MCP, canonical skill, and hooks across local AI agents');
    log('                              [--all] [--url <mcp-url>] [--name <server-name>] [--agents <a,b>]');
    log('                              [--oauth] [--token <loop_...>] [--no-files] [--force] [--dry-run] [--json] [--remove]');
    log('  version                     Show installed Loop release and directory');
    log('  status                      Show version, local health, Cloud pairing, and agent config checks');
    log('  check [--url <origin>]      Check whether a newer Loop release exists');
    log('  update [--url <origin>]     Download, verify SHA-256, test, install, and restart');
    log('  update --agents-only        Update only local agent skill and hook files (no re-login)');
    log('  rollback                    Switch back to the previous installed release');
    log('  start [--port <p>] [--no-open]  Start Local Loop');
    log('  restart                     Restart the local launchd Loop service gracefully');
    log('  pair <CODE> [--cloud <url>] [--name <device-name>] [--import] [--dry-run] [--port <port>] [--start]');
    log('                              --start: start Loop on this computer first, if it does not run');
    log('                              Pair Local Loop with Loop Cloud (and optionally import local data)');
    log('  hooks [install|status|...]  Manage agent SessionStart hooks and loop skill');
    log('  skills list|pin|unpin|sync  Manage pinned Loop skills and thin local stub links');
    log('  profile export <id> [--json]            Export a Profile as Markdown prompt + loop.profile.v1 bundle');
    log('  profile import <file-or-link> [--dry-run] [--json]');
    log('                                          Preview or import a Loop Profile bundle, link, or prompt');
    log('  defaults [list|set <job> <target>|delete <id>] [--profile <p>] [--note <n>] [--json]');
    log('                                          Manage owner Job Defaults');
    log('  capability-map [--profile <p>] [--agent <id>] [--json]');
    log('                                          Show the startup Capability Map for a Profile or agent');
    log('  tools [--url ...] [--token ...]         List available Loop tools via REST');
    log('  call <tool> [--json \'{...}\']           Invoke a Loop tool via REST');
    log('  policy check <connectionId> <tool> [--args \'{...}\'] [--json]');
    log('                                          Show the decision of the policy rules for one call, and each rule');
    log('                                          that took part. Owner only: LOOP_OWNER_PASSWORD or LOOP_OWNER_COOKIE');
    log('  activity [callId] [--agent <id>] [--outcome ok|error|blocked|waiting] [--filter ...] [--limit <n>] [--json]');
    log('                                          Show the 30-day activity log (owner only)');
    return { ok: true, command: 'help' };
  }

  const localUrl = () => String(opts.urlSpecified ? opts.url : (env.LOOP_HUB_URL || `http://127.0.0.1:${port}`)).replace(/\/+$/, '');

  if (opts.command === 'policy') {
    return runPolicyCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'activity') {
    return runActivityCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'skills') {
    return runSkillsCommand(opts, { fetchImpl, log, home, env, baseUrl: localUrl() });
  }

  if (opts.command === 'profile' || opts.command === 'profiles') {
    return runProfileCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'defaults' || opts.command === 'default') {
    return runDefaultsCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'capability-map' || opts.command === 'cap-map') {
    return runCapabilityMapCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'pair') {
    return runPairCommand(opts, {
      fetchImpl, log, env, port, home, findPortOwner,
      // The folder that the background service runs: the `current` link of an install, so that an update keeps it.
      serverDir: existsSync(path.join(currentLink, 'server.mjs')) ? currentLink : currentRepoRoot,
      loopHome: env.LOOP_HOME || path.join(home, '.loop'),
      startImpl: deps.startLocalLoop || null,
    });
  }

  if (opts.command === 'tools' || opts.command === 'call') {
    const baseUrl = localUrl();
    const apiBase = `${baseUrl}/api/v1`;
    const token = opts.token || env.LOOP_HUB_TOKEN || env.LOOP_TOKEN || '';
    const headers = {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(opts.actor ? { 'X-Loop-Actor': opts.actor } : {}),
    };
    const roleSuffix = opts.role ? `?role=${encodeURIComponent(opts.role)}` : '';

    if (opts.command === 'tools') {
      const res = await fetchImpl(`${apiBase}/tools${roleSuffix}`, { headers });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data?.error || `Failed to list tools (HTTP ${res.status}).`);
      }
      if (opts.json) {
        log(JSON.stringify(data, null, 2));
      } else {
        for (const tool of Array.isArray(data.tools) ? data.tools : []) {
          const desc = String(tool.description || '').replace(/\s+/g, ' ').slice(0, 80);
          log(`${tool.name}${desc ? ` — ${desc}` : ''}`);
        }
      }
      return data;
    }

    const toolName = opts.rest[0];
    if (!toolName) {
      throw new Error('Usage: loop call <tool> [--json \'{...}\']');
    }
    const rawArgs = opts.argsJson ?? opts.rest[1] ?? '{}';
    let parsedArgs;
    try {
      parsedArgs = JSON.parse(rawArgs);
    } catch {
      throw new Error('Tool arguments must be valid JSON.');
    }
    if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
      throw new Error('Tool arguments must be a JSON object.');
    }
    const res = await fetchImpl(`${apiBase}/tools/${encodeURIComponent(toolName)}/call${roleSuffix}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify({ arguments: parsedArgs }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.error || `Tool call failed (HTTP ${res.status}).`);
    }
    if (opts.json) {
      log(JSON.stringify(data, null, 2));
    } else if (typeof data.text === 'string' && data.text) {
      log(data.text);
    } else {
      log(JSON.stringify(data, null, 2));
    }
    return data;
  }

  const activeDir = (await readSymlinkTarget(currentLink)) || currentRepoRoot;
  const installedVersion = currentLoopVersion(activeDir, env);
  const installedFile = parseReleaseFile(activeDir);

  if (opts.command === 'version') {
    const out = { version: installedVersion, release: installedFile.release || null, commit: installedFile.commit || null, dir: activeDir };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else log(`Loop ${installedVersion} (${activeDir})`);
    return { ok: true, ...out };
  }

  if (opts.command === 'status') {
    const localBase = `http://127.0.0.1:${port}`;
    const probe = await probeLocalLoop(fetchImpl, port, { detail: true, findOwner: findPortOwner });
    const health = probe.state === 'loop' && probe.health?.ok === true ? probe.health : null;
    const portConflict = probe.state === 'other' ? portConflictMessage(port, probe) : null;
    const nodeProblem = isNodeVersionSupported(nodeVersion)
      ? null
      : `Node.js ${nodeVersion} is too old for Loop (it needs ${MIN_NODE_VERSION} or newer). Other commands stop until you install a newer Node.js.`;
    if (!opts.json) {
      if (portConflict) log(`Warning: ${portConflict}`);
      if (nodeProblem) log(`Warning: ${nodeProblem}`);
      if (probe.state === 'loop' && probe.health?.ok !== true) log(`Warning: Loop runs on port ${port} but cannot use its data folder (${probe.health?.error || 'not ready'}).`);
    }
    const connectStatus = health?.ok ? await fetchLocalConnectStatus(fetchImpl, localBase, env) : null;
    const isPaired = Boolean(connectStatus && (connectStatus.linked || connectStatus.paired) && connectStatus.cloudUrl);
    const pairedCloudUrl = isPaired ? String(connectStatus.cloudUrl).replace(/\/+$/, '') : null;

    // The endpoint that the name stands for, by the same rule as `loop install` with no --url. A `loop` entry
    // on a hosted Loop beside an unpaired Local Loop for development is correct, not a mismatch.
    const serverName = String(opts.serverName || opts.name || 'loop').trim() || 'loop';
    const resolved = await resolveLoopEndpoint({ serverName, home, env, port, portStated, fetchImpl, connectStatus });
    const endpointConflict = resolved.source === 'conflict' ? resolved.candidates : [];
    const activeEndpoint = resolved.source === 'paired' && serverName === 'loop' && connectStatus?.mcpUrl
      ? String(connectStatus.mcpUrl)
      : resolved.url;
    const [hooks, detectedAgents, detectedDevAgents] = await Promise.all([
      agentHookStatus({ home, env }).catch(() => []),
      detectInstallableAgents({ home, env, endpoint: activeEndpoint || '', serverName }).catch(() => []),
      serverName === 'loop'
        ? detectInstallableAgents({ home, env, serverName: 'loop-dev' }).catch(() => [])
        : Promise.resolve([]),
    ]);
    const installedAgents = detectedAgents.filter((a) => a.installed);
    const devAgents = detectedDevAgents
      .filter((a) => Boolean(a.configuredUrl || a.connected || a.configuredWithoutToken || a.endpointMismatch))
      .map((a) => {
        const summary = agentConnectionSummary(a, 'loop-dev');
        return {
          id: a.id,
          name: a.name,
          configPath: a.configPath,
          configuredUrl: a.configuredUrl,
          connected: a.connected,
          oauthConfigured: Boolean(a.oauthConfigured),
          authMode: summary.authMode,
          status: summary.status,
          ...(summary.signInCommand ? { signInCommand: summary.signInCommand } : {}),
        };
      });
    const mismatches = [];
    for (const agent of installedAgents) {
      if (agent.endpointMismatch) {
        mismatches.push({
          id: agent.id,
          name: agent.name,
          scope: agent.configPath,
          url: agent.configuredUrl,
        });
      }
      if (Array.isArray(agent.extraLoopEntries)) {
        for (const extra of agent.extraLoopEntries) {
          mismatches.push({
            id: agent.id,
            name: agent.name,
            scope: extra.scope || agent.configPath,
            url: extra.url,
          });
        }
      }
    }
    // The hooks of `loop` on a hosted Loop must run the released hook file. A hook that runs from a checkout
    // changes with each edit in that folder and does not update itself.
    // A Local Loop that is paired with its Loop Cloud owns its hooks, so this check is not for that case.
    const checkoutHooks = serverName === 'loop' && activeEndpoint && isHostedEndpoint(activeEndpoint) && resolved.source !== 'paired'
      ? hooks.filter((h) => h.agentInstalled && h.partlyInstalled && !h.standalone)
      : [];
    const nameFlag = serverName === 'loop' ? '' : ` --name ${serverName}`;
    const out = {
      version: installedVersion,
      dir: activeDir,
      serverName,
      running: Boolean(health?.ok),
      health,
      paired: isPaired,
      cloudUrl: pairedCloudUrl,
      activeEndpoint,
      endpointSource: resolved.source,
      endpointConflict,
      previousAvailable: Boolean(await readSymlinkTarget(previousLink)),
      hooks: hooks.map((h) => ({
        id: h.id,
        installed: h.installed,
        skill: h.skill,
        skillPath: h.skillPath || null,
        agentInstalled: h.agentInstalled,
        standalone: h.standalone,
        scripts: h.scripts || [],
      })),
      agents: installedAgents.map((a) => {
        const summary = agentConnectionSummary(a, serverName);
        return {
          id: a.id,
          name: a.name,
          configPath: a.configPath,
          connected: a.connected,
          oauthConfigured: Boolean(a.oauthConfigured),
          authMode: summary.authMode,
          status: summary.status,
          ...(summary.signInCommand ? { signInCommand: summary.signInCommand } : {}),
          configuredUrl: a.configuredUrl,
          endpointMismatch: a.endpointMismatch,
          extraLoopEntries: a.extraLoopEntries,
        };
      }),
      ...(serverName === 'loop' ? { devAgents } : {}),
      mismatches,
      checkoutHooks: checkoutHooks.map((h) => h.id),
      ...(portConflict ? { portConflict } : {}),
      ...(nodeProblem ? { nodeProblem } : {}),
    };
    if (opts.json) {
      log(JSON.stringify(out, null, 2));
    } else {
      log(`Loop ${installedVersion}`);
      log(`Install dir: ${activeDir}`);
      if (serverName !== 'loop') log(`Server name: ${serverName}`);
      log(`Local server: ${out.running ? `running (${localBase}, ${health.version || installedVersion})` : portConflict ? `not running (another program holds port ${port})` : 'not running'}`);
      if (out.running) {
        log(`Loop Cloud pairing: ${isPaired ? `paired (${pairedCloudUrl})` : 'not paired (local only)'}`);
      } else {
        log('Loop Cloud pairing: unknown (local server not running)');
      }
      log(activeEndpoint
        ? `Active MCP endpoint: ${activeEndpoint}${ENDPOINT_SOURCE_TEXT[resolved.source] ? ` (${ENDPOINT_SOURCE_TEXT[resolved.source]})` : ''}`
        : 'Active MCP endpoint: not clear (your agents do not agree, see below)');
      log(`Rollback ready: ${out.previousAvailable ? 'yes' : 'no'}`);
      for (const h of out.hooks) {
        if (!h.agentInstalled) continue;
        const hookFile = !h.scripts.length ? '' : h.standalone ? ' (released file)' : ` (${h.scripts[0]})`;
        // Gemini CLI has no skill path next to its hooks, so there is no skill state to show for it.
        log(`Agent ${h.id}: hook=${h.installed ? 'installed' : 'off'}${hookFile}${h.skillPath ? `, skill=${h.skill}` : ''}`);
      }
      if (out.agents.length > 0) {
        log('');
        log(`Agents (${out.agents.length}):`);
        for (const a of out.agents) {
          const signIn = a.signInCommand ? ` — sign in: ${a.signInCommand}` : '';
          log(`  - ${a.name} (${a.configPath}): ${a.status}${signIn}`);
        }
      }
      if (devAgents.length > 0) {
        log('');
        log(`Side-by-side loop-dev entries (${devAgents.length}):`);
        for (const d of devAgents) {
          const authNote = d.authMode === 'oauth'
            ? ` (OAuth${d.signInCommand ? ` — sign in: ${d.signInCommand}` : ''})`
            : d.authMode === 'token'
              ? ' (bearer token)'
              : '';
          log(`  - ${d.name} (${d.configPath}): ${d.configuredUrl || 'configured'}${authNote}`);
        }
      }
      if (endpointConflict.length > 0) {
        log('');
        log(`WARNING: your agents do not agree on the "${serverName}" endpoint:`);
        for (const c of endpointConflict) {
          log(`  - ${c.url}: ${c.agents.join(', ')}`);
        }
        log(`Run \`loop install${nameFlag} --url <mcp-url>\` with the endpoint that you want.`);
      }
      if (activeEndpoint && mismatches.length > 0) {
        log('');
        log(`WARNING: ${mismatches.length} agent config ${mismatches.length === 1 ? 'entry points' : 'entries point'} to a different Loop endpoint (expected ${activeEndpoint}):`);
        for (const m of mismatches) {
          log(`  - ${m.name} (${m.scope}): ${m.url}`);
        }
        log(`Run \`loop install${nameFlag} --url ${activeEndpoint}\` to move them to ${activeEndpoint}.`);
      }
      if (checkoutHooks.length > 0) {
        log('');
        log(`WARNING: the Loop hooks of ${checkoutHooks.map((h) => h.id).join(', ')} run from a checkout (${checkoutHooks[0].scripts[0] || 'unknown path'}),`);
        log(`not from the released files of ${new URL(activeEndpoint).origin}. Run \`loop install\` to put them back.`);
      }
    }
    return { ok: true, ...out };
  }

  if (opts.command === 'install') {
    return runInstallCommand(opts, { fetchImpl, log, home, env, port, portStated, activeDir, findPortOwner });
  }

  if (opts.command === 'connect' || opts.command === 'add') {
    return runConnectCommand(opts, argv.slice(1), { fetchImpl, log, home, env, port, portStated, activeDir, findPortOwner });
  }

  if (opts.command === 'hooks') {
    const hookScript = path.join(activeDir, 'scripts', 'agent-hooks.mjs');
    const res = spawnSync(process.execPath, [hookScript, ...argv.slice(1)], { stdio: 'inherit', cwd: activeDir });
    return { ok: res.status === 0, status: res.status };
  }

  if (opts.command === 'start') {
    // The port can hold a Loop that runs already, or another program. Loop itself would only say that the
    // address is in use; this names the program.
    const probe = await probeLocalLoop(fetchImpl, port, { detail: true, timeoutMs: 2500, findOwner: findPortOwner });
    if (probe.state === 'loop') {
      // After `loop update` the Loop that runs is still the earlier release: it loaded its code before the
      // update. Say so, or the user believes that the new release is in use.
      const running = String(probe.health?.version || '');
      if (running && running !== installedVersion) {
        const owner = findPortOwner(port);
        log(`Loop ${running} is already running on ${probe.base}/. The installed Loop is ${installedVersion}.`);
        log(`To use ${installedVersion}: stop the Loop that runs (Ctrl+C in its terminal${owner?.pid ? `, or \`kill ${owner.pid}\`` : ''}), then run \`loop start\` again.`);
        return { ok: true, alreadyRunning: true, port, versionMismatch: true, runningVersion: running, installedVersion };
      }
      log(`Loop is already running on ${probe.base}/`);
      return { ok: true, alreadyRunning: true, port };
    }
    if (probe.state === 'other') throw new Error(portConflictMessage(port, probe));
    const spawnImpl = deps.spawn || spawn;
    const childEnv = {
      ...env,
      LOOP_HUB_PORT: String(port),
      ...(opts.noOpen ? { LOOP_NO_OPEN: '1' } : {}),
    };
    const child = spawnImpl(process.execPath, [path.join(activeDir, 'server.mjs')], { cwd: activeDir, stdio: 'inherit', env: childEnv });
    return new Promise((resolve) => child.on('exit', (code) => resolve({ ok: code === 0, status: code })));
  }

  if (opts.command === 'restart') {
    const res = tryRestartLaunchd(activeDir);
    if (res.restarted) log('Loop restarted cleanly.');
    else if (res.reason === 'service-not-loaded' || res.reason === 'not-macos') {
      log('Loop does not run as a background service on this computer, so this command cannot restart it.');
      log('Stop Loop (Ctrl+C in the terminal where `loop start` runs), then run `loop start` again.');
    } else log(`Could not restart the Loop service (${res.reason}). Stop Loop (Ctrl+C in its terminal), then run \`loop start\` again.`);
    return { ok: res.restarted, ...res };
  }

  if (opts.command === 'check' || (opts.command === 'update' && opts.checkOnly)) {
    const origin = validateReleaseOrigin(opts.url);
    const res = await fetchImpl(`${origin}/release.json`);
    if (!res.ok) throw new Error(`Could not read ${origin}/release.json (HTTP ${res.status}).`);
    const manifest = await res.json();
    const latest = String(manifest?.release || manifest?.version || '');
    const updateAvailable = Boolean(latest && latest !== installedVersion && latest !== installedFile.release);
    const out = {
      ok: true,
      origin,
      installed: installedVersion,
      latest,
      updateAvailable,
      hasTarball: Boolean(manifest?.tarball?.url && manifest?.tarball?.sha256),
      notes: manifest?.notes || '',
    };
    if (opts.json) {
      log(JSON.stringify(out, null, 2));
    } else if (updateAvailable) {
      log(`Update available: ${installedVersion} -> ${latest}`);
      if (out.notes) log(`Notes: ${out.notes}`);
      log(out.hasTarball ? 'Run `loop update` to install it.' : 'Run `loop update --agents-only` to refresh agent files.');
    } else {
      log(`Loop is up to date (${installedVersion}).`);
    }
    return out;
  }

  if (opts.command === 'update') {
    const origin = validateReleaseOrigin(opts.url);
    if (opts.agentsOnly) {
      return runConnectCli(['--url', origin, '--update', ...(opts.json ? ['--json'] : [])], {
        fetch: fetchImpl,
        log,
        home,
        env,
      });
    }

    const res = await fetchImpl(`${origin}/release.json`);
    if (!res.ok) throw new Error(`Could not read ${origin}/release.json (HTTP ${res.status}).`);
    const manifest = await res.json();
    const latestRelease = String(manifest?.release || '').trim();
    const minNode = manifest?.minNode || MIN_NODE_VERSION;
    if (!isNodeVersionSupported(process.versions.node, minNode)) {
      throw new Error(`Loop ${latestRelease || 'latest'} requires Node.js ${minNode} or newer (found ${process.versions.node}).`);
    }
    if (!manifest?.tarball?.url || !/^[0-9a-f]{64}$/i.test(String(manifest?.tarball?.sha256 || ''))) {
      throw new Error(`No downloadable release archive is published at ${origin}/release.json.`);
    }

    const currentTarget = await readSymlinkTarget(currentLink);
    if (!opts.force && currentTarget && latestRelease && (latestRelease === installedVersion || latestRelease === installedFile.release)) {
      if (!opts.noHooks) {
        await refreshAgentHooks({
          home,
          env,
          script: path.join(currentLink, 'hooks', 'loop-hook.mjs'),
          skillDir: path.join(currentLink, 'skills', 'loop'),
        }).catch(() => {});
      }
      const out = { ok: true, updated: false, version: installedVersion, dir: currentTarget };
      if (opts.json) log(JSON.stringify(out, null, 2));
      else log(`Loop is already up to date (${installedVersion}).`);
      return out;
    }

    const tarballUrl = validateDownloadUrl(manifest.tarball.url, origin);
    const expectedSha = manifest.tarball.sha256.toLowerCase();
    const stamp = `${Date.now()}-${process.pid}`;
    const stagingDir = path.join(releasesDir, `.staging-${stamp}`);
    const archivePath = path.join(stagingDir, 'release.tar.gz');
    const extractDir = path.join(stagingDir, 'app');
    await mkdir(extractDir, { recursive: true });

    try {
      if (!opts.json) log(`Downloading Loop ${latestRelease || manifest.version} from ${origin}...`);
      await downloadFileTo(tarballUrl, archivePath, fetchImpl);
      const actualSha = await sha256File(archivePath);
      if (actualSha.toLowerCase() !== expectedSha) {
        throw new Error(`SHA-256 mismatch for ${tarballUrl}: expected ${expectedSha}, got ${actualSha}.`);
      }

      execFileSync('tar', ['-xzf', archivePath, '-C', extractDir], { stdio: 'pipe' });

      if (!deps.skipNpmCi) {
        if (!opts.json) log('Installing production dependencies...');
        const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
        const npmRes = spawnSync(npmCmd, ['ci', '--omit=dev', '--no-audit', '--no-fund'], {
          cwd: extractDir,
          encoding: 'utf8',
          timeout: 180_000,
        });
        if (npmRes.status !== 0) {
          throw new Error(`npm ci failed: ${(npmRes.stderr || npmRes.stdout || '').trim().slice(0, 400)}`);
        }
      }

      if (!deps.skipSmokeTest) {
        const smoke = smokeTestReleaseDir(extractDir);
        if (!smoke.ok) {
          throw new Error(`New release failed load check; existing install left untouched.\n${smoke.detail}`);
        }
      }

      const folderName = safeReleaseFolderName(latestRelease || manifest.version || stamp);
      let finalDir = path.join(releasesDir, folderName);
      if (existsSync(finalDir)) {
        finalDir = path.join(releasesDir, `${folderName}-${Date.now()}`);
      }
      await rename(extractDir, finalDir);

      if (currentTarget && currentTarget !== finalDir) {
        await atomicSymlink(currentTarget, previousLink);
      }
      await atomicSymlink(finalDir, currentLink);
      const shimPath = await writeCliShim(binDir, currentLink);
      await pruneOldReleases(releasesDir, [finalDir, currentTarget]);

      if (!opts.noHooks) {
        await refreshAgentHooks({
          home,
          env,
          script: path.join(currentLink, 'hooks', 'loop-hook.mjs'),
          skillDir: path.join(currentLink, 'skills', 'loop'),
        }).catch(() => {});
      }

      const restart = opts.noRestart || deps.skipRestart ? { restarted: false, reason: 'skipped' } : tryRestartLaunchd(finalDir);
      const out = {
        ok: true,
        updated: true,
        previous: currentTarget ? installedVersion : null,
        version: latestRelease || currentLoopVersion(finalDir, env),
        sha256: actualSha,
        dir: finalDir,
        currentLink,
        shimPath,
        restarted: restart.restarted,
      };
      if (opts.json) {
        log(JSON.stringify(out, null, 2));
      } else {
        log(`Updated Loop to ${out.version} (SHA-256 verified).`);
        log(`Active install: ${currentLink} -> ${finalDir}`);
        if (restart.restarted) log('Restarted Local Loop service cleanly.');
        else if (!opts.noRestart && !deps.skipRestart) {
          log('To use the new release: if Loop runs now, stop it (Ctrl+C in the terminal where `loop start` runs). Then run `loop start`.');
        }
      }
      return out;
    } finally {
      await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  if (opts.command === 'rollback') {
    const prevTarget = await readSymlinkTarget(previousLink);
    if (!prevTarget) {
      throw new Error('No previous Loop release is available to roll back to.');
    }
    if (!deps.skipSmokeTest) {
      const smoke = smokeTestReleaseDir(prevTarget);
      if (!smoke.ok) {
        throw new Error(`Previous release failed load check: ${smoke.detail}`);
      }
    }
    const oldCurrent = await readSymlinkTarget(currentLink);
    await atomicSymlink(prevTarget, currentLink);
    if (oldCurrent && oldCurrent !== prevTarget) {
      await atomicSymlink(oldCurrent, previousLink);
    }
    if (!opts.noHooks) {
      await refreshAgentHooks({
        home,
        env,
        script: path.join(currentLink, 'hooks', 'loop-hook.mjs'),
        skillDir: path.join(currentLink, 'skills', 'loop'),
      }).catch(() => {});
    }
    const restart = opts.noRestart || deps.skipRestart ? { restarted: false, reason: 'skipped' } : tryRestartLaunchd(prevTarget);
    const rolledVersion = currentLoopVersion(prevTarget, env);
    const out = { ok: true, rolledBack: true, version: rolledVersion, dir: prevTarget, restarted: restart.restarted };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else log(`Rolled back Loop to ${rolledVersion} (${prevTarget}).`);
    return out;
  }

  throw new Error(`Unknown command "${opts.command}". Run "loop help" for usage.`);
}

// The owner session for an owner-only route. LOOP_OWNER_COOKIE is the Cookie header of a signed-in browser.
// Else LOOP_OWNER_PASSWORD signs in for this one command (a local Loop with a password). The password is never
// an argument, so it does not show in the list of processes.
async function ownerCookie(fetchImpl, baseUrl, env) {
  const given = String(env.LOOP_OWNER_COOKIE || '').trim();
  if (given) return given;
  const password = String(env.LOOP_OWNER_PASSWORD || '');
  if (!password) return '';
  const res = await fetchImpl(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });
  if (!res.ok) throw new Error(`Owner sign-in failed (HTTP ${res.status}). Check LOOP_OWNER_PASSWORD.`);
  const cookies = typeof res.headers?.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : [res.headers?.get?.('set-cookie')];
  return cookies.filter(Boolean).map((c) => String(c).split(';')[0]).join('; ');
}

const POLICY_DECISION_WORDS = Object.freeze({ auto: 'allow', always_ask: 'ask', guard: 'guard', deny: 'deny' });

/** `loop policy check <connectionId> <tool> [--args JSON] [--json]`: POST /api/policies/check. */
async function runPolicyCommand(opts, { fetchImpl, log, env, baseUrl }) {
  const usage = 'Usage: loop policy check <connectionId> <tool> [--args \'{...}\'] [--json]';
  const [sub, connectionId, tool] = opts.rest;
  if (String(sub || '').toLowerCase() !== 'check' || !connectionId || !tool) throw new Error(usage);
  let args = {};
  if (opts.argsJson !== null && opts.argsJson !== undefined) {
    try {
      args = JSON.parse(opts.argsJson);
    } catch {
      throw new Error('--args must be valid JSON.');
    }
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new Error('--args must be a JSON object.');
  }
  const cookie = await ownerCookie(fetchImpl, baseUrl, env);
  const res = await fetchImpl(`${baseUrl}/api/policies/check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
    body: JSON.stringify({ connectionId, tool, args }),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 || res.status === 403) {
    throw new Error(`${data?.error || 'Only the owner can check policies.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
  }
  if (!res.ok) throw new Error(data?.error || `Policy check failed (HTTP ${res.status}).`);
  if (opts.json) {
    log(JSON.stringify(data, null, 2));
    return data;
  }
  const word = (mode) => POLICY_DECISION_WORDS[mode] || String(mode || '');
  const decided = data.guard ? 'guard' : data.decision;
  log(`${data.toolKey}: ${word(decided).toUpperCase()}`);
  log(`  reason: ${data.reason}`);
  log(`  rule:   ${data.source}`);
  log(`  tool:   kind ${data.toolKind}${data.payment ? `, payment (${data.payment})` : ''}${data.toolKnown ? '' : ', not in the tool list of the connection'}`);
  const secrets = Array.isArray(data.secrets) ? data.secrets : [];
  if (secrets.length) log(`  vault:  ${secrets.map((s) => `${s.key} (${s.type}, ${s.approval})`).join(', ')}`);
  log('  matched rules (the strictest decides):');
  for (const rule of Array.isArray(data.matched) ? data.matched : []) {
    log(`    ${rule.source === data.source ? '*' : ' '} ${word(rule.decision).padEnd(5)} ${rule.source}: ${rule.reason}`);
  }
  if (data.note) log(`  note:   ${data.note}`);
  return data;
}

function formatIsoShort(iso) {
  return String(iso || '').replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

/** `loop activity [callId] [--agent <id>] [--outcome ok|error|blocked|waiting] [--filter ...] [--limit <n>] [--json]` */
async function runActivityCommand(opts, { fetchImpl, log, env, baseUrl }) {
  const callId = String(opts.callId || opts.rest[0] || '').trim();
  const limit = opts.limit !== null && opts.limit !== undefined ? Number(opts.limit) : 30;
  if (!Number.isFinite(limit) || limit < 1) throw new Error('--limit must be a positive number.');

  const params = new URLSearchParams();
  params.set('limit', String(Math.floor(limit)));
  if (opts.agent) params.set('agent', String(opts.agent));
  if (opts.actor) params.set('actor', String(opts.actor));
  if (opts.filter) params.set('filter', String(opts.filter));
  if (opts.outcome) params.set('outcome', String(opts.outcome));
  if (opts.before) params.set('before', String(opts.before));
  if (callId) params.set('callId', callId);

  const cookie = await ownerCookie(fetchImpl, baseUrl, env);
  const res = await fetchImpl(`${baseUrl}/api/activity?${params.toString()}`, {
    method: 'GET',
    headers: { Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 || res.status === 403) {
    throw new Error(`${data?.error || 'Only the owner can read activity.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE (hosted Loop).`);
  }
  if (!res.ok) throw new Error(data?.error || `Activity request failed (HTTP ${res.status}).`);
  if (opts.json) {
    log(JSON.stringify(data, null, 2));
    return data;
  }

  const entries = Array.isArray(data.entries) ? data.entries : [];
  if (entries.length === 0) {
    log(callId ? `No activity entry found for "${callId}".` : 'No activity entries matched.');
    return data;
  }

  for (const e of entries) {
    const outcome = String(e.outcome || (e.ok === false ? 'error' : 'ok')).toUpperCase().padEnd(7);
    const who = e.agentId || e.agentName || 'unknown';
    const target = [e.method, e.target].filter(Boolean).join(' ');
    const ms = Number.isFinite(Number(e.ms)) ? `${e.ms} ms` : '';
    log(`[${outcome}] ${formatIsoShort(e.at)}  ${e.callId || ''}  ${who}  ${target}${ms ? `  (${ms})` : ''}`);
    if (e.error) log(`  error: ${e.error}`);
  }
  if (Number.isFinite(Number(data.total))) {
    log('');
    log(`Showing ${entries.length} of ${data.total} entries${data.hasMore ? ' (more available with --before <iso>)' : ''}.`);
  }
  return data;
}

/**
 * Unified `loop connect` entry point:
 *   - `loop connect --pair <CODE>` / `loop connect pair <CODE>` pairs this computer for Loop Connect relay.
 *   - `loop connect --oauth` (or `--token` / `--dry-run` / `--remove`) configures OAuth/token entries + skill + hook.
 *   - `loop connect` (default) signs in via OAuth device flow and links installed local agents without removing other local configs.
 */
async function runConnectCommand(opts, rawArgs, { fetchImpl, log, home, env, port, portStated, activeDir, findPortOwner = () => null }) {
  if (opts.help) {
    log('loop add — sign in via OAuth, link local AI agents, and pair this computer with Loop.');
    log('');
    log('Usage: loop add [options]   (alias: loop connect)');
    log('  (default)                   Sign in via OAuth device flow, link local agents, and install the loop skill & hook');
    log('  --oauth                     Write zero-prompt OAuth entries directly across local agents (no static token)');
    log('  --claim <CODE>              Claim a single-use agent handoff code directly (no browser sign-in)');
    log('  --pair <CODE>               Pair this computer with Loop Cloud for Loop Connect relay');
    log('  --url <url>                 Loop server URL (e.g. https://useloop.sh or http://127.0.0.1:8799)');
    log('  --agents <a,b>              Comma-separated agent ids (e.g. claude-code,codex,cursor,antigravity)');
    log('  --profile <id>              Optional Loop profile to pre-select');
    log('  --name <name>               Device name (with --pair) or MCP server name (default: loop)');
    log('  --import                    Import local Connections and Skills when pairing with Loop Cloud');
    log('  --no-files                  Skip linking the loop skill and SessionStart hook');
    log('  --no-open                   Print the sign-in URL without opening a browser');
    log('  --dry-run                   Preview changes without modifying files');
    log('  --json                      Print machine-readable JSON output');
    log('');
    log('Adds only Loop without deleting or modifying other local MCP entries in your agent configs.');
    return { ok: true, command: 'connect', help: true };
  }

  const pairSub = String(opts.rest[0] || '').toLowerCase() === 'pair';
  const pairCode = opts.pair || (pairSub ? opts.rest[1] : null);
  if (opts.pair !== null || pairSub) {
    const pairOpts = { ...opts, rest: pairCode ? [pairCode] : [] };
    return runPairCommand(pairOpts, { fetchImpl, log, env, port, findPortOwner });
  }

  if (opts.oauth || opts.token || opts.dryRun || opts.remove) {
    return runInstallCommand(opts, { fetchImpl, log, home, env, port, portStated, activeDir, findPortOwner });
  }

  // The sign-in flow has its own argument reader: give it the server name and the local port that this
  // command got. Without them it writes the entry named `loop` and talks to port 8799.
  const stated = (flag) => rawArgs.some((a) => a === flag || a.startsWith(`${flag}=`));
  const extra = [];
  if (opts.name && !stated('--server-name')) extra.push('--server-name', String(opts.name));
  if (portStated && !opts.urlSpecified && !env.LOOP_URL) extra.push('--url', `http://127.0.0.1:${port}`);
  return runConnectCli([...rawArgs, ...extra], { fetch: fetchImpl, log, home, env });
}

/**
 * `loop skills list | pin <slug> | unpin <slug> | sync [--all] [--dry-run] [--url ...] [--data-dir ...] [--json]`
 * Manages pinned Loop skills and syncs thin local SKILL.md pointer stubs into installed agent dirs.
 */
async function runSkillsCommand(opts, { fetchImpl, log, home, env, baseUrl }) {
  const usage = 'Usage: loop skills list | pin <slug> | unpin <slug> | sync [--all] [--dry-run] [--url <origin>] [--data-dir <dir>] [--json]';
  const sub = String(opts.rest[0] || 'list').toLowerCase();
  const dataDir = opts.dataDir || env.LOOP_HUB_DATA || defaultDataDir();

  if (sub === 'pin' || sub === 'unpin') {
    const slug = String(opts.rest[1] || '').trim();
    if (!slug) throw new Error(usage);
    const pinned = sub === 'pin';
    let updated = null;

    if (opts.urlSpecified) {
      const cookie = await ownerCookie(fetchImpl, baseUrl, env);
      const token = opts.token || env.LOOP_HUB_TOKEN || env.LOOP_TOKEN || '';
      const authHeaders = {
        ...(cookie ? { Cookie: cookie } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      };
      if (!opts.dryRun) {
        const res = await fetchImpl(`${baseUrl}/api/skills/${encodeURIComponent(slug)}`, {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            ...authHeaders,
          },
          body: JSON.stringify({ pinned }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data?.error || `Failed to ${sub} skill "${slug}" (HTTP ${res.status}).`);
        updated = data.skill;
      }
      // Sync (or preview) local stubs from remote list.
      const listRes = await fetchImpl(`${baseUrl}/api/skills`, { headers: authHeaders });
      const listData = await listRes.json().catch(() => ({}));
      let remoteSkills = listRes.ok && Array.isArray(listData.skills) ? listData.skills : null;
      if (opts.dryRun) {
        if (!remoteSkills) throw new Error(listData?.error || `Failed to load skills from ${baseUrl} (HTTP ${listRes.status}).`);
        const found = remoteSkills.find((s) => s && (s.id === slug || s.slug === slug));
        if (!found) throw new Error(`Skill "${slug}" not found on ${baseUrl}.`);
        updated = { ...found, pinned };
        remoteSkills = remoteSkills.map((s) => (s === found ? updated : s));
      }
      const syncResult = remoteSkills
        ? await syncPinnedSkillStubs(remoteSkills, { home, env, dryRun: opts.dryRun })
        : null;
      const out = { ok: true, ...(opts.dryRun ? { dryRun: true } : {}), skill: updated, sync: syncResult };
      if (opts.json) log(JSON.stringify(out, null, 2));
      else if (opts.dryRun) log(`Dry run: would ${sub} skill "${slug}" and sync local stubs.`);
      else log(`${pinned ? 'Pinned' : 'Unpinned'} skill "${slug}" and synced local stubs.`);
      return out;
    }

    const skillStore = new SkillStore(dataDir);
    let syncResult;
    if (!opts.dryRun) {
      updated = await skillStore.updateMeta(slug, { pinned });
      if (!updated) throw new Error(`Skill "${slug}" not found in ${dataDir}.`);
      syncResult = await syncLocalSkillStubs(skillStore, { home, env, dryRun: false });
    } else {
      const currentSkills = await skillStore.list();
      const found = currentSkills.find((s) => s && (s.id === slug || s.slug === slug));
      if (!found) throw new Error(`Skill "${slug}" not found in ${dataDir}.`);
      updated = { ...found, pinned };
      const simulated = currentSkills.map((s) => (s === found ? updated : s));
      syncResult = await syncPinnedSkillStubs(simulated, { home, env, dryRun: true });
    }
    const out = {
      ok: true,
      ...(opts.dryRun ? { dryRun: true } : {}),
      skill: { id: updated.id, name: updated.name, pinned: Boolean(updated.pinned) },
      sync: syncResult,
    };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else if (opts.dryRun) {
      log(`Dry run: would ${sub} skill "${updated.id}".`);
      log(`Would sync ${syncResult.pinned.length} pinned stub(s) into ${syncResult.targets.length} agent skill folder(s).`);
    } else {
      log(`${pinned ? 'Pinned' : 'Unpinned'} skill "${updated.id}".`);
      log(`Synced ${syncResult.pinned.length} pinned stub(s) into ${syncResult.targets.length} agent skill folder(s).`);
    }
    return out;
  }

  if (sub === 'sync') {
    let result;
    if (opts.urlSpecified) {
      const cookie = await ownerCookie(fetchImpl, baseUrl, env);
      const token = opts.token || env.LOOP_HUB_TOKEN || env.LOOP_TOKEN || '';
      const res = await fetchImpl(`${baseUrl}/api/skills`, {
        headers: {
          ...(cookie ? { Cookie: cookie } : {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !Array.isArray(data.skills)) {
        throw new Error(data?.error || `Failed to load skills from ${baseUrl} (HTTP ${res.status}).`);
      }
      result = await syncPinnedSkillStubs(data.skills, { home, env, dryRun: opts.dryRun, includeAllUser: opts.all });
    } else {
      const skillStore = new SkillStore(dataDir);
      result = await syncLocalSkillStubs(skillStore, { home, env, dryRun: opts.dryRun, includeAllUser: opts.all });
    }
    if (opts.json) {
      log(JSON.stringify(result, null, 2));
    } else {
      log(`${opts.dryRun ? '[dry-run] ' : ''}Synced ${result.pinned.length} Loop skill stub(s) in ${result.stubsDir}:`);
      if (result.pinned.length === 0) {
        log('  (none pinned — run `loop skills pin <slug>` or pass `pinned: true` in `loop__save`)');
      } else {
        for (const slug of result.pinned) log(`  - ${slug}`);
      }
      if (result.removed.length) log(`Removed unpinned stub(s): ${result.removed.join(', ')}`);
      log(`Target folders (${result.targets.length}): ${result.targets.map((t) => t.dir).join(', ')}`);
    }
    return result;
  }

  if (sub === 'list') {
    let skills;
    if (opts.urlSpecified) {
      const cookie = await ownerCookie(fetchImpl, baseUrl, env);
      const token = opts.token || env.LOOP_HUB_TOKEN || env.LOOP_TOKEN || '';
      const res = await fetchImpl(`${baseUrl}/api/skills`, {
        headers: {
          Accept: 'application/json',
          ...(cookie ? { Cookie: cookie } : {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !Array.isArray(data.skills)) {
        throw new Error(data?.error || `Failed to load skills from ${baseUrl} (HTTP ${res.status}).`);
      }
      skills = data.skills.filter((s) => s && !s.bundled);
    } else {
      const skillStore = new SkillStore(dataDir);
      skills = (await skillStore.list()).filter((s) => s && !s.bundled);
    }
    if (opts.json) {
      log(JSON.stringify({ ok: true, skills: skills.map((s) => ({ id: s.id, name: s.name, pinned: Boolean(s.pinned), description: s.description || '' })) }, null, 2));
    } else if (skills.length === 0) {
      log(opts.urlSpecified ? `No user skills found on ${baseUrl}.` : `No user skills found in ${dataDir}.`);
    } else {
      for (const s of skills) {
        log(`${s.pinned ? '* ' : '  '}${s.id} — ${s.description || s.name}`);
      }
    }
    return { ok: true, skills };
  }

  throw new Error(usage);
}

async function readStdinText() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  return Buffer.concat(chunks).toString('utf8');
}

/** `loop profile export <id> [--json]` | `loop profile import <file-or-link> [--dry-run] [--json]` */
async function runProfileCommand(opts, { fetchImpl, log, env, baseUrl }) {
  const usage = 'Usage: loop profile export <id> [--json] | loop profile import <file-or-link> [--dry-run] [--json]';
  const sub = String(opts.rest[0] || '').toLowerCase();
  const cookie = await ownerCookie(fetchImpl, baseUrl, env);
  const authHeaders = {
    Accept: 'application/json',
    ...(cookie ? { Cookie: cookie } : {}),
  };

  if (sub === 'export') {
    const profileId = String(opts.rest[1] || opts.profile || '').trim();
    if (!profileId) throw new Error(usage);
    const res = await fetchImpl(`${baseUrl}/api/profiles/${encodeURIComponent(profileId)}/export`, {
      method: 'GET',
      headers: authHeaders,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      throw new Error(`${data?.error || 'Only the owner can export a Profile.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
    }
    if (!res.ok) throw new Error(data?.error || `Profile export failed (HTTP ${res.status}).`);
    if (opts.json) {
      log(JSON.stringify(data, null, 2));
    } else {
      log(String(data.prompt || JSON.stringify(data.bundle || data, null, 2)));
    }
    return { ok: true, ...data };
  }

  if (sub === 'import') {
    const target = String(opts.rest[1] || '').trim();
    if (!target) throw new Error(usage);
    let payload;
    const isLink = /^(?:https?:\/\/|#?install=|v1\.)/i.test(target);
    if (isLink) {
      payload = { link: target };
    } else {
      const rawText = target === '-' ? await readStdinText() : await readFile(target, 'utf8');
      const trimmed = rawText.trim();
      if (trimmed.startsWith('{')) {
        let parsed = null;
        try { parsed = JSON.parse(trimmed); } catch { parsed = null; }
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          payload = { bundle: parsed.bundle && typeof parsed.bundle === 'object' ? parsed.bundle : parsed };
        } else {
          payload = { text: rawText };
        }
      } else {
        payload = { text: rawText };
      }
    }
    const route = opts.dryRun ? '/api/profiles/import/preview' : '/api/profiles/import';
    const res = await fetchImpl(`${baseUrl}${route}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      throw new Error(`${data?.error || 'Only the owner can import a Profile.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
    }
    if (!res.ok) throw new Error(data?.error || `Profile import failed (HTTP ${res.status}).`);
    if (opts.json) {
      log(JSON.stringify(data, null, 2));
    } else if (opts.dryRun) {
      const name = data.profile?.name || data.profile?.id || 'Profile';
      const items = Array.isArray(data.items) ? data.items : [];
      const flags = Array.isArray(data.flags) ? data.flags : [];
      log(`Dry run — Profile "${name}" (${items.length} connection(s), ${Array.isArray(data.skills) ? data.skills.length : 0} skill(s))`);
      for (const item of items) {
        log(`  - ${item.name || item.ref}: ${item.action || item.status || item.kind}`);
      }
      for (const flag of flags) {
        log(`  ! [${flag.level || 'warn'}] ${flag.message || flag.code}`);
      }
    } else {
      const p = data.profile || {};
      log(`${data.resumed ? 'Resumed' : 'Imported'} Profile "${p.name || p.id || 'profile'}" (${p.id || ''}).`);
    }
    return { ok: true, ...data };
  }

  throw new Error(usage);
}

/** `loop defaults [list | set <job> <target> [--profile <p>] [--note <n>] | delete <id>] [--profile <p>] [--json]` */
async function runDefaultsCommand(opts, { fetchImpl, log, env, baseUrl }) {
  const usage = 'Usage: loop defaults [list | set <job> <target> [--profile <p>] [--note <n>] | delete <id>] [--profile <p>] [--json]';
  const sub = String(opts.rest[0] || 'list').toLowerCase();
  const cookie = await ownerCookie(fetchImpl, baseUrl, env);
  const authHeaders = {
    Accept: 'application/json',
    ...(cookie ? { Cookie: cookie } : {}),
  };

  if (sub === 'list') {
    const qs = opts.profile ? `?profile=${encodeURIComponent(opts.profile)}` : '';
    const res = await fetchImpl(`${baseUrl}/api/defaults${qs}`, { method: 'GET', headers: authHeaders });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      throw new Error(`${data?.error || 'Only the owner can read Job Defaults.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
    }
    if (!res.ok) throw new Error(data?.error || `Failed to load Job Defaults (HTTP ${res.status}).`);
    if (opts.json) {
      log(JSON.stringify(data, null, 2));
    } else {
      const rows = Array.isArray(data.effective) ? data.effective : (Array.isArray(data.defaults) ? data.defaults : []);
      if (rows.length === 0) {
        log('No Job Defaults configured.');
      } else {
        for (const d of rows) {
          const scope = d.profile ? ` [${d.profile}]` : '';
          const note = d.note ? ` — ${d.note}` : '';
          log(`${d.id}: ${d.job} -> ${d.target}${scope}${note}`);
        }
      }
    }
    return { ok: true, ...data };
  }

  if (sub === 'set') {
    const job = String(opts.rest[1] || '').trim();
    const target = String(opts.rest[2] || '').trim();
    if (!job || !target) throw new Error(usage);
    const body = {
      job,
      target,
      ...(opts.profile ? { profile: opts.profile } : {}),
      ...(opts.note ? { note: opts.note } : {}),
    };
    const res = await fetchImpl(`${baseUrl}/api/defaults`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      throw new Error(`${data?.error || 'Only the owner can save Job Defaults.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
    }
    if (!res.ok) throw new Error(data?.error || `Failed to save Job Default (HTTP ${res.status}).`);
    if (opts.json) log(JSON.stringify(data, null, 2));
    else log(`Saved default: ${job} -> ${target}${opts.profile ? ` [${opts.profile}]` : ''}.`);
    return { ok: true, ...data };
  }

  if (sub === 'delete' || sub === 'remove' || sub === 'rm') {
    const id = String(opts.rest[1] || '').trim();
    if (!id) throw new Error(usage);
    const res = await fetchImpl(`${baseUrl}/api/defaults/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: authHeaders,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 || res.status === 403) {
      throw new Error(`${data?.error || 'Only the owner can delete Job Defaults.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
    }
    if (!res.ok) throw new Error(data?.error || `Failed to delete Job Default "${id}" (HTTP ${res.status}).`);
    if (opts.json) log(JSON.stringify(data, null, 2));
    else log(`Removed Job Default "${id}".`);
    return { ok: true, ...data };
  }

  throw new Error(usage);
}

/** `loop capability-map [--profile <p>] [--agent <id>] [--json]` */
async function runCapabilityMapCommand(opts, { fetchImpl, log, env, baseUrl }) {
  const params = new URLSearchParams();
  if (opts.profile) params.set('profile', String(opts.profile));
  if (opts.agent) params.set('agent', String(opts.agent));
  const qs = params.toString() ? `?${params.toString()}` : '';
  const cookie = await ownerCookie(fetchImpl, baseUrl, env);
  const res = await fetchImpl(`${baseUrl}/api/capability-map${qs}`, {
    method: 'GET',
    headers: { Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 || res.status === 403) {
    throw new Error(`${data?.error || 'Only the owner can read the Capability Map.'} Set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.`);
  }
  if (!res.ok) throw new Error(data?.error || `Capability Map request failed (HTTP ${res.status}).`);
  if (opts.json) {
    log(JSON.stringify(data, null, 2));
  } else {
    log(data.text || '(empty capability map)');
    log('');
    log(`Profile: ${data.profile || 'all'} | ${data.charCount || 0}/${data.maxChars || 760} chars | ${data.defaultsNamed || 0}/${Array.isArray(data.defaults) ? data.defaults.length : 0} job defaults shown`);
  }
  return { ok: true, ...data };
}

// The key file of the Loop on this computer (lib/loop-connect.mjs LOCAL_CLI_KEY_FILE): it proves to that Loop
// that this command runs on this computer, so the command needs no owner password. '' when there is none.
async function localCliKey(env) {
  try {
    const key = (await readFile(path.join(env.LOOP_HUB_DATA || defaultDataDir(), 'local-cli.key'), 'utf8')).trim();
    return /^lcl_[A-Za-z0-9_-]{43}$/.test(key) ? key : '';
  } catch {
    return '';
  }
}

async function localLoopHealthy(fetchImpl, port) {
  try {
    const res = await fetchImpl(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(1500) });
    if (!res.ok) return false;
    const body = await res.json().catch(() => null);
    return body?.app === 'loop-hub' && body?.ok === true;
  } catch {
    return false;
  }
}

const xmlText = (value) => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

// Starts the Loop on this computer in the background when it does not run. On macOS it becomes a service that
// starts at each login (launchd, `local.loop-gateway`); a service that is already there is only started. On
// other systems Loop runs until the computer restarts. Returns { started, service }.
async function ensureLocalLoopRuns({ fetchImpl, log, env, port, home, serverDir, loopHome }) {
  if (await localLoopHealthy(fetchImpl, port)) return { started: false };
  const logFile = path.join(loopHome, 'loop.log');
  await mkdir(loopHome, { recursive: true });
  let service = false;
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (process.platform === 'darwin' && uid !== null) {
    const plist = path.join(home, 'Library', 'LaunchAgents', 'local.loop-gateway.plist');
    if (!existsSync(plist)) {
      await mkdir(path.dirname(plist), { recursive: true });
      const text = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0"><dict>',
        '  <key>Label</key><string>local.loop-gateway</string>',
        `  <key>ProgramArguments</key><array><string>${xmlText(process.execPath)}</string><string>${xmlText(path.join(serverDir, 'server.mjs'))}</string></array>`,
        `  <key>WorkingDirectory</key><string>${xmlText(serverDir)}</string>`,
        '  <key>RunAtLoad</key><true/>',
        '  <key>KeepAlive</key><true/>',
        `  <key>EnvironmentVariables</key><dict><key>PATH</key><string>${xmlText(env.PATH || '/usr/local/bin:/usr/bin:/bin')}</string><key>LOOP_HUB_PORT</key><string>${xmlText(port)}</string></dict>`,
        `  <key>StandardOutPath</key><string>${xmlText(logFile)}</string>`,
        `  <key>StandardErrorPath</key><string>${xmlText(logFile)}</string>`,
        '</dict></plist>',
        '',
      ].join('\n');
      await writeFile(plist, text, { mode: 0o644 });
    }
    const loaded = spawnSync('launchctl', ['print', `gui/${uid}/local.loop-gateway`], { stdio: 'ignore' }).status === 0;
    const res = loaded
      ? spawnSync('launchctl', ['kickstart', `gui/${uid}/local.loop-gateway`], { stdio: 'ignore' })
      : spawnSync('launchctl', ['bootstrap', `gui/${uid}`, plist], { stdio: 'ignore' });
    service = res.status === 0;
  }
  if (!service) {
    const { openSync } = await import('node:fs');
    const out = openSync(logFile, 'a');
    const child = spawn(process.execPath, [path.join(serverDir, 'server.mjs')], {
      cwd: serverDir,
      detached: true,
      stdio: ['ignore', out, out],
      env: { ...env, LOOP_HUB_PORT: String(port) },
    });
    child.unref();
  }
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    if (await localLoopHealthy(fetchImpl, port)) {
      log(service
        ? `Loop runs on this computer now, and starts at each login (http://127.0.0.1:${port}/).`
        : `Loop runs on this computer now (http://127.0.0.1:${port}/). After a restart of the computer, run \`loop start\`.`);
      return { started: true, service };
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`Loop did not start on port ${port}. Read ${logFile}, or set LOOP_HUB_PORT to a free port and run this command again.`);
}

async function fetchLocalConnectStatus(fetchImpl, localBase, env) {
  const cookie = await ownerCookie(fetchImpl, localBase, env).catch(() => '');
  const cliKey = await localCliKey(env);
  const headers = { ...(cookie ? { Cookie: cookie } : {}), ...(cliKey ? { 'X-Loop-Local-Key': cliKey } : {}) };
  for (const route of ['/api/local/connect/status', '/api/local/connect']) {
    try {
      const res = await fetchImpl(`${localBase}${route}`, {
        headers,
        signal: AbortSignal.timeout(2000),
      });
      if (res.status === 404) continue;
      if (!res.ok) return null;
      return await res.json().catch(() => null);
    } catch {
      return null;
    }
  }
  return null;
}

function summarizeImportSection(section) {
  if (typeof section === 'number') return section > 0 ? [`${section}`] : [];
  if (Array.isArray(section)) return section.length > 0 ? [`${section.length}`] : [];
  if (!section || typeof section !== 'object') return [];
  const parts = [];
  for (const [key, val] of Object.entries(section)) {
    if (typeof val === 'number' && val > 0) parts.push(`${key}: ${val}`);
    else if (Array.isArray(val) && val.length > 0) parts.push(`${key}: ${val.length}`);
  }
  return parts;
}

function printImportSummary(log, data, dryRun) {
  const prefix = dryRun ? '[dry-run] ' : '';
  const importedParts = summarizeImportSection(data?.imported ?? data?.counts?.imported ?? data?.summary?.imported);
  const skippedRaw = data?.skipped ?? data?.collisions ?? data?.counts?.skipped ?? data?.summary?.skipped;
  const skippedParts = summarizeImportSection(skippedRaw);

  if (importedParts.length > 0) {
    log(`${prefix}Import to Loop Cloud (${dryRun ? 'would import' : 'imported'}): ${importedParts.join(', ')}`);
  } else {
    log(`${prefix}Import to Loop Cloud: no new items to import.`);
  }

  if (skippedParts.length > 0) {
    log(`${prefix}Skipped collisions: ${skippedParts.join(', ')}`);
    const collisionItems = Array.isArray(data?.collisions)
      ? data.collisions
      : Array.isArray(data?.skipped)
        ? data.skipped
        : [];
    for (const item of collisionItems.slice(0, 20)) {
      if (typeof item === 'string') {
        log(`  - ${item}`);
      } else if (item && typeof item === 'object') {
        const label = item.key || item.name || item.id || item.slug || item.type || 'item';
        const reason = item.reason || item.message || 'already exists in Loop Cloud';
        log(`  - ${label}: ${reason}`);
      }
    }
  }
}

/**
 * `loop pair <CODE> [--cloud <url>] [--name <device-name>] [--import] [--dry-run] [--port <port>] [--json]`
 * Pairs Local Loop Hub with Loop Cloud and optionally imports local data to Loop Cloud.
 */
async function runPairCommand(opts, { fetchImpl, log, env, port, findPortOwner = () => null, home = os.homedir(), serverDir = null, loopHome = null, startImpl = null }) {
  const usage = 'Usage: loop pair <CODE> [--cloud <url>] [--name <device-name>] [--import] [--dry-run] [--port <port>] [--start]';
  const code = String(opts.rest[0] || '').trim();
  if (!code) throw new Error(usage);

  // --start: Loop must run on this computer before it can pair. The one-line installer uses it.
  if (opts.startLocal && !opts.dryRun && serverDir) {
    await (startImpl || ensureLocalLoopRuns)({ fetchImpl, log, env, port, home, serverDir, loopHome: loopHome || path.join(home, '.loop') });
  }

  const cloudUrl = String(opts.cloud || (opts.urlSpecified ? opts.url : DEFAULT_ORIGIN)).trim().replace(/\/+$/, '');
  const deviceName = String(opts.name || os.hostname() || 'This Computer').trim();
  const localBase = `http://127.0.0.1:${port}`;

  // Pairing talks to the Local Loop: make sure that the program on its port is Loop before a sign-in goes there.
  const localProbe = await probeLocalLoop(fetchImpl, port, { findOwner: findPortOwner });
  if (localProbe.state === 'other') throw new Error(portConflictMessage(port, localProbe));

  let cookie = '';
  try {
    cookie = await ownerCookie(fetchImpl, localBase, env);
  } catch (err) {
    throw new Error(err?.message || 'Owner sign-in failed.');
  }
  // The key file of the Loop on this computer proves that this command runs here. A Loop that started a
  // moment ago writes it in its first seconds.
  let cliKey = await localCliKey(env);
  for (let waited = 0; !cliKey && !cookie && opts.startLocal && waited < 20; waited += 1) {
    await new Promise((resolve) => setTimeout(resolve, 250));
    cliKey = await localCliKey(env);
  }
  const authHeaders = {
    'Content-Type': 'application/json',
    ...(cookie ? { Cookie: cookie } : {}),
    ...(cliKey ? { 'X-Loop-Local-Key': cliKey } : {}),
  };

  if (opts.dryRun) {
    let importResult = null;
    if (opts.importToCloud) {
      let statusRes = null;
      try {
        statusRes = await fetchImpl(`${localBase}/api/local/connect/status`, { headers: authHeaders });
      } catch {
        throw new Error(
          `Could not reach Local Loop Hub at ${localBase}. Start Local Loop with \`loop start\` (or pass \`--port <port>\`), then run \`loop pair\` again.`,
        );
      }
      const statusData = await statusRes.json().catch(() => ({}));
      if (statusRes.ok && (statusData?.linked || statusData?.paired)) {
        const importRes = await fetchImpl(`${localBase}/api/local/connect/import-to-cloud`, {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({ dryRun: true }),
        });
        const importData = await importRes.json().catch(() => ({}));
        if (!importRes.ok) {
          throw new Error(importData?.error || `Import preview failed (HTTP ${importRes.status}).`);
        }
        importResult = importData;
      }
    }
    const out = {
      ok: true,
      dryRun: true,
      pairing: { dryRun: true, wouldLink: true, cloudUrl, deviceName },
      ...(importResult ? { import: importResult } : {}),
    };
    if (opts.json) {
      log(JSON.stringify(out, null, 2));
    } else {
      log(`Dry run: would pair "${deviceName}" with Loop Cloud (${cloudUrl}). No changes were made.`);
      if (importResult) {
        printImportSummary(log, importResult, true);
      } else if (opts.importToCloud) {
        log('Dry run: pair first without --dry-run to preview the Loop Cloud import diff.');
      }
    }
    return out;
  }

  let linkRes;
  try {
    linkRes = await fetchImpl(`${localBase}/api/local/connect/link`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ cloudUrl, code, deviceName }),
    });
  } catch {
    throw new Error(
      `Could not reach Local Loop Hub at ${localBase}. Start Local Loop with \`loop start\` (or pass \`--port <port>\`), then run \`loop pair\` again.`,
    );
  }

  const linkData = await linkRes.json().catch(() => ({}));
  if (linkRes.status === 404) {
    throw new Error(
      `Local pairing endpoint (/api/local/connect/link) is unavailable at ${localBase}. Local Loop Hub may be running in hosted mode (LOOP_HOSTED=1). Restart Local Loop without LOOP_HOSTED=1 (or pass --port <port> for your local Loop Hub), then try again.`,
    );
  }
  if (linkRes.status === 401 || linkRes.status === 403) {
    throw new Error(
      `${linkData?.error || 'Local Loop Hub refused pairing.'} Set LOOP_OWNER_PASSWORD or LOOP_OWNER_COOKIE if your local Loop Hub has a password.`,
    );
  }
  if (!linkRes.ok) {
    throw new Error(linkData?.error || `Pairing failed (HTTP ${linkRes.status}).`);
  }

  const pairedCloudUrl = String(linkData?.cloudUrl || cloudUrl).replace(/\/+$/, '');
  const pairedDeviceName = String(linkData?.deviceName || deviceName);

  let importResult = null;
  if (opts.importToCloud || opts.dryRun) {
    let importRes;
    try {
      importRes = await fetchImpl(`${localBase}/api/local/connect/import-to-cloud`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ dryRun: Boolean(opts.dryRun) }),
      });
    } catch {
      throw new Error(`Paired with ${pairedCloudUrl}, but lost connection to Local Loop Hub at ${localBase} during import.`);
    }
    const importData = await importRes.json().catch(() => ({}));
    if (importRes.status === 404) {
      throw new Error(
        `Paired with ${pairedCloudUrl}, but /api/local/connect/import-to-cloud is unavailable on ${localBase}. Update or restart Local Loop Hub to import local data.`,
      );
    }
    if (!importRes.ok) {
      throw new Error(importData?.error || `Import to Loop Cloud failed (HTTP ${importRes.status}).`);
    }
    importResult = importData;
  }

  const out = {
    ok: true,
    pairing: linkData,
    ...(importResult ? { import: importResult } : {}),
  };

  if (opts.json) {
    log(JSON.stringify(out, null, 2));
  } else {
    log(`Paired "${pairedDeviceName}" with Loop Cloud (${pairedCloudUrl}).`);
    if (importResult) {
      printImportSummary(log, importResult, Boolean(opts.dryRun));
    }
    log(`Next step: open ${pairedCloudUrl} and connect the agents of this computer there, or run \`loop connect\` here.`);
  }
  return out;
}

const HOOKABLE_AGENTS = Object.freeze(['claude-code', 'codex', 'antigravity', 'gemini']);

export function resolveInstallMcpUrl(rawUrl) {
  const value = String(rawUrl || '').trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`Invalid --url "${rawUrl}". Use https://useloop.sh or http://127.0.0.1:8799/mcp.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Loop MCP URL must not contain embedded credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new Error('Loop MCP URL must use https:// (or http:// on loopback).');
  }
  const cleanPath = (parsed.pathname || '').replace(/\/+$/, '');
  if (!cleanPath || cleanPath === '/') {
    return `${parsed.origin}/mcp${parsed.search}`;
  }
  return `${parsed.origin}${cleanPath}${parsed.search}`;
}

/** True when the MCP endpoint is a Loop on another computer (a hosted Loop); false for a Loop on this one. */
function isHostedEndpoint(mcpUrl) {
  try {
    return !isLoopbackHost(new URL(String(mcpUrl || '')).hostname);
  } catch {
    return false;
  }
}

// The origin of the Loop Cloud that the Local Loop on this computer is paired with, or null.
function pairedCloudOrigin(connectStatus) {
  if (!connectStatus || !(connectStatus.linked || connectStatus.paired) || !connectStatus.cloudUrl) return null;
  try {
    return new URL(String(connectStatus.cloudUrl)).origin;
  } catch {
    return null;
  }
}

/**
 * Which Loop gives the skill and the hooks of `loop`:
 *   'install'  the Loop install on this computer, when the endpoint is that Local Loop or the Loop Cloud that it
 *              is paired with. Its server keeps those hooks current at each start.
 *   'release'  the released agent files of a hosted Loop, when no Loop on this computer serves the endpoint.
 *              A checkout that only runs a development server beside it (`loop-dev`) is not the owner.
 */
async function agentFilesOwner({ mcpUrl, urlSource, env, port, fetchImpl, connectStatus = undefined }) {
  if (!isHostedEndpoint(mcpUrl)) return 'install';
  if (urlSource === 'paired') return 'install';
  const status = connectStatus === undefined
    ? await fetchLocalConnectStatus(fetchImpl, `http://127.0.0.1:${port}`, env)
    : connectStatus;
  const origin = pairedCloudOrigin(status);
  return origin && origin === new URL(mcpUrl).origin ? 'install' : 'release';
}

// The endpoints that the installed agents have for one server name: one row for each different endpoint.
function configuredEndpoints(detected) {
  const rows = new Map();
  for (const agent of Array.isArray(detected) ? detected : []) {
    if (!agent?.installed || !agent.configuredUrl) continue;
    const key = normalizeEndpointForMatch(agent.configuredUrl) || agent.configuredUrl;
    if (!rows.has(key)) rows.set(key, { url: agent.configuredUrl, agents: [] });
    rows.get(key).agents.push(agent.name);
  }
  return [...rows.values()];
}

const ENDPOINT_SOURCE_TEXT = Object.freeze({
  flag: 'from --url',
  paired: 'the Loop Cloud that this Local Loop is paired with',
  config: 'already in your agent configs',
  local: 'the Local Loop on this computer',
});

/**
 * The MCP endpoint that a server name stands for when no --url is given:
 *   1. `loop` on a paired Local Loop: the paired Loop Cloud.
 *   2. The endpoint that the installed agents already have for the name, when they agree. (An entry for a
 *      Local Loop follows a stated port: --port or $LOOP_HUB_PORT.)
 *   3. The Local Loop on this computer.
 * An implied endpoint thus never moves an entry that exists. With (3) alone, a bare `loop install` on a
 * computer with `loop` on a hosted Loop and an unpaired Local Loop for development pointed every agent at
 * the development server. When the agents disagree, `url` is null and `candidates` lists what they have.
 */
async function resolveLoopEndpoint({ serverName, home, env, port, portStated = false, fetchImpl, connectStatus = undefined }) {
  const localBase = `http://127.0.0.1:${port}`;
  // `connectStatus` in the result is the pairing state that this call read (undefined when it read none), so
  // the caller does not ask the Local Loop a second time.
  let status = connectStatus;
  if (serverName === 'loop') {
    if (status === undefined) status = await fetchLocalConnectStatus(fetchImpl, localBase, env);
    if (pairedCloudOrigin(status)) {
      return { url: `${String(status.cloudUrl).replace(/\/+$/, '')}/mcp`, source: 'paired', candidates: [], connectStatus: status };
    }
  }
  const candidates = configuredEndpoints(await detectInstallableAgents({ home, env, serverName }).catch(() => []));
  if (candidates.length > 1) return { url: null, source: 'conflict', candidates, connectStatus: status };
  if (candidates.length === 1) {
    let url = candidates[0].url;
    let source = 'config';
    try {
      // A stated port (--port or $LOOP_HUB_PORT) says where the Local Loop is. It moves an entry that points
      // at a Local Loop on another port. It never moves an entry that points at a hosted Loop.
      const parsed = new URL(url);
      const entryPort = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
      if (portStated && isLoopbackHost(parsed.hostname) && entryPort !== Number(port)) {
        parsed.port = String(port);
        url = parsed.toString();
        source = 'local';
      }
      url = resolveInstallMcpUrl(url);
    } catch {
      // An entry that Loop would not write itself: show it as it is; a write validates it again.
    }
    return { url, source, candidates, connectStatus: status };
  }
  return { url: `${localBase}/mcp`, source: 'local', candidates, connectStatus: status };
}

/**
 * Makes sure that the released agent files of a hosted Loop (hook, session-start.json, skill) are on this
 * computer in `<LOOP_HOME>/agent-files`, for the origin of the endpoint. Downloads them (SHA-256 checked) when
 * they are missing, belong to another origin, or are older than the release. It never uses the files of a
 * checkout instead: those change with each edit and do not update themselves.
 */
async function ensureReleaseAgentFiles({ origin, home, env, fetchImpl, dryRun }) {
  const dir = releaseAgentFilesDir({ home, env });
  const hookFile = path.join(dir, 'loop-hook.mjs');
  const skillFile = path.join(dir, 'skills', 'loop', 'SKILL.md');
  const onDisk = async () => ({
    hook: await stat(hookFile).then((s) => s.isFile(), () => false),
    skill: await stat(skillFile).then((s) => s.isFile(), () => false),
  });
  let state = null;
  try {
    state = JSON.parse(await readFile(path.join(dir, 'release.json'), 'utf8'));
  } catch {
    state = null;
  }
  const before = await onDisk();
  const usable = before.hook && before.skill && state?.origin === origin;
  const base = { source: 'release', dir, origin, hookFile, release: state?.release || null };
  const unreachable = (message) => (usable
    ? { ...base, ...before, ok: true, action: 'keep', warning: `Could not check ${origin} for newer agent files (${message}).` }
    : { ...base, hook: false, skill: false, ok: false, action: 'error', error: `Could not get the Loop agent files from ${origin} (${message}).` });

  let check;
  try {
    check = await syncStandaloneAgentFiles({ baseOrigin: origin, home, env, fetchImpl, checkOnly: true });
  } catch (err) {
    return unreachable(err?.message || String(err));
  }
  const release = check.latestRelease || base.release;
  if (usable && !check.updateAvailable) return { ...base, ...before, ok: true, action: 'keep', release };
  if (dryRun) return { ...base, hook: true, skill: true, ok: true, action: usable ? 'update' : 'download', release };
  try {
    await syncStandaloneAgentFiles({ baseOrigin: origin, home, env, fetchImpl, linkSkills: false, installHooks: false });
  } catch (err) {
    return unreachable(err?.message || String(err));
  }
  return { ...base, ...(await onDisk()), ok: true, action: usable ? 'updated' : 'downloaded', release };
}

// One row for each agent from installAgentHooks, with the same action words as the MCP and skill tables.
function hookRows(results) {
  const ACTION = { unchanged: 'keep', 'would-update': 'update', skipped: 'skip' };
  return (Array.isArray(results) ? results : []).map((r) => ({
    id: r.id,
    label: r.label,
    file: r.file,
    status: r.status,
    action: ACTION[r.status] || r.status,
    reason: r.reason || r.change || (r.status === 'unchanged' ? 'already installed' : ''),
  }));
}

function padCol(text, width) {
  const s = String(text ?? '');
  return s.length >= width ? `${s}  ` : `${s}${' '.repeat(width - s.length)}`;
}

function hasConfiguredServerEntry(agent) {
  return Boolean(
    agent && (
      agent.configuredUrl ||
      agent.connected ||
      agent.configuredWithoutToken ||
      agent.endpointMismatch ||
      (Array.isArray(agent.extraLoopEntries) && agent.extraLoopEntries.length > 0)
    ),
  );
}

function printInstallTable(log, rows, headers = ['AGENT', 'ACTION', 'PATH']) {
  const nameWidth = Math.max(headers[0].length, ...rows.map((r) => String(r.label || '').length)) + 2;
  const actionWidth = Math.max(headers[1].length, ...rows.map((r) => String(r.action || '').length)) + 2;
  log(`  ${padCol(headers[0], nameWidth)}${padCol(headers[1], actionWidth)}${headers[2]}`);
  for (const row of rows) {
    const note = row.note ? `  (${row.note})` : '';
    log(`  ${padCol(row.label, nameWidth)}${padCol(row.action, actionWidth)}${row.path || ''}${note}`);
  }
}

/**
 * `loop install [--all] [--url <mcp-url>] [--name <server-name>] [--agents <a,b>] [--oauth] [--token <loop_...>] [--no-files] [--unify-scopes] [--force] [--dry-run] [--json] [--remove]`
 * One-call multi-agent installer for Loop MCP configs, canonical SKILL.md, and agent hooks.
 */
async function runInstallCommand(opts, { fetchImpl, log, home, env, port, portStated = false, activeDir, findPortOwner = () => null }) {
  if (opts.help) {
    log('Loop Install — configure Loop MCP, canonical skill, and hooks across local AI agents in one call.');
    log('');
    log('Usage: loop install [options]');
    log('  --all                       Target all detected installed agents (default when --agents is omitted)');
    log('  --url <mcp-url>             Loop MCP endpoint URL (preserves non-root paths; appends /mcp to origin).');
    log('                              Default: the paired Loop Cloud, else the URL that your agents already have');
    log('                              for this name, else the Local Loop. A default never moves an existing entry.');
    log('  --name, --server-name <id>  MCP server key name (default: loop; non-loop names skip skills and hooks)');
    log('  --agents <a,b>              Comma-separated agent ids (e.g. muse,prime-agent,claude-code,codex,cursor,antigravity)');
    log('  --oauth                     Use OAuth MCP entries without a static token (default unless --token is set)');
    log('  --token <loop_...>          Write a static Loop bearer token instead of OAuth');
    log('  --no-files                  Skip canonical SKILL.md and agent hook installation');
    log('  --unify-scopes              Also update matching project-scoped MCP entries (e.g. Claude Code projects)');
    log('  --force                     Overwrite existing non-Loop skill files and rewrite unchanged MCP entries');
    log('  --dry-run                   Preview planned MCP, skill, and hook changes without modifying files');
    log('  --remove                    Remove the named server entry from targeted agents (for "loop": its hook and skill link too)');
    log('  --port <port>               Local Loop port when auto-detecting URL (default: 8799 or $LOOP_HUB_PORT).');
    log('                              It moves an entry for a Local Loop to that port, never an entry for a hosted Loop.');
    log('  --json                      Print machine-readable JSON output');
    log('');
    log('The skill and the hooks belong to "loop" only. A hosted Loop gives its released files (~/.loop/agent-files).');
    log('A Local Loop, also one that is paired with Loop Cloud, gives the files of its own install.');
    log('Another name, such as loop-dev, adds only an MCP entry.');
    log('');
    log('Examples:');
    log('  loop install                                               Repair "loop" on the endpoint that it has now');
    log('  loop install --url https://useloop.sh                      Point "loop" at a hosted Loop');
    log('  loop install --name loop-dev --url http://127.0.0.1:8799   Add a development Loop beside it');
    log('  loop install --name loop-dev --remove                      Remove the development entry');
    return { ok: true, command: 'install', help: true };
  }

  const serverName = String(opts.serverName || opts.name || 'loop').trim() || 'loop';
  const token = opts.token ? String(opts.token).trim() : null;
  const remove = Boolean(opts.remove);
  const dryRun = Boolean(opts.dryRun);
  const oauth = remove ? false : !token;
  const requestedAgents = (!opts.all && Array.isArray(opts.agents) && opts.agents.length > 0) ? opts.agents : null;

  let mcpUrl = null;
  let urlSource = null;
  let connectStatus; // The pairing state of the Local Loop: undefined until something reads it.
  if (opts.urlSpecified) {
    mcpUrl = resolveInstallMcpUrl(opts.url);
    urlSource = 'flag';
  } else if (!remove) {
    const resolved = await resolveLoopEndpoint({ serverName, home, env, port, portStated, fetchImpl });
    connectStatus = resolved.connectStatus;
    if (!resolved.url) {
      const found = resolved.candidates.map((c) => `${c.url} (${c.agents.join(', ')})`).join('; ');
      throw new Error(`Your agents do not agree on the "${serverName}" endpoint: ${found}. Give the one that you want with --url.`);
    }
    mcpUrl = resolved.url;
    urlSource = resolved.source;
  }
  // An endpoint on this computer: the program on that port must be Loop. Another local program can hold the
  // port, and each agent would then get an entry that never works. An endpoint that nobody stated stops
  // here; one that the user stated or that the agents have already gets a warning.
  if (mcpUrl && !remove) {
    let local = null;
    try {
      const parsed = new URL(mcpUrl);
      if (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname)) local = Number(parsed.port || 80);
    } catch {
      local = null;
    }
    if (local) {
      const probe = await probeLocalLoop(fetchImpl, local, { findOwner: findPortOwner });
      if (probe.state === 'other') {
        const message = portConflictMessage(local, probe);
        if (urlSource === 'local') throw new Error(`${message} Nothing was changed.`);
        log(`Warning: ${message}`);
      }
    }
  }

  let mcp = [];
  let files = null;
  let skills = null;
  let hooks = null;

  if (remove) {
    const detected = await detectInstallableAgents({ home, env, serverName });
    let targeted;
    if (requestedAgents) {
      const wanted = new Set(requestedAgents);
      targeted = detected.filter((a) => wanted.has(a.id));
      if (targeted.length === 0) {
        throw new Error(`No matching agents found for --agents=${requestedAgents.join(',')}.`);
      }
    } else {
      targeted = detected.filter((a) => a.installed || hasConfiguredServerEntry(a));
    }

    for (const target of targeted) {
      const configured = hasConfiguredServerEntry(target);
      if (dryRun) {
        mcp.push({
          id: target.id,
          name: target.name,
          installed: target.installed,
          action: configured ? 'remove' : 'skip',
          configuredUrl: target.configuredUrl || null,
          path: target.configPath,
          reason: configured
            ? `Would remove "${serverName}" from ${target.configPath}`
            : `"${serverName}" is not configured`,
        });
        continue;
      }
      if (!configured) {
        mcp.push({
          ok: true,
          id: target.id,
          name: target.name,
          action: 'skip',
          removed: false,
          path: target.configPath,
          backupPath: null,
          reason: `"${serverName}" is not configured`,
        });
        continue;
      }
      try {
        const res = await removeLoopFromAgent(target.id, { serverName, home, env });
        const removed = Boolean(res?.removed);
        mcp.push({
          ok: Boolean(res?.ok ?? true),
          id: res?.id || target.id,
          name: res?.name || target.name,
          action: removed ? 'removed' : 'skip',
          removed,
          path: res?.path || res?.configPath || target.configPath,
          backupPath: res?.backupPath || null,
        });
      } catch (err) {
        mcp.push({
          ok: false,
          id: target.id,
          name: target.name,
          action: 'error',
          removed: false,
          path: target.configPath,
          backupPath: null,
          error: err?.message || String(err),
        });
      }
    }
    // The SessionStart hook and the skill link belong to the entry named `loop`. Without that entry the
    // hook would tell each new session that Loop is connected, and to sign in to a server that is gone.
    if (serverName === 'loop' && !opts.noFiles) {
      const hookAgentIds = requestedAgents
        ? HOOKABLE_AGENTS.filter((id) => requestedAgents.includes(id))
        : [...HOOKABLE_AGENTS];
      if (hookAgentIds.length > 0) {
        try {
          hooks = hookRows(await uninstallAgentHooks({ home, env, agents: hookAgentIds, dryRun }))
            .map((row) => (row.status === 'unchanged' ? { ...row, reason: 'no Loop hook' } : row));
        } catch (err) {
          log(`Warning: could not remove the Loop hook: ${err?.message || err}. Run \`loop hooks uninstall\`.`);
        }
      }
    }
  } else {
    const plan = await planMultiAgentInstall({
      url: mcpUrl,
      serverName,
      oauth,
      token,
      preserveExistingAuth: !opts.oauth && !token && !opts.force,
      agents: requestedAgents,
      home,
      env,
    });
    const planTargets = Array.isArray(plan?.targets) ? plan.targets : [];
    if (requestedAgents && planTargets.length === 0) {
      throw new Error(`No matching agents found for --agents=${requestedAgents.join(',')}.`);
    }

    const shouldSyncFiles = serverName === 'loop' && !opts.noFiles;
    const hookAgentIds = requestedAgents
      ? HOOKABLE_AGENTS.filter((id) => requestedAgents.includes(id))
      : [...HOOKABLE_AGENTS];

    if (dryRun) {
      mcp = planTargets;
    } else {
      for (const target of planTargets) {
        if (target.action === 'skip') {
          mcp.push({
            ok: true,
            id: target.id,
            name: target.name,
            action: 'skip',
            path: target.path,
            backupPath: null,
            previousUrl: target.configuredUrl || null,
            endpointChanged: false,
            oauth,
            extraUpdated: [],
            reason: target.reason || 'not installed',
          });
          continue;
        }
        if (target.action === 'keep' && !opts.force && !opts.unifyScopes) {
          mcp.push({
            ok: true,
            id: target.id,
            name: target.name,
            action: 'keep',
            path: target.path,
            backupPath: null,
            previousUrl: target.configuredUrl || null,
            endpointChanged: false,
            oauth,
            extraUpdated: [],
            reason: target.reason || 'already up to date',
          });
          continue;
        }
        try {
          const written = await installLoopIntoAgent(target.id, {
            url: mcpUrl,
            token,
            oauth,
            serverName,
            home,
            env,
            unifyScopes: Boolean(opts.unifyScopes || target.action === 'unify'),
          });
          mcp.push({
            ok: Boolean(written?.ok ?? true),
            id: written?.id || target.id,
            name: written?.name || target.name,
            action: target.action === 'keep' ? 'update' : target.action,
            path: written?.path || written?.configPath || target.path,
            backupPath: written?.backupPath || null,
            previousUrl: written?.previousUrl || null,
            endpointChanged: Boolean(written?.endpointChanged),
            oauth: Boolean(written?.oauth ?? oauth),
            extraUpdated: written?.extraUpdated || written?.additionalUpdatedPaths || [],
          });
        } catch (err) {
          mcp.push({
            ok: false,
            id: target.id,
            name: target.name,
            action: 'error',
            path: target.path,
            backupPath: null,
            previousUrl: target.configuredUrl || null,
            endpointChanged: false,
            oauth,
            extraUpdated: [],
            error: err?.message || String(err),
          });
        }
      }

    }

    // The skill and the hooks belong to `loop` only. Where they come from follows the endpoint, not the folder
    // that this command runs from: a hosted Loop gives its released files, a Local Loop gives its own files.
    const filesOwner = shouldSyncFiles
      ? await agentFilesOwner({ mcpUrl, urlSource, env, port, fetchImpl, connectStatus })
      : null;
    if (filesOwner === 'release') {
      files = await ensureReleaseAgentFiles({ origin: new URL(mcpUrl).origin, home, env, fetchImpl, dryRun });
      if (files.ok && files.skill) {
        skills = await installCanonicalLoopSkill({
          repoRoot: activeDir,
          home,
          env,
          dryRun,
          force: opts.force,
          source: 'release',
        });
      }
      hooks = files.ok && files.hook && hookAgentIds.length > 0
        ? hookRows(await installAgentHooks({
            home,
            env,
            agents: hookAgentIds,
            script: files.hookFile,
            skill: false,
            dryRun,
          }))
        : [];
    } else if (filesOwner === 'install') {
      files = { source: 'install', dir: activeDir, ok: true, action: 'keep' };
      skills = await installCanonicalLoopSkill({
        repoRoot: activeDir,
        home,
        env,
        dryRun,
        force: opts.force,
      });
      hooks = hookAgentIds.length > 0
        ? hookRows(await installAgentHooks({
            home,
            env,
            agents: hookAgentIds,
            script: path.join(activeDir, 'hooks', 'loop-hook.mjs'),
            skill: false,
            dryRun,
          }))
        : [];
    }
  }

  const hasMcpError = mcp.some((item) => item.ok === false || item.action === 'error');
  const hasHookError = Array.isArray(hooks) && hooks.some((h) => h.status === 'error');
  const ok = !hasMcpError && !hasHookError && files?.ok !== false;

  const out = {
    ok,
    dryRun,
    mode: remove ? 'remove' : 'install',
    serverName,
    url: mcpUrl,
    urlSource,
    oauth,
    mcp,
    files,
    skills,
    hooks,
  };

  if (opts.json) {
    log(JSON.stringify(out, null, 2));
    return out;
  }

  const title = remove
    ? (dryRun ? 'Loop remove plan (dry-run)' : 'Loop remove')
    : (dryRun ? 'Loop install plan (dry-run)' : 'Loop install');
  log(title);
  log(`Server:  ${serverName}`);
  if (mcpUrl) log(`URL:     ${mcpUrl}${ENDPOINT_SOURCE_TEXT[urlSource] ? `  (${ENDPOINT_SOURCE_TEXT[urlSource]})` : ''}`);
  if (!remove) {
    log(`Auth:    ${oauth ? 'OAuth (zero-prompt setup)' : 'Bearer token'}`);
    if (serverName !== 'loop') {
      log(`Files:   skipped (non-default server "${serverName}" leaves Production loop skills and hooks untouched)`);
    } else if (opts.noFiles) {
      log('Files:   skipped (--no-files)');
    } else if (files?.source === 'release') {
      const state = files.ok ? `${files.release || 'release unknown'}, ${files.action}` : 'not available';
      log(`Files:   released by ${files.origin}, in ${files.dir} (${state})`);
      if (files.warning) log(`         Note: ${files.warning}`);
      if (files.error) log(`         ERROR: ${files.error} The skill and the hooks were left as they are.`);
    } else if (files?.source === 'install') {
      log(`Files:   this Loop install (${files.dir})`);
    }
  }

  log('');
  log('MCP targets:');
  if (mcp.length === 0) {
    log('  (no matching agents detected)');
  } else {
    printInstallTable(
      log,
      mcp.map((item) => {
        const noteParts = [];
        if (item.error) noteParts.push(item.error);
        else if (item.endpointChanged && item.previousUrl && mcpUrl) noteParts.push(`${item.previousUrl} -> ${mcpUrl}`);
        else if (item.reason) noteParts.push(item.reason);
        if (Array.isArray(item.extraUpdated) && item.extraUpdated.length > 0) {
          noteParts.push(`+${item.extraUpdated.length} extra scope${item.extraUpdated.length === 1 ? '' : 's'}`);
        }
        return {
          label: item.name || item.id,
          action: item.action,
          path: item.path || '',
          note: noteParts.join('; '),
        };
      }),
    );
  }

  if (skills && Array.isArray(skills.targets)) {
    log('');
    log(`Canonical skill${skills.canonical ? ` (${skills.canonical})` : ''}:`);
    // The first row is the canonical root itself: a copy of this install's skill, or a link to the released one.
    printInstallTable(
      log,
      [
        { label: 'canonical', action: skills.canonicalAction, path: skills.canonical, note: skills.canonicalReason || '' },
        ...skills.targets.map((t) => ({
          label: t.agent,
          action: t.action,
          path: t.path,
          note: t.reason || '',
        })),
      ],
    );
    if (skills.targets.length === 0) {
      log('  (no agent skill folders detected)');
    }
  }

  if (Array.isArray(hooks) && hooks.length > 0) {
    log('');
    log('Hooks:');
    printInstallTable(
      log,
      hooks.map((h) => ({
        label: h.label || h.id,
        action: h.action || h.status,
        path: h.file || '',
        note: h.reason || '',
      })),
    );
  }

  if (!dryRun && !remove && Array.isArray(hooks) && hooks.some((h) => h.id === 'codex' && h.status === 'updated')) {
    log('  Codex asks you to review changed hooks the next time it starts. Approve the Loop hook there.');
  }

  log('');
  if (dryRun) {
    log('Dry run only — no files were changed. Run without --dry-run to apply.');
  } else if (remove) {
    const removedCount = mcp.filter((m) => m.removed).length;
    log(`Done. Removed "${serverName}" from ${removedCount} ${removedCount === 1 ? 'agent' : 'agents'}.`);
  } else {
    const configuredCount = mcp.filter((m) => m.ok !== false && m.action !== 'skip').length;
    log(`Done. Configured ${configuredCount} ${configuredCount === 1 ? 'agent' : 'agents'} for "${serverName}" (${mcpUrl}). Restart open agents to load changes.`);
  }
  return out;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
})();
if (isMain) {
  runLoopCli().catch((err) => {
    console.error(`Error: ${err?.message || err}`);
    process.exit(1);
  });
}
