#!/usr/bin/env node
// Loop CLI: manage Local Loop, computer pairing, and agent connections cleanly.
//
// Commands:
//   loop connect [options]     Sign in via OAuth, link local agents, or pair this computer (--pair <CODE>)
//   loop install [options]     Install Loop MCP and canonical skill across local AI agents
//   loop version               Show installed version and path
//   loop status                Show version, running health, and connected agents
//   loop check [--url ...]     Check for a newer release (explicit, never silent)
//   loop update [--url ...]    Download, verify SHA-256, smoke-test, swap, and restart
//   loop update --agents-only  Refresh hosted agent skill without re-login
//   loop rollback              Switch back to the previous installed release
//   loop start | restart       Start the relay of a paired computer (or Local Loop with --local), or restart it
//   loop pair <CODE> [args...] Pair this computer with your Loop (starts its relay, also at each login)
//   loop relay start|stop|restart|status|unlink   Control the thin relay of this computer
//   loop share <program>       Share a command-line program of this computer with your Loop (one approval)
//   loop shares | unshare <x>  List the shared programs, or stop sharing one
//   loop profile export|import Export or import a portable Loop Profile bundle (loop.profile.v1)
//   loop defaults [list|set|delete] Manage Job Defaults (job -> connection/tool)
//   loop capability-map        Inspect the startup Capability Map for a Profile or agent
//   loop policy check <connectionId> <tool> [--args JSON] [--json]   What the policy rules decide for one call
//   loop activity [callId] [--agent <id>] [--outcome <v>] [--filter <v>] [--limit <n>] [--json]   30-day activity log

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { closeSync, createWriteStream, existsSync, openSync, readFileSync } from 'node:fs';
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
  installCanonicalLoopSkill,
  releaseAgentFilesDir,
  uninstallAgentHooks,
  uninstallCanonicalLoopSkill,
} from '../lib/agent-hooks.mjs';
import {
  AGENT_CONFIG_BACKUP_KEEP,
  INSTALLABLE_HARNESSES,
  detectInstallableAgents,
  installLoopIntoAgent,
  normalizeEndpointForMatch,
  planMultiAgentInstall,
  removeLoopFromAgent,
} from '../lib/agent-installer.mjs';
import { withinSharePermissions } from '../lib/cli-tool.mjs';
import { SkillStore } from '../lib/skills.mjs';
import { syncLocalSkillStubs, syncPinnedSkillStubs } from '../lib/skill-stubs.mjs';
import { defaultDataDir } from '../lib/data-dir.mjs';
import { installAndStartRelayService, relayServiceStatus, stopAndRemoveRelayService } from '../lib/relay-service.mjs';
import { runConnectCli, syncStandaloneAgentFiles, tryOpenBrowser } from './connect-agents.mjs';
import { isMainModule } from '../lib/main-module.mjs';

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

async function resolveDefaultReleaseOrigin({ opts, installRoot, env }) {
  if (opts.urlSpecified) return validateReleaseOrigin(opts.url);
  if (env?.LOOP_ORIGIN) return validateReleaseOrigin(env.LOOP_ORIGIN);
  if (installRoot) {
    try {
      const saved = (await readFile(path.join(installRoot, 'origin'), 'utf8')).trim();
      if (saved) return validateReleaseOrigin(saved);
    } catch {
      // No saved install origin (or unreadable); fall back to default.
    }
  }
  return validateReleaseOrigin(DEFAULT_ORIGIN);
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

export function smokeTestReleaseDir(releaseDir, { nodePath = process.execPath, requireRelay = true } = {}) {
  const serverUrl = pathToFileURL(path.join(releaseDir, 'server.mjs')).href;
  const res = spawnSync(
    nodePath,
    ['--input-type=module', '-e', `await import(${JSON.stringify(serverUrl)}); process.exit(0);`],
    {
      cwd: releaseDir,
      encoding: 'utf8',
      timeout: 30_000,
      env: { ...process.env, LOOP_NO_SKILL_STUBS: '1' },
    },
  );
  if (res.status !== 0) {
    const detail = (res.stderr || res.stdout || res.error?.message || 'unknown error').trim().split('\n').slice(0, 8).join('\n');
    return { ok: false, detail };
  }
  const relayScript = path.join(releaseDir, 'scripts', 'loop-relay.mjs');
  if (!existsSync(relayScript)) {
    if (requireRelay) return { ok: false, detail: 'Release is missing scripts/loop-relay.mjs.' };
    return { ok: true };
  }
  const relayCheck = spawnSync(nodePath, ['--check', relayScript], {
    cwd: releaseDir,
    encoding: 'utf8',
    timeout: 15_000,
  });
  if (relayCheck.status !== 0) {
    const detail = (relayCheck.stderr || relayCheck.stdout || relayCheck.error?.message || 'scripts/loop-relay.mjs failed syntax check').trim().split('\n').slice(0, 8).join('\n');
    return { ok: false, detail };
  }
  return { ok: true };
}

async function downloadFileTo(url, destPath, fetchImpl) {
  const res = await fetchImpl(url, { redirect: 'error' });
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

// A standalone Local Loop that runs as a launchd service (`local.loop-gateway`, a setup of the user: a Loop
// for development or for self-hosting). It is not the relay: the relay has its own login service
// (lib/relay-service.mjs, `sh.useloop.relay`).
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

// ---------------------------------------------------------------------------------------------------------
// The thin relay of a paired computer (lib/relay-daemon.mjs, scripts/loop-relay.mjs)
// ---------------------------------------------------------------------------------------------------------
// A paired computer runs the relay, not a second Loop: no port, no owner password, no `local-cli.key`, no
// dashboard and no database. This command reaches it over a socket that only this user can open.

// Loaded when a command needs it: the module imports the Vault (`node:sqlite`), and this file must load on an
// old Node.js too.
let relayModule = null;
const relayLib = () => (relayModule ||= import('../lib/relay-daemon.mjs'));

/** The folder of the relay: the same rule as `defaultRelayDir` of lib/relay-daemon.mjs, without its imports. */
export function relayDirOf({ home = os.homedir(), env = process.env } = {}) {
  if (env?.LOOP_RELAY_DIR) return env.LOOP_RELAY_DIR;
  return path.join(env?.LOOP_HOME || path.join(home, '.loop'), 'relay');
}

/** True when the relay of this computer has a pairing on disk (`loop-connect.json`), if it runs or not. */
function relayHasPairing({ home, env }) {
  return existsSync(path.join(relayDirOf({ home, env }), 'loop-connect.json'));
}

const hostOf = (url) => {
  try {
    return new URL(String(url)).host;
  } catch {
    return String(url || '');
  }
};

/** The origin of a Loop address that this command can use: https, or http on this computer. Else null. */
function cloudOriginOrNull(raw) {
  try {
    const parsed = new URL(String(raw || '').trim());
    if (parsed.username || parsed.password) return null;
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function requireCloudOrigin(raw) {
  const origin = cloudOriginOrNull(raw);
  if (!origin) throw new Error(`"${String(raw).slice(0, 200)}" is not a Loop address. Use https://useloop.sh (or http:// on this computer).`);
  return origin;
}

async function tailOfFile(file, lines = 12) {
  try {
    return (await readFile(file, 'utf8')).trim().split('\n').filter(Boolean).slice(-lines).join('\n').slice(-1500);
  } catch {
    return '';
  }
}

// The login service of the relay (lib/relay-service.mjs): launchd on macOS, systemd of the user on Linux. It
// starts the relay again at each login, and after a crash. `service` holds the parts that a test gives in
// place of the real system: { platform, uid, execService, nodePath, sleep }.
function relayServiceArgs({ home, env, service = null }) {
  return { home, env, relayDir: path.resolve(relayDirOf({ home, env })), ...(service || {}) };
}

/** True when the login service of this relay is enabled for login. */
async function relayStartsAtLogin({ home, env, service = null }) {
  const args = relayServiceArgs({ home, env, service });
  const linux = (args.platform || process.platform) === 'linux';
  const status = await relayServiceStatus({ ...args, probe: linux });
  return status.installed && status.forThisRelay === true && (!linux || !status.supported || status.loaded);
}

// True when the relay program of a release knows `--service`. The relay program of a release from before the
// login service stops with "unknown argument", and the service would start it again and again.
function relayProgramTakesService(script) {
  try {
    return readFileSync(script, 'utf8').includes("'--service'");
  } catch {
    return false;
  }
}

/** What to tell the user about the next restart of the computer. */
function loginLine(autoStart, platform = process.platform) {
  if (!autoStart) return 'After a restart of this computer, run: loop start';
  return platform === 'linux'
    ? 'The relay starts again each time you log in to this computer. On a server with no login, run one time: loginctl enable-linger'
    : 'The relay starts again each time you log in to this computer.';
}

/**
 * Makes sure that the relay of this computer runs. It asks the relay over its socket; when nothing answers it
 * starts `scripts/loop-relay.mjs` and waits until the relay answers. Where this command can manage the login
 * service of the relay, the service starts the relay, so the relay also runs again after a restart of the
 * computer. Else (another system, no service manager, a test with its own home folder) the relay starts as a
 * background program; its log is `relay.log` in the relay folder. It never opens or asks a port, never asks
 * for the owner password, and never reads `local-cli.key`.
 *
 * `installService`: when the relay runs already, also make sure that its login service is installed. The
 * relay that runs is not stopped for that. `loop pair`, `loop share` and `loop relay start` ask for it.
 *
 * Returns { started, running, socketPath, health, logFile, autoStart }.
 */
export async function ensureRelayDaemonRuns({ env = process.env, home = os.homedir(), serverDir = null, log = () => {}, timeoutMs = 15_000, spawnImpl = spawn, installService = false, service = null } = {}) {
  const relay = await relayLib();
  const first = await relay.probeRelayDaemon({ home, env });
  const dir = path.resolve(relay.defaultRelayDir({ home, env }));
  const logFile = path.join(dir, 'relay.log');
  const root = serverDir || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const script = path.join(root, 'scripts', 'loop-relay.mjs');
  const serviceArgs = relayServiceArgs({ home, env, service });
  const canUseService = relayProgramTakesService(script);
  const startsAtLogin = () => relayStartsAtLogin({ home, env, service });
  if (first.running) {
    if (installService && canUseService) {
      await installAndStartRelayService({ ...serviceArgs, relayScript: script, logFile, reload: false }).catch(() => null);
    }
    return { started: false, running: true, socketPath: first.socketPath, health: first.health, logFile, autoStart: await startsAtLogin() };
  }

  if (!existsSync(script)) throw new Error(`This Loop install has no relay program (${script}). Run: loop update`);
  await relay.prepareRelayDir(dir);
  const waitMs = Math.max(1000, Number(timeoutMs) || 15_000);

  if (canUseService) {
    // The login service first: it starts the relay now, and again at each login.
    const installed = await installAndStartRelayService({ ...serviceArgs, relayScript: script, logFile });
    if (installed.managed) {
      const until = Date.now() + Math.min(8000, waitMs);
      for (;;) {
        const probe = await relay.probeRelayDaemon({ home, env, timeoutMs: 1000 });
        if (probe.running) {
          log(`The Loop relay of this computer runs now (process ${probe.health?.pid || 'unknown'}).`);
          return { started: true, running: true, socketPath: probe.socketPath, health: probe.health, logFile, autoStart: true };
        }
        if (Date.now() >= until) break;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      // The service did not bring the relay up. Remove it, or the system tries again without end; the relay
      // starts as a background program below.
      await stopAndRemoveRelayService(serviceArgs);
      log('The login service of this computer did not start the Loop relay. Loop starts the relay without it.');
    }
  } else if (await startsAtLogin()) {
    // The relay program of this release is from before the login service: a service cannot run it.
    await stopAndRemoveRelayService(serviceArgs);
  }

  let child = null;
  let spawnErr = null;
  let exitInfo = null;
  const out = openSync(logFile, 'a', 0o600);
  try {
    child = spawnImpl(process.execPath, [script, '--dir', dir], {
      cwd: root,
      detached: true,
      stdio: ['ignore', out, out],
      // A caller with a home folder of its own (a test) gives it to the relay too: the agents are there.
      env: { ...env, ...(home !== os.homedir() ? { HOME: home } : {}) },
    });
  } finally {
    closeSync(out);
  }
  child.on('error', (err) => {
    spawnErr = err;
  });
  child.on('exit', (code, signal) => {
    exitInfo = { code, signal };
  });
  child.unref();

  const deadline = Date.now() + waitMs;
  for (;;) {
    const probe = await relay.probeRelayDaemon({ home, env, timeoutMs: 1000 });
    if (probe.running) {
      child.removeAllListeners('error');
      child.removeAllListeners('exit');
      log(`The Loop relay of this computer runs now (process ${probe.health?.pid || child.pid}).`);
      return { started: true, running: true, socketPath: probe.socketPath, health: probe.health, logFile, autoStart: await startsAtLogin() };
    }
    if (spawnErr) throw new Error(`The Loop relay did not start: ${spawnErr.message}`);
    // Exit code 3: another start of the relay took the socket in the same moment. The next probe finds it.
    if (exitInfo && exitInfo.code !== 3) {
      const why = exitInfo.signal ? `signal ${exitInfo.signal}` : `code ${exitInfo.code ?? 'unknown'}`;
      const tail = await tailOfFile(logFile);
      throw new Error(`The Loop relay stopped when it started (${why}).${tail ? `\n--- ${logFile} ---\n${tail}` : ` Read ${logFile}.`}`);
    }
    if (Date.now() >= deadline) {
      const tail = await tailOfFile(logFile);
      throw new Error(`The Loop relay did not start in time.${tail ? `\n--- ${logFile} ---\n${tail}` : ` Read ${logFile}.`}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

/**
 * Stops the relay of this computer: its login service first (else the system starts the relay again), then
 * the relay that still answers on the socket. The login service is removed, so the relay stays off after a
 * restart of the computer. Returns what `stopRelayDaemon` returns, and `serviceRemoved`.
 */
async function stopRelayAndService({ home, env, service = null }) {
  const relay = await relayLib();
  const before = await relay.probeRelayDaemon({ home, env });
  const removed = await stopAndRemoveRelayService(relayServiceArgs({ home, env, service }));
  if (!removed.managed && removed.reason === 'disabled' && await relayStartsAtLogin({ home, env, service })) {
    throw new Error('Unset LOOP_NO_RELAY_SERVICE and run loop relay stop to remove the installed login service.');
  }
  const onSocket = await relay.stopRelayDaemon({ home, env, timeoutMs: 8000 });
  // The service manager stopped the relay before the request on the socket: it ran, and it stopped.
  const byService = before.running && !onSocket.wasRunning;
  return {
    ...onSocket,
    wasRunning: before.running || onSocket.wasRunning,
    stopped: onSocket.stopped || byService,
    ...(byService ? { method: 'service' } : {}),
    serviceRemoved: Boolean(removed.managed && removed.wasInstalled),
  };
}

/** Requests to the relay that runs, with errors that a person can act on. */
async function relayApi({ home, env }) {
  const relay = await relayLib();
  const socketPath = relay.relaySocketPath({ home, env });
  const call = async (method, pathName, body = undefined, timeoutMs = 15_000) => {
    try {
      return await relay.relayRequest(socketPath, { method, path: pathName, body, timeoutMs });
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ECONNREFUSED') {
        throw new Error('The Loop relay of this computer does not run. Run: loop relay start');
      }
      if (err?.code === 'RELAY_TIMEOUT') {
        throw new Error('The Loop relay of this computer did not answer in time. Try again, or run: loop relay restart');
      }
      if (err?.code === 'RELAY_SOCKET_NOT_OWNED') {
        throw new Error(`${err.message} Loop did not use it. Set LOOP_RELAY_DIR to a folder of your own.`);
      }
      throw err;
    }
  };
  return { socketPath, call };
}

/** The error of a relay answer that is not a success: the message of the relay, with its code. */
function relayFailure(res, fallback) {
  const message = typeof res?.data?.error === 'string' && res.data.error.trim() ? res.data.error.trim() : fallback;
  return Object.assign(new Error(message), { code: res?.data?.code || 'RELAY_ERROR', status: res?.status || 0 });
}

/**
 * The state of the relay of this computer, read only (it starts nothing):
 *   null                         this computer never had a relay
 *   { running: false, ... }      a relay folder is there, and no relay answers (`hasPairing`: it is paired)
 *   { running: true, linked, cloudUrl, deviceName, deviceId, toolCount, cliCount, pid, socketPath, ... }
 * `autoStart` is in each state: true when the login service of the relay is installed.
 */
async function readRelayState({ home, env, service = null }) {
  const dir = relayDirOf({ home, env });
  const autoStart = await relayStartsAtLogin({ home, env, service });
  if (!autoStart && !existsSync(dir)) return null;
  const hasPairing = relayHasPairing({ home, env });
  const off = { running: false, dir, hasPairing, autoStart, linked: false, cloudUrl: null, deviceName: null, deviceId: null, toolCount: 0, cliCount: 0, pid: null, socketPath: null, lastSyncAt: null, lastError: null };
  let relay;
  try {
    relay = await relayLib();
  } catch {
    // An old Node.js cannot load the relay module: `loop status` then says what is wrong with Node.js.
    return off;
  }
  const probe = await relay.probeRelayDaemon({ home, env }).catch(() => ({ running: false, socketPath: null }));
  if (!probe.running) return { ...off, socketPath: probe.socketPath || null };
  let status = null;
  let tools = null;
  try {
    const res = await relay.relayRequest(probe.socketPath, { path: '/status', timeoutMs: 5000 });
    if (res.ok && res.data && typeof res.data === 'object') status = res.data;
    const list = await relay.relayRequest(probe.socketPath, { path: '/tools', timeoutMs: 5000 });
    if (list.ok && Array.isArray(list.data?.tools)) tools = list.data.tools;
  } catch {
    // The relay stopped between the two requests: what the probe said still holds.
  }
  const linked = Boolean(status ? status.linked : probe.health?.linked);
  return {
    running: true,
    dir,
    hasPairing,
    autoStart,
    linked,
    cloudUrl: linked ? cloudOriginOrNull(status?.cloudUrl || probe.health?.cloudUrl) : null,
    deviceName: linked ? status?.deviceName || probe.health?.deviceName || null : null,
    deviceId: linked ? status?.deviceId || probe.health?.deviceId || null : null,
    // Each tool that this computer shares, and how many of them are command-line programs.
    toolCount: Number.isInteger(status?.toolCount) ? status.toolCount : tools ? tools.length : 0,
    cliCount: tools ? tools.filter((tool) => tool?.kind === 'cli').length : 0,
    pid: probe.health?.pid || status?.pid || null,
    socketPath: probe.socketPath,
    lastSyncAt: status?.lastSyncAt || null,
    lastError: status?.lastError || null,
  };
}

/**
 * Starts the relay again from `serverDir` when it runs, or when its login service is installed. The login
 * service is written again, so it starts the relay program of `serverDir`. A relay that does not run and has
 * no login service is left alone.
 */
async function restartRelayIfRunning({ home, env, serverDir, log = () => {}, service = null }) {
  const relay = await relayLib();
  const probe = await relay.probeRelayDaemon({ home, env });
  if (!probe.running && !(await relayStartsAtLogin({ home, env, service }))) return { restarted: false, wasRunning: false };
  const stopped = await stopRelayAndService({ home, env, service });
  if (stopped.wasRunning && !stopped.stopped) throw new Error('The Loop relay did not stop. Run: loop relay stop');
  const started = await ensureRelayDaemonRuns({ env, home, serverDir, log, installService: true, service });
  return { restarted: true, wasRunning: stopped.wasRunning, pid: started.health?.pid || null, socketPath: started.socketPath, autoStart: started.autoStart };
}

/** `loop relay start | stop | restart | status | unlink [--json]` */
async function runRelayCommand(opts, { log, tell, home, env, relayServerDir, relayService: service = null }) {
  const usage = 'Usage: loop relay start | stop | restart | status | unlink [--json]';
  if (opts.rest.length > 1) throw new Error(usage);
  const sub = String(opts.rest[0] || 'status').toLowerCase();
  const say = (out, lines) => {
    if (opts.json) log(JSON.stringify(out, null, 2));
    else lines();
    return out;
  };
  const tellState = (state) => {
    if (state.linked) {
      tell('ok', `${thisComputer()} is in your Loop at ${hostOf(state.cloudUrl)}${state.deviceName ? ` as "${state.deviceName}"` : ''}`);
      tell('more', `Open ${state.cloudUrl} to use it. It shares ${state.cliCount} ${state.cliCount === 1 ? 'program' : 'programs'} (loop shares).`);
    } else {
      tell('news', `${thisComputer()} is not in your Loop yet. Run: loop pair <code> (the code is in Loop: Add a computer)`);
    }
    if (state.lastError) tell('warn', `Loop did not take the last update of this computer: ${state.lastError}`);
  };

  if (sub === 'status') {
    const state = (await readRelayState({ home, env, service })) || { running: false, hasPairing: false, autoStart: false, linked: false };
    // `ok` is false when no relay runs, so that a script can test it (`loop relay status && ...`).
    return say({ ok: Boolean(state.running), command: 'relay', ...state }, () => {
      if (state.running) {
        tell('ok', `The Loop relay runs (process ${state.pid || 'unknown'}). It uses no port.`);
        tellState(state);
        tell('more', loginLine(state.autoStart, service?.platform));
      } else if (state.hasPairing) {
        tell('warn', `${thisComputer()} is in your Loop, but its relay does not run. Run: loop start`);
      } else {
        tell('news', 'The Loop relay does not run on this computer. Run: loop relay start');
      }
    });
  }

  if (sub === 'start') {
    const started = await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir, installService: true, service });
    const state = (await readRelayState({ home, env, service })) || { running: true, linked: false, autoStart: started.autoStart };
    return say({ ok: true, command: 'relay', started: started.started, alreadyRunning: !started.started, logFile: started.logFile, ...state }, () => {
      tell('ok', started.started
        ? `The Loop relay runs now (process ${state.pid || 'unknown'}). It uses no port.`
        : `The Loop relay runs already (process ${state.pid || 'unknown'}).`);
      tellState(state);
      if (started.started || state.autoStart) tell('more', loginLine(state.autoStart, service?.platform));
    });
  }

  if (sub === 'stop') {
    // The login service goes too: a relay that the user stopped stays off after a restart of the computer.
    const stopped = await stopRelayAndService({ home, env, service });
    return say({ ok: stopped.stopped || !stopped.wasRunning, command: 'relay', ...stopped, autoStart: await relayStartsAtLogin({ home, env, service }) }, () => {
      if (stopped.stopped) tell('ok', 'The Loop relay stopped. Your Loop cannot use this computer until you run: loop start');
      else if (!stopped.wasRunning) tell('news', 'The Loop relay does not run.');
      else tell('warn', 'The Loop relay did not stop. Try again.');
      if (stopped.serviceRemoved) tell('more', 'It does not start at login now.');
    });
  }

  if (sub === 'restart') {
    // The login service is written again: it starts the relay program of this release.
    const stopped = await stopRelayAndService({ home, env, service });
    if (stopped.wasRunning && !stopped.stopped) throw new Error('The Loop relay did not stop. Try again.');
    const started = await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir, installService: true, service });
    const state = (await readRelayState({ home, env, service })) || { running: true, linked: false, autoStart: started.autoStart };
    return say({ ok: true, command: 'relay', restarted: true, wasRunning: stopped.wasRunning, logFile: started.logFile, ...state }, () => {
      tell('ok', `The Loop relay runs again (process ${state.pid || 'unknown'}).`);
      tellState(state);
      tell('more', loginLine(state.autoStart, service?.platform));
    });
  }

  if (sub === 'unlink') {
    const api = await relayApi({ home, env });
    const res = await api.call('POST', '/unlink', {}, 30_000);
    if (!res.ok) throw relayFailure(res, 'The relay could not take this computer out of your Loop.');
    // A computer that is in no Loop has no reason to start its relay at each login. The service manager
    // also stops a relay that it started; `loop pair` and `loop share` start the relay again.
    const stopped = await stopRelayAndService({ home, env, service });
    if (stopped.wasRunning && !stopped.stopped) throw new Error('The computer was unlinked, but the relay is still running. Run: loop relay stop');
    return say({ ok: true, command: 'relay', unlinked: true, autoStart: await relayStartsAtLogin({ home, env, service }) }, () => {
      tell('ok', `${thisComputer()} is not in your Loop now. The programs that it shared stay in its list.`);
      if (stopped.serviceRemoved) tell('more', 'Its relay does not start at login now.');
      tell('more', 'To add it again: loop pair <code>');
    });
  }

  throw new Error(usage);
}

/**
 * One Loop for each person: points the agents of this computer at the Loop that it is paired with. Each
 * installed agent gets (or keeps) the entry named `loop` at `<cloudUrl>/mcp`, with OAuth: the agent asks for
 * the sign-in the next time it uses Loop. An entry named `loop` that points at an older Loop on this computer
 * moves; each other entry (`loop-dev`, other servers) stays. The skill and the hooks become the released
 * files of that Loop. Returns { ok, url, configured, kept, moved, failed, filesError }.
 */
async function pointAgentsAtLoop({ cloudUrl, agents = null, noFiles = false, fetchImpl, home, env, port, activeDir, findPortOwner }) {
  const mcpUrl = `${cloudUrl}/mcp`;
  let result;
  try {
    result = await runInstallCommand(
      { ...parseLoopCliArgs(['install']), url: cloudUrl, urlSpecified: true, agents, noFiles, json: true },
      { fetchImpl, log: () => {}, home, env, port, portStated: false, activeDir, findPortOwner, urlSource: 'relay' },
    );
  } catch (err) {
    return { ok: false, url: mcpUrl, configured: [], kept: [], moved: [], failed: [], error: err?.message || String(err) };
  }
  const rows = Array.isArray(result.mcp) ? result.mcp : [];
  const nameOf = (row) => row.name || row.id;
  const failed = rows.filter((row) => row.ok === false || row.action === 'error');
  return {
    ok: failed.length === 0 && result.files?.ok !== false,
    url: result.url || mcpUrl,
    configured: rows.filter((row) => !failed.includes(row) && !['skip', 'keep'].includes(row.action)).map(nameOf),
    kept: rows.filter((row) => row.action === 'keep').map(nameOf),
    moved: rows.filter((row) => row.endpointChanged && row.previousUrl).map((row) => ({ name: nameOf(row), from: row.previousUrl })),
    failed: failed.map((row) => ({ name: nameOf(row), error: row.error || 'Loop could not write its settings.' })),
    // The skill and the hooks come from the release of that Loop. Without them the MCP entries still work.
    ...(result.files?.ok === false ? { filesError: result.files.error || 'The Loop files for your agents are not available.' } : {}),
  };
}

/** The one line (and its notes) that says what `pointAgentsAtLoop` did. */
function tellAgentsPointed(pointed, cloudUrl, tell) {
  const host = hostOf(cloudUrl);
  const have = [...pointed.configured, ...pointed.kept];
  if (pointed.error) {
    tell('warn', `Loop could not point your agents at ${host}: ${pointed.error} Run: loop install --url ${cloudUrl}`);
    return;
  }
  if (pointed.configured.length) {
    tell('ok', `${namesOf(pointed.configured)} ${pointed.configured.length === 1 ? 'uses' : 'use'} your Loop at ${host} now${pointed.kept.length ? ` (${namesOf(pointed.kept)} did already)` : ''}. Restart ${pointed.configured.length === 1 ? 'it' : 'them'}, then sign in one time when ${pointed.configured.length === 1 ? 'it asks' : 'they ask'}.`);
  } else if (have.length) {
    tell('ok', `${namesOf(have)} ${have.length === 1 ? 'uses' : 'use'} your Loop at ${host} already.`);
  } else {
    tell('news', `Loop found no agent on this computer. After you install one, run: loop install --url ${cloudUrl}`);
  }
  for (const item of pointed.failed) tell('warn', `Loop could not change ${item.name}: ${item.error}`);
  if (pointed.filesError) tell('warn', `${pointed.filesError} Run later: loop install --url ${cloudUrl}`);
}

/**
 * `loop pair <CODE> [--cloud <url>] [--name <device-name>] [--no-agents] [--dry-run] [--json]`
 * Puts this computer in a Loop: starts the relay when it does not run (with its login service, so it also
 * runs after a restart of the computer), pairs it with the code over its socket, and points the agents of
 * this computer at that Loop. No port and no password. The relay is the only way to pair a computer.
 */
async function runPairCommand(opts, { fetchImpl, log, warn = () => {}, tell: tellGiven = null, home = os.homedir(), env, port, activeDir, findPortOwner = () => null, relayServerDir, relayService: service = null }) {
  const tell = tellGiven || teller(log, false);
  const code = String(opts.rest[0] || '').trim();
  if (opts.rest.length !== 1 || !/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(code)) {
    throw new Error('Usage: loop pair <CODE> [--cloud <url>] [--name <device-name>] [--no-agents] [--dry-run] [--json]');
  }
  const cloudUrl = requireCloudOrigin(opts.cloud || (opts.urlSpecified ? opts.url : env.LOOP_ORIGIN || DEFAULT_ORIGIN));
  const deviceName = String(opts.name || os.hostname() || 'This Computer').trim().slice(0, 80);

  if (opts.dryRun) {
    const out = { ok: true, dryRun: true, mode: 'relay', pairing: { dryRun: true, wouldLink: true, cloudUrl, deviceName }, agents: { url: `${cloudUrl}/mcp`, wouldPoint: !opts.noAgents } };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else {
      log(`Dry run: would start the Loop relay, pair "${deviceName}" with ${cloudUrl}${opts.noAgents ? '' : `, and point the agents of this computer at ${cloudUrl}/mcp`}. No changes were made.`);
    }
    return out;
  }

  const legacyStatus = await fetchLocalConnectStatus(fetchImpl, `http://127.0.0.1:${port}`, env).catch(() => null);
  const legacyPairedOrigin = pairedCloudOrigin(legacyStatus);
  if (legacyPairedOrigin) {
    const msg = `A legacy Local Loop on port ${port} is already paired with ${hostOf(legacyPairedOrigin)}. Stop or unlink it so this computer does not keep two pairings.`;
    if (opts.json) warn(`Warning: ${msg}`);
    else tell('warn', msg);
  }

  const ensured = await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir, installService: true, service });
  const api = await relayApi({ home, env });
  const before = await api.call('GET', '/status');
  if (!before.ok) throw relayFailure(before, 'The relay did not give its pairing status.');
  const pairedWith = before.data?.linked ? cloudOriginOrNull(before.data.cloudUrl) : null;
  if (pairedWith && pairedWith !== cloudUrl) {
    throw new Error(`This computer is in the Loop at ${hostOf(pairedWith)} already. To move it to ${hostOf(cloudUrl)}, run "loop relay unlink" first, then this command again.`);
  }
  // The first pairing also sends the list of shared tools to Loop: give it time.
  const linked = await api.call('POST', '/link', { cloudUrl, code, deviceName }, 45_000);
  if (!linked.ok || !linked.data?.linked) throw relayFailure(linked, `Loop did not pair this computer (HTTP ${linked.status}).`);
  const pairedCloudUrl = cloudOriginOrNull(linked.data.cloudUrl) || cloudUrl;
  const pairedDeviceName = String(linked.data.deviceName || deviceName);

  const pointed = opts.noAgents
    ? null
    : await pointAgentsAtLoop({ cloudUrl: pairedCloudUrl, agents: opts.agents, noFiles: opts.noFiles, fetchImpl, home, env, port, activeDir, findPortOwner });
  const out = {
    ok: true,
    mode: 'relay',
    pairing: linked.data,
    relay: { started: ensured.started, socketPath: api.socketPath, pid: ensured.health?.pid || null, autoStart: ensured.autoStart },
    ...(pointed ? { agents: pointed } : {}),
    ...(legacyPairedOrigin ? { legacyLocalLoopPaired: legacyPairedOrigin } : {}),
  };
  if (opts.json) {
    log(JSON.stringify(out, null, 2));
    return out;
  }
  tell('ok', `"${pairedDeviceName}" is in your Loop at ${hostOf(pairedCloudUrl)}.`);
  if (pointed) tellAgentsPointed(pointed, pairedCloudUrl, tell);
  tell('more', `Open ${pairedCloudUrl} to use it. To share a program of this computer: loop share <program>`);
  if (ensured.started || ensured.autoStart) tell('more', loginLine(ensured.autoStart, service?.platform));
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// loop share <program> · loop shares · loop unshare <name-or-id>
// ---------------------------------------------------------------------------------------------------------

const SHARE_USAGE = 'Usage: loop share <program> [--name <label>] [--allow "<subcommand>"]... [--remote ask_approval|local_only|remote_auto] [--timeout <seconds>] [--description "<text>"] [--cloud <url>] [--name-device <name>] [--no-agents] [--no-open] [--dry-run] [--json]';
const REMOTE_ACCESS_TEXT = Object.freeze({
  local_only: 'only agents on this computer',
  ask_approval: 'each agent; an agent on another computer asks you first',
  remote_auto: 'each agent, with no question',
});

// What the user typed as a full path when it is one: "~/bin/orca" and "./orca" become full paths. A name
// ("orca") stays a name: the relay module finds it in the PATH of this shell.
function programGiven(given, { home, cwd = process.cwd() }) {
  if (given === '~' || given.startsWith('~/')) return path.join(home, given.slice(1));
  const hasSeparator = given.includes('/') || (process.platform === 'win32' && given.includes('\\'));
  return hasSeparator && !path.isAbsolute(given) ? path.resolve(cwd, given) : given;
}

function sameStringList(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((item, i) => item === b[i]);
}

/**
 * Waits for the owner's answer to a device approval (RFC 8628). Returns the token answer of Loop. Throws with
 * `code` 'access_denied' or 'expired_token' when the owner said no or did not answer in time.
 */
async function waitForDeviceApproval({ fetchImpl, cloudUrl, start, sleep }) {
  const deadline = Date.now() + Math.min(1800, Math.max(30, Number(start.expires_in) || 600)) * 1000;
  let intervalMs = Math.max(1000, (Number(start.interval) || 5) * 1000);
  let faults = 0;
  while (Date.now() < deadline) {
    await sleep(intervalMs);
    let res;
    try {
      res = await fetchImpl(`${cloudUrl}/oauth/device/token`, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(20_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: start.device_code }),
      });
    } catch {
      // A short network fault must not lose the approval that the owner gives in the browser.
      faults += 1;
      if (faults >= 5) throw new Error(`Loop does not answer at ${cloudUrl}. Make sure that this computer is online, then run the command again.`);
      continue;
    }
    faults = 0;
    const json = await res.json().catch(() => ({}));
    if (res.ok) return json && typeof json === 'object' ? json : {};
    if (json?.error === 'authorization_pending') continue;
    if (json?.error === 'slow_down') {
      intervalMs = Math.max(intervalMs + 2000, (Number(json.interval) || 0) * 1000);
      continue;
    }
    if (json?.error === 'access_denied') {
      throw Object.assign(new Error('You said no in the browser. Nothing was shared.'), { code: 'access_denied' });
    }
    if (json?.error === 'expired_token') {
      throw Object.assign(new Error('The approval code expired before you answered. Nothing was shared. Run the command again.'), { code: 'expired_token' });
    }
    throw Object.assign(new Error(`${json?.error_description || json?.error || `Loop refused the approval (HTTP ${res.status}).`} Nothing was shared.`), { code: json?.error || 'approval_failed' });
  }
  throw Object.assign(new Error('The approval code expired before you answered. Nothing was shared. Run the command again.'), { code: 'expired_token' });
}

/** `loop shares [--json]` (also `loop share --list`): the tools that this computer shares. */
async function runSharesCommand(opts, { log, tell, home, env, relayServerDir, relayService = null }) {
  if (opts.rest.length) throw new Error('Usage: loop shares [--json]');
  let tools = [];
  // A computer that never had a relay shares nothing: do not start one only to say so.
  if (existsSync(relayDirOf({ home, env }))) {
    await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir, service: relayService });
    const api = await relayApi({ home, env });
    const res = await api.call('GET', '/tools');
    if (!res.ok) throw relayFailure(res, 'The relay did not give its list.');
    tools = Array.isArray(res.data?.tools) ? res.data.tools : [];
  }
  const out = { ok: true, command: 'shares', tools };
  if (opts.json) {
    log(JSON.stringify(out, null, 2));
    return out;
  }
  if (tools.length === 0) {
    tell('news', `${thisComputer()} shares no program. To share one: loop share <program>`);
    return out;
  }
  for (const tool of tools) {
    const what = tool.kind === 'cli' ? tool.resolvedPath || tool.program || 'a command-line program' : `${tool.transport || 'mcp'} server`;
    tell(tool.enabled === false || tool.lastError ? 'warn' : 'ok', `${tool.name} (${what})`);
    tell('more', `For ${REMOTE_ACCESS_TEXT[tool.remoteAccess] || tool.remoteAccess}${tool.allow?.length ? `. Only: ${tool.allow.join(', ')}` : ''}${tool.enabled === false ? '. It is off' : ''}`);
    if (tool.lastError) tell('more', `It did not start: ${tool.lastError}`);
  }
  tell('more', 'To stop sharing one: loop unshare <name>');
  return out;
}

/** `loop unshare <name-or-id> [--json]`: finds the tool by its id, its name or the file name of its program. */
async function runUnshareCommand(opts, { log, tell, home, env, relayServerDir, relayService = null }) {
  if (opts.rest.length !== 1) throw new Error('Usage: loop unshare <name-or-id>');
  const wanted = String(opts.rest[0] || '').trim();
  if (!wanted) throw new Error('Usage: loop unshare <name-or-id>   (the names are in: loop shares)');
  if (!existsSync(relayDirOf({ home, env }))) throw new Error(`${thisComputer()} shares no program.`);
  await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir, service: relayService });
  const api = await relayApi({ home, env });
  const list = await api.call('GET', '/tools');
  if (!list.ok) throw relayFailure(list, 'The relay did not give its list.');
  const tools = Array.isArray(list.data?.tools) ? list.data.tools : [];
  const lower = wanted.toLowerCase();
  const baseOf = (value) => (typeof value === 'string' && value ? path.basename(value).toLowerCase() : '');
  // The most exact match wins: the id, then the name, then the file name of the program.
  const matches = [
    tools.filter((tool) => tool.id === wanted),
    tools.filter((tool) => String(tool.name || '').toLowerCase() === lower),
    tools.filter((tool) => baseOf(tool.program) === baseOf(wanted) || baseOf(tool.resolvedPath) === baseOf(wanted)),
  ].find((found) => found.length > 0) || [];
  if (matches.length === 0) {
    throw new Error(`${thisComputer()} shares no program with the name "${wanted}". ${tools.length ? `It shares: ${tools.map((tool) => tool.name).join(', ')}.` : 'It shares no program.'}`);
  }
  if (matches.length > 1) {
    throw new Error(`"${wanted}" is the name of ${matches.length} shared programs. Give the id of one: ${matches.map((tool) => `${tool.id} (${tool.name})`).join(', ')}.`);
  }
  const target = matches[0];
  const removed = await api.call('DELETE', `/tools/${encodeURIComponent(target.id)}`, undefined, 45_000);
  if (!removed.ok) throw relayFailure(removed, `The relay could not stop sharing "${target.name}".`);
  const out = { ok: true, command: 'unshare', removed: target.id, name: target.name, synced: removed.data?.synced === true, ...(removed.data?.syncError ? { syncError: removed.data.syncError } : {}) };
  if (opts.json) {
    log(JSON.stringify(out, null, 2));
    return out;
  }
  tell('ok', `${thisComputer()} does not share "${target.name}" now.`);
  if (removed.data?.syncError) tell('warn', `Loop did not get the new list yet (${removed.data.syncError}). It gets it when this computer is online again.`);
  return out;
}

/**
 * `loop share <program>`: one command, one approval.
 *   1. Checks the program on this computer (a shell or an interpreter is refused; the file must be there).
 *   2. Makes sure that the relay runs, and reads if this computer is paired.
 *   3. Asks the owner in the browser (RFC 8628). A computer that is not paired asks to be paired in the same
 *      request; a paired computer signs the request inside the relay.
 *   4. Fails closed: with no `share_cli.approved === true` in the answer, nothing is shared.
 *   5. Completes the pairing (when new), then shares the program with the values that the owner approved.
 */
async function runShareCommand(opts, ctx) {
  const { fetchImpl, log, tell, warn, home, env, port, activeDir, findPortOwner, relayServerDir, openUrl, sleep, relayService = null } = ctx;
  if (opts.list && opts.rest.length) throw new Error('Usage: loop share --list');
  if (opts.list) return runSharesCommand(opts, ctx);
  const given = String(opts.rest[0] || '');
  if (!given) throw new Error(SHARE_USAGE);
  if (opts.rest.length > 1) {
    throw new Error(`loop share takes one program. To allow only some of its subcommands, use --allow: loop share ${given} --allow "${opts.rest.slice(1).join(' ')}"`);
  }

  // 1. The check on this computer, before the relay starts and before a browser opens.
  const relay = await relayLib();
  let spec;
  try {
    spec = await relay.validateCliShareSpec({
      program: programGiven(given, { home }),
      ...(opts.name ? { name: opts.name } : {}),
      ...(opts.allow.length ? { allow: opts.allow } : {}),
      ...(opts.timeout !== null ? { timeout: opts.timeout } : {}),
      ...(opts.remote ? { remoteAccess: opts.remote } : {}),
      ...(opts.description !== null ? { description: opts.description } : {}),
    }, { env });
  } catch (err) {
    if (err?.name === 'RelayError') throw Object.assign(new Error(err.message), { code: err.code });
    throw err;
  }
  const fileName = path.basename(spec.resolvedPath);
  const shareCli = {
    // The name that the owner reads on the approval page, and the exact file that runs.
    program: (given.includes('/') || given.includes('\\') ? fileName : given).slice(0, 120),
    resolvedPath: spec.resolvedPath,
    name: spec.name,
    allow: spec.allow,
    remoteAccess: spec.remoteAccess,
    description: spec.description || `The "${fileName}" command-line program of this computer.`,
    ...(opts.timeout !== null ? { timeoutS: spec.timeoutS } : {}),
  };
  if (opts.dryRun) {
    const out = { ok: true, dryRun: true, command: 'share', share: shareCli };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else log(`Dry run: would ask you to share "${shareCli.name}" (${shareCli.resolvedPath}) for ${REMOTE_ACCESS_TEXT[shareCli.remoteAccess]}. No changes were made.`);
    return out;
  }
  // With --json the result alone goes to the standard output: the link to approve goes to the error output.
  const note = (tone, text) => (opts.json ? warn(text) : tell(tone, text));

  // 2. The relay, and the pairing of this computer.
  await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir, installService: true, service: relayService });
  const api = await relayApi({ home, env });
  const statusRes = await api.call('GET', '/status');
  if (!statusRes.ok) throw relayFailure(statusRes, 'The relay did not give its state.');
  const status = statusRes.data || {};
  const wantedCloud = opts.cloud || (opts.urlSpecified ? opts.url : '');
  const hostLabel = os.hostname().replace(/\.local$/i, '').slice(0, 40) || 'this computer';

  // 3. The request for the owner's approval.
  let cloudUrl;
  let start;
  let deviceName;
  const wasPaired = Boolean(status.linked);
  if (wasPaired) {
    cloudUrl = requireCloudOrigin(status.cloudUrl);
    if (wantedCloud && requireCloudOrigin(wantedCloud) !== cloudUrl) {
      throw new Error(`This computer is in the Loop at ${hostOf(cloudUrl)}, not at ${hostOf(wantedCloud)}. Leave --cloud out, or run "loop relay unlink" first.`);
    }
    deviceName = String(status.deviceName || hostLabel);
    // The relay signs the request as this computer: its token and its key stay inside the relay.
    const grant = await api.call('POST', '/device-grant', { agents: [], client_name: `Loop CLI (${deviceName})`.slice(0, 80), share_cli: shareCli }, 30_000);
    if (!grant.ok) throw relayFailure(grant, 'Loop did not start the approval.');
    start = grant.data || {};
  } else {
    cloudUrl = requireCloudOrigin(wantedCloud || env.LOOP_ORIGIN || DEFAULT_ORIGIN);
    const infoRes = await api.call('GET', '/pair-info');
    if (!infoRes.ok || !infoRes.data?.publicKeyPem) throw relayFailure(infoRes, 'The relay did not give the key of this computer.');
    const info = infoRes.data;
    deviceName = String(opts.nameDevice || hostLabel).trim().slice(0, 80) || hostLabel;
    let res;
    try {
      res = await fetchImpl(`${cloudUrl}/oauth/device/code`, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: `Loop CLI (${deviceName})`.slice(0, 80),
          agents: [],
          pair_computer: true,
          device_name: deviceName,
          ...(info.platform ? { device_platform: info.platform } : {}),
          device_public_key: info.publicKeyPem,
          ...(info.deviceId ? { device_id: info.deviceId } : {}),
          share_cli: shareCli,
        }),
      });
    } catch {
      throw new Error(`Loop does not answer at ${cloudUrl}. Make sure that this computer is online, then run the command again.`);
    }
    start = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw Object.assign(new Error(start?.error_description || start?.error || `Loop did not start the approval (HTTP ${res.status}).`), { code: start?.error || 'approval_failed' });
    }
  }
  if (!start.device_code || !start.user_code) throw new Error('Loop did not start the approval.');
  let verifyUrl;
  try {
    verifyUrl = new URL(String(start.verification_uri_complete || start.verification_uri));
  } catch {
    throw new Error('Loop gave no address for the approval.');
  }
  if (verifyUrl.origin !== cloudUrl || verifyUrl.username || verifyUrl.password) throw new Error('Loop gave an approval address that is not its own. Nothing was shared.');

  note('news', wasPaired
    ? `Approve the share of "${shareCli.name}" in your browser: ${verifyUrl.href}`
    : `Approve in your browser, one time: add this computer to your Loop and share "${shareCli.name}": ${verifyUrl.href}`);
  note('news', `Your code is ${start.user_code}. Loop waits for you.`);
  if (!opts.noOpen) openUrl(verifyUrl.href);

  // 4. The answer. Fail closed: only an explicit yes to this exact program shares it.
  const grant = await waitForDeviceApproval({ fetchImpl, cloudUrl, start, sleep });
  const approved = grant.share_cli;
  if (!approved || typeof approved !== 'object' || approved.approved !== true) {
    throw Object.assign(new Error(`Loop at ${hostOf(cloudUrl)} did not approve the share of "${shareCli.name}". Nothing was shared.`), { code: 'share_not_approved' });
  }
  if (approved.resolvedPath !== spec.resolvedPath || approved.program !== shareCli.program) {
    throw Object.assign(new Error(`Loop approved a different program (${String(approved.resolvedPath).slice(0, 200)}) than the one that you asked for (${spec.resolvedPath}). Nothing was shared.`), { code: 'share_mismatch' });
  }
  if (!Array.isArray(approved.allow) || approved.allow.some((item) => typeof item !== 'string') || typeof approved.remoteAccess !== 'string' || !Object.hasOwn(REMOTE_ACCESS_TEXT, approved.remoteAccess)) {
    throw Object.assign(new Error('Loop gave an approval that this command cannot read. Nothing was shared. Run: loop update'), { code: 'share_not_approved' });
  }

  if (grant.share_user_code !== start.user_code || approved.name !== shareCli.name ||
      approved.description !== shareCli.description || approved.timeoutS !== shareCli.timeoutS) {
    throw Object.assign(new Error('Loop returned different approval details. Nothing was shared.'), { code: 'share_mismatch' });
  }
  if (!withinSharePermissions(spec, approved)) throw new Error('The approved permissions exceed the limits given on this computer. Nothing was shared.');
  const checked = await relay.validateCliShareSpec({ program: spec.resolvedPath, allow: approved.allow }, { env });
  if (checked.realPath !== spec.realPath) throw new Error('The executable changed during approval. Nothing was shared.');

  // 5. The pairing of a new computer, then the share itself.
  let pairedNow = null;
  let pointed = null;
  if (!wasPaired) {
    const direct = grant.paired_computer;
    let linked;
    if (direct && typeof direct === 'object' && typeof direct.token === 'string' && direct.device?.id) {
      linked = await api.call('POST', '/complete-link', {
        cloudUrl,
        token: direct.token,
        device: direct.device,
        mcpUrl: typeof direct.mcp_url === 'string' && direct.mcp_url ? direct.mcp_url : `${cloudUrl}/mcp`,
        deviceName,
      }, 45_000);
    } else if (typeof grant.pair_code === 'string' && grant.pair_code) {
      linked = await api.call('POST', '/link', { cloudUrl, code: grant.pair_code, deviceName }, 45_000);
    } else {
      throw Object.assign(new Error(`You approved the share, but Loop did not add this computer (your plan can have no place for one more computer). Nothing was shared. Add this computer in Loop at ${cloudUrl}, then run the command again.`), { code: 'not_paired' });
    }
    if (!linked.ok || !linked.data?.linked) {
      throw relayFailure(linked, `Loop approved, but this computer could not complete the pairing (HTTP ${linked.status}). Nothing was shared.`);
    }
    pairedNow = { deviceName: String(linked.data.deviceName || deviceName), deviceId: linked.data.deviceId || null, cloudUrl };
    // One Loop for each person: the agents of this computer use the Loop that it is in now.
    if (!opts.noAgents) {
      pointed = await pointAgentsAtLoop({ cloudUrl, agents: opts.agents, noFiles: opts.noFiles, fetchImpl, home, env, port, activeDir, findPortOwner });
    }
  }
  // The values that the owner approved: the owner can change who can run it and which subcommands.
  const shared = await api.call('POST', '/share-cli', {
    expectedPairing: { cloudUrl, deviceId: pairedNow?.deviceId || status.deviceId },
    expectedRealPath: spec.realPath,
    program: approved.resolvedPath,
    name: typeof approved.name === 'string' && approved.name ? approved.name : spec.name,
    allow: approved.allow,
    remoteAccess: approved.remoteAccess,
    description: typeof approved.description === 'string' ? approved.description : shareCli.description,
    ...(Number.isInteger(approved.timeoutS) ? { timeout: approved.timeoutS } : {}),
  }, 45_000);
  if (!shared.ok || !shared.data?.connection) {
    throw relayFailure(shared, `The relay could not share "${shareCli.name}" (HTTP ${shared.status}).${pairedNow ? ' This computer is in your Loop.' : ''}`);
  }
  const conn = shared.data.connection;
  const changed = {
    ...(conn.remoteAccess !== shareCli.remoteAccess ? { remoteAccess: { asked: shareCli.remoteAccess, approved: conn.remoteAccess } } : {}),
    ...(!sameStringList(conn.allow, shareCli.allow) ? { allow: { asked: shareCli.allow, approved: conn.allow } } : {}),
  };
  const out = {
    ok: true,
    command: 'share',
    cloudUrl,
    paired: pairedNow ? { ...pairedNow, new: true } : { deviceName, new: false },
    shared: {
      id: conn.id,
      name: conn.name,
      program: conn.program,
      resolvedPath: conn.resolvedPath,
      allow: conn.allow,
      remoteAccess: conn.remoteAccess,
      description: conn.description,
      timeoutS: conn.timeoutS,
      tools: Array.isArray(shared.data.tools) ? shared.data.tools.map((tool) => tool.name) : [],
    },
    synced: shared.data.synced === true,
    ...(shared.data.syncError ? { syncError: shared.data.syncError } : {}),
    ...(Object.keys(changed).length ? { changedByOwner: changed } : {}),
    ...(pointed ? { agents: pointed } : {}),
    unshare: `loop unshare ${/^[A-Za-z0-9._-]+$/.test(conn.name) ? conn.name : conn.id}`,
  };
  if (opts.json) {
    log(JSON.stringify(out, null, 2));
    return out;
  }
  if (pairedNow) tell('ok', `"${pairedNow.deviceName}" is in your Loop at ${hostOf(cloudUrl)}.`);
  if (pointed) tellAgentsPointed(pointed, cloudUrl, tell);
  tell('ok', `Your Loop can use "${conn.name}" (${conn.resolvedPath}) now.`);
  tell('more', `For ${REMOTE_ACCESS_TEXT[conn.remoteAccess] || conn.remoteAccess}${conn.allow.length ? `. Only: ${conn.allow.join(', ')}` : '. Each subcommand'}`);
  if (changed.remoteAccess || changed.allow) tell('more', 'You changed these settings on the approval page: Loop uses what you approved.');
  if (out.synced) tell('more', `Loop at ${hostOf(cloudUrl)} has it in its list.`);
  else tell('warn', `Loop did not get the new list yet${shared.data.syncError ? ` (${shared.data.syncError})` : ''}. It gets it when this computer is online again.`);
  tell('more', `To stop: ${out.unshare}`);
  return out;
}

// Each option of the CLI is in one of these two tables. An argument that starts with "-" and is in neither is
// an error: before, it became a positional leftover and the command ran without it.
// An option with a value: `--flag <value>` or `--flag=<value>`.
const CLI_VALUE_FLAGS = Object.freeze({
  '--url': 'url',
  '--token': 'token',
  '--actor': 'actor',
  '--role': 'role',
  '--args': 'argsJson',
  '--agents': 'agents',
  '--pair': 'pair',
  '--claim': 'claim',
  '--profile': 'profile',
  '--note': 'note',
  '--name': 'name',
  '--server-name': 'serverName',
  '--cloud': 'cloud',
  '--port': 'port',
  '--data-dir': 'dataDir',
  '--agent': 'agent',
  '--limit': 'limit',
  '--outcome': 'outcome',
  '--call-id': 'callId',
  '--ref': 'callId',
  '--filter': 'filter',
  '--before': 'before',
  '--allow': 'allow',
  '--remote': 'remote',
  '--timeout': 'timeout',
  '--description': 'description',
  '--name-device': 'nameDevice',
});
// An option that is on or off.
const CLI_SWITCHES = Object.freeze({
  '--agents-only': 'agentsOnly',
  '--check': 'checkOnly',
  '--force': 'force',
  '--no-restart': 'noRestart',
  '--no-hooks': 'noHooks',
  '--no-files': 'noFiles',
  '--no-open': 'noOpen',
  '--headless': 'noOpen',
  '--no-pair': 'noPair',
  '--oauth': 'oauth',
  '--unify-scopes': 'unifyScopes',
  '--remove': 'remove',
  '--all': 'all',
  '--dry-run': 'dryRun',
  '--update': 'update',
  '--local': 'local',
  '--relay': 'relay',
  '--no-agents': 'noAgents',
  '--list': 'list',
});

const CONNECT_OPTIONS = Object.freeze([
  '--oauth', '--claim', '--pair', '--no-pair', '--url', '--agents', '--all', '--profile', '--name', '--server-name',
  '--no-files', '--no-open', '--headless', '--dry-run', '--json', '--token', '--remove', '--force',
  '--unify-scopes', '--port', '--cloud', '--update', '--check', '--no-agents',
]);
const LOCAL_API_OPTIONS = Object.freeze(['--url', '--port', '--json']);
// The options and the number of positional arguments that each command reads. `options: null` is a command
// that gives its arguments to another program, which reads them itself.
const CLI_COMMANDS = Object.freeze({
  help: { options: [], rest: Infinity },
  version: { options: ['--json'], rest: 0 },
  status: { options: ['--all', '--json', '--port', '--name', '--server-name'], rest: 0 },
  check: { options: ['--url', '--json'], rest: 0 },
  update: { options: ['--url', '--agents-only', '--check', '--force', '--no-restart', '--no-hooks', '--json'], rest: 0 },
  rollback: { options: ['--no-restart', '--no-hooks', '--json'], rest: 0 },
  start: { options: ['--local', '--relay', '--port', '--no-open'], rest: 0 },
  restart: { options: ['--local', '--json'], rest: 0 },
  pair: { options: ['--cloud', '--url', '--name', '--dry-run', '--no-agents', '--json'], rest: 1 },
  relay: { options: ['--json'], rest: 1 },
  share: {
    options: [
      '--name', '--allow', '--remote', '--timeout', '--description', '--cloud', '--url', '--name-device',
      '--no-agents', '--no-open', '--headless', '--dry-run', '--list', '--json',
    ],
    rest: Infinity,
  },
  shares: { options: ['--json'], rest: 0 },
  unshare: { options: ['--json'], rest: 1 },
  install: {
    options: [
      '--all', '--url', '--name', '--server-name', '--agents', '--oauth', '--token', '--no-files', '--unify-scopes',
      '--force', '--dry-run', '--remove', '--port', '--json',
    ],
    rest: 0,
    agents: true,
    help: 'loop install --help',
  },
  connect: { options: CONNECT_OPTIONS, rest: 2, agents: true, help: 'loop connect --help' },
  add: { options: CONNECT_OPTIONS, rest: 2, agents: true, help: 'loop add --help' },
  hooks: { options: ['--dry-run', '--json'], rest: 1 },
  skills: { options: [...LOCAL_API_OPTIONS, '--all', '--dry-run', '--data-dir', '--token'], rest: 2 },
  profile: { options: [...LOCAL_API_OPTIONS, '--dry-run', '--profile'], rest: 2 },
  profiles: { options: [...LOCAL_API_OPTIONS, '--dry-run', '--profile'], rest: 2 },
  defaults: { options: [...LOCAL_API_OPTIONS, '--profile', '--note'], rest: 3 },
  default: { options: [...LOCAL_API_OPTIONS, '--profile', '--note'], rest: 3 },
  'capability-map': { options: [...LOCAL_API_OPTIONS, '--profile', '--agent'], rest: 0 },
  'cap-map': { options: [...LOCAL_API_OPTIONS, '--profile', '--agent'], rest: 0 },
  tools: { options: [...LOCAL_API_OPTIONS, '--token', '--actor', '--role'], rest: 0 },
  call: { options: [...LOCAL_API_OPTIONS, '--token', '--actor', '--role', '--args'], rest: 2 },
  policy: { options: [...LOCAL_API_OPTIONS, '--args'], rest: 3 },
  activity: {
    options: [...LOCAL_API_OPTIONS, '--agent', '--outcome', '--filter', '--limit', '--all', '--call-id', '--ref', '--before', '--actor'],
    rest: 1,
  },
});

// "-", a negative number and JSON are values, not options.
const looksLikeOption = (arg) => arg.length > 1 && arg.startsWith('-') && !/^-\d/.test(arg);

export function parseLoopCliArgs(argv) {
  const args = Array.isArray(argv) ? argv.map((a) => String(a)) : [];
  // `loop --version` and `loop -v` are the `version` command, as in most command-line programs.
  const versionFlag = args[0] === '--version' || args[0] === '-v' || args[0] === '-V';
  if (versionFlag) args.shift();
  const commandGiven = !versionFlag && Boolean(args[0]) && !args[0].startsWith('-');
  const command = versionFlag ? 'version' : commandGiven ? args.shift().toLowerCase() : 'help';
  const opts = {
    command,
    // True when the arguments had no command word (`loop`, `loop --help`).
    commandImplied: !versionFlag && !commandGiven,
    help: false,
    rest: [],
    // The options that the arguments stated, by their names, and what is wrong with the arguments. The parser
    // does not throw: validateLoopCliOptions decides, after it knows if the user asked for help.
    seen: [],
    errors: [],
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
    noPair: false,
    oauth: false,
    unifyScopes: false,
    remove: false,
    update: false,
    pair: null,
    claim: null,
    profile: null,
    note: null,
    name: null,
    serverName: null,
    all: false,
    dryRun: false,
    dataDir: null,
    cloud: null,
    local: false,
    relay: false,
    noAgents: false,
    list: false,
    allow: [],
    remote: null,
    timeout: null,
    description: null,
    nameDevice: null,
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
      continue;
    }
    if (!looksLikeOption(arg)) {
      opts.rest.push(arg);
      continue;
    }
    const eq = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const inline = eq === -1 ? null : arg.slice(eq + 1);

    if (flag === '--json') {
      opts.seen.push(flag);
      // `loop call <tool> --json '{...}'` gives the arguments of the tool; elsewhere --json asks for JSON output.
      if (inline !== null) {
        if (command === 'call') opts.argsJson = inline;
        else opts.errors.push('Option "--json" takes no value.');
      } else if (command === 'call' && args[i + 1] && args[i + 1].trim().startsWith('{')) {
        opts.argsJson = args[++i];
      } else {
        opts.json = true;
      }
      continue;
    }

    if (Object.hasOwn(CLI_SWITCHES, flag)) {
      opts.seen.push(flag);
      if (inline !== null) opts.errors.push(`Option "${flag}" takes no value.`);
      else opts[CLI_SWITCHES[flag]] = true;
      continue;
    }

    if (Object.hasOwn(CLI_VALUE_FLAGS, flag)) {
      opts.seen.push(flag);
      let value = inline;
      if (value === null) {
        const next = args[i + 1];
        // The next argument is the value, unless it is an option itself: `--url --json` has no URL.
        if (next !== undefined && !next.startsWith('--') && next !== '-h') {
          value = next;
          i += 1;
        }
      }
      const key = CLI_VALUE_FLAGS[flag];
      if (value === null || (value === '' && key !== 'description')) {
        opts.errors.push(`Option "${flag}" needs a value.`);
        continue;
      }
      if (key === 'agents') {
        opts.agents = value.split(',').map((part) => part.trim().toLowerCase()).filter(Boolean);
        if (opts.agents.length === 0) opts.errors.push('Option "--agents" needs at least one agent id.');
      } else if (key === 'allow') {
        opts.allow.push(value);
      } else {
        opts[key] = value;
        if (key === 'url') opts.urlSpecified = true;
      }
      continue;
    }

    // Kept in `rest` for a command that gives its arguments to another program (`loop hooks`).
    opts.rest.push(arg);
    opts.errors.push(`Unknown option "${arg}".`);
  }
  return opts;
}

/**
 * Stops a command line that Loop does not fully understand: an unknown command or option, an option that the
 * command does not read, an option with no value, an argument too many, an unknown agent id. It runs before
 * any discovery, sign-in or write, so a wrong command changes nothing.
 */
export function validateLoopCliOptions(opts) {
  // A request for help changes nothing, so it always gets the help text.
  if (opts.help) return;
  const spec = Object.hasOwn(CLI_COMMANDS, opts.command) ? CLI_COMMANDS[opts.command] : null;
  if (!spec) throw new Error(`Unknown command "${opts.command}". Run "loop help" for usage.`);
  // The other program reads the arguments itself.
  if (spec.options === null) return;

  const title = opts.commandImplied ? 'loop' : `loop ${opts.command}`;
  const problems = [...opts.errors];
  for (const flag of new Set(opts.seen)) {
    if (!spec.options.includes(flag)) problems.push(`Option "${flag}" does not apply to "${title}".`);
  }
  const positional = opts.rest.filter((arg) => !looksLikeOption(arg));
  if (positional.length > spec.rest) {
    problems.push(`Unexpected argument "${positional[spec.rest]}" for "${title}".`);
  }
  // `loop connect pair <CODE>` is the only form of connect with positional arguments.
  if ((opts.command === 'connect' || opts.command === 'add') && positional.length > 0 && positional[0].toLowerCase() !== 'pair') {
    problems.push(`Unexpected argument "${positional[0]}" for "${title}".`);
  }
  if (spec.agents && Array.isArray(opts.agents)) {
    const unknown = opts.agents.filter((id) => !INSTALLABLE_HARNESSES.includes(id));
    if (unknown.length > 0) {
      problems.push(`Unknown agent ${unknown.map((id) => `"${id}"`).join(', ')}. The agent ids that Loop knows: ${INSTALLABLE_HARNESSES.join(', ')}.`);
    }
  }
  if (opts.local && opts.relay) {
    problems.push('Options "--local" and "--relay" cannot be used together.');
  }
  if (opts.relay && opts.port !== null && opts.port !== undefined) {
    problems.push('Options "--relay" and "--port" cannot be used together.');
  }
  if (opts.command === 'share' && opts.list) {
    const shareWriteFlags = [
      '--name', '--allow', '--remote', '--timeout', '--description', '--cloud', '--url',
      '--name-device', '--no-agents', '--no-open', '--headless', '--dry-run',
    ];
    const conflicting = [...new Set(opts.seen)].filter((flag) => shareWriteFlags.includes(flag));
    if (conflicting.length > 0) {
      problems.push(`Option "--list" cannot be combined with ${conflicting.map((flag) => `"${flag}"`).join(', ')}.`);
    }
  }
  if (opts.command === 'update' && opts.agentsOnly) {
    const tarballFlags = ['--force', '--no-restart', '--no-hooks', '--check'];
    const conflicting = [...new Set(opts.seen)].filter((flag) => tarballFlags.includes(flag));
    if (conflicting.length > 0) {
      problems.push(`Option "--agents-only" cannot be combined with ${conflicting.map((flag) => `"${flag}"`).join(', ')}.`);
    }
  }
  if (problems.length === 0) return;
  throw new Error(`${[...new Set(problems)].join(' ')} Nothing was changed. Run "${spec.help || 'loop help'}" for usage.`);
}

/**
 * The exit status of the process for the result that a command returned. A command that fails without a thrown
 * error returns `ok: false`: with `status`, the exit code of a child program, or `signal`, the signal that
 * stopped the child. Each of them must be non-zero. (A thrown error is exit 1 at the caller.)
 */
export function exitCodeForCliResult(result) {
  if (!result || typeof result !== 'object' || result.ok !== false) return 0;
  if (Number.isInteger(result.status) && result.status > 0 && result.status <= 255) return result.status;
  if (typeof result.signal === 'string' && result.signal) {
    // The shell convention for a program that a signal stopped: 128 + the number of the signal.
    const number = os.constants.signals[result.signal];
    return Number.isInteger(number) && number > 0 && number < 128 ? 128 + number : 1;
  }
  return 1;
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
  // Progress and warnings of a command that prints JSON: they go to stderr, so stdout is only the JSON.
  const warn = deps.warn || ((line) => console.error(line));
  const home = deps.home || os.homedir();
  const env = deps.env || process.env;
  const tell = teller(log, !deps.log && Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const currentRepoRoot = deps.appDir || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const installRoot = deps.installRoot || path.join(env.LOOP_HOME || path.join(home, '.loop'), 'app');
  const currentLink = path.join(installRoot, 'current');
  const previousLink = path.join(installRoot, 'previous');
  const releasesDir = path.join(installRoot, 'releases');
  const binDir = deps.binDir !== undefined ? deps.binDir : (env.LOOP_BIN_DIR || path.join(home, '.local', 'bin'));

  const opts = parseLoopCliArgs(argv);
  // Before anything else: a command line with an error does no discovery, no sign-in and no write.
  validateLoopCliOptions(opts);
  // What a person reads but a program does not: the terminal, or stderr when stdout must be JSON.
  const diag = opts.json ? warn : log;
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
    log('                              [--name <device-or-server>] [--no-files] [--no-open] [--dry-run] [--json]');
    log('  install [options]           Configure Loop MCP and canonical skill across local AI agents');
    log('                              [--all] [--url <mcp-url>] [--name <server-name>] [--agents <a,b>]');
    log('                              [--oauth] [--token <loop_...>] [--no-files] [--force] [--dry-run] [--json] [--remove]');
    log('  version [--json]            Show installed Loop release and directory (also: loop --version, loop -v)');
    log('  status [--all] [--json] [--name <server-name>] [--port <p>]');
    log('                              Show what works, and what needs you. --all: version, pairing, and each agent');
    log('  check [--url <origin>] [--json]   Check whether a newer Loop release exists');
    log('  update [--url <origin>] [--force] [--no-restart] [--json]');
    log('                              Download, verify SHA-256, test, install, and restart');
    log('  update --agents-only        Update only the local loop skill (no re-login)');
    log('  rollback [--no-restart] [--json]   Switch back to the previous installed release');
    log('  start [--local] [--port <p>] [--no-open]');
    log('                              A paired computer: start its relay (no port, no second dashboard). The relay');
    log('                              also starts at each login (launchd on macOS, systemd of the user on Linux).');
    log('                              Else, or with --local or --port: start Local Loop');
    log('  restart [--local] [--json]  Restart the relay of this computer, and the Local Loop service (macOS launchd)');
    log('  pair <CODE> [--cloud <url>] [--name <device-name>] [--no-agents] [--dry-run] [--json]');
    log('                              Put this computer in your Loop: start its relay, pair it, and point its agents');
    log('                              at your Loop. The code is in Loop: Add a computer. The relay starts again');
    log('                              at each login of this computer.');
    log('                              --no-agents: do not change the Loop address of the agents of this computer');
    log('  relay start|stop|restart|status|unlink [--json]');
    log('                              Control the relay of this computer (a background program with no port).');
    log('                              stop and unlink also remove its login service: it stays off after a restart.');
    log('                              LOOP_NO_RELAY_SERVICE=1: never install the login service');
    log('  share <program> [--name <label>] [--allow "<subcommand>"]... [--remote ask_approval|local_only|remote_auto]');
    log('                              [--timeout <seconds>] [--description "<text>"] [--cloud <url>] [--name-device <name>]');
    log('                              [--no-agents] [--no-open] [--dry-run] [--json]');
    log('                              Share a command-line program of this computer with your Loop. You approve it one time');
    log('                              in the browser; a computer that is not in your Loop yet is added in the same step.');
    log('  shares [--json]             List the programs that this computer shares (also: loop share --list)');
    log('  unshare <name-or-id>        Stop sharing a program of this computer');
    log('  skills list|pin|unpin|sync [--all] [--dry-run] [--data-dir <dir>] [--json]');
    log('                              Manage pinned Loop skills and thin local stub links');
    log('  profile export <id> [--json]            Export a Profile as Markdown prompt + loop.profile.v1 bundle');
    log('  profile import <file-or-link> [--dry-run] [--json]');
    log('                                          Preview or import a Loop Profile bundle, link, or prompt');
    log('  defaults [list|set <job> <target>|delete <id>] [--profile <p>] [--note <n>] [--json]');
    log('                                          Manage owner Job Defaults');
    log('  capability-map [--profile <p>] [--agent <id>] [--json]');
    log('                                          Show the startup Capability Map for a Profile or agent');
    log('  tools [--url ...] [--token ...] [--json]   List available Loop tools via REST');
    log('  call <tool> [--json \'{...}\'] [--url ...] [--token ...]   Invoke a Loop tool via REST');
    log('  policy check <connectionId> <tool> [--args \'{...}\'] [--json]');
    log('                                          Show the decision of the policy rules for one call, and each rule');
    log('                                          that took part. Owner only: LOOP_OWNER_PASSWORD or LOOP_OWNER_COOKIE');
    log('  activity [callId] [--agent <id>] [--outcome ok|error|blocked|waiting] [--filter ...] [--limit <n>] [--all] [--json]');
    log('                                          Show what your agents did (owner only). --all: with the technical names');
    log('');
    log('An unknown option, an option without its value, or an unknown agent id stops the command before it changes anything.');
    log('With --json, the result is the only text on stdout; progress and warnings go to stderr.');
    log('A command that fails exits with a status that is not 0.');
    return { ok: true, command: 'help' };
  }

  const localUrl = () => String(opts.urlSpecified ? opts.url : (env.LOOP_HUB_URL || `http://127.0.0.1:${port}`)).replace(/\/+$/, '');

  if (opts.command === 'policy') {
    return runPolicyCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'activity') {
    return runActivityCommand(opts, { fetchImpl, log, tell, env, baseUrl: localUrl() });
  }

  if (opts.command === 'skills') {
    return runSkillsCommand(opts, { fetchImpl, log, home, env, baseUrl: localUrl() });
  }

  const resolvePairedOrLocalBaseUrl = async () => {
    if (opts.urlSpecified) return String(opts.url).replace(/\/+$/, '');
    if (env.LOOP_HUB_URL) return String(env.LOOP_HUB_URL).replace(/\/+$/, '');
    const relayState = await readRelayState({ home, env, service: deps.relayService || null }).catch(() => null);
    const relayOrigin = relayState?.running && relayState.linked ? cloudOriginOrNull(relayState.cloudUrl) : null;
    if (relayOrigin) return relayOrigin;
    const localBase = `http://127.0.0.1:${port}`;
    const connectStatus = await fetchLocalConnectStatus(fetchImpl, localBase, env);
    if (pairedCloudOrigin(connectStatus)) {
      return String(connectStatus.cloudUrl).replace(/\/+$/, '');
    }
    return localBase;
  };

  if (opts.command === 'profile' || opts.command === 'profiles') {
    const baseUrl = await resolvePairedOrLocalBaseUrl();
    return runProfileCommand(opts, { fetchImpl, log, tell, toFile: !deps.log && Boolean(process.stdout.isTTY), env, baseUrl });
  }

  if (opts.command === 'defaults' || opts.command === 'default') {
    return runDefaultsCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
  }

  if (opts.command === 'capability-map' || opts.command === 'cap-map') {
    return runCapabilityMapCommand(opts, { fetchImpl, log, env, baseUrl: localUrl() });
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

  // The folder that the relay runs from: the `current` link of an install, so that an update keeps it. The
  // relay of an install that has no relay program yet runs from this folder.
  const relayServerDir = existsSync(path.join(currentLink, 'scripts', 'loop-relay.mjs')) ? currentLink : currentRepoRoot;
  const relayCtx = {
    fetchImpl, log, diag, warn, tell, home, env, port, portStated, activeDir, findPortOwner, relayServerDir,
    // The parts of the login service of the relay that a test gives in place of the real system.
    relayService: deps.relayService || null,
    openUrl: deps.openUrl || tryOpenBrowser,
    sleep: deps.sleep || ((ms) => new Promise((resolve) => setTimeout(resolve, ms))),
  };

  if (opts.command === 'pair') return runPairCommand(opts, relayCtx);

  if (opts.command === 'relay') return runRelayCommand(opts, relayCtx);
  if (opts.command === 'share') return runShareCommand(opts, relayCtx);
  if (opts.command === 'shares') return runSharesCommand(opts, relayCtx);
  if (opts.command === 'unshare') return runUnshareCommand(opts, relayCtx);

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
    if (!opts.json && opts.all) {
      if (portConflict) log(`Warning: ${portConflict}`);
      if (nodeProblem) log(`Warning: ${nodeProblem}`);
      if (probe.state === 'loop' && probe.health?.ok !== true) log(`Warning: Loop runs on port ${port} but cannot use its data folder (${probe.health?.error || 'not ready'}).`);
    }
    // The relay of a paired computer first, over its socket: it uses no port, so an unused port says nothing
    // about it. Then the Local Loop on the port, when one runs.
    const relayState = await readRelayState({ home, env, service: relayCtx.relayService });
    const relayLinked = Boolean(relayState?.running && relayState.linked && relayState.cloudUrl);
    const connectStatus = health?.ok ? await fetchLocalConnectStatus(fetchImpl, localBase, env) : null;
    const pairingError = pairingDisconnectError(connectStatus);
    const hubPaired = isActivelyPaired(connectStatus);
    const isPaired = relayLinked || hubPaired;
    const pairedCloudUrl = relayLinked
      ? String(relayState.cloudUrl).replace(/\/+$/, '')
      : hubPaired ? String(connectStatus.cloudUrl).replace(/\/+$/, '') : null;
    const disconnectedCloudUrl = !relayLinked && pairingError && connectStatus?.cloudUrl
      ? String(connectStatus.cloudUrl).replace(/\/+$/, '')
      : null;

    // The endpoint that the name stands for, by the same rule as `loop install` with no --url. A `loop` entry
    // on a hosted Loop beside an unpaired Local Loop for development is correct, not a mismatch.
    const serverName = String(opts.serverName || opts.name || 'loop').trim() || 'loop';
    const resolved = await resolveLoopEndpoint({ serverName, home, env, port, portStated, fetchImpl, connectStatus, relayState });
    const endpointConflict = resolved.source === 'conflict' ? resolved.candidates : [];
    const activeEndpoint = resolved.source === 'paired' && serverName === 'loop' && connectStatus?.mcpUrl
      ? String(connectStatus.mcpUrl)
      : resolved.url;
    const [detectedAgents, detectedDevAgents] = await Promise.all([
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
    const nameFlag = serverName === 'loop' ? '' : ` --name ${serverName}`;
    const out = {
      version: installedVersion,
      dir: activeDir,
      serverName,
      running: Boolean(health?.ok),
      health,
      // 'relay': the thin relay of a paired computer runs. 'local': a Local Loop runs on the port. Else null.
      mode: relayState?.running ? 'relay' : health?.ok ? 'local' : null,
      relay: relayState,
      paired: isPaired,
      cloudUrl: pairedCloudUrl,
      ...(pairingError ? { pairingDisconnected: true, pairingError, disconnectedCloudUrl } : {}),
      activeEndpoint,
      endpointSource: resolved.source,
      endpointConflict,
      previousAvailable: Boolean(await readSymlinkTarget(previousLink)),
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
      ...(portConflict ? { portConflict } : {}),
      ...(nodeProblem ? { nodeProblem } : {}),
      ...(probe.state === 'loop' && probe.health?.ok !== true
        ? { serverProblem: `Loop runs on port ${port} but cannot use its data folder (${probe.health?.error || 'not ready'}).` }
        : {}),
    };
    if (opts.json) {
      log(JSON.stringify(out, null, 2));
    } else if (!opts.all) {
      await tellStatus(out, { tell, fetchImpl, nodeProblem });
      if (probe.state === 'loop' && probe.health?.ok !== true) tell('warn', `Loop runs but cannot use its data folder (${probe.health?.error || 'not ready'}).`);
    } else {
      log(`Loop ${installedVersion}`);
      log(`Install dir: ${activeDir}`);
      if (serverName !== 'loop') log(`Server name: ${serverName}`);
      if (relayState?.running) {
        log(`Loop relay: running (process ${relayState.pid || 'unknown'}, socket ${relayState.socketPath})`);
        log(`Starts at login: ${relayState.autoStart ? 'yes (the login service of the relay is installed)' : 'no. After a restart of this computer, run `loop start`.'}`);
        log(relayLinked
          ? `Paired with: ${pairedCloudUrl} as "${relayState.deviceName || 'this computer'}"${relayState.deviceId ? ` (${relayState.deviceId})` : ''}`
          : 'Paired with: no Loop yet. Run `loop pair <code>` with the code from "Add a computer" in Loop.');
        log(`Shared local CLIs: ${relayState.cliCount} (${relayState.toolCount} shared ${relayState.toolCount === 1 ? 'tool' : 'tools'} in all). List them with \`loop shares\`.`);
        if (relayState.lastError) log(`Last relay error: ${relayState.lastError}`);
      } else if (relayState?.hasPairing) {
        log('Loop relay: not running, and this computer is paired. Run `loop start`.');
        log(`Starts at login: ${relayState.autoStart ? 'yes (the login service of the relay is installed)' : 'no'}`);
      }
      log(`Local server: ${out.running
        ? `running (${localBase}, ${health.version || installedVersion})`
        : portConflict
          ? `not running (another program holds port ${port})`
          : relayState?.running || relayState?.hasPairing ? 'not running (not needed: this computer uses the Loop relay)' : 'not running'}`);
      if (relayLinked) {
        log(`Loop Cloud pairing: paired (${pairedCloudUrl}, through the relay)`);
      } else if (out.running) {
        if (pairingError) {
          log(`Loop Cloud pairing: disconnected (${disconnectedCloudUrl ? `${disconnectedCloudUrl} — ` : ''}${pairingError})`);
          log('  Re-pair this computer with `loop pair <CODE>` or unlink it in Local Loop.');
        } else {
          log(`Loop Cloud pairing: ${isPaired ? `paired (${pairedCloudUrl})` : 'not paired (local only)'}`);
        }
      } else {
        log(`Loop Cloud pairing: ${relayState?.running ? 'not paired' : 'unknown (local server not running)'}`);
      }
      log(activeEndpoint
        ? `Active MCP endpoint: ${activeEndpoint}${ENDPOINT_SOURCE_TEXT[resolved.source] ? ` (${ENDPOINT_SOURCE_TEXT[resolved.source]})` : ''}`
        : 'Active MCP endpoint: not clear (your agents do not agree, see below)');
      log(`Rollback ready: ${out.previousAvailable ? 'yes' : 'no'}`);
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
    }
    return { ok: true, ...out };
  }

  if (opts.command === 'install') {
    return runInstallCommand(opts, { fetchImpl, log, diag, tell, home, env, port, portStated, activeDir, findPortOwner });
  }

  if (opts.command === 'connect' || opts.command === 'add') {
    return runConnectCommand(opts, {
      fetchImpl,
      log,
      diag,
      warn,
      tell,
      home,
      env,
      port,
      portStated,
      activeDir,
      findPortOwner,
      relayServerDir,
      relayService: relayCtx.relayService,
      pairCtx: relayCtx,
    });
  }

  if (opts.command === 'hooks') {
    const usage = 'Usage: loop hooks [status | uninstall | remove] [--dry-run] [--json]';
    if (opts.help) {
      log('Loop no longer uses agent hooks (MCP server instructions and the loop skill handle routing).');
      log(usage);
      return { ok: true, command: 'hooks', help: true };
    }
    const sub = String(opts.rest[0] || '').trim().toLowerCase();
    if (sub === 'uninstall' || sub === 'remove') {
      const results = await uninstallAgentHooks({ home, env, dryRun: opts.dryRun, skill: false });
      const ok = !results.some((r) => r.status === 'error');
      const out = { ok, command: 'hooks', subcommand: sub, dryRun: Boolean(opts.dryRun), results };
      if (opts.json) {
        log(JSON.stringify(out, null, 2));
        return out;
      }
      for (const r of results) {
        if (r.status === 'updated') log(`Removed legacy Loop hook from ${r.label} (${r.file}).`);
        else if (r.status === 'would-update') log(`Would remove legacy Loop hook from ${r.label} (${r.file}).`);
        else if (r.status === 'error') log(`Could not update ${r.label} (${r.file}): ${r.reason || 'error'}`);
      }
      log(opts.dryRun
        ? 'Dry run: no files were changed.'
        : 'Loop no longer uses agent hooks; any legacy Loop hook entries have been removed.');
      return out;
    }
    if (sub === '' || sub === 'status') {
      const message = 'Loop no longer uses agent hooks (MCP server instructions and the loop skill handle routing).';
      const out = { ok: true, command: 'hooks', subcommand: sub || 'status', message };
      if (opts.json) {
        log(JSON.stringify(out, null, 2));
        return out;
      }
      log(message);
      log('Run `loop hooks uninstall` to remove any legacy Loop hook entries from older installs.');
      return out;
    }
    throw new Error(usage);
  }

  if (opts.command === 'start') {
    // One Loop for each person: a computer that is paired through the relay starts the relay only. It opens
    // no port and no second dashboard. `--local` (or a stated --port) starts the Local Loop as before.
    const statedPort = opts.port !== null && opts.port !== undefined;
    if (!opts.local && !statedPort && (opts.relay || relayHasPairing({ home, env }))) {
      return runRelayCommand({ ...opts, rest: ['start'] }, relayCtx);
    }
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
      // `--local` asks for the Local Loop itself: its dashboard shows, also when it is paired with a Loop.
      ...(opts.local ? { LOOP_SHOW_LOCAL_DASHBOARD: '1' } : {}),
    };
    const child = spawnImpl(process.execPath, [path.join(activeDir, 'server.mjs')], { cwd: activeDir, stdio: 'inherit', env: childEnv });
    // The command ends when Loop ends. A code that is not 0, or a signal that stopped Loop, is a failure:
    // the caller makes the exit status of this command from `status` and `signal`.
    return new Promise((resolve, reject) => {
      child.on('error', (err) => reject(new Error(`Could not start Loop: ${err?.message || err}`)));
      child.on('exit', (code, signal) => resolve({ ok: code === 0, status: code, ...(signal ? { signal } : {}) }));
    });
  }

  if (opts.command === 'restart') {
    // The relay of a paired computer, when it runs. A Local Loop service can run beside it (an older setup).
    const relayRestart = opts.local ? null : await restartRelayIfRunning({ home, env, serverDir: relayServerDir, log: diag, service: relayCtx.relayService });
    const res = (deps.restartLoop || tryRestartLaunchd)(activeDir);
    const benignNoService = res.reason === 'service-not-loaded' || res.reason === 'not-macos';
    if (relayRestart?.restarted && !res.restarted && benignNoService) {
      const out = { ok: true, restarted: true, relay: relayRestart, service: res };
      if (opts.json) log(JSON.stringify(out, null, 2));
      else log('The Loop relay of this computer restarted.');
      return out;
    }
    // A restart that did not occur is a failed command (`ok: false`), so its exit status is not 0.
    const out = {
      ok: res.restarted === true,
      ...res,
      ...(relayRestart?.wasRunning || relayRestart?.restarted ? { relay: relayRestart } : {}),
    };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else if (res.restarted) {
      if (relayRestart?.restarted) log('The Loop relay of this computer restarted.');
      log('Loop restarted cleanly.');
    }
    else if (res.reason === 'service-not-loaded' || res.reason === 'not-macos') {
      log('Loop does not run as a background service on this computer, so this command cannot restart it.');
      log('Stop Loop (Ctrl+C in the terminal where `loop start` runs), then run `loop start` again.');
    } else log(`Could not restart the Loop service (${res.reason}). Stop Loop (Ctrl+C in its terminal), then run \`loop start\` again.`);
    return out;
  }

  if (opts.command === 'check' || (opts.command === 'update' && opts.checkOnly)) {
    const origin = await resolveDefaultReleaseOrigin({ opts, installRoot, env });
    const res = await fetchImpl(`${origin}/release.json`, { redirect: 'error' });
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
      hasTarball: Boolean((manifest?.tarball?.versionedUrl || manifest?.tarball?.url) && manifest?.tarball?.sha256),
      notes: manifest?.notes || '',
    };
    if (opts.json) {
      log(JSON.stringify(out, null, 2));
    } else if (updateAvailable) {
      tell('warn', `There is a new version, ${latest}. Run: ${out.hasTarball ? 'loop update' : 'loop update --agents-only'}`);
      if (out.notes) tell('more', out.notes);
    } else {
      tell('ok', `You have the newest version, ${installedVersion}.`);
    }
    return out;
  }

  if (opts.command === 'update') {
    const origin = await resolveDefaultReleaseOrigin({ opts, installRoot, env });
    if (opts.agentsOnly) {
      return runConnectCli(['--url', origin, '--update', ...(opts.json ? ['--json'] : [])], {
        fetch: fetchImpl,
        log,
        warn,
        tell,
        home,
        env,
      });
    }

    const res = await fetchImpl(`${origin}/release.json`, { redirect: 'error' });
    if (!res.ok) throw new Error(`Could not read ${origin}/release.json (HTTP ${res.status}).`);
    const manifest = await res.json();
    const latestRelease = String(manifest?.release || '').trim();
    const minNode = manifest?.minNode || MIN_NODE_VERSION;
    if (!isNodeVersionSupported(process.versions.node, minNode)) {
      throw new Error(`Loop ${latestRelease || 'latest'} requires Node.js ${minNode} or newer (found ${process.versions.node}).`);
    }
    const rawTarballUrl = manifest?.tarball?.versionedUrl || manifest?.tarball?.url;
    if (!rawTarballUrl || !/^[0-9a-f]{64}$/i.test(String(manifest?.tarball?.sha256 || ''))) {
      throw new Error(`No downloadable release archive is published at ${origin}/release.json.`);
    }

    const currentTarget = await readSymlinkTarget(currentLink);
    if (!opts.force && currentTarget && latestRelease && (latestRelease === installedVersion || latestRelease === installedFile.release)) {
      if (!opts.noHooks) await uninstallAgentHooks({ home, env, skill: false }).catch(() => {});
      const out = { ok: true, updated: false, version: installedVersion, dir: currentTarget };
      if (opts.json) log(JSON.stringify(out, null, 2));
      else tell('ok', `You have the newest version, ${installedVersion}.`);
      return out;
    }

    const tarballUrl = validateDownloadUrl(rawTarballUrl, origin);
    const expectedSha = manifest.tarball.sha256.toLowerCase();
    const stamp = `${Date.now()}-${process.pid}`;
    const stagingDir = path.join(releasesDir, `.staging-${stamp}`);
    const archivePath = path.join(stagingDir, 'release.tar.gz');
    const extractDir = path.join(stagingDir, 'app');
    await mkdir(extractDir, { recursive: true });

    try {
      if (!opts.json) tell('news', 'Loop downloads the new version and tests it');
      await downloadFileTo(tarballUrl, archivePath, fetchImpl);
      const actualSha = await sha256File(archivePath);
      if (actualSha.toLowerCase() !== expectedSha) {
        throw new Error(`SHA-256 mismatch for ${tarballUrl}: expected ${expectedSha}, got ${actualSha}.`);
      }

      execFileSync('tar', ['-xzf', archivePath, '-C', extractDir], { stdio: 'pipe' });

      if (!deps.skipNpmCi) {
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

      if (!opts.noHooks) await uninstallAgentHooks({ home, env, skill: false }).catch(() => {});

      const restart = opts.noRestart || deps.skipRestart ? { restarted: false, reason: 'skipped' } : tryRestartLaunchd(finalDir);
      // A relay that runs still has the code of the release before: start it again from the new one.
      const relayRestart = opts.noRestart || deps.skipRestart
        ? null
        : await restartRelayIfRunning({ home, env, serverDir: currentLink, log: () => {}, service: relayCtx.relayService }).catch((err) => ({ restarted: false, error: err?.message || String(err) }));
      const relayError = relayRestart?.error || null;
      const out = {
        ok: !relayError,
        updated: true,
        previous: currentTarget ? installedVersion : null,
        version: latestRelease || currentLoopVersion(finalDir, env),
        sha256: actualSha,
        dir: finalDir,
        currentLink,
        shimPath,
        restarted: restart.restarted,
        ...(relayRestart ? { relayRestarted: Boolean(relayRestart.restarted) } : {}),
        ...(relayError ? { relayError } : {}),
      };
      if (opts.json) {
        log(JSON.stringify(out, null, 2));
      } else {
        tell('ok', `The new version works (${out.version}).`);
        if (relayError) tell('warn', `The Loop relay of this computer did not start again (${relayError}). Run: loop relay restart`);
        if (!restart.restarted && !relayRestart?.restarted && !opts.noRestart && !deps.skipRestart) {
          tell('warn', 'Does Loop run in a terminal now? Stop it there with Ctrl+C. Then run: loop start');
        }
        if (currentTarget) tell('more', 'To go back: loop rollback');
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
      const smoke = smokeTestReleaseDir(prevTarget, { requireRelay: false });
      if (!smoke.ok) {
        throw new Error(`Previous release failed load check: ${smoke.detail}`);
      }
    }
    const oldCurrent = await readSymlinkTarget(currentLink);
    await atomicSymlink(prevTarget, currentLink);
    if (oldCurrent && oldCurrent !== prevTarget) {
      await atomicSymlink(oldCurrent, previousLink);
    }
    const shimPath = await writeCliShim(binDir, currentLink);
    if (!opts.noHooks) await uninstallAgentHooks({ home, env, skill: false }).catch(() => {});
    const restart = opts.noRestart || deps.skipRestart ? { restarted: false, reason: 'skipped' } : tryRestartLaunchd(prevTarget);
    // The release before can have no relay program: leave a running relay untouched (do not stop/kill a
    // running managed relay via stopAndRemoveRelayService); only remove an idle login service that would crash-loop.
    const hasRelayProgram = existsSync(path.join(currentLink, 'scripts', 'loop-relay.mjs'));
    if (!hasRelayProgram && !opts.noRestart && !deps.skipRestart && await relayStartsAtLogin({ home, env, service: relayCtx.relayService })) {
      const relay = await relayLib().catch(() => null);
      const runningNow = relay ? Boolean((await relay.probeRelayDaemon({ home, env }).catch(() => ({ running: false }))).running) : false;
      if (!runningNow) {
        await stopAndRemoveRelayService(relayServiceArgs({ home, env, service: relayCtx.relayService })).catch(() => {});
      }
    }
    const relayRestart = opts.noRestart || deps.skipRestart || !hasRelayProgram
      ? null
      : await restartRelayIfRunning({ home, env, serverDir: currentLink, log: () => {}, service: relayCtx.relayService }).catch((err) => ({ restarted: false, error: err?.message || String(err) }));
    const relayError = relayRestart?.error || null;
    const rolledVersion = currentLoopVersion(prevTarget, env);
    const out = {
      ok: !relayError,
      rolledBack: true,
      version: rolledVersion,
      dir: prevTarget,
      shimPath,
      restarted: restart.restarted,
      ...(relayRestart ? { relayRestarted: Boolean(relayRestart.restarted) } : {}),
      ...(relayError ? { relayError } : {}),
    };
    if (opts.json) log(JSON.stringify(out, null, 2));
    else {
      tell('ok', `Loop is back on the version before, ${rolledVersion}.`);
      if (relayError) tell('warn', `The Loop relay of this computer did not start again (${relayError}). Run: loop relay restart`);
      if (!restart.restarted && !relayRestart?.restarted && !opts.noRestart && !deps.skipRestart) tell('warn', 'Does Loop run in a terminal now? Stop it there with Ctrl+C. Then run: loop start');
    }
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

// What a person reads in a terminal: one short line for each fact. The dot says how it is: ok = it works,
// warn = it needs you (and the line names the command that repairs it), news = it only tells, more = more of the line above.
const DOTS = Object.freeze({ ok: ['\u25cf', 32], warn: ['\u25cf', 33], news: ['\u25cb', 90], more: [' ', 90] });
function teller(log, color) {
  return (tone, text) => {
    const [dot, code] = DOTS[tone];
    log(color ? `\u001b[${code}m${dot} ${text}\u001b[0m` : `${dot} ${text}`);
  };
}
/** "Claude Code, Codex and Cursor" */
const namesOf = (list) => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`);
const thisComputer = () => (process.platform === 'darwin' ? 'This Mac' : 'This computer');

/** `loop status` in a few lines. `loop status --all` has everything. */
async function tellStatus(out, { tell, fetchImpl, nodeProblem }) {
  if (nodeProblem) tell('warn', nodeProblem);
  if (out.portConflict) tell('warn', out.portConflict);
  const hosted = out.activeEndpoint && isHostedEndpoint(out.activeEndpoint);
  // The relay of a paired computer uses no port: an unused port is then not "Loop does not run".
  const relay = out.relay || null;
  if (hosted) {
    const origin = new URL(out.activeEndpoint).origin;
    const answers = await fetchImpl(`${origin}/health`, { signal: AbortSignal.timeout(5000) }).then((res) => res.ok, () => false);
    if (answers) tell('ok', 'Loop works');
    else tell('warn', `Loop does not answer at ${origin}. Look at your internet connection.`);
  } else if (out.running) tell('ok', 'Loop works');
  else if (!out.portConflict && !relay?.running && !relay?.hasPairing) tell('warn', 'Loop does not run. Run: loop start');
  if (relay?.running && relay.linked) {
    const shares = relay.cliCount ? `. It shares ${relay.cliCount} ${relay.cliCount === 1 ? 'program' : 'programs'}` : '';
    tell('ok', `${thisComputer()} is in your Loop${relay.cloudUrl ? ` at ${hostOf(relay.cloudUrl)}` : ''}${relay.deviceName ? ` as "${relay.deviceName}"` : ''}${shares}`);
    if (relay.lastError) tell('warn', `Loop did not take the last update of this computer: ${relay.lastError}`);
  } else if (relay?.running) {
    tell('news', `${thisComputer()} is not in your Loop yet. Run: loop pair <code> (the code is in Loop: Add a computer)`);
  } else if (relay?.hasPairing) {
    tell('warn', `${thisComputer()} is in your Loop, but its relay does not run. Run: loop start`);
  } else if (out.pairingDisconnected) {
    tell('warn', `${thisComputer()} was disconnected from Loop Cloud (${out.pairingError}). Run \`loop pair <CODE>\` to re-pair, or unlink it in Local Loop.`);
  } else if (out.paired) {
    tell('ok', `${thisComputer()} is in your Loop`);
  } else if (out.running && hosted) {
    tell('news', `${thisComputer()} is not in your Loop yet. Run: loop add`);
  }

  const nameFlag = out.serverName === 'loop' ? '' : ` --name ${out.serverName}`;
  const other = out.agents.filter((a) => a.endpointMismatch || a.extraLoopEntries?.length);
  const broken = out.agents.filter((a) => a.authMode === 'error');
  const without = out.agents.filter((a) => a.authMode === 'unconfigured');
  const ready = out.agents.filter((a) => !other.includes(a) && !broken.includes(a) && !without.includes(a));
  if (ready.length) tell('ok', `${namesOf(ready.map((a) => a.name))} ${ready.length === 1 ? 'has' : 'have'} Loop`);
  for (const a of broken) tell('warn', `The settings file of ${a.name} has a mistake in it: ${a.configPath}`);
  if (out.endpointConflict.length) tell('warn', `Your agents use ${out.endpointConflict.length} different Loops. Run: loop install${nameFlag} --url <the one that you want>`);
  else if (other.length) tell('warn', `${namesOf(other.map((a) => a.name))} ${other.length === 1 ? 'uses' : 'use'} another Loop. Run: loop install${nameFlag} --url ${out.activeEndpoint}`);
  if (without.length) tell('warn', `${namesOf(without.map((a) => a.name))} ${without.length === 1 ? 'does' : 'do'} not have Loop. Run: loop add`);
  if (!out.agents.length) tell('warn', 'Loop found no agent on this computer.');
  if (ready.some((a) => a.signInCommand)) tell('more', 'Does an agent ask you to sign in? Run: loop add');
  tell('more', 'For everything: loop status --all');
}

/** "12:51 PM", "Yesterday, 12:51 PM", "December 6, 12:51 PM" */
function clockOf(iso, now = new Date()) {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return '';
  const time = at.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
  const days = Math.round((new Date(now).setHours(0, 0, 0, 0) - new Date(at).setHours(0, 0, 0, 0)) / 86_400_000);
  if (days <= 0) return time;
  return `${days === 1 ? 'Yesterday' : at.toLocaleDateString('en-US', { month: 'long', day: 'numeric' })}, ${time}`;
}

/** The activity in the words of the page (public/ui/did.js), the newest first. */
async function tellActivity(entries, overview, tell) {
  const { group, say } = await import('../public/ui/did.js');
  const lines = group(entries);
  for (const g of lines) {
    const did = say(g.entry, overview, { count: g.count });
    const who = g.entry.agentName || (overview?.agentKeys || []).find((a) => a.id === g.entry.agentId)?.name || 'Loop';
    const sentence = /^(You|Loop) /.test(did.text) ? did.text : `${who} ${did.text[0].toLowerCase()}${did.text.slice(1)}`;
    const what = [sentence, did.where].filter(Boolean).join(' ');
    tell(did.tone ? 'warn' : 'news', `${clockOf(g.entry.at)}, ${what}${did.end ? `. ${did.end}.` : ''}`);
  }
  return lines.length;
}

function formatIsoShort(iso) {
  return String(iso || '').replace('T', ' ').replace(/\.\d+Z$/, 'Z');
}

/** `loop activity [callId] [--agent <id>] [--outcome ok|error|blocked|waiting] [--filter ...] [--limit <n>] [--all] [--json]` */
async function runActivityCommand(opts, { fetchImpl, log, tell, env, baseUrl }) {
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

  if (!callId && !opts.all) {
    const overview = await fetchImpl(`${baseUrl}/api/overview?schemas=0`, { headers: { Accept: 'application/json', ...(cookie ? { Cookie: cookie } : {}) } })
      .then((r) => (r.ok ? r.json() : null), () => null);
    const told = await tellActivity(entries, overview, tell);
    if (!told) tell('news', 'Your agents did nothing yet.');
    if (data.hasMore) tell('more', `For more: loop activity --limit ${Math.min(500, Math.floor(limit) * 2)}`);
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
 *   - `loop connect --oauth` (or `--token` / `--dry-run` / `--remove`) configures OAuth/token entries + skill.
 *   - `loop connect` (default) signs in via OAuth device flow and links installed local agents without removing other local configs.
 */
async function runConnectCommand(opts, { fetchImpl, log, diag = log, warn, tell, home, env, port, portStated, activeDir, findPortOwner = () => null, relayServerDir = null, relayService = null, pairCtx = null }) {
  if (opts.help) {
    log('loop add — sign in via OAuth, link local AI agents, and pair this computer with Loop.');
    log('');
    log('Usage: loop add [options]   (alias: loop connect)');
    log('  (default)                   Sign in via OAuth device flow, link local agents, and install the loop skill');
    log('  --oauth                     Write zero-prompt OAuth entries directly across local agents (no static token)');
    log('  --claim <CODE>              Claim a single-use agent handoff code directly (no browser sign-in)');
    log('  --pair <CODE>               Pair this computer with your Loop, as `loop pair <CODE>`');
    log('  --no-pair                   Skip automatic Loop Cloud pairing during OAuth sign-in');
    log('  --url <url>                 Loop server URL (e.g. https://useloop.sh or http://127.0.0.1:8799)');
    log('  --agents <a,b>              Comma-separated agent ids (e.g. claude-code,codex,cursor,antigravity)');
    log('  --profile <id>              Optional Loop profile to pre-select');
    log('  --name <name>               Device name (with --pair) or MCP server name (default: loop)');
    log('  --no-files                  Skip linking the loop skill');
    log('  --no-open, --headless       Print the sign-in URL without opening a browser');
    log('  --dry-run                   Preview changes without modifying files');
    log('  --token <loop_...>          Write a static Loop bearer token, as `loop install --token`');
    log('  --remove                    Remove the server entry from the agents, as `loop install --remove`');
    log('  --update | --check          Update, or only check, the released loop skill (no sign-in)');
    log('  --port <port>               Port of the Loop on this computer (default: 8799 or $LOOP_HUB_PORT)');
    log('  --json                      Print the result as JSON on stdout. Progress and the sign-in address go to stderr');
    log('');
    log('The command has three forms. Sign-in is the default. --pair pairs the computer and reads also --cloud and --no-agents.');
    log('--oauth, --token, --dry-run and --remove write the entries directly and read the options of `loop install`.');
    log('An option that the form does not read stops the command, and so does an unknown agent id. Nothing is changed then.');
    log('Adds only Loop without deleting or modifying other local MCP entries in your agent configs.');
    return { ok: true, command: 'connect', help: true };
  }

  // The form decides which options the command reads. An option that the form does not read is an error: it
  // would be dropped, and the user would believe that it had an effect.
  const title = `loop ${opts.command}`;
  const positional = opts.rest;
  const pairSub = String(positional[0] || '').toLowerCase() === 'pair';
  const onlyFor = (form, allowed) => {
    const dropped = [...new Set(opts.seen)].filter((flag) => !allowed.includes(flag));
    if (dropped.length === 0) return;
    throw new Error(`${dropped.map((flag) => `Option "${flag}"`).join(' and ')} ${dropped.length === 1 ? 'does' : 'do'} not apply to "${title}" ${form}. Nothing was changed. Run "${title} --help" for usage.`);
  };

  const pairCode = opts.pair || (pairSub ? positional[1] : null);
  if (opts.pair !== null || pairSub) {
    onlyFor('with a pairing code', ['--pair', ...CLI_COMMANDS.pair.options]);
    if (opts.pair !== null && positional.length > 0) throw new Error(`Use either ${title} --pair <CODE> or ${title} pair <CODE>.`);
    const pairOpts = { ...opts, rest: pairCode ? [pairCode] : [] };
    return runPairCommand(pairOpts, pairCtx || {
      fetchImpl, log, tell, env, port, home, activeDir, findPortOwner, relayService,
      relayServerDir: relayServerDir || activeDir || null,
    });
  }

  if (opts.dryRun && !opts.oauth && !opts.token && !opts.remove) {
    onlyFor('with --dry-run', [
      '--dry-run', '--url', '--all', '--agents', '--profile', '--claim', '--name', '--server-name',
      '--no-open', '--headless', '--no-files', '--no-pair', '--port', '--json',
    ]);
    const serverName = String(opts.serverName || opts.name || 'loop').trim() || 'loop';
    const resolved = opts.urlSpecified
      ? { url: resolveInstallMcpUrl(opts.url), source: 'flag' }
      : await resolveLoopEndpoint({ serverName, home, env, port, portStated, fetchImpl });
    const detected = await detectInstallableAgents({ home, env, endpoint: resolved.url || '', serverName });
    const wanted = (!opts.all && Array.isArray(opts.agents) && opts.agents.length > 0) ? new Set(opts.agents) : null;
    const targets = detected.filter((a) => (wanted ? wanted.has(a.id) : a.installed));
    const flow = opts.claim ? 'claim' : 'device_code';
    const out = {
      ok: true,
      dryRun: true,
      flow,
      serverName,
      endpoint: resolved.url || null,
      ...(opts.claim ? { claimCode: `${String(opts.claim).slice(0, 8)}…` } : {}),
      agents: targets.map((a) => ({ id: a.id, name: a.name, configPath: a.configPath })),
      syncFiles: serverName === 'loop' && !opts.noFiles,
    };
    if (opts.json) {
      log(JSON.stringify(out, null, 2));
    } else {
      log(`Dry run (${flow === 'claim' ? 'claim single-use handoff code' : 'OAuth device-code sign-in'}):`);
      log(`  Target endpoint: ${out.endpoint || '(resolve at sign-in)'}`);
      log(`  Server name: ${serverName}`);
      log(`  Agents (${targets.length}): ${targets.map((a) => a.id).join(', ') || 'none detected'}`);
      log(`  Sync skill: ${out.syncFiles ? 'yes' : 'no'}`);
    }
    return out;
  }

  if (opts.oauth || opts.token || opts.dryRun || opts.remove) {
    onlyFor('with --oauth, --token, --dry-run or --remove', CLI_COMMANDS.install.options);
    return runInstallCommand(opts, { fetchImpl, log, diag, tell, home, env, port, portStated, activeDir, findPortOwner });
  }

  onlyFor('for a sign-in', [
    '--url', '--all', '--agents', '--profile', '--claim', '--name', '--server-name', '--no-open', '--headless',
    '--no-files', '--no-pair', '--update', '--check', '--port', '--json',
  ]);
  // One Loop: a computer whose relay is paired signs in to the Loop that it is in. Only a stated address
  // (`--url`, `--port`, LOOP_URL) names a different one; LOOP_HUB_PORT alone does not. The relay must run for
  // the sign-in script to find it, so start it when it stopped (after a restart of the computer).
  const flagPort = opts.port !== null && opts.port !== undefined;
  const relayPaired = !flagPort && !opts.urlSpecified && !env.LOOP_URL && relayHasPairing({ home, env });
  if (relayPaired) {
    await ensureRelayDaemonRuns({ env, home, serverDir: relayServerDir || pairCtx?.relayServerDir || null, service: relayService });
  }
  // The sign-in flow has its own argument reader, which is as strict as this one. It gets only the options that
  // it reads, with the server name and the local port that this command got: without them it writes the entry
  // named `loop` and talks to port 8799.
  const args = [];
  if (opts.urlSpecified) args.push('--url', String(opts.url));
  else if (portStated && !env.LOOP_URL && !relayPaired) args.push('--url', `http://127.0.0.1:${port}`);
  if (opts.all) args.push('--all');
  if (Array.isArray(opts.agents)) args.push('--agents', opts.agents.join(','));
  if (opts.profile) args.push('--profile', String(opts.profile));
  if (opts.claim) args.push('--claim', String(opts.claim));
  const serverName = opts.serverName || opts.name;
  if (serverName) args.push('--server-name', String(serverName));
  if (opts.noOpen) args.push('--no-open');
  if (opts.noFiles) args.push('--no-files');
  if (opts.noPair) args.push('--no-pair');
  if (opts.update) args.push('--update');
  if (opts.checkOnly) args.push('--check');
  if (opts.json) args.push('--json');
  return runConnectCli(args, { fetch: fetchImpl, log, warn, tell, home, env });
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
async function runProfileCommand(opts, { fetchImpl, log, tell, toFile = false, env, baseUrl }) {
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
    } else if (toFile && data.bundle) {
      // In a terminal: a file to give away. In a pipe: the prompt, as before.
      const base = profileId.replace(SAFE_TAG_RE, '-');
      let file = `${base}.loop-profile.json`;
      for (let n = 2; existsSync(file); n += 1) file = `${base}-${n}.loop-profile.json`;
      await writeFile(file, `${JSON.stringify(data.bundle, null, 2)}\n`, { flag: 'wx' });
      tell('ok', `${file} is ready. It has no secrets.`);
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
      const wait = (Array.isArray(data.checklist?.items) ? data.checklist.items : []).filter((item) => item.state !== 'ready').length;
      tell('ok', `${p.name || p.id || 'The profile'} is in your Loop.${wait ? ` Sign in to ${wait} ${wait === 1 ? 'app' : 'apps'} on Home.` : ''}`);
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

const PAIRING_DISCONNECT_RE = /disconnected|revoked|401|unauthorized|removed/i;

function pairingDisconnectError(connectStatus) {
  if (!connectStatus || !(connectStatus.linked || connectStatus.paired)) return null;
  const lastError = typeof connectStatus.lastError === 'string' ? connectStatus.lastError.trim() : '';
  if (!lastError) return null;
  if (PAIRING_DISCONNECT_RE.test(lastError) || connectStatus.connected === false) {
    return lastError;
  }
  return null;
}

function isActivelyPaired(connectStatus) {
  return Boolean(
    connectStatus
    && (connectStatus.linked || connectStatus.paired)
    && connectStatus.cloudUrl
    && !pairingDisconnectError(connectStatus),
  );
}

// The origin of the Loop Cloud that the Local Loop on this computer is paired with, or null.
function pairedCloudOrigin(connectStatus) {
  if (!isActivelyPaired(connectStatus)) return null;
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
  // A computer that is paired through the relay has no Loop of its own that serves the endpoint.
  if (urlSource === 'relay') return 'release';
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
  relay: 'the Loop that this computer is paired with',
  paired: 'the Loop Cloud that this Local Loop is paired with',
  config: 'already in your agent configs',
  local: 'the Local Loop on this computer',
});

/**
 * The MCP endpoint that a server name stands for when no --url is given:
 *   0. `loop` on a computer whose relay is paired: the Loop that it is paired with (one Loop for each person).
 *   1. `loop` on a paired Local Loop: the paired Loop Cloud.
 *   2. The endpoint that the installed agents already have for the name, when they agree. (An entry for a
 *      Local Loop follows a stated port: --port or $LOOP_HUB_PORT.)
 *   3. The Local Loop on this computer.
 * An implied endpoint thus never moves an entry that exists. With (3) alone, a bare `loop install` on a
 * computer with `loop` on a hosted Loop and an unpaired Local Loop for development pointed every agent at
 * the development server. When the agents disagree, `url` is null and `candidates` lists what they have.
 */
async function resolveLoopEndpoint({ serverName, home, env, port, portStated = false, fetchImpl, connectStatus = undefined, relayState = undefined }) {
  const localBase = `http://127.0.0.1:${port}`;
  // `connectStatus` in the result is the pairing state that this call read (undefined when it read none), so
  // the caller does not ask the Local Loop a second time.
  let status = connectStatus;
  if (serverName === 'loop') {
    // The relay first, over its socket: it needs no port.
    const relay = relayState === undefined ? await readRelayState({ home, env }) : relayState;
    const relayOrigin = relay?.running && relay.linked ? cloudOriginOrNull(relay.cloudUrl) : null;
    if (relayOrigin) return { url: `${relayOrigin}/mcp`, source: 'relay', candidates: [], connectStatus: status, relay };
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
 * Makes sure that the released loop skill of a hosted Loop is on this computer in
 * `<LOOP_HOME>/agent-files`, for the origin of the endpoint. Downloads it (SHA-256 checked) when
 * missing, from another origin, or older than the release.
 */
async function ensureReleaseAgentFiles({ origin, home, env, fetchImpl, dryRun }) {
  const dir = releaseAgentFilesDir({ home, env });
  const skillFile = path.join(dir, 'skills', 'loop', 'SKILL.md');
  const onDisk = async () => ({
    skill: await stat(skillFile).then((s) => s.isFile(), () => false),
  });
  let state = null;
  try {
    state = JSON.parse(await readFile(path.join(dir, 'release.json'), 'utf8'));
  } catch {
    state = null;
  }
  const before = await onDisk();
  const usable = before.skill && state?.origin === origin;
  const base = { source: 'release', dir, origin, release: state?.release || null };
  const unreachable = (message) => (usable
    ? { ...base, ...before, ok: true, action: 'keep', warning: `Could not check ${origin} for newer agent files (${message}).` }
    : { ...base, skill: false, ok: false, action: 'error', error: `Could not get the Loop agent files from ${origin} (${message}).` });

  let check;
  try {
    check = await syncStandaloneAgentFiles({ baseOrigin: origin, home, env, fetchImpl, checkOnly: true });
  } catch (err) {
    return unreachable(err?.message || String(err));
  }
  const release = check.latestRelease || base.release;
  if (usable && !check.updateAvailable) return { ...base, ...before, ok: true, action: 'keep', release };
  if (dryRun) return { ...base, skill: true, ok: true, action: usable ? 'update' : 'download', release };
  try {
    await syncStandaloneAgentFiles({ baseOrigin: origin, home, env, fetchImpl, linkSkills: false });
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
 * One-call multi-agent installer for Loop MCP configs and canonical SKILL.md.
 */
async function runInstallCommand(opts, { fetchImpl, log, diag = log, tell = teller(log, false), home, env, port, portStated = false, activeDir, findPortOwner = () => null, urlSource: statedUrlSource = null }) {
  if (opts.help) {
    log('Loop Install — configure Loop MCP and canonical skill across local AI agents in one call.');
    log('');
    log('Usage: loop install [options]');
    log('  --all                       Target all detected installed agents (default when --agents is omitted)');
    log('  --url <mcp-url>             Loop MCP endpoint URL (preserves non-root paths; appends /mcp to origin).');
    log('                              Default: the paired Loop Cloud, else the URL that your agents already have');
    log('                              for this name, else the Local Loop. A default never moves an existing entry.');
    log('  --name, --server-name <id>  MCP server key name (default: loop; non-loop names skip skills)');
    log('  --agents <a,b>              Comma-separated agent ids (e.g. muse,prime-agent,claude-code,codex,cursor,antigravity)');
    log('  --oauth                     Use OAuth MCP entries without a static token (default unless --token is set)');
    log('  --token <loop_...>          Write a static Loop bearer token instead of OAuth');
    log('  --no-files                  Skip canonical SKILL.md installation');
    log('  --unify-scopes              Also update matching project-scoped MCP entries (e.g. Claude Code projects)');
    log('  --force                     Overwrite existing non-Loop skill files and rewrite unchanged MCP entries');
    log('  --dry-run                   Preview planned MCP and skill changes without modifying files');
    log('  --remove                    Remove the named server entry from targeted agents (for "loop": its skill link too)');
    log('                              This does not revoke the key of the agent: remove the agent in Loop for that.');
    log('  --port <port>               Local Loop port when auto-detecting URL (default: 8799 or $LOOP_HUB_PORT).');
    log('                              It moves an entry for a Local Loop to that port, never an entry for a hosted Loop.');
    log('  --json                      Print the result as JSON on stdout: "ok", each agent under "mcp" with its');
    log('                              action or error, and "warnings". Warnings as text go to stderr.');
    log('');
    log('An unknown option, an option without its value, or an unknown agent id stops the command before it changes');
    log('anything. The command exits with a status that is not 0 when an agent, the files or a hook failed.');
    log('');
    log(`Before Loop changes a settings file, it keeps a copy next to it: <file>.loop-backup-<time>. Only you can`);
    log(`read the copy (it can hold keys), and Loop keeps the newest ${AGENT_CONFIG_BACKUP_KEEP} of each file. To go back, put a copy in`);
    log('the place of the settings file.');
    log('');
    log('The skill belongs to "loop" only. A hosted Loop gives its released skill (~/.loop/agent-files).');
    log('A Local Loop, also one that is paired with Loop Cloud, gives the skill of its own install.');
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
  // What needs the attention of the user. As text it goes to the terminal, or to stderr with --json; the JSON
  // result has the same list, so a program does not need stderr.
  const warnings = [];
  const warnUser = (message) => {
    warnings.push(message);
    diag(`Warning: ${message}`);
  };

  let mcpUrl = null;
  let urlSource = null;
  let connectStatus; // The pairing state of the Local Loop: undefined until something reads it.
  if (opts.urlSpecified) {
    mcpUrl = resolveInstallMcpUrl(opts.url);
    // 'relay': the caller paired this computer through the relay a moment ago and gives that Loop.
    urlSource = statedUrlSource || 'flag';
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
  let localDownFallback = false;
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
        warnUser(message);
      } else if (probe.state === 'down' && urlSource === 'local') {
        localDownFallback = true;
      }
    }
  }

  let mcp = [];
  let files = null;
  let skills = null;
  let hooks = null;
  let skillFault = false;
  let hookFault = false; // The hooks could not be changed at all: the command did not do all of its job.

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
      try {
        skills = await uninstallCanonicalLoopSkill({
          repoRoot: activeDir,
          home,
          env,
          dryRun,
          agents: requestedAgents,
        });
      } catch (err) {
        skillFault = true;
        warnUser(`could not remove the Loop skill links: ${err?.message || err}.`);
      }
      const hookAgentIds = requestedAgents
        ? HOOKABLE_AGENTS.filter((id) => requestedAgents.includes(id))
        : [...HOOKABLE_AGENTS];
      if (hookAgentIds.length > 0) {
        try {
          hooks = hookRows(await uninstallAgentHooks({ home, env, agents: hookAgentIds, dryRun, skill: false }))
            .map((row) => (row.status === 'unchanged' ? { ...row, reason: 'no Loop hook' } : row));
        } catch (err) {
          hookFault = true;
          warnUser(`could not remove the Loop hook: ${err?.message || err}. Run \`loop hooks uninstall\`.`);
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

    // The skill belongs to `loop` only. Where it comes from follows the endpoint, not the folder
    // that this command runs from: a hosted Loop gives its released skill, a Local Loop gives its own.
    // Also silently strip any legacy Loop hook entries left over from older versions.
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
      if (!dryRun && hookAgentIds.length > 0) {
        await uninstallAgentHooks({ home, env, agents: hookAgentIds, skill: false }).catch(() => {});
      }
    } else if (filesOwner === 'install') {
      files = { source: 'install', dir: activeDir, ok: true, action: 'keep' };
      skills = await installCanonicalLoopSkill({
        repoRoot: activeDir,
        home,
        env,
        dryRun,
        force: opts.force,
      });
      if (!dryRun && hookAgentIds.length > 0) {
        await uninstallAgentHooks({ home, env, agents: hookAgentIds, skill: false }).catch(() => {});
      }
    }
  }

  const hasMcpError = mcp.some((item) => item.ok === false || item.action === 'error');
  const hasHookError = Array.isArray(hooks) && hooks.some((h) => h.status === 'error');
  const hasSkillError = Boolean(
    skillFault ||
    skills?.canonicalAction === 'error' ||
    (Array.isArray(skills?.targets) && skills.targets.some((t) => t.action === 'error')),
  );
  const ok = !hasMcpError && !hasHookError && !hookFault && !hasSkillError && files?.ok !== false;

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
    warnings,
    // The Local Loop is the endpoint but does not run now: the entries work after `loop start`.
    ...(localDownFallback ? { localLoopDown: true } : {}),
  };

  if (opts.json) {
    log(JSON.stringify(out, null, 2));
    return out;
  }

  if (remove && !dryRun) {
    const thing = serverName === 'loop' ? 'Loop' : serverName;
    const gone = mcp.filter((m) => m.removed).map((m) => m.name);
    if (gone.length) tell('ok', `${namesOf(gone)} ${gone.length === 1 ? 'does' : 'do'} not use ${thing} now.`);
    else if (ok) tell('news', `No agent on this computer uses ${thing}.`);
    for (const m of mcp.filter((item) => item.error)) tell('warn', `Loop could not change ${m.name}: ${m.error}`);
    for (const h of (hooks || []).filter((row) => row.status === 'error')) tell('warn', `Loop could not change ${h.file}${h.reason ? `: ${h.reason}` : ''}`);
    if (gone.length && serverName === 'loop') tell('more', 'Your apps, notes and secrets stay in your Loop.');
    return out;
  }

  const title = remove
    ? (dryRun ? 'Loop remove plan (dry-run)' : 'Loop remove')
    : (dryRun ? 'Loop install plan (dry-run)' : 'Loop install');
  log(title);
  log(`Server:  ${serverName}`);
  if (mcpUrl) log(`URL:     ${mcpUrl}${ENDPOINT_SOURCE_TEXT[urlSource] ? `  (${ENDPOINT_SOURCE_TEXT[urlSource]})` : ''}`);
  if (localDownFallback) {
    const hostedHintOrigin = String(env?.LOOP_ORIGIN || DEFAULT_ORIGIN).replace(/\/+$/, '');
    log(`Note:    Local Loop is not running. To connect to Hosted Loop instead, run \`loop add --url ${hostedHintOrigin}\`; or start Local Loop with \`loop start\`.`);
  }
  if (!remove) {
    log(`Auth:    ${oauth ? 'OAuth (zero-prompt setup)' : 'Bearer token'}`);
    if (serverName !== 'loop') {
      log(`Files:   skipped (non-default server "${serverName}" leaves Production loop skill untouched)`);
    } else if (opts.noFiles) {
      log('Files:   skipped (--no-files)');
    } else if (files?.source === 'release') {
      const state = files.ok ? `${files.release || 'release unknown'}, ${files.action}` : 'not available';
      log(`Files:   released by ${files.origin}, in ${files.dir} (${state})`);
      if (files.warning) log(`         Note: ${files.warning}`);
      if (files.error) log(`         ERROR: ${files.error} The skill was left as it is.`);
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
    log('Legacy hooks cleaned:');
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

  log('');
  if (dryRun) {
    log('Dry run only — no files were changed. Run without --dry-run to apply.');
  } else {
    const configuredCount = mcp.filter((m) => m.ok !== false && m.action !== 'skip').length;
    log(`Done. Configured ${configuredCount} ${configuredCount === 1 ? 'agent' : 'agents'} for "${serverName}" (${mcpUrl}). Restart open agents to load changes.`);
  }
  return out;
}

const isMain = isMainModule(import.meta.url);
export async function main() {
  const res = await runLoopCli();
  const code = exitCodeForCliResult(res);
  if (code !== 0 && !process.exitCode) process.exitCode = code;
}

if (isMain) {
  // The same rule as scripts/loop.mjs, the entry of the installed command.
  runLoopCli().then((res) => {
    const code = exitCodeForCliResult(res);
    if (code !== 0 && !process.exitCode) process.exitCode = code;
  }).catch((err) => {
    const message = String(err?.message || err);
    console.error(`Error: ${message}`);
    // With --json, stdout is JSON in each case: a thrown error is a JSON result there too.
    if (parseLoopCliArgs(process.argv.slice(2)).json !== true) process.exit(1);
    process.stdout.write(`${JSON.stringify({ ok: false, error: message }, null, 2)}\n`, () => process.exit(1));
  });
}
