#!/usr/bin/env node
// Loop Device Code CLI & agent updater: connects installed local AI agents (Muse Code, Claude Code,
// Codex, Cursor, Antigravity, Pi, OpenCode, Gemini CLI, VS Code, Windsurf, Kimi, Zed, Hermes) to Local Loop
// or Hosted Loop (useloop.sh) via RFC 8628 Device Code flow, and installs or updates the standalone
// `loop` skill cleanly.
//
// Usage:
//   node scripts/connect-agents.mjs [--url https://useloop.sh] [--agents claude-code,codex,cursor,antigravity] [--profile work] [--no-open]
//   curl -fsSL https://useloop.sh/connect.mjs | node
//   curl -fsSL https://useloop.sh/connect.mjs | node - --update

import { execFile } from 'node:child_process';
import * as nodeCrypto from 'node:crypto';
import * as nodeFs from 'node:fs';
import * as fsPromises from 'node:fs/promises';
import * as nodeHttp from 'node:http';
import os from 'node:os';
import * as nodePath from 'node:path';
import { realpathSync as realPathOfMain } from 'node:fs';
import { fileURLToPath } from 'node:url';
// __INLINE_INSTALLER_START__
import {
  INSTALLABLE_HARNESSES,
  detectInstallableAgents,
  installLoopIntoAgent,
  preflightInstallLoopIntoAgent,
} from '../lib/agent-installer.mjs';
import { getGlobalSkillDirs, resolveAgentConfigDir } from '../lib/agents/manifest.mjs';
// __INLINE_INSTALLER_END__

const EMBEDDED_LOOP_URL = '__DEFAULT_LOOP_URL__'.startsWith('http') ? '__DEFAULT_LOOP_URL__' : '';
const DEFAULT_LOOP_URL = EMBEDDED_LOOP_URL || (process.env.LOOP_URL || 'http://127.0.0.1:8799');

const LOOP_SKILL_MARKER = 'loop-managed-skill';
const HOOK_MARKER = 'loop-hook.mjs';
const HOOK_SHIM_RE = /(?:^|[/\\])bin[/\\]loop-hook(?=["'\s]|$)/;
const LEGACY_HOOK_EVENTS = ['SessionStart', 'UserPromptSubmit', 'BeforeAgent', 'PreInvocation', 'Stop', 'AfterAgent', 'PreCompact', 'PreCompress'];

// What a person reads in a terminal: one short line for each fact (the same marks as scripts/loop-cli.mjs; this
// file runs alone too, so it cannot import them).
const DOTS = Object.freeze({ ok: ['\u25cf', 32], warn: ['\u25cf', 33], news: ['\u25cb', 90], more: [' ', 90] });
function teller(log, color) {
  return (tone, text) => {
    const [dot, code] = DOTS[tone];
    log(color ? `\u001b[${code}m${dot} ${text}\u001b[0m` : `${dot} ${text}`);
  };
}
/** "Claude Code, Codex and Cursor" */
const namesOf = (list) => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list.at(-1)}`);

// Each option of this command is in one of these two tables. An argument that is in neither is an error:
// before, it was dropped and the command ran without it.
const CONNECT_VALUE_FLAGS = Object.freeze({
  '--url': 'url',
  '--agents': 'agents',
  '--profile': 'profile',
  '--claim': 'claim',
  '--server-name': 'serverName',
});
const CONNECT_SWITCHES = Object.freeze({
  '--all': 'all',
  '--no-open': 'noOpen',
  '--headless': 'noOpen',
  '--no-files': 'noFiles',
  '--no-pair': 'noPair',
  '--update': 'update',
  '--check': 'check',
  '--json': 'json',
});

export function parseConnectArgs(argv) {
  const opts = {
    url: DEFAULT_LOOP_URL,
    urlSpecified: false,
    agents: null,
    all: false,
    profile: '',
    claim: '',
    serverName: 'loop',
    noOpen: false,
    noFiles: false,
    noPair: false,
    update: false,
    check: false,
    json: false,
    help: false,
    // What is wrong with the arguments. The parser does not throw: validateConnectArgs decides, after it knows
    // if the user asked for help.
    errors: [],
  };
  const args = Array.isArray(argv) ? argv.map((a) => String(a)) : [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      continue;
    }
    const eq = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const inline = eq === -1 ? null : arg.slice(eq + 1);
    if (Object.hasOwn(CONNECT_SWITCHES, flag)) {
      if (inline !== null) opts.errors.push(`Option "${flag}" takes no value.`);
      else opts[CONNECT_SWITCHES[flag]] = true;
      continue;
    }
    if (Object.hasOwn(CONNECT_VALUE_FLAGS, flag)) {
      let value = inline;
      if (value === null) {
        const next = args[i + 1];
        // The next argument is the value, unless it is an option itself: `--url --json` has no URL.
        if (next !== undefined && !next.startsWith('--') && next !== '-h') {
          value = next;
          i += 1;
        }
      }
      value = value === null ? '' : value.trim();
      if (!value) {
        opts.errors.push(`Option "${flag}" needs a value.`);
        continue;
      }
      const key = CONNECT_VALUE_FLAGS[flag];
      if (key === 'agents') {
        opts.agents = value.split(',').map((part) => part.trim().toLowerCase()).filter(Boolean);
        if (opts.agents.length === 0) opts.errors.push('Option "--agents" needs at least one agent id.');
      } else {
        opts[key] = value;
        if (key === 'url') opts.urlSpecified = true;
      }
      continue;
    }
    opts.errors.push(arg.startsWith('-') && arg.length > 1 ? `Unknown option "${arg}".` : `Unexpected argument "${arg}".`);
  }
  return opts;
}

/**
 * Stops a command line that this command does not fully understand: an unknown option, an option with no
 * value, an argument too many, an unknown agent id. It runs before any discovery, sign-in or write, so a wrong
 * command changes nothing (and does not use up a single-use claim code).
 */
export function validateConnectArgs(opts) {
  const problems = [...(Array.isArray(opts.errors) ? opts.errors : [])];
  if (Array.isArray(opts.agents)) {
    const unknown = opts.agents.filter((id) => !INSTALLABLE_HARNESSES.includes(id));
    if (unknown.length > 0) {
      problems.push(`Unknown agent ${unknown.map((id) => `"${id}"`).join(', ')}. The agent ids that Loop knows: ${INSTALLABLE_HARNESSES.join(', ')}.`);
    }
  }
  if (problems.length === 0) return;
  throw new Error(`${[...new Set(problems)].join(' ')} Nothing was changed. Run the command with --help for its options.`);
}

// The result as JSON for stdout. A key never goes into it, even if a later change puts one into the result.
const SECRET_RESULT_KEY = /^(access_token|refresh_token|token|secret|authorization)$/i;
const printableResult = (result) => JSON.stringify(result, (key, value) => (SECRET_RESULT_KEY.test(key) ? undefined : value), 2);

function resolveMcpEndpoint(parsedUrl) {
  const cleanPath = (parsedUrl.pathname || '').replace(/\/+$/, '');
  if (!cleanPath || cleanPath === '/') {
    return `${parsedUrl.origin}/mcp${parsedUrl.search}`;
  }
  return `${parsedUrl.origin}${cleanPath}${parsedUrl.search}`;
}

function validateVerifyUrl(rawUrl, baseOrigin = '') {
  const parsed = new URL(String(rawUrl || ''));
  if (parsed.username || parsed.password) {
    throw new Error('Verification URL must not contain credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHostName(parsed.hostname))) {
    throw new Error('Verification URL must use https:// (or loopback http://).');
  }
  if (baseOrigin && parsed.origin !== baseOrigin) {
    throw new Error(`Verification URL origin "${parsed.origin}" does not match "${baseOrigin}".`);
  }
  return parsed.href;
}

export function tryOpenBrowser(url) {
  if (process.env.SSH_CONNECTION || process.env.SSH_TTY || process.env.CI) return;
  let safeUrl;
  try {
    safeUrl = validateVerifyUrl(url);
  } catch {
    return;
  }
  const cmd = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'rundll32.exe' : 'xdg-open';
  const args = process.platform === 'win32' ? ['url.dll,FileProtocolHandler', safeUrl] : [safeUrl];
  try {
    const child = execFile(cmd, args, { stdio: 'ignore' });
    child.unref?.();
    child.on('error', () => {});
  } catch {
    // Best effort: the URL is always printed in the terminal.
  }
}

function sha256Hex(buf) {
  return nodeCrypto.createHash('sha256').update(buf).digest('hex');
}

function isLoopbackHostName(hostname) {
  const host = String(hostname || '').toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
}

function validateAgentFileUrl(rawUrl, baseOrigin) {
  const parsed = new URL(String(rawUrl || ''), baseOrigin);
  if (parsed.username || parsed.password) throw new Error('Agent file URL must not contain credentials.');
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHostName(parsed.hostname))) {
    throw new Error('Agent file URL must use https://.');
  }
  if (parsed.origin !== baseOrigin) {
    throw new Error(`Agent file URL origin "${parsed.origin}" does not match "${baseOrigin}".`);
  }
  return parsed.href;
}

async function atomicWriteText(filePath, content, mode = 0o644) {
  await fsPromises.mkdir(nodePath.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.loop-tmp-${process.pid}-${Date.now()}`;
  await fsPromises.writeFile(tmp, content, { mode });
  await fsPromises.rename(tmp, filePath);
}

async function dirExistsSafe(dir) {
  try {
    const s = await fsPromises.stat(dir);
    return s.isDirectory();
  } catch {
    return false;
  }
}

async function fetchVerifiedText(url, expectedSha, fetchImpl) {
  const want = typeof expectedSha === 'string' ? expectedSha.trim().toLowerCase() : '';
  if (!/^[0-9a-f]{64}$/.test(want)) {
    throw new Error(`Missing or invalid SHA-256 digest for ${url}.`);
  }
  const res = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`Could not download ${url} (HTTP ${res.status}).`);
  const buf = Buffer.from(await res.arrayBuffer());
  const actual = sha256Hex(buf);
  if (actual !== want) {
    throw new Error(`SHA-256 mismatch for ${url}: expected ${want}, got ${actual}.`);
  }
  return { text: buf.toString('utf8'), sha256: actual };
}

function isValidLoopSkillText(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  return /^\uFEFF?---[ \t]*\r?\n[\s\S]*?\bname:\s*["']?loop["']?[\s\S]*?\r?\n---(?:\r?\n|$)/.test(text);
}

// The folders where the agent apps read Skills: the one table of Loop (lib/agents/agent-paths.json, through
// getGlobalSkillDirs). Loop links its Skill into a folder when the app folder that holds it exists (`baseDir`), or
// when an app that reads it is on this computer (`agentDirs`): Pi reads ~/.agents/skills, which a computer with
// only Pi does not have yet.
export function standaloneSkillTargets({ home, env }) {
  return getGlobalSkillDirs({ home, env }).map((entry) => {
    const agentEntries = entry.agents
      .map((agentId) => ({ id: agentId, dir: resolveAgentConfigDir(agentId, { home, env }) }))
      .filter((e) => Boolean(e.dir));
    return {
      id: entry.id,
      baseDir: nodePath.dirname(entry.dir),
      agentEntries,
      agentDirs: agentEntries.map((e) => e.dir),
      skillLink: nodePath.join(entry.dir, 'loop'),
    };
  });
}

async function linkLoopSkill(skillDir, targetLink) {
  let info = null;
  try {
    info = await fsPromises.lstat(targetLink);
  } catch (err) {
    if (err?.code !== 'ENOENT') return 'error';
  }
  if (info) {
    if (!info.isSymbolicLink()) return 'kept';
    const currentReal = await fsPromises.realpath(targetLink).catch(() => null);
    const wantedReal = await fsPromises.realpath(skillDir).catch(() => skillDir);
    if (currentReal === wantedReal) return 'linked';
    const rawTarget = await fsPromises.readlink(targetLink).catch(() => '');
    const normalized = rawTarget.replace(/[\\/]+$/, '');
    const isLoopOwned =
      normalized.endsWith('/skills/loop') ||
      normalized.endsWith('\\skills\\loop') ||
      normalized.includes(LOOP_SKILL_MARKER);
    if (!isLoopOwned) return 'kept';
    await fsPromises.unlink(targetLink);
  }
  await fsPromises.mkdir(nodePath.dirname(targetLink), { recursive: true });
  await fsPromises.symlink(skillDir, targetLink, process.platform === 'win32' ? 'junction' : 'dir');
  return info ? 'updated' : 'created';
}

function isLegacyLoopHookEntry(h) {
  if (h?.type === 'mcp_tool' && h.server === 'loop' && h.tool === 'loop__turn_recall') return true;
  return typeof h?.command === 'string' && (h.command.includes(HOOK_MARKER) || HOOK_SHIM_RE.test(h.command));
}

async function removeLegacyLoopHooks({ home, env }) {
  const claudeDir = env.CLAUDE_CONFIG_DIR || nodePath.join(home, '.claude');
  const codexDir = env.CODEX_HOME || nodePath.join(home, '.codex');
  const geminiDir = env.GEMINI_CONFIG_DIR || nodePath.join(home, '.gemini');
  const agyDir = nodePath.join(geminiDir, 'config');
  const targets = [
    { id: 'claude-code', dir: claudeDir, file: nodePath.join(claudeDir, 'settings.json'), format: 'grouped' },
    { id: 'codex', dir: codexDir, file: nodePath.join(codexDir, 'hooks.json'), format: 'grouped' },
    { id: 'antigravity', dir: agyDir, file: nodePath.join(agyDir, 'hooks.json'), format: 'antigravity' },
    { id: 'gemini', dir: geminiDir, file: nodePath.join(geminiDir, 'settings.json'), format: 'grouped' },
  ];
  const cleaned = [];
  for (const t of targets) {
    if (!(await dirExistsSafe(t.dir))) continue;
    let data = null;
    try {
      const raw = await fsPromises.readFile(t.file, 'utf8');
      if (!raw.trim()) continue;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
      data = parsed;
    } catch {
      continue;
    }
    const containerKey = t.format === 'antigravity' ? 'loop' : 'hooks';
    if (!data[containerKey] || typeof data[containerKey] !== 'object' || Array.isArray(data[containerKey])) continue;
    const container = { ...data[containerKey] };
    for (const event of LEGACY_HOOK_EVENTS) {
      if (!(event in container)) continue;
      if (t.format === 'antigravity') {
        const kept = (Array.isArray(container[event]) ? container[event] : []).filter((h) => !isLegacyLoopHookEntry(h));
        if (kept.length) container[event] = kept;
        else delete container[event];
      } else {
        const keptGroups = [];
        for (const group of Array.isArray(container[event]) ? container[event] : []) {
          if (!Array.isArray(group?.hooks)) {
            keptGroups.push(group);
            continue;
          }
          const kept = group.hooks.filter((h) => !isLegacyLoopHookEntry(h));
          if (kept.length) keptGroups.push({ ...group, hooks: kept });
        }
        if (keptGroups.length) container[event] = keptGroups;
        else delete container[event];
      }
    }
    const next = { ...data, [containerKey]: container };
    if (!Object.keys(container).length) delete next[containerKey];
    if (JSON.stringify(next) !== JSON.stringify(data)) {
      await atomicWriteText(t.file, JSON.stringify(next, null, 2) + '\n', 0o600);
      cleaned.push({ id: t.id, status: 'removed', file: t.file });
    }
  }
  const loopHome = env.LOOP_HOME || nodePath.join(home, '.loop');
  const staleFiles = [
    nodePath.join(loopHome, 'bin', 'loop-hook'),
    nodePath.join(loopHome, 'bin', 'node-path'),
    nodePath.join(loopHome, 'agent-files', 'loop-hook.mjs'),
    nodePath.join(loopHome, 'agent-files', 'loop-hook.mjs.prev'),
    nodePath.join(loopHome, 'agent-files', 'session-start.json'),
    nodePath.join(loopHome, 'agent-files', 'update-state.json'),
  ];
  await Promise.all(staleFiles.map((f) => fsPromises.unlink(f).catch(() => {})));
  return cleaned;
}

// `linkSkills: false` only downloads and verifies the skill file: `loop install` then makes
// the skill links itself, so one place owns them.
export async function syncStandaloneAgentFiles({
  baseOrigin,
  home,
  env,
  fetchImpl,
  checkOnly = false,
  linkSkills = true,
  excludeAgents = null,
}) {
  const loopHome = env.LOOP_HOME || nodePath.join(home, '.loop');
  const agentFilesDir = nodePath.join(loopHome, 'agent-files');
  const statePath = nodePath.join(agentFilesDir, 'release.json');
  let localState = null;
  try {
    localState = JSON.parse(await fsPromises.readFile(statePath, 'utf8'));
  } catch {
    localState = null;
  }

  const manifestRes = await fetchImpl(`${baseOrigin}/release.json`, {
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
  if (!manifestRes.ok) {
    throw new Error(`Could not read ${baseOrigin}/release.json (HTTP ${manifestRes.status}).`);
  }
  const manifest = await manifestRes.json();
  const skillMeta = manifest?.agentFiles?.skill || null;
  if (!skillMeta?.url) {
    throw new Error(`No agent files were listed in ${baseOrigin}/release.json.`);
  }

  const latestRelease = String(manifest?.release || manifest?.version || '');
  const skillChanged = Boolean(skillMeta?.sha256 && skillMeta.sha256 !== localState?.skillSha256);
  const updateAvailable = !localState || skillChanged;

  if (checkOnly) {
    return {
      ok: true,
      origin: baseOrigin,
      installedRelease: localState?.release || null,
      latestRelease,
      updateAvailable,
      skillChanged,
    };
  }

  const skillDir = nodePath.join(agentFilesDir, 'skills', 'loop');
  const skillFile = nodePath.join(skillDir, 'SKILL.md');

  let skillSha256 = localState?.skillSha256 || null;

  if (skillMeta?.url) {
    const skillUrl = validateAgentFileUrl(skillMeta.url, baseOrigin);
    const fetched = await fetchVerifiedText(skillUrl, skillMeta.sha256, fetchImpl);
    if (!isValidLoopSkillText(fetched.text)) {
      throw new Error('Downloaded loop-skill.md failed frontmatter validation.');
    }
    await atomicWriteText(skillFile, fetched.text, 0o644);
    skillSha256 = fetched.sha256;
  }

  const excludeSet = excludeAgents ? new Set(excludeAgents) : null;
  const skillLinks = [];
  if (linkSkills && skillMeta?.url) {
    for (const target of standaloneSkillTargets({ home, env })) {
      if (excludeSet?.has(target.id)) continue;
      const activeAgentDirs = excludeSet?.size
        ? (target.agentEntries || []).filter((e) => !excludeSet.has(e.id)).map((e) => e.dir)
        : target.agentDirs;
      let present = await dirExistsSafe(target.baseDir);
      for (const agentDir of present ? [] : activeAgentDirs) {
        if (await dirExistsSafe(agentDir)) { present = true; break; }
      }
      if (!present) continue;
      const state = await linkLoopSkill(skillDir, target.skillLink);
      skillLinks.push({ id: target.id, status: state, path: target.skillLink });
    }
  }

  await removeLegacyLoopHooks({ home, env }).catch(() => {});

  const nowIso = new Date().toISOString();
  const nextState = {
    mode: 'standalone',
    origin: baseOrigin,
    release: latestRelease,
    version: manifest?.version || null,
    skillSha256,
    updatedAt: nowIso,
    lastCheckedAt: nowIso,
  };
  await atomicWriteText(statePath, JSON.stringify(nextState, null, 2) + '\n', 0o644);

  return {
    ok: true,
    updated: updateAvailable,
    origin: baseOrigin,
    release: latestRelease,
    agentFilesDir,
    skillLinks,
  };
}

function parseSafeCloudOrigin(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || '').trim());
    if (parsed.username || parsed.password) return null;
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHostName(parsed.hostname))) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------------
// The thin relay of a paired computer (lib/relay-daemon.mjs), as this script reaches it
// ---------------------------------------------------------------------------------------------------------
// This file also runs alone (`curl .../connect.mjs | node`), so it cannot import the relay module. It holds
// only what a caller needs: where the socket is, and one JSON request over it. The socket is a file that only
// this user can open: no port, no password and no key file.

const connectWinPipeTokens = new Map();

function readWinPipeAuth(dir) {
  try {
    const parsed = JSON.parse(nodeFs.readFileSync(nodePath.join(dir, 'relay-pipe.json'), 'utf8'));
    if (
      parsed && typeof parsed === 'object' && !Array.isArray(parsed) &&
      typeof parsed.suffix === 'string' && /^[0-9a-f]{16,32}$/.test(parsed.suffix) &&
      typeof parsed.token === 'string' && /^[0-9a-f]{48,128}$/.test(parsed.token)
    ) {
      return { suffix: parsed.suffix, token: parsed.token };
    }
  } catch {
    // Missing or unreadable pipe auth file.
  }
  return null;
}

function isPrivateRuntimeDirSync(dir, uid) {
  if (!dir || !nodePath.isAbsolute(dir)) return false;
  try {
    const st = nodeFs.lstatSync(dir);
    return st.isDirectory() && st.uid === uid && (st.mode & 0o077) === 0;
  } catch {
    return false;
  }
}

function shortRelaySocketDir(env = process.env) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid !== null) {
    const xdg = typeof env?.XDG_RUNTIME_DIR === 'string' ? env.XDG_RUNTIME_DIR.trim() : '';
    if (xdg && isPrivateRuntimeDirSync(xdg, uid)) {
      const candidate = nodePath.join(xdg, 'loop-ipc');
      if (Buffer.byteLength(nodePath.join(candidate, 'loop-relay-000000000000.sock')) <= 95) return candidate;
    }
    const tmp = os.tmpdir();
    if (tmp && isPrivateRuntimeDirSync(tmp, uid)) {
      const candidate = nodePath.join(tmp, 'loop-ipc');
      if (Buffer.byteLength(nodePath.join(candidate, 'loop-relay-000000000000.sock')) <= 95) return candidate;
    }
  }
  return nodePath.join('/tmp', `loop-ipc-${uid ?? 'user'}`);
}

/** Where the relay of this user listens: the same rule as `relaySocketPath` of lib/relay-daemon.mjs. */
export function relaySocketPathFor({ home = os.homedir(), env = process.env, platform = process.platform } = {}) {
  const dir = nodePath.resolve(env?.LOOP_RELAY_DIR || nodePath.join(env?.LOOP_HOME || nodePath.join(home, '.loop'), 'relay'));
  const mark = nodeCrypto.createHash('sha256').update(dir, 'utf8').digest('hex').slice(0, 12);
  if (platform === 'win32') {
    const auth = readWinPipeAuth(dir);
    const pipePath = auth ? `\\\\.\\pipe\\loop-relay-${mark}-${auth.suffix}` : `\\\\.\\pipe\\loop-relay-${mark}`;
    if (auth) connectWinPipeTokens.set(pipePath, auth.token);
    return pipePath;
  }
  const inDir = nodePath.join(dir, 'relay.sock');
  // A socket address holds about 100 bytes: a longer path moves the socket to a user-private runtime/temp folder.
  return Buffer.byteLength(inDir) <= 95 ? inDir : nodePath.join(shortRelaySocketDir(env), `loop-relay-${mark}.sock`);
}

/** One JSON request to the relay over its socket. Returns { status, ok, data }; throws when nothing answers. */
export async function relayCall(socketPath, { method = 'GET', path: requestPath = '/health', body = undefined, timeoutMs = 15000 } = {}) {
  if (process.platform !== 'win32') {
    // A socket file that this user did not make is not the relay of this user.
    const st = await fsPromises.lstat(socketPath);
    if (!st.isSocket()) throw Object.assign(new Error(`${socketPath} is not a socket.`), { code: 'ENOTSOCK' });
    const uid = typeof process.getuid === 'function' ? process.getuid() : null;
    const parent = await fsPromises.lstat(nodePath.dirname(socketPath));
    if (!parent.isDirectory() || (uid !== null && parent.uid !== uid) || (parent.mode & 0o077) !== 0) {
      throw Object.assign(new Error('The relay socket directory is unsafe.'), { code: 'RELAY_SOCKET_NOT_OWNED' });
    }
    if (uid !== null && st.uid !== uid) {
      throw Object.assign(new Error(`${socketPath} belongs to a different user of this computer.`), { code: 'RELAY_SOCKET_NOT_OWNED' });
    }
    if ((st.mode & 0o077) !== 0) {
      throw Object.assign(new Error(`${socketPath} is accessible to other users.`), { code: 'RELAY_SOCKET_NOT_OWNED' });
    }
  }
  const winToken = process.platform === 'win32' ? (connectWinPipeTokens.get(socketPath) || '') : '';
  const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
  return new Promise((resolve, reject) => {
    let done = false;
    let timer = null;
    const finish = (fn, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn(value);
    };
    const req = nodeHttp.request({
      socketPath,
      method,
      path: requestPath,
      agent: false,
      headers: {
        Host: 'loop-relay',
        Accept: 'application/json',
        Connection: 'close',
        ...(winToken ? { 'x-loop-relay-token': winToken } : {}),
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
      },
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > 1024 * 1024) {
          req.destroy();
          finish(reject, Object.assign(new Error('The answer of the relay is too large.'), { code: 'RELAY_ANSWER_TOO_LARGE' }));
          return;
        }
        chunks.push(chunk);
      });
      res.on('error', (err) => finish(reject, err));
      res.on('end', () => {
        let data = null;
        try {
          data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          data = null;
        }
        const status = res.statusCode || 0;
        finish(resolve, { status, ok: status >= 200 && status < 300, data });
      });
    });
    timer = setTimeout(() => {
      req.destroy();
      finish(reject, Object.assign(new Error('The Loop relay did not answer in time.'), { code: 'RELAY_TIMEOUT' }));
    }, timeoutMs);
    req.on('error', (err) => finish(reject, err));
    req.end(payload || undefined);
  });
}

/**
 * The relay of this computer, when it runs: { socketPath, status }, where `status` is its `GET /status`
 * ({ linked, cloudUrl, deviceName, ... }). Null when no relay runs for this user.
 */
export async function findRelayOnThisComputer({ home, env, platform = process.platform } = {}) {
  const socketPath = relaySocketPathFor({ home, env, platform });
  try {
    const health = await relayCall(socketPath, { path: '/health', timeoutMs: 1500 });
    if (!health.ok || health.data?.mode !== 'relay') return null;
    const status = await relayCall(socketPath, { path: '/status', timeoutMs: 5000 });
    if (!status.ok || !status.data || typeof status.data !== 'object') return null;
    return { socketPath, status: status.data };
  } catch {
    return null;
  }
}

// The Loop that the relay of this computer is paired with, or null.
function relayPairedOrigin(relay) {
  return relay?.status?.linked && relay.status.cloudUrl ? parseSafeCloudOrigin(relay.status.cloudUrl) : null;
}

async function detectLocalPairedCloudUrl({ localOrigin, fetchImpl, home, platform, env }) {
  for (const route of ['/api/local/connect/status', '/api/local/connect']) {
    try {
      const res = await fetchImpl(`${localOrigin}${route}`, { signal: AbortSignal.timeout(1500) });
      if (res.status === 404) continue;
      if (!res.ok) break;
      const data = await res.json().catch(() => null);
      if (data && (data.linked || data.paired) && data.cloudUrl) {
        return parseSafeCloudOrigin(data.cloudUrl);
      }
      if (data && data.linked === false && !data.paired) {
        return null;
      }
      break;
    } catch {
      break;
    }
  }

  const dataDir = localLoopDataDir({ home, platform, env });
  try {
    const raw = await fsPromises.readFile(nodePath.join(dataDir, 'loop-connect.json'), 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && parsed.cloudUrl && parsed.deviceId) {
      return parseSafeCloudOrigin(parsed.cloudUrl);
    }
  } catch {
    // Not paired or file missing.
  }
  return null;
}

// The data folder of the Loop on this computer.
function localLoopDataDir({ home, platform, env }) {
  return env.LOOP_HUB_DATA || (
    platform === 'darwin'
      ? nodePath.join(home, 'Library', 'Application Support', 'Loop Hub')
      : platform === 'win32'
        ? nodePath.join(env.APPDATA || nodePath.join(home, 'AppData', 'Roaming'), 'Loop Hub')
        : nodePath.join(env.XDG_DATA_HOME || nodePath.join(home, '.local', 'share'), 'loop-hub')
  );
}

// Starts the sign-in through the Loop on this computer, when that Loop is paired with `baseOrigin`. Then Loop
// knows which computer these agents are on, and gives them the accounts of this computer as "the same
// computer". The key file proves that this command runs on this computer. Returns the answer of Loop
// ({ device_code, user_code, ... }), or null: then the caller starts the sign-in with Loop directly, as before.
async function startSignInOnThisComputer({ baseOrigin, body, fetchImpl, home, platform, env, relay = null }) {
  // The relay of this computer is paired with this Loop: it signs the sign-in. Its token never leaves it.
  if (relay && relayPairedOrigin(relay) === baseOrigin) {
    try {
      const res = await relayCall(relay.socketPath, { method: 'POST', path: '/device-grant', body, timeoutMs: 15000 });
      const json = res.ok ? res.data : null;
      if (json && json.device_code && json.user_code && parseSafeCloudOrigin(json.cloudUrl) === baseOrigin) return json;
    } catch {
      // The relay did not answer: the sign-in starts with Loop directly, as for a computer that is not paired.
    }
    return null;
  }
  // The address is the Loop on this computer itself: there is no other Loop to tell.
  const localPort = Number(env.LOOP_HUB_PORT) || 8799;
  const base = new URL(baseOrigin);
  if (isLoopbackHostName(base.hostname) && Number(base.port || (base.protocol === 'https:' ? 443 : 80)) === localPort) return null;
  const key = await readLocalCliKey({ home, platform, env });
  if (!key) return null;
  try {
    const res = await fetchImpl(`http://127.0.0.1:${localPort}/api/local/connect/device-grant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Loop-Local-Key': key },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(12000),
    });
    if (!res.ok) return null;
    const json = await res.json().catch(() => null);
    if (!json || !json.device_code || !json.user_code || parseSafeCloudOrigin(json.cloudUrl) !== baseOrigin) return null;
    return json;
  } catch {
    return null;
  }
}

// The key file of the Loop on this computer (lib/loop-connect.mjs: LOCAL_CLI_KEY_FILE), or '' when there is none.
// Only the user of this computer can read it, so it proves to that Loop that this command runs here.
async function readLocalCliKey({ home, platform, env }) {
  try {
    const key = (await fsPromises.readFile(nodePath.join(localLoopDataDir({ home, platform, env }), 'local-cli.key'), 'utf8')).trim();
    return /^lcl_[A-Za-z0-9_-]{43}$/.test(key) ? key : '';
  } catch {
    return '';
  }
}

// Only the thin relay can create a new computer pairing during sign-in.
async function findUnpairedRelay(relay) {
  if (!relay || relay.status?.linked) return null;
  try {
    const res = await relayCall(relay.socketPath, { path: '/pair-info', timeoutMs: 5000 });
    const info = res.ok ? res.data : null;
    if (!info || info.linked !== false) return null;
    return {
      relay: relay.socketPath,
      publicKeyPem: typeof info.publicKeyPem === 'string' ? info.publicKeyPem : null,
      platform: typeof info.platform === 'string' ? info.platform : '',
      deviceId: typeof info.deviceId === 'string' ? info.deviceId : null,
    };
  } catch {
    return null;
  }
}

// Complete the owner's approved pairing over the relay socket.
async function pairThisComputer({ local, baseOrigin, pairedComputer = null, code = '', deviceName }) {
  try {
    const useDirect = Boolean(pairedComputer?.token && pairedComputer?.device?.id);
    const payload = useDirect
      ? {
          cloudUrl: baseOrigin,
          token: pairedComputer.token,
          device: pairedComputer.device,
          mcpUrl: pairedComputer.mcp_url || `${baseOrigin}/mcp`,
          deviceName,
        }
      : { code, cloudUrl: baseOrigin, deviceName };
    const res = await relayCall(local.relay, { method: 'POST', path: useDirect ? '/complete-link' : '/link', body: payload, timeoutMs: 45000 });
    const json = res.data;
    if (res.ok && json?.linked) {
      return { status: 'paired', deviceName: typeof json.deviceName === 'string' && json.deviceName ? json.deviceName : deviceName };
    }
    const reason = typeof json?.error === 'string' && json.error.trim() ? json.error.trim().slice(0, 200) : `the Loop on this computer answered HTTP ${res.status}.`;
    return { status: 'failed', error: /[.!?]$/.test(reason) ? reason : `${reason}.` };
  } catch {
    return { status: 'failed', error: 'the Loop on this computer did not answer.' };
  }
}

export async function runConnectCli(argv = process.argv.slice(2), deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const log = deps.log || ((msg) => console.log(msg));
  const tell = deps.tell || teller(log, !deps.log && Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
  const warn = deps.warn || ((msg) => console.error(msg));
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const home = deps.home || os.homedir();
  const platform = deps.platform || process.platform;
  const env = deps.env || process.env;
  const openUrl = deps.openUrl || tryOpenBrowser;

  const opts = parseConnectArgs(argv);
  // With --json, stdout has only the JSON result: what a person reads (progress, the sign-in address, warnings)
  // goes to stderr.
  const say = opts.json ? (tone, text) => warn(text) : tell;
  if (opts.help) {
    log('Loop Connect — connect installed AI agents and keep their Loop skill up to date.');
    log('');
    log('Usage: node scripts/connect-agents.mjs [options]');
    log('  --url <url>            Loop server URL (default: http://127.0.0.1:8799 or $LOOP_URL)');
    log('  --all                  Connect all detected installed agents (default when --agents is omitted)');
    log('  --update               Update only the local loop skill (no new sign-in)');
    log('  --check                Check whether a newer loop skill exists');
    log('  --agents <list>        Comma-separated agent ids (e.g. claude-code,codex,cursor,antigravity)');
    log('  --profile <name>       Optional Loop profile to pre-select');
    log('  --claim <code>         Claim a single-use agent handoff code directly (no browser sign-in)');
    log('  --server-name <name>   MCP server key name in agent configs (default: loop)');
    log('  --no-files             Skip installing or updating the standalone loop skill');
    log('  --no-pair              Do not pair the Loop on this computer with the Loop that you sign in to');
    log('  --no-open, --headless  Print the sign-in URL without opening a browser');
    log('  --json                 Print the result as JSON on stdout, with one outcome for each agent.');
    log('                         Progress, the sign-in address and warnings go to stderr');
    log('');
    log('An unknown option, an option without its value, or an unknown agent id stops the command before it changes');
    log('anything. The command exits with a status that is not 0 when an agent could not be connected.');
    log('Adds only Loop without deleting or modifying other local MCP entries in your agent configs.');
    return { ok: true, help: true };
  }
  // Before the first request and the first file: a command line with an error does nothing.
  validateConnectArgs(opts);

  let baseOrigin;
  let mcpEndpoint;
  let hasCustomPath = false;
  try {
    const u = new URL(opts.url);
    baseOrigin = u.origin;
    const cleanPath = (u.pathname || '').replace(/\/+$/, '');
    hasCustomPath = Boolean(cleanPath && cleanPath !== '/');
    mcpEndpoint = resolveMcpEndpoint(u);
  } catch {
    throw new Error(`Invalid --url "${opts.url}". Use https://useloop.sh or http://127.0.0.1:8799.`);
  }

  // The relay of this computer first, over its socket. Only when no relay runs does this command ask a Loop
  // on the local port. A computer whose relay is paired has one Loop: the one that it is paired with.
  const relay = deps.relay !== undefined ? deps.relay : await findRelayOnThisComputer({ home, env, platform });
  const hasHostedEmbedded = Boolean(EMBEDDED_LOOP_URL) && !isLoopbackHostName(new URL(EMBEDDED_LOOP_URL).hostname);
  if (!opts.urlSpecified && !hasHostedEmbedded && !env.LOOP_URL && !process.env.LOOP_URL) {
    const pairedCloud = relayPairedOrigin(relay) || (relay ? null : await detectLocalPairedCloudUrl({
      localOrigin: baseOrigin,
      fetchImpl,
      home,
      platform,
      env,
    }));
    if (pairedCloud) {
      baseOrigin = pairedCloud;
      mcpEndpoint = `${pairedCloud}/mcp`;
      hasCustomPath = false;
      say('news', `Your Loop is at ${new URL(pairedCloud).host}`);
    } else {
      // Respect an existing uniform endpoint already configured for this serverName across local agents
      // so running bare `loop add` on a hosted setup never silently clobbers useloop.sh back to 127.0.0.1.
      const probeAgents = await detectInstallableAgents({ home, platform, env, serverName: opts.serverName }).catch(() => []);
      const configuredEndpoints = [...new Set(
        probeAgents
          .map((a) => (typeof a.configuredUrl === 'string' ? a.configuredUrl.trim() : ''))
          .filter(Boolean),
      )];
      if (configuredEndpoints.length === 1) {
        try {
          const existingUrl = new URL(configuredEndpoints[0]);
          const existingOrigin = parseSafeCloudOrigin(existingUrl.origin);
          if (existingOrigin && !isLoopbackHostName(existingUrl.hostname)) {
            baseOrigin = existingOrigin;
            mcpEndpoint = resolveMcpEndpoint(existingUrl);
            const cleanExistingPath = (existingUrl.pathname || '').replace(/\/+$/, '');
            hasCustomPath = Boolean(cleanExistingPath && cleanExistingPath !== '/' && cleanExistingPath !== '/mcp');
            if (!opts.json) {
              log(`Using existing "${opts.serverName}" endpoint (${mcpEndpoint}). Pass --url to change it.`);
            }
          }
        } catch {
          // Ignore malformed existing URL.
        }
      }
    }
  }

  if (opts.check || opts.update) {
    const res = await syncStandaloneAgentFiles({
      baseOrigin,
      home,
      env,
      fetchImpl,
      checkOnly: opts.check && !opts.update,
    });
    if (opts.json) {
      log(JSON.stringify(res, null, 2));
    } else if (opts.check && !opts.update) {
      if (res.updateAvailable) {
        tell('warn', 'There is a newer Loop skill for your agents.');
        tell('more', `Run: curl -fsSL ${baseOrigin}/connect.mjs | node - --update`);
      } else {
        tell('ok', 'Your agents have the newest Loop skill.');
      }
    } else {
      tell('ok', 'Your agents have the newest Loop skill.');
    }
    return res;
  }

  const detected = await detectInstallableAgents({
    home,
    platform,
    env,
    endpoint: mcpEndpoint,
    serverName: opts.serverName,
  });

  const maybeSyncFiles = async ({ excludeAgents = null } = {}) => {
    if (opts.noFiles || opts.serverName !== 'loop') return null;
    try {
      const synced = await syncStandaloneAgentFiles({ baseOrigin, home, env, fetchImpl, excludeAgents });
      return synced;
    } catch (err) {
      warn(`Warning: failed to sync loop skill: ${err?.message || err}`);
      return null;
    }
  };

  const hostLabel = os.hostname().replace(/\.local$/i, '').slice(0, 40) || 'this machine';

  // Reads the settings file of an agent as the install does, and changes nothing. It finds a file that Loop
  // cannot edit before the sign-in, not after it. Returns the reason, or null when the file is good.
  const preflight = async (agentId) => {
    try {
      await preflightInstallLoopIntoAgent(agentId, { url: mcpEndpoint, serverName: opts.serverName, home, platform, env });
      return null;
    } catch (err) {
      return String(err?.message || err);
    }
  };
  // One outcome for each agent, for the result: what Loop did with its settings file.
  const outcomeOf = (written) => ({
    id: written.id,
    name: written.name,
    ok: true,
    action: 'configured',
    path: written.configPath || null,
    ...(written.backupPath ? { backupPath: written.backupPath } : {}),
  });
  const finish = (result) => {
    if (opts.json) log(printableResult(result));
    return result;
  };

  // One-step claim path: exchanges a single-use LPAG-... claim code directly for a scoped agent token.
  if (opts.claim) {
    let target = null;
    const requestedAgentIds = !opts.all && opts.agents && opts.agents.length > 0 ? opts.agents : [];
    if (requestedAgentIds.length > 0) {
      target = detected.find((a) => requestedAgentIds.includes(a.id)) || null;
      if (!target) throw new Error(`No matching agent found for --agents=${requestedAgentIds.join(',')}.`);
      // The code works one time only. Do not use it for a settings file that Loop cannot write.
      const problem = await preflight(target.id);
      if (problem) throw new Error(`Loop cannot change the settings of ${target.name}: ${problem} Nothing was changed, and the code was not used.`);
    }
    const claimRes = await fetchImpl(`${baseOrigin}/api/agent-handoff/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claimCode: opts.claim,
        computer: hostLabel,
        ...(target ? { clientId: target.id, agentName: target.name } : {}),
      }),
    });
    const claimJson = await claimRes.json().catch(() => ({}));
    if (!claimRes.ok || !claimJson.access_token) {
      throw new Error(claimJson.error || `Could not claim connect code (HTTP ${claimRes.status}).`);
    }
    const mcpUrl = (opts.urlSpecified && hasCustomPath && (!claimJson.mcp_url || claimJson.mcp_url === `${baseOrigin}/mcp`))
      ? mcpEndpoint
      : (claimJson.mcp_url || mcpEndpoint);
    const claimedKind = String(claimJson.agent?.kind || '').toLowerCase();
    const resolvedTarget =
      target ||
      detected.find((a) => a.id === claimedKind) ||
      detected.find((a) => a.installed) ||
      null;
    const installed = [];
    const failed = [];
    if (resolvedTarget) {
      try {
        const written = await installLoopIntoAgent(resolvedTarget.id, {
          url: mcpUrl,
          token: claimJson.access_token,
          serverName: opts.serverName,
          home,
          platform,
          env,
          unifyScopes: false,
        });
        installed.push(written);
      } catch (err) {
        failed.push({ id: resolvedTarget.id, name: resolvedTarget.name, ok: false, action: 'error', error: String(err?.message || err) });
      }
    }
    const skippedAgentIds = requestedAgentIds.filter((id) => id !== resolvedTarget?.id);
    const excludeFromFiles = new Set();
    for (const id of skippedAgentIds) {
      const match = detected.find((a) => a.id === id);
      const alreadyHasLoop = Boolean(match && (match.configuredUrl || match.connected || match.configuredWithoutToken || match.endpointMismatch));
      if (!alreadyHasLoop) excludeFromFiles.add(id);
    }
    const agentFiles = await maybeSyncFiles({ excludeAgents: excludeFromFiles.size ? excludeFromFiles : null });
    if (installed.length) {
      say('ok', `${claimJson.agent?.name || resolvedTarget.name} works with Loop.`);
      say('more', 'Restart it. Then ask it: "What can you do with Loop?"');
    } else if (failed.length) {
      // The code is used, and the key is not in a file. The user needs a new code.
      say('warn', `Loop could not change the settings of ${failed[0].name}: ${failed[0].error}`);
      say('more', 'The code is used now. Correct the settings file, get a new code in Loop, then run the command again.');
    } else say('warn', `Loop found no settings file of ${claimJson.agent?.name || 'your agent'} on this computer. Add this address there: ${mcpUrl}`);
    if (skippedAgentIds.length > 0) {
      const skippedNames = skippedAgentIds.map((id) => detected.find((a) => a.id === id)?.name || id);
      say('warn', `Claim codes configure one agent at a time; skipped ${namesOf(skippedNames)}. Connect ${skippedNames.length === 1 ? 'it' : 'them'} separately with "loop add --agents ${skippedAgentIds.join(',')}".`);
    }
    return finish({
      ok: installed.length > 0 && failed.length === 0,
      claimed: true,
      mcpUrl,
      agent: claimJson.agent || null,
      installed,
      ...(failed.length ? { failed } : {}),
      ...(skippedAgentIds.length ? { skipped: skippedAgentIds } : {}),
      agents: [
        ...installed.map(outcomeOf),
        ...failed,
        ...skippedAgentIds.map((id) => ({
          id,
          name: detected.find((a) => a.id === id)?.name || id,
          ok: true,
          action: 'skip',
          reason: 'a claim code connects one agent',
        })),
      ],
      agentFiles,
    });
  }

  let selected;
  const explicitAgents = !opts.all && opts.agents && opts.agents.length > 0;
  if (explicitAgents) {
    const wanted = new Set(opts.agents);
    selected = detected.filter((a) => wanted.has(a.id));
    if (selected.length === 0) {
      throw new Error(`No matching agents found for --agents=${opts.agents.join(',')}.`);
    }
  } else {
    selected = detected.filter((a) => a.installed);
    if (selected.length === 0) {
      throw new Error('No supported AI agents were found on this machine. Pass --agents muse,claude-code,... to force one.');
    }
  }

  // Before the sign-in: each settings file must be one that Loop can write. An agent that the user named stops
  // the command. An agent that Loop found by itself is left out, with a warning, and the others continue.
  const failed = [];
  const writable = [];
  for (const agent of selected) {
    const problem = await preflight(agent.id);
    if (!problem) {
      writable.push(agent);
      continue;
    }
    if (explicitAgents) {
      throw new Error(`Loop cannot change the settings of ${agent.name}: ${problem} Nothing was changed.`);
    }
    failed.push({ id: agent.id, name: agent.name, ok: false, action: 'error', error: problem });
    say('warn', `Loop leaves out ${agent.name}: ${problem}`);
  }
  if (writable.length === 0) {
    throw new Error(`Loop cannot change the settings of ${namesOf(failed.map((f) => f.name))}: ${failed[0].error} Nothing was changed.`);
  }
  selected = writable;

  const thisComputer = platform === 'darwin' ? 'This Mac' : 'This computer';
  say('news', `Loop found ${namesOf(selected.map((a) => a.name))} on ${thisComputer[0].toLowerCase()}${thisComputer.slice(1)}`);

  // "fetch failed" says nothing to a new user. The usual cause on this computer: `loop start` does not run
  // (it must stay open in its own terminal window while Loop is in use).
  const localLoop = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(baseOrigin);
  const hostedHintOrigin = String(env?.LOOP_ORIGIN || 'https://useloop.sh').replace(/\/+$/, '');
  const notReachable = () => new Error(localLoop
    ? (!opts.urlSpecified
      ? `Local Loop is not running at ${baseOrigin}. To connect to Hosted Loop, run: loop add --url ${hostedHintOrigin} — or start Local Loop first with "loop start".`
      : `Loop does not answer at ${baseOrigin}. Start it in another terminal window with "loop start" and keep that window open. Then run "loop connect" again.`)
    : `Loop does not answer at ${baseOrigin}. Make sure that this computer is online, then run the command again.`);

  const startBody = {
    client_name: `Loop CLI (${hostLabel})`,
    agents: selected.map((a) => ({ id: a.id, name: a.name })),
    ...(opts.profile ? { profile: opts.profile } : {}),
    ...(opts.serverName && opts.serverName !== 'loop' ? { serverName: opts.serverName } : {}),
  };
  // A computer that is paired with this Loop signs the sign-in, so Loop knows that the agents are on it.
  let startJson = await startSignInOnThisComputer({ baseOrigin, body: startBody, fetchImpl, home, platform, env, relay });
  // A Loop that runs on this computer and is paired with no Loop yet: declare pairing intent upfront so the
  // browser approval page asks the owner before pairing. `--no-pair` leaves it as it is.
  let localToPair = null;
  if (startJson) {
    say('ok', `${thisComputer} is in your Loop.`);
  } else {
    if (!opts.noPair) localToPair = await findUnpairedRelay(relay);
    const deviceStartBody = {
      ...startBody,
      ...(localToPair ? {
        pair_computer: true,
        device_name: hostLabel,
        ...(localToPair.publicKeyPem ? {
          device_public_key: localToPair.publicKeyPem,
          ...(localToPair.platform ? { device_platform: localToPair.platform } : {}),
          ...(localToPair.deviceId ? { device_id: localToPair.deviceId } : {}),
        } : {}),
      } : {}),
    };
    let startRes;
    try {
      startRes = await fetchImpl(`${baseOrigin}/oauth/device/code`, {
        method: 'POST',
        signal: AbortSignal.timeout(15_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(deviceStartBody),
      });
    } catch {
      throw notReachable();
    }
    startJson = await startRes.json().catch(() => ({}));
    if (!startRes.ok || !startJson.device_code || !startJson.user_code) {
      throw new Error(startJson.error_description || startJson.error || `Could not start sign-in (HTTP ${startRes.status}).`);
    }
  }

  const verifyUrl = validateVerifyUrl(startJson.verification_uri_complete || startJson.verification_uri, baseOrigin);
  say('news', `Open ${verifyUrl}`);
  say('news', `Your code is ${startJson.user_code}. Loop waits for you.`);
  if (!opts.noOpen) openUrl(verifyUrl);

  const deadline = Date.now() + (Number(startJson.expires_in) || 600) * 1000;
  let intervalMs = Math.max(1000, (Number(startJson.interval) || 2) * 1000);
  let grant = null;

  // A short network fault or a restart of Loop must not lose the sign-in that the user approves in the browser.
  let pollFaults = 0;
  while (Date.now() < deadline) {
    await sleep(intervalMs);
    let pollRes;
    try {
      pollRes = await fetchImpl(`${baseOrigin}/oauth/device/token`, {
        method: 'POST',
        signal: AbortSignal.timeout(20_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code: startJson.device_code,
        }),
      });
    } catch {
      pollFaults += 1;
      if (pollFaults >= 5) throw notReachable();
      continue;
    }
    pollFaults = 0;
    const pollJson = await pollRes.json().catch(() => ({}));
    if (pollRes.ok && (pollJson.access_token || Array.isArray(pollJson.agents))) {
      grant = pollJson;
      break;
    }
    if (pollJson.error === 'authorization_pending') {
      continue;
    }
    if (pollJson.error === 'slow_down') {
      intervalMs = Math.max(intervalMs + 2000, (Number(pollJson.interval) || 4) * 1000);
      continue;
    }
    throw new Error(pollJson.error_description || pollJson.error || `Sign-in failed (HTTP ${pollRes.status}).`);
  }

  if (!grant) {
    throw new Error('Sign-in code expired before approval. Run this command again.');
  }

  const mcpUrl = (opts.urlSpecified && hasCustomPath && (!grant.mcp_url || grant.mcp_url === `${baseOrigin}/mcp`))
    ? mcpEndpoint
    : (grant.mcp_url || mcpEndpoint);
  const grantedAgents = Array.isArray(grant.agents) && grant.agents.length > 0
    ? grant.agents
    : selected.map((a) => ({ id: a.id, name: a.name, access_token: grant.access_token }));

  // One agent that fails does not stop the others: each agent gets its own outcome, and the result says
  // `ok: false` when one of them failed.
  const installed = [];
  for (const agentGrant of grantedAgents) {
    if (!agentGrant?.id || agentGrant.id === 'other' || !agentGrant.access_token) continue;
    try {
      const written = await installLoopIntoAgent(agentGrant.id, {
        url: mcpUrl,
        token: agentGrant.access_token,
        serverName: opts.serverName,
        home,
        platform,
        env,
        unifyScopes: false,
      });
      installed.push(written);
    } catch (err) {
      const name = agentGrant.name || selected.find((a) => a.id === agentGrant.id)?.name || agentGrant.id;
      const error = String(err?.message || err);
      failed.push({ id: agentGrant.id, name, ok: false, action: 'error', error });
      say('warn', `Loop could not change the settings of ${name}: ${error}`);
    }
  }

  const agentFiles = await maybeSyncFiles();
  let autoPaired = null;
  const hasDirectPair = Boolean(grant.paired_computer?.token && grant.paired_computer?.device?.id);
  const hasCodePair = typeof grant.pair_code === 'string' && Boolean(grant.pair_code);
  if (localToPair && (hasDirectPair || hasCodePair)) {
    autoPaired = await pairThisComputer({
      local: localToPair,
      baseOrigin,
      pairedComputer: hasDirectPair ? grant.paired_computer : null,
      code: hasCodePair ? grant.pair_code : '',
      deviceName: hostLabel,
    });
    if (autoPaired.status === 'paired') say('ok', `${autoPaired.deviceName} is in your Loop.`);
    else say('warn', `This computer is not in your Loop: ${autoPaired.error} To add it later, get a code in Loop, then run "loop pair <code>".`);
  }
  if (installed.length) {
    say('ok', `${namesOf(installed.map((a) => a.name))} ${installed.length === 1 ? 'works' : 'work'} with Loop.`);
    say('more', installed.length === 1 ? 'Is it open now? Restart it.' : 'Are they open now? Restart them.');
  } else if (failed.length === 0) say('warn', 'You chose no agent of this computer.');
  const done = new Set([...installed.map((a) => a.id), ...failed.map((f) => f.id)]);
  return finish({
    ok: failed.length === 0,
    mcpUrl,
    installed,
    ...(failed.length ? { failed } : {}),
    agents: [
      ...installed.map(outcomeOf),
      ...failed,
      // An agent of this computer that the user did not choose on the sign-in page.
      ...selected.filter((a) => !done.has(a.id)).map((a) => ({ id: a.id, name: a.name, ok: true, action: 'skip', reason: 'not chosen at the sign-in' })),
    ],
    agentFiles,
    ...(autoPaired ? { autoPaired } : {}),
  });
}

// Real paths on both sides, as lib/main-module.mjs does (this script also runs as a bundle with no lib/ next to it):
// a checkout under a symlink (macOS /tmp) still counts as main.
const isMain = (() => {
  if (!process.argv[1] || process.argv[1] === '-') return false;
  const real = (file) => { try { return realPathOfMain(file); } catch { return nodePath.resolve(file); } };
  try {
    return real(process.argv[1]) === real(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
const isStdinPipe = !process.argv[1] || process.argv[1] === '-';

if (isMain || isStdinPipe) {
  // A result with `ok: false` (an agent that could not be connected) is a failed command: its exit status is
  // not 0. With --json a thrown error is also a JSON result on stdout, so stdout is JSON in each case.
  const wantsJson = process.argv.slice(2).includes('--json');
  runConnectCli().then((res) => {
    if (res && res.ok === false && !process.exitCode) process.exitCode = 1;
  }).catch((err) => {
    const message = String(err?.message || err);
    console.error(`Error: ${message}`);
    if (!wantsJson) process.exit(1);
    process.stdout.write(`${JSON.stringify({ ok: false, error: message }, null, 2)}\n`, () => process.exit(1));
  });
}
