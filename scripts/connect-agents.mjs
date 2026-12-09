#!/usr/bin/env node
// Loop Device Code CLI & agent updater: connects installed local AI agents (Muse Code, Claude Code,
// Codex, Cursor, Antigravity, Pi, OpenCode, Gemini CLI, VS Code, Windsurf, Kimi, Zed, Hermes) to Local Loop
// or Hosted Loop (useloop.sh) via RFC 8628 Device Code flow, and installs or updates the standalone
// `loop` skill and SessionStart hook cleanly.
//
// Usage:
//   node scripts/connect-agents.mjs [--url https://useloop.sh] [--agents claude-code,codex,cursor,antigravity] [--profile work] [--no-open]
//   curl -fsSL https://useloop.sh/connect.mjs | node
//   curl -fsSL https://useloop.sh/connect.mjs | node - --update

import { execFile, spawnSync } from 'node:child_process';
import * as nodeCrypto from 'node:crypto';
import * as fsPromises from 'node:fs/promises';
import os from 'node:os';
import * as nodePath from 'node:path';
import { pathToFileURL } from 'node:url';
// __INLINE_INSTALLER_START__
import { detectInstallableAgents, installLoopIntoAgent } from '../lib/agent-installer.mjs';
import { getGlobalSkillDirs, resolveAgentConfigDir } from '../lib/agents/manifest.mjs';
// __INLINE_INSTALLER_END__

const EMBEDDED_LOOP_URL = '__DEFAULT_LOOP_URL__'.startsWith('http') ? '__DEFAULT_LOOP_URL__' : '';
const DEFAULT_LOOP_URL = EMBEDDED_LOOP_URL || (process.env.LOOP_URL || 'http://127.0.0.1:8799');

const LOOP_SKILL_MARKER = 'loop-managed-skill';
const HOOK_MARKER = 'loop-hook.mjs';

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
    update: false,
    check: false,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--all') opts.all = true;
    else if (arg === '--no-open' || arg === '--headless') opts.noOpen = true;
    else if (arg === '--no-files') opts.noFiles = true;
    else if (arg === '--update') opts.update = true;
    else if (arg === '--check') opts.check = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--url' && argv[i + 1]) { opts.url = argv[++i]; opts.urlSpecified = true; }
    else if (arg.startsWith('--url=')) { opts.url = arg.slice(6); opts.urlSpecified = true; }
    else if (arg === '--agents' && argv[i + 1]) { opts.agents = argv[++i].split(',').map((s) => s.trim().toLowerCase()).filter(Boolean); }
    else if (arg.startsWith('--agents=')) { opts.agents = arg.slice(9).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean); }
    else if (arg === '--profile' && argv[i + 1]) { opts.profile = argv[++i].trim(); }
    else if (arg.startsWith('--profile=')) { opts.profile = arg.slice(10).trim(); }
    else if (arg === '--claim' && argv[i + 1]) { opts.claim = argv[++i].trim(); }
    else if (arg.startsWith('--claim=')) { opts.claim = arg.slice(8).trim(); }
    else if (arg === '--server-name' && argv[i + 1]) { opts.serverName = argv[++i].trim(); }
    else if (arg.startsWith('--server-name=')) { opts.serverName = arg.slice(14).trim(); }
  }
  return opts;
}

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

function tryOpenBrowser(url) {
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
  const res = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`Could not download ${url} (HTTP ${res.status}).`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (expectedSha) {
    const actual = sha256Hex(buf);
    if (actual !== String(expectedSha).toLowerCase()) {
      throw new Error(`SHA-256 mismatch for ${url}: expected ${expectedSha}, got ${actual}.`);
    }
  }
  return { text: buf.toString('utf8'), sha256: sha256Hex(buf) };
}

function isValidLoopSkillText(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  return /^\uFEFF?---[ \t]*\r?\n[\s\S]*?\bname:\s*["']?loop["']?[\s\S]*?\r?\n---(?:\r?\n|$)/m.test(text);
}

function isValidSessionStartPayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  if (raw.schemaVersion !== 1) return false;
  if (typeof raw.orderRule !== 'string' || !raw.orderRule.trim()) return false;
  if (typeof raw.defaultConnectHelp !== 'string' || !raw.defaultConnectHelp.trim()) return false;
  if (!raw.connectHelp || typeof raw.connectHelp !== 'object' || Array.isArray(raw.connectHelp)) return false;
  if (!Array.isArray(raw.lines) || raw.lines.length === 0 || !raw.lines.every((l) => typeof l === 'string' && l.trim())) {
    return false;
  }
  return true;
}

function verifyDownloadedHookFile(filePath, nodeExec = process.execPath) {
  const syntax = spawnSync(nodeExec, ['--check', filePath], {
    encoding: 'utf8',
    timeout: 5_000,
    env: { ...process.env, LOOP_NO_AUTO_UPDATE: '1' },
  });
  if (syntax.status !== 0) {
    throw new Error(`Downloaded loop-hook.mjs failed syntax check: ${(syntax.stderr || syntax.stdout || '').trim()}`);
  }
  const run = spawnSync(nodeExec, [filePath, 'session-start', '--client', 'claude-code'], {
    encoding: 'utf8',
    timeout: 5_000,
    env: { ...process.env, LOOP_NO_AUTO_UPDATE: '1' },
  });
  if (run.status !== 0) {
    throw new Error(`Downloaded loop-hook.mjs failed smoke test: ${(run.stderr || run.stdout || '').trim()}`);
  }
  let parsed = null;
  try {
    parsed = JSON.parse(String(run.stdout || '').trim());
  } catch {
    parsed = null;
  }
  if (
    parsed?.hookSpecificOutput?.hookEventName !== 'SessionStart' ||
    typeof parsed?.hookSpecificOutput?.additionalContext !== 'string' ||
    !parsed.hookSpecificOutput.additionalContext.trim()
  ) {
    throw new Error('Downloaded loop-hook.mjs returned invalid SessionStart output.');
  }
}

// The folders where the agent apps read Skills: the one table of Loop (lib/agents/agent-paths.json, through
// getGlobalSkillDirs). Loop links its Skill into a folder when the app folder that holds it exists (`baseDir`), or
// when an app that reads it is on this computer (`agentDirs`): Pi reads ~/.agents/skills, which a computer with
// only Pi does not have yet.
export function standaloneSkillTargets({ home, env }) {
  return getGlobalSkillDirs({ home, env }).map((entry) => ({
    id: entry.id,
    baseDir: nodePath.dirname(entry.dir),
    agentDirs: entry.agents.map((agentId) => resolveAgentConfigDir(agentId, { home, env })).filter(Boolean),
    skillLink: nodePath.join(entry.dir, 'loop'),
  }));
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

function quoteShellArg(value) {
  return `"${String(value).replace(/(["\\$`])/g, '\\$1')}"`;
}

async function upsertSessionStartHook({ hookScript, home, env, nodePathExec = process.execPath }) {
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
  const updated = [];
  for (const t of targets) {
    if (!(await dirExistsSafe(t.dir))) continue;
    let data = {};
    let existed = false;
    try {
      const raw = await fsPromises.readFile(t.file, 'utf8');
      existed = true;
      if (raw.trim()) {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
        data = parsed;
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') continue;
    }
    const cmd = `${quoteShellArg(nodePathExec)} ${quoteShellArg(hookScript)} session-start --client ${t.id}`;
    // Gemini CLI measures hook timeouts in milliseconds; other clients use seconds.
    const timeout = t.id === 'gemini' ? 5000 : 5;
    let next;
    if (t.format === 'antigravity') {
      const loopBlock = data.loop && typeof data.loop === 'object' && !Array.isArray(data.loop) ? { ...data.loop } : {};
      const existing = Array.isArray(loopBlock.SessionStart) ? loopBlock.SessionStart : [];
      const kept = existing.filter((h) => !(typeof h?.command === 'string' && h.command.includes(HOOK_MARKER)));
      loopBlock.SessionStart = [...kept, { type: 'command', command: cmd, timeout }];
      next = { ...data, loop: loopBlock };
    } else {
      const hooks = data.hooks && typeof data.hooks === 'object' && !Array.isArray(data.hooks) ? { ...data.hooks } : {};
      const existingGroups = Array.isArray(hooks.SessionStart) ? hooks.SessionStart : [];
      const keptGroups = [];
      for (const group of existingGroups) {
        if (!Array.isArray(group?.hooks)) {
          keptGroups.push(group);
          continue;
        }
        const kept = group.hooks.filter((h) => !(typeof h?.command === 'string' && h.command.includes(HOOK_MARKER)));
        if (kept.length) keptGroups.push({ ...group, hooks: kept });
      }
      hooks.SessionStart = [...keptGroups, { hooks: [{ type: 'command', command: cmd, timeout }] }];
      next = { ...data, hooks };
    }
    const before = JSON.stringify(data);
    if (JSON.stringify(next) !== before) {
      if (existed) await fsPromises.copyFile(t.file, `${t.file}.before-loop-hooks`).catch(() => {});
      await atomicWriteText(t.file, JSON.stringify(next, null, 2) + '\n', 0o600);
      updated.push({ id: t.id, status: 'updated', file: t.file });
    } else {
      updated.push({ id: t.id, status: 'unchanged', file: t.file });
    }
  }
  return updated;
}

// `linkSkills: false` and `installHooks: false` only download and verify the files: `loop install` then makes
// the skill links and the hooks itself, so one place owns them.
export async function syncStandaloneAgentFiles({
  baseOrigin,
  home,
  env,
  fetchImpl,
  checkOnly = false,
  linkSkills = true,
  installHooks = true,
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
  const sessionStartMeta = manifest?.agentFiles?.sessionStart || null;
  const hookMeta = manifest?.agentFiles?.hook || null;
  if (!skillMeta?.url && !sessionStartMeta?.url && !hookMeta?.url) {
    throw new Error(`No agent files were listed in ${baseOrigin}/release.json.`);
  }

  const latestRelease = String(manifest?.release || manifest?.version || '');
  const skillChanged = Boolean(skillMeta?.sha256 && skillMeta.sha256 !== localState?.skillSha256);
  const sessionStartChanged = Boolean(
    sessionStartMeta?.sha256 && sessionStartMeta.sha256 !== localState?.sessionStartSha256,
  );
  const hookChanged = Boolean(hookMeta?.sha256 && hookMeta.sha256 !== localState?.hookSha256);
  const updateAvailable = !localState || skillChanged || sessionStartChanged || hookChanged;

  const hookFile = nodePath.join(agentFilesDir, 'loop-hook.mjs');
  const hasLocalHook = await fsPromises.stat(hookFile).then((s) => s.isFile()).catch(() => false);

  if (checkOnly) {
    return {
      ok: true,
      origin: baseOrigin,
      installedRelease: localState?.release || null,
      latestRelease,
      updateAvailable,
      skillChanged,
      sessionStartChanged,
      hookChanged,
      localUpdaterCommand: hasLocalHook ? `node ${quoteShellArg(hookFile)} update` : null,
    };
  }

  const skillDir = nodePath.join(agentFilesDir, 'skills', 'loop');
  const skillFile = nodePath.join(skillDir, 'SKILL.md');
  const sessionStartFile = nodePath.join(agentFilesDir, 'session-start.json');
  const updateStatePath = nodePath.join(agentFilesDir, 'update-state.json');

  let skillSha256 = localState?.skillSha256 || null;
  let sessionStartSha256 = localState?.sessionStartSha256 || null;
  let hookSha256 = localState?.hookSha256 || null;

  if (skillMeta?.url) {
    const skillUrl = validateAgentFileUrl(skillMeta.url, baseOrigin);
    const fetched = await fetchVerifiedText(skillUrl, skillMeta.sha256, fetchImpl);
    if (!isValidLoopSkillText(fetched.text)) {
      throw new Error('Downloaded loop-skill.md failed frontmatter validation.');
    }
    await atomicWriteText(skillFile, fetched.text, 0o644);
    skillSha256 = fetched.sha256;
  }

  if (sessionStartMeta?.url) {
    const sessionStartUrl = validateAgentFileUrl(sessionStartMeta.url, baseOrigin);
    const fetched = await fetchVerifiedText(sessionStartUrl, sessionStartMeta.sha256, fetchImpl);
    const parsedSessionStart = JSON.parse(fetched.text);
    if (!isValidSessionStartPayload(parsedSessionStart)) {
      throw new Error('Downloaded session-start.json failed schema validation.');
    }
    await atomicWriteText(sessionStartFile, fetched.text, 0o644);
    sessionStartSha256 = fetched.sha256;
  }

  if (hookMeta?.url) {
    const hookUrl = validateAgentFileUrl(hookMeta.url, baseOrigin);
    const fetched = await fetchVerifiedText(hookUrl, hookMeta.sha256, fetchImpl);
    await fsPromises.mkdir(agentFilesDir, { recursive: true });
    const stagedHook = nodePath.join(agentFilesDir, `.loop-hook.staging-${process.pid}-${Date.now()}.mjs`);
    try {
      await fsPromises.writeFile(stagedHook, fetched.text, { mode: 0o755 });
      verifyDownloadedHookFile(stagedHook);
      if (hasLocalHook) {
        await fsPromises.copyFile(hookFile, `${hookFile}.prev`).catch(() => {});
      }
      await fsPromises.chmod(stagedHook, 0o755).catch(() => {});
      await fsPromises.rename(stagedHook, hookFile);
    } finally {
      await fsPromises.unlink(stagedHook).catch(() => {});
    }
    hookSha256 = fetched.sha256;
  }

  const skillLinks = [];
  if (linkSkills && skillMeta?.url) {
    for (const target of standaloneSkillTargets({ home, env })) {
      let present = await dirExistsSafe(target.baseDir);
      for (const agentDir of present ? [] : target.agentDirs) {
        if (await dirExistsSafe(agentDir)) { present = true; break; }
      }
      if (!present) continue;
      const state = await linkLoopSkill(skillDir, target.skillLink);
      skillLinks.push({ id: target.id, status: state, path: target.skillLink });
    }
  }

  const hooks = installHooks && hookMeta?.url ? await upsertSessionStartHook({ hookScript: hookFile, home, env }) : [];

  const nowIso = new Date().toISOString();
  const nextState = {
    mode: 'standalone',
    origin: baseOrigin,
    release: latestRelease,
    version: manifest?.version || null,
    skillSha256,
    sessionStartSha256,
    hookSha256,
    updatedAt: nowIso,
    lastCheckedAt: nowIso,
  };
  await atomicWriteText(statePath, JSON.stringify(nextState, null, 2) + '\n', 0o644);
  await atomicWriteText(updateStatePath, JSON.stringify({ lastCheckedAt: nowIso }) + '\n', 0o644);

  return {
    ok: true,
    updated: updateAvailable,
    origin: baseOrigin,
    release: latestRelease,
    agentFilesDir,
    skillLinks,
    hooks,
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
async function startSignInOnThisComputer({ baseOrigin, body, fetchImpl, home, platform, env }) {
  // The address is the Loop on this computer itself: there is no other Loop to tell.
  const localPort = Number(env.LOOP_HUB_PORT) || 8799;
  const base = new URL(baseOrigin);
  if (isLoopbackHostName(base.hostname) && Number(base.port || (base.protocol === 'https:' ? 443 : 80)) === localPort) return null;
  let key = '';
  try {
    key = (await fsPromises.readFile(nodePath.join(localLoopDataDir({ home, platform, env }), 'local-cli.key'), 'utf8')).trim();
  } catch {
    return null;
  }
  if (!/^lcl_[A-Za-z0-9_-]{43}$/.test(key)) return null;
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

export async function runConnectCli(argv = process.argv.slice(2), deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const log = deps.log || ((msg) => console.log(msg));
  const warn = deps.warn || ((msg) => console.error(msg));
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const home = deps.home || os.homedir();
  const platform = deps.platform || process.platform;
  const env = deps.env || process.env;
  const openUrl = deps.openUrl || tryOpenBrowser;

  const opts = parseConnectArgs(argv);
  if (opts.help) {
    log('Loop Connect — connect installed AI agents and keep their Loop skill and hooks up to date.');
    log('');
    log('Usage: node scripts/connect-agents.mjs [options]');
    log('  --url <url>            Loop server URL (default: http://127.0.0.1:8799 or $LOOP_URL)');
    log('  --all                  Connect all detected installed agents (default when --agents is omitted)');
    log('  --update               Update only the local loop skill and hook files (no new sign-in)');
    log('  --check                Check whether newer agent skill or hook files exist');
    log('  --agents <list>        Comma-separated agent ids (e.g. claude-code,codex,cursor,antigravity)');
    log('  --profile <name>       Optional Loop profile to pre-select');
    log('  --claim <code>         Claim a single-use agent handoff code directly (no browser sign-in)');
    log('  --server-name <name>   MCP server key name in agent configs (default: loop)');
    log('  --no-files             Skip installing or updating standalone loop skill and hook files');
    log('  --no-open              Print the sign-in URL without opening a browser');
    log('  --json                 Output JSON for --update or --check');
    log('');
    log('Adds only Loop without deleting or modifying other local MCP entries in your agent configs.');
    return { ok: true, help: true };
  }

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

  const hasHostedEmbedded = Boolean(EMBEDDED_LOOP_URL) && !isLoopbackHostName(new URL(EMBEDDED_LOOP_URL).hostname);
  if (!opts.urlSpecified && !hasHostedEmbedded && !env.LOOP_URL && !process.env.LOOP_URL) {
    const pairedCloud = await detectLocalPairedCloudUrl({
      localOrigin: baseOrigin,
      fetchImpl,
      home,
      platform,
      env,
    });
    if (pairedCloud) {
      baseOrigin = pairedCloud;
      mcpEndpoint = `${pairedCloud}/mcp`;
      hasCustomPath = false;
      if (!opts.json) {
        log(`Local Loop is paired with ${pairedCloud}; connecting agents to Loop Cloud.`);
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
        log(`Agent file update available: ${res.installedRelease || 'none'} -> ${res.latestRelease}`);
        log(`Run: ${res.localUpdaterCommand || `curl -fsSL ${baseOrigin}/connect.mjs | node - --update`}`);
      } else {
        log(`Agent files are up to date (${res.latestRelease}).`);
      }
    } else {
      log(`Updated Loop agent files to ${res.release} (SHA-256 verified).`);
      for (const link of res.skillLinks) log(`  Skill ${link.id}: ${link.status} (${link.path})`);
      for (const hook of res.hooks) log(`  Hook ${hook.id}: ${hook.status} (${hook.file})`);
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

  const maybeSyncFiles = async () => {
    if (opts.noFiles || opts.serverName !== 'loop') return null;
    try {
      const synced = await syncStandaloneAgentFiles({ baseOrigin, home, env, fetchImpl });
      log(`  Synced loop skill and hooks (${synced.release}).`);
      return synced;
    } catch (err) {
      warn(`Warning: failed to sync loop skill and hooks: ${err?.message || err}`);
      return null;
    }
  };

  // One-step claim path: exchanges a single-use LPAG-... claim code directly for a scoped agent token.
  if (opts.claim) {
    let target = null;
    if (!opts.all && opts.agents && opts.agents.length > 0) {
      target = detected.find((a) => opts.agents.includes(a.id)) || null;
      if (!target) throw new Error(`No matching agent found for --agents=${opts.agents.join(',')}.`);
    }
    log(`Loop target: ${baseOrigin}`);
    log('Claiming single-use agent connect code...');
    const claimRes = await fetchImpl(`${baseOrigin}/api/agent-handoff/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        claimCode: opts.claim,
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
    if (resolvedTarget) {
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
      log(`  Connected ${written.name} -> ${written.configPath}`);
    } else {
      log(`Connected "${claimJson.agent?.name || 'Agent'}" to ${mcpUrl}. No local agent config matched automatically.`);
    }
    const agentFiles = await maybeSyncFiles();
    log('');
    log(`Done. Connected ${claimJson.agent?.name || resolvedTarget?.name || 'agent'} to ${mcpUrl}.`);
    if (installed.length) log('Restart your agent so it loads Loop. Then ask it: "What can you do with Loop?"');
    return { ok: true, claimed: true, mcpUrl, agent: claimJson.agent || null, installed, agentFiles };
  }

  let selected;
  if (!opts.all && opts.agents && opts.agents.length > 0) {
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

  const hostLabel = os.hostname().replace(/\.local$/i, '').slice(0, 40) || 'this machine';
  log(`Loop target: ${baseOrigin}`);
  log(`Detected agents (${selected.length}): ${selected.map((a) => a.name).join(', ')}`);

  // "fetch failed" says nothing to a new user. The usual cause on this computer: `loop start` does not run
  // (it must stay open in its own terminal window while Loop is in use).
  const localLoop = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(baseOrigin);
  const notReachable = () => new Error(localLoop
    ? `Loop does not answer at ${baseOrigin}. Start it in another terminal window with "loop start" and keep that window open. Then run "loop connect" again.`
    : `Loop does not answer at ${baseOrigin}. Make sure that this computer is online, then run the command again.`);

  const startBody = {
    client_name: `Loop CLI (${hostLabel})`,
    agents: selected.map((a) => ({ id: a.id, name: a.name })),
    ...(opts.profile ? { profile: opts.profile } : {}),
    ...(opts.serverName && opts.serverName !== 'loop' ? { serverName: opts.serverName } : {}),
  };
  // A computer that is paired with this Loop signs the sign-in, so Loop knows that the agents are on it.
  let startJson = await startSignInOnThisComputer({ baseOrigin, body: startBody, fetchImpl, home, platform, env });
  if (startJson) {
    log(`This computer${startJson.deviceName ? ` (${startJson.deviceName})` : ''} is paired with Loop: the agents get its accounts.`);
  } else {
    let startRes;
    try {
      startRes = await fetchImpl(`${baseOrigin}/oauth/device/code`, {
        method: 'POST',
        signal: AbortSignal.timeout(15_000),
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(startBody),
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
  log('');
  log(`Sign-in code: ${startJson.user_code}`);
  log(`Open this page in any browser to approve:`);
  log(`  ${verifyUrl}`);
  log('');
  if (!opts.noOpen) openUrl(verifyUrl);
  log('Waiting for approval in Loop...');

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

  const installed = [];
  for (const agentGrant of grantedAgents) {
    if (!agentGrant?.id || agentGrant.id === 'other' || !agentGrant.access_token) continue;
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
    log(`  Connected ${written.name} -> ${written.configPath}${agentGrant.kept_access ? '  (already in Loop: it keeps its Profile and limits)' : ''}`);
  }

  const agentFiles = await maybeSyncFiles();
  log('');
  log(`Done. Connected ${installed.length} ${installed.length === 1 ? 'agent' : 'agents'} to ${mcpUrl}. Restart your agents if they are already open.`);
  return { ok: true, mcpUrl, installed, agentFiles };
}

const isMain =
  Boolean(process.argv[1]) &&
  process.argv[1] !== '-' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;
const isStdinPipe = !process.argv[1] || process.argv[1] === '-';

if (isMain || isStdinPipe) {
  runConnectCli().catch((err) => {
    console.error(`Error: ${err?.message || err}`);
    process.exit(1);
  });
}
