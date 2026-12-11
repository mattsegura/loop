// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Zero-token local agent linker for Loop Connect.
// Writes one unified `loop` stdio MCP entry (`node <loop>/scripts/loop.mjs connect mcp-stdio --dir <connectDir>`)
// into every detected local agent config (Claude Code, Codex, Cursor, OpenCode, VS Code, Hermes, etc.)
// so agents connect over the user-owned `0600` Unix socket (`connect.sock`) with zero tokens,
// and prunes stale legacy duplicate entries (`loop-connect`, `agentmesh`, `loop-mesh`).

import { randomBytes } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import {
  access,
  chmod,
  lstat,
  mkdir,
  readFile,
  readlink,
  rename,
  rm,
  stat,
  symlink,
  unlink,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import { isDeepStrictEqual } from 'node:util';
import YAML from 'yaml';
import { parseToml } from '../base/config-parsers.mjs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  agentInstallTargets,
  detectInstallableAgents,
  parseJsoncLoose,
  removeLoopFromAgent,
  removeTomlMcpServer,
} from '../agents/installer.mjs';
import { corePaths, defaultCoreDir } from './runtime.mjs';

const LOOP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const BUNDLED_CONNECT_SKILL_DIR = path.join(LOOP_ROOT, 'skills', 'loop-connect');
const SERVER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/i;

export const CONNECT_SERVER_NAME = 'loop';
export const LEGACY_CONNECT_SERVER_NAMES = Object.freeze(['loop-connect', 'agentmesh', 'loop-mesh']);

function validateServerName(serverName) {
  const clean = String(serverName || CONNECT_SERVER_NAME).trim();
  if (!SERVER_NAME_RE.test(clean)) {
    throw new Error('Server name must start with a letter or digit and use only letters, digits, "-" or "_".');
  }
  return clean;
}

async function fileExists(p) {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

function displayHomePath(filePath, home = os.homedir()) {
  const normHome = path.resolve(home);
  const normFile = path.resolve(filePath);
  if (normFile === normHome) return '~';
  if (normFile.startsWith(normHome + path.sep)) {
    return `~/${normFile.slice(normHome.length + 1).replace(/\\/g, '/')}`;
  }
  return filePath;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function extractLeadingJsoncComments(text) {
  const src = String(text ?? '').replace(/^\uFEFF/, '');
  let i = 0;
  while (i < src.length) {
    while (i < src.length && /\s/.test(src[i])) i += 1;
    if (src[i] === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i += 1;
      if (src[i] === '\n') i += 1;
      continue;
    }
    if (src[i] === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      if (end < 0) break;
      i = end + 2;
      continue;
    }
    break;
  }
  const head = src.slice(0, i).trimEnd();
  return head ? `${head}\n` : '';
}

function escapeTomlString(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"');
}

function formatTomlKey(seg) {
  return /^[A-Za-z0-9_-]+$/.test(seg) ? seg : `"${escapeTomlString(seg)}"`;
}

export function upsertTomlStdioMcpServer(rawText, serverName, { command, args = [] }) {
  const src = String(rawText ?? '');
  const eol = src.includes('\r\n') ? '\r\n' : '\n';
  const removed = removeTomlMcpServer(src, serverName);
  const cleaned = (typeof removed === 'string' ? removed : String(removed?.text ?? '')).trimEnd();
  const formattedArgs = args.map((a) => `"${escapeTomlString(a)}"`).join(', ');
  const block = [
    `[mcp_servers.${formatTomlKey(serverName)}]`,
    `command = "${escapeTomlString(command)}"`,
    `args = [${formattedArgs}]`,
  ];
  const prefix = cleaned ? `${cleaned}${eol}${eol}` : '';
  return `${prefix}${block.join(eol)}${eol}`;
}

export function upsertYamlStdioMcpServer(rawText, serverName, { command, args = [] }, { container = 'mcp_servers' } = {}) {
  const doc = YAML.parseDocument(rawText || '{}');
  if (doc.errors.length) throw new Error(doc.errors[0].message);
  doc.setIn([container, serverName], { command, args });
  return doc.toString();
}

export function buildStdioMcpEntry(harnessId, { command, args = [] }) {
  switch (harnessId) {
    case 'claude-code':
    case 'vscode':
    case 'muse':
      return {
        type: 'stdio',
        command,
        args,
      };
    case 'opencode':
      return {
        type: 'local',
        command: [command, ...args],
        enabled: true,
      };
    case 'zed':
      return {
        command: {
          path: command,
          args,
        },
      };
    default:
      return {
        command,
        args,
      };
  }
}

async function atomicWriteConfig(filePath, content, { exists, mode = 0o600, backup = true } = {}) {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  let backupPath = null;
  if (exists && backup) {
    backupPath = `${filePath}.bak.${Date.now()}`;
    try {
      const prev = await readFile(filePath);
      await writeFile(backupPath, prev, { mode });
    } catch {
      backupPath = null;
    }
  }
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    await writeFile(tmpPath, content, { encoding: 'utf8', mode });
    await chmod(tmpPath, mode).catch(() => {});
    await rename(tmpPath, filePath);
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
  return backupPath;
}

async function resolveTargetFile(target) {
  for (const candidate of target.files) {
    if (await fileExists(candidate)) {
      return { filePath: candidate, exists: true };
    }
  }
  return { filePath: target.files[0], exists: false };
}

export async function installStdioMcpToAgent(
  harnessId,
  {
    serverName = CONNECT_SERVER_NAME,
    command,
    args = [],
    preserveExisting = false,
    home = os.homedir(),
    platform = process.platform,
    env = process.env,
    backup = true,
  } = {},
) {
  const cleanServerName = validateServerName(serverName);
  const finalCommand = String(command || '').trim();
  if (!finalCommand) {
    throw new Error('Stdio MCP command is required.');
  }
  const finalArgs = Array.isArray(args) ? args.map((a) => String(a)) : [];

  const targets = agentInstallTargets({ home, platform, env });
  const target = targets.find((t) => t.id === harnessId);
  if (!target) {
    throw new Error(`Unsupported agent "${harnessId}".`);
  }

  const { filePath, exists } = await resolveTargetFile(target);
  const existingRaw = exists ? await readFile(filePath, 'utf8') : '';
  let existingMode = 0o600;
  if (exists) {
    const st = await stat(filePath);
    existingMode = (st.mode & 0o777) || 0o600;
  }

  // A hosted Loop or user-owned server may already have this name.
  const matching = new Set();
  if (preserveExisting) {
    const desired = buildStdioMcpEntry(target.id, { command: finalCommand, args: finalArgs });
    for (const candidate of target.id === 'antigravity' ? target.files : [filePath]) {
      const raw = candidate === filePath ? existingRaw : await readFile(candidate, 'utf8').catch((err) => {
        if (err.code === 'ENOENT') return '';
        throw err;
      });
      if (!raw.trim()) continue;
      const parse = target.format === 'toml' ? parseToml : target.format === 'yaml' ? YAML.parse : parseJsoncLoose;
      const root = parse(raw);
      const container = root?.[target.containerKey];
      if (!isPlainObject(root) || (container !== undefined && !isPlainObject(container))) {
        throw new Error(`Invalid ${target.containerKey} configuration in ${displayHomePath(candidate, home)}.`);
      }
      if (!container || !Object.hasOwn(container, cleanServerName)) continue;
      // Keep additional client settings (timeouts, approval defaults, etc.) on a matching entry.
      const entry = container[cleanServerName];
      if (!entry || !Object.entries(desired).every(([key, value]) => isDeepStrictEqual(entry[key], value))) {
        throw Object.assign(new Error(`The MCP name "${cleanServerName}" is already in use. Choose an unused --server-name.`), { code: 'MCP_NAME_IN_USE' });
      }
      matching.add(candidate);
    }
  }
  let nextText;
  if (matching.has(filePath)) {
    nextText = existingRaw;
  } else if (target.format === 'toml') {
    nextText = upsertTomlStdioMcpServer(existingRaw, cleanServerName, { command: finalCommand, args: finalArgs });
  } else if (target.format === 'yaml') {
    nextText = upsertYamlStdioMcpServer(
      existingRaw,
      cleanServerName,
      { command: finalCommand, args: finalArgs },
      { container: target.containerKey },
    );
  } else {
    let root = target.defaultRoot ? { ...target.defaultRoot } : {};
    const leadingComments = existingRaw.trim() ? extractLeadingJsoncComments(existingRaw) : '';
    if (existingRaw.trim()) {
      const parsed = parseJsoncLoose(existingRaw);
      if (!isPlainObject(parsed)) {
        throw new Error(`Config file ${displayHomePath(filePath, home)} must contain a JSON object.`);
      }
      root = parsed;
    }
    const existingContainer = root[target.containerKey];
    const container = isPlainObject(existingContainer) ? { ...existingContainer } : {};
    container[cleanServerName] = buildStdioMcpEntry(target.id, { command: finalCommand, args: finalArgs });
    root[target.containerKey] = container;
    nextText = `${leadingComments}${JSON.stringify(root, null, 2)}\n`;
  }

  const backupPath = nextText === existingRaw ? null : await atomicWriteConfig(filePath, nextText, { exists, mode: existingMode, backup });

  // Mirror into any secondary Antigravity config file that already exists.
  const additionalUpdatedPaths = [];
  if (target.id === 'antigravity') {
    let primaryReal = path.resolve(filePath);
    try {
      primaryReal = realpathSync(filePath);
    } catch {
      primaryReal = path.resolve(filePath);
    }
    const seenReal = new Set([primaryReal]);
    for (const candidate of target.files) {
      if (candidate === filePath || matching.has(candidate) || !(await fileExists(candidate))) continue;
      let candReal;
      try {
        candReal = realpathSync(candidate);
      } catch {
        candReal = path.resolve(candidate);
      }
      if (seenReal.has(candReal)) continue;
      seenReal.add(candReal);
      const candRaw = await readFile(candReal, 'utf8');
      const candParsed = candRaw.trim() ? parseJsoncLoose(candRaw) : {};
      if (!isPlainObject(candParsed)) continue;
      const candContainer = isPlainObject(candParsed[target.containerKey]) ? { ...candParsed[target.containerKey] } : {};
      candContainer[cleanServerName] = buildStdioMcpEntry(target.id, { command: finalCommand, args: finalArgs });
      candParsed[target.containerKey] = candContainer;
      const candLeading = candRaw.trim() ? extractLeadingJsoncComments(candRaw) : '';
      const candNext = `${candLeading}${JSON.stringify(candParsed, null, 2)}\n`;
      const candStat = await stat(candReal);
      const candMode = (candStat.mode & 0o777) || 0o600;
      if (candNext === candRaw) continue;
      await atomicWriteConfig(candReal, candNext, { exists: true, mode: candMode, backup });
      additionalUpdatedPaths.push(displayHomePath(candidate, home));
    }
  }

  return {
    ok: true,
    id: target.id,
    name: target.name,
    serverName: cleanServerName,
    configPath: displayHomePath(filePath, home),
    command: finalCommand,
    args: finalArgs,
    ...(backupPath ? { backupPath: displayHomePath(backupPath, home) } : {}),
    ...(additionalUpdatedPaths.length ? { additionalUpdatedPaths } : {}),
  };
}

export async function removeMcpServerFromAgents({
  agents = [],
  serverName = CONNECT_SERVER_NAME,
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  backup = true,
} = {}) {
  const cleanServerName = validateServerName(serverName);
  const detected = await detectInstallableAgents({ home, platform, env, serverName: cleanServerName });
  const requested = agents.map((a) => String(a || '').trim().toLowerCase()).filter(Boolean);

  let targetIds;
  if (requested.length > 0) {
    const validIds = new Set(detected.map((d) => d.id));
    for (const id of requested) {
      if (!validIds.has(id)) {
        throw new Error(`Unknown agent "${id}". Supported agents: ${[...validIds].join(', ')}`);
      }
    }
    targetIds = [...new Set(requested)];
  } else {
    targetIds = detected.filter((d) => d.installed).map((d) => d.id);
  }

  const results = [];
  for (const id of targetIds) {
    try {
      const res = await removeLoopFromAgent(id, { serverName: cleanServerName, home, platform, env, backup });
      results.push(res);
    } catch (err) {
      const info = detected.find((d) => d.id === id);
      results.push({
        ok: false,
        id,
        name: info?.name || id,
        removed: false,
        error: String(err?.message || err),
      });
    }
  }

  return {
    ok: results.every((r) => r.ok),
    serverName: cleanServerName,
    removed: results.filter((r) => r.ok && r.removed),
    results,
  };
}

/** Installs (symlinks) the bundled `loop-connect` SKILL.md into `~/.agents/skills/loop-connect`. */
export async function installLoopConnectSkill({ home = os.homedir(), force = false } = {}) {
  if (!existsSync(path.join(BUNDLED_CONNECT_SKILL_DIR, 'SKILL.md'))) {
    return { installed: false, reason: 'bundled loop-connect skill not found' };
  }
  const targetDir = path.join(home, '.agents', 'skills');
  const linkPath = path.join(targetDir, 'loop-connect');
  await mkdir(targetDir, { recursive: true });

  try {
    const st = await lstat(linkPath);
    if (st.isSymbolicLink()) {
      const dest = await readlink(linkPath);
      if (path.resolve(targetDir, dest) === path.resolve(BUNDLED_CONNECT_SKILL_DIR)) {
        return { installed: true, unchanged: true, path: linkPath };
      }
      await rm(linkPath, { force: true });
    } else if (!force) {
      return { installed: false, path: linkPath, reason: 'non-symlink skill already exists (pass --force to replace)' };
    } else {
      await rm(linkPath, { recursive: true, force: true });
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  await symlink(BUNDLED_CONNECT_SKILL_DIR, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
  return { installed: true, path: linkPath, target: BUNDLED_CONNECT_SKILL_DIR };
}

/** Removes the `~/.agents/skills/loop-connect` symlink if it points to Loop's bundled skill. */
export async function uninstallLoopConnectSkill({ home = os.homedir() } = {}) {
  const targetDir = path.join(home, '.agents', 'skills');
  const linkPath = path.join(targetDir, 'loop-connect');
  try {
    const st = await lstat(linkPath);
    if (!st.isSymbolicLink()) return { removed: false, reason: 'not a Loop symlink' };
    const dest = await readlink(linkPath);
    if (path.resolve(targetDir, dest) !== path.resolve(BUNDLED_CONNECT_SKILL_DIR)) {
      return { removed: false, reason: 'points elsewhere' };
    }
    await rm(linkPath, { force: true });
    return { removed: true, path: linkPath };
  } catch (err) {
    if (err?.code === 'ENOENT') return { removed: false };
    throw err;
  }
}

export function resolveLoopConnectStdioCommand({ connectDir = defaultCoreDir(), nodeBin = process.execPath } = {}) {
  const { root } = corePaths(connectDir);
  let installRoot = LOOP_ROOT;
  const releasesDir = path.dirname(LOOP_ROOT);
  if (path.basename(releasesDir) === 'releases') {
    const current = path.join(path.dirname(releasesDir), 'current');
    if (existsSync(current) && realpathSync(current) === LOOP_ROOT) installRoot = current;
  }
  const loopEntry = path.join(installRoot, 'scripts', 'loop.mjs');
  return {
    command: nodeBin,
    args: [loopEntry, 'mcp-stdio', '--dir', root],
    connectDir: root,
  };
}

export async function connectAgentsToLoopConnect({
  connectDir = defaultCoreDir(),
  agents = [],
  installMcp = true,
  installSkill = true,
  serverName = CONNECT_SERVER_NAME,
  pruneLegacy = (serverName === CONNECT_SERVER_NAME),
  preserveExisting = false,
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  backup = true,
  nodeBin = process.execPath,
} = {}) {
  const cleanServerName = validateServerName(serverName);
  const resolved = resolveLoopConnectStdioCommand({ connectDir, nodeBin });
  const results = [];
  const prunedLegacy = [];

  if (installMcp) {
    const detected = await detectInstallableAgents({ home, platform, env, serverName: cleanServerName });
    const requested = agents.map((a) => String(a || '').trim().toLowerCase()).filter(Boolean);

    let targetIds;
    if (requested.length > 0) {
      const validIds = new Set(detected.map((d) => d.id));
      for (const id of requested) {
        if (!validIds.has(id)) {
          throw new Error(`Unknown agent "${id}". Supported agents: ${[...validIds].join(', ')}`);
        }
      }
      targetIds = [...new Set(requested)];
    } else {
      targetIds = detected.filter((d) => d.installed).map((d) => d.id);
    }

    for (const id of targetIds) {
      try {
        const install = (name) => installStdioMcpToAgent(id, {
          serverName: name,
          preserveExisting,
          command: resolved.command,
          args: resolved.args,
          home,
          platform,
          env,
          backup,
        });
        const res = await install(cleanServerName).catch((err) => {
          if (err.code === 'MCP_NAME_IN_USE' && cleanServerName === CONNECT_SERVER_NAME) return install('loop-local');
          throw err;
        });
        results.push(res);

        if (pruneLegacy) {
          for (const legacy of LEGACY_CONNECT_SERVER_NAMES) {
            if (legacy === cleanServerName) continue;
            try {
              const removed = await removeLoopFromAgent(id, {
                serverName: legacy,
                home,
                platform,
                env,
                backup: false,
              });
              if (removed?.ok && removed?.removed) {
                prunedLegacy.push({
                  id: removed.id || id,
                  name: removed.name || res.name || id,
                  serverName: legacy,
                });
              }
            } catch {
              // Best-effort cleanup of stale legacy entries; primary MCP entry already written.
            }
          }
        }
      } catch (err) {
        const info = detected.find((d) => d.id === id);
        results.push({ ok: false, id, name: info?.name || id, error: String(err?.message || err) });
      }
    }
  }

  const skill = installSkill ? await installLoopConnectSkill({ home }) : { installed: false, skipped: true };

  return {
    ok: results.every((r) => r.ok),
    connectDir: resolved.connectDir,
    serverName: cleanServerName,
    command: resolved.command,
    args: resolved.args,
    mcpSkipped: !installMcp,
    connected: results.filter((r) => r.ok),
    failed: results.filter((r) => !r.ok),
    prunedLegacy,
    results,
    skill,
  };
}

export async function disconnectAgentsFromLoopConnect({
  agents = [],
  removeSkill = true,
  serverName = CONNECT_SERVER_NAME,
  pruneLegacy = (serverName === CONNECT_SERVER_NAME),
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  backup = true,
} = {}) {
  const cleanServerName = validateServerName(serverName);
  const res = await removeMcpServerFromAgents({
    agents,
    serverName: cleanServerName,
    home,
    platform,
    env,
    backup,
  });

  const prunedLegacy = [];
  if (pruneLegacy) {
    const backedUp = new Set(res.removed.map((r) => r.id));
    for (const entry of res.results) {
      const id = entry.id;
      for (const legacy of LEGACY_CONNECT_SERVER_NAMES) {
        if (legacy === cleanServerName) continue;
        try {
          const removed = await removeLoopFromAgent(id, {
            serverName: legacy,
            home,
            platform,
            env,
            backup: backup && !backedUp.has(id),
          });
          if (removed?.ok && removed?.removed) {
            backedUp.add(id);
            prunedLegacy.push({
              id: removed.id || id,
              name: removed.name || entry.name || id,
              serverName: legacy,
            });
          }
        } catch {
          // Best-effort cleanup of stale legacy entries.
        }
      }
    }
  }

  const skill = removeSkill ? await uninstallLoopConnectSkill({ home }) : { removed: false, skipped: true };
  return { ...res, prunedLegacy, skill };
}
