// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local agent config detector and safe JSON/JSONC/TOML remover for Loop Core.

import { randomBytes } from 'node:crypto';
import { constants as fsConstants, realpathSync } from 'node:fs';
import { access, chmod, mkdir, readFile, realpath, rename, stat, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const SERVER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/i;

function stripUtf8Bom(text) {
  const s = String(text ?? '');
  return s.startsWith('\uFEFF') ? s.slice(1) : s;
}

export function parseJsoncLoose(text) {
  const src = stripUtf8Bom(text);
  let out = '';
  let i = 0;
  let inString = false;
  while (i < src.length) {
    const ch = src[i];
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
    } else if (ch === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i += 1;
    } else if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
    } else {
      out += ch;
      i += 1;
    }
  }
  let cleaned = '';
  inString = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      cleaned += ch;
      if (ch === '\\') {
        cleaned += out[j + 1] ?? '';
        j += 1;
      } else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === '}' || out[k] === ']') continue;
    }
    cleaned += ch;
  }
  return JSON.parse(cleaned);
}

function parseTomlHeaderSegments(rawHeader) {
  const segs = [];
  let i = 0;
  const s = rawHeader.trim();
  while (i < s.length) {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
    if (i >= s.length) break;
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i];
      i += 1;
      let val = '';
      while (i < s.length && s[i] !== q) {
        if (q === '"' && s[i] === '\\' && i + 1 < s.length) {
          val += s[i + 1];
          i += 2;
          continue;
        }
        val += s[i];
        i += 1;
      }
      if (s[i] === q) i += 1;
      segs.push(val);
    } else {
      const start = i;
      while (i < s.length && s[i] !== '.' && s[i] !== ' ' && s[i] !== '\t') i += 1;
      segs.push(s.slice(start, i));
    }
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
    if (s[i] === '.') i += 1;
  }
  return segs;
}

function stripTomlLineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inDouble) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function isTomlInsideMultiline(state) {
  return state.mlQuote !== null || state.bracketDepth > 0 || state.braceDepth > 0;
}

function advanceTomlMultilineState(line, state) {
  let inDouble = false;
  let inSingle = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (state.mlQuote === '"""') {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"' && line[i + 1] === '"' && line[i + 2] === '"') {
        while (i + 3 < line.length && line[i + 3] === '"') i += 1;
        state.mlQuote = null;
        i += 2;
      }
      continue;
    }
    if (state.mlQuote === "'''") {
      if (ch === "'" && line[i + 1] === "'" && line[i + 2] === "'") {
        while (i + 3 < line.length && line[i + 3] === "'") i += 1;
        state.mlQuote = null;
        i += 2;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '#') break;
    if (ch === '"' && line[i + 1] === '"' && line[i + 2] === '"') { state.mlQuote = '"""'; i += 2; }
    else if (ch === "'" && line[i + 1] === "'" && line[i + 2] === "'") { state.mlQuote = "'''"; i += 2; }
    else if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '[') state.bracketDepth += 1;
    else if (ch === ']') state.bracketDepth = Math.max(0, state.bracketDepth - 1);
    else if (ch === '{') state.braceDepth += 1;
    else if (ch === '}') state.braceDepth = Math.max(0, state.braceDepth - 1);
  }
}

export function removeTomlMcpServer(rawText, serverName) {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = stripUtf8Bom(rawText).split(/\r?\n/);
  const kept = [];
  let inTargetSection = false;
  let removed = false;
  const mlState = { mlQuote: null, bracketDepth: 0, braceDepth: 0 };
  let mlAction = null;

  for (const line of lines) {
    if (isTomlInsideMultiline(mlState)) {
      if (mlAction === 'keep') kept.push(line);
      advanceTomlMultilineState(line, mlState);
      if (!isTomlInsideMultiline(mlState)) mlAction = null;
      continue;
    }
    const code = stripTomlLineComment(line).trim();
    const tableMatch = /^\[(\[?)(.+?)(\]?)\]$/.exec(code);
    if (tableMatch) {
      const segs = parseTomlHeaderSegments(tableMatch[2]);
      const isTarget = segs[0] === 'mcp_servers' && segs[1] === serverName;
      inTargetSection = isTarget;
      if (isTarget) { removed = true; continue; }
      kept.push(line);
      continue;
    }
    let action = 'keep';
    if (inTargetSection) {
      action = 'drop';
    } else {
      const eqIdx = code.indexOf('=');
      if (eqIdx > 0) {
        const lhsSegs = parseTomlHeaderSegments(code.slice(0, eqIdx));
        if (lhsSegs[0] === 'mcp_servers' && lhsSegs[1] === serverName) {
          removed = true;
          action = 'drop';
        }
      }
    }
    if (action === 'keep') kept.push(line);
    advanceTomlMultilineState(line, mlState);
    mlAction = isTomlInsideMultiline(mlState) ? action : null;
  }

  if (!removed) return { text: rawText, removed: false };
  while (kept.length > 0 && kept[kept.length - 1].trim() === '') kept.pop();
  return { text: kept.length > 0 ? `${kept.join(eol)}${eol}` : '', removed: true };
}

async function exists(filePath) {
  try { await access(filePath); return true; } catch { return false; }
}

async function commandExists(cmd, env = process.env, { home = os.homedir(), platform = process.platform } = {}) {
  const pathEnv = String(env?.PATH ?? env?.Path ?? '');
  const dirs = pathEnv.split(platform === 'win32' ? ';' : ':').filter(Boolean);
  if (home) dirs.push(path.join(home, '.local', 'bin'));
  for (const dir of dirs) {
    try {
      await access(path.join(dir, cmd), fsConstants.X_OK);
      return true;
    } catch { /* next */ }
  }
  return false;
}

function isPlainEntry(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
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

async function resolveTargetFile(target) {
  for (const candidate of target.files) {
    if (await exists(candidate)) return { filePath: candidate, fileExists: true };
  }
  return { filePath: target.files[0], fileExists: false };
}

async function resolveNearestRealpath(targetPath) {
  let cur = path.resolve(targetPath);
  const tail = [];
  while (true) {
    try {
      const real = await realpath(cur);
      return tail.length ? path.join(real, ...tail.reverse()) : real;
    } catch (err) {
      if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') throw err;
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(targetPath);
      tail.push(path.basename(cur));
      cur = parent;
    }
  }
}

async function assertTargetInsideHome(realTarget, { home, env = {} }) {
  const roots = [
    home,
    env.XDG_CONFIG_HOME,
    env.CODEX_HOME,
    env.CLAUDE_CONFIG_DIR,
    env.GEMINI_CONFIG_DIR,
    env.CURSOR_CONFIG_DIR,
    env.PRIME_AGENT_DIR,
  ].filter((p) => typeof p === 'string' && p.trim());
  const resolvedRoots = await Promise.all(roots.map((r) => resolveNearestRealpath(r)));
  const inside = resolvedRoots.some(
    (root) => realTarget === root || realTarget.startsWith(root.endsWith(path.sep) ? root : root + path.sep),
  );
  if (!inside) {
    throw new Error('Refusing to write agent config outside the home directory (symlink boundary check).');
  }
}

function extractLeadingJsoncComments(raw) {
  const s = stripUtf8Bom(raw);
  const m = s.match(/^((?:\s*(?:\/\/[^\r\n]*(?:\r?\n|$)|\/\*[\s\S]*?\*\/\s*))+)/);
  return m && /\/\/|\/\*/.test(m[1]) ? `${m[1].trimEnd()}\n` : '';
}

async function atomicWriteAgentConfig(filePath, content, { fileExists, existingMode = 0o600, backup = true } = {}) {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  let backupPath = null;
  if (fileExists && backup) {
    backupPath = `${filePath}.bak.${Date.now()}`;
    try {
      await writeFile(backupPath, await readFile(filePath), { mode: existingMode });
    } catch {
      backupPath = null;
    }
  }
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    await writeFile(tmpPath, content, { encoding: 'utf8', mode: existingMode });
    await chmod(tmpPath, existingMode).catch(() => {});
    await rename(tmpPath, filePath);
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
  return backupPath;
}

export function agentInstallTargets({ home = os.homedir(), platform = process.platform, env = process.env } = {}) {
  const xdgConfig = env.XDG_CONFIG_HOME || path.join(home, '.config');
  const appSupport = platform === 'darwin' ? path.join(home, 'Library', 'Application Support') : xdgConfig;
  const codexHome = env.CODEX_HOME || path.join(home, '.codex');
  const claudeConfigDir = env.CLAUDE_CONFIG_DIR ? path.resolve(env.CLAUDE_CONFIG_DIR) : null;
  const geminiConfigDir = env.GEMINI_CONFIG_DIR ? path.resolve(env.GEMINI_CONFIG_DIR) : path.join(home, '.gemini');
  const cursorConfigDir = env.CURSOR_CONFIG_DIR ? path.resolve(env.CURSOR_CONFIG_DIR) : path.join(home, '.cursor');
  const primeAgentDir = env.PRIME_AGENT_DIR ? path.resolve(env.PRIME_AGENT_DIR) : path.join(home, '.prime', 'agent');

  return [
    {
      id: 'claude-code',
      name: 'Claude Code',
      kind: 'claude-code',
      format: 'json',
      containerKey: 'mcpServers',
      files: claudeConfigDir
        ? [path.join(claudeConfigDir, '.claude.json'), path.join(home, '.claude.json')]
        : [path.join(home, '.claude.json')],
      detectPaths: [
        ...(claudeConfigDir ? [path.join(claudeConfigDir, '.claude.json'), claudeConfigDir] : []),
        path.join(home, '.claude.json'),
        path.join(home, '.claude'),
        path.join(home, '.local', 'bin', 'claude'),
      ],
      detectCommands: ['claude'],
    },
    {
      id: 'codex',
      name: 'Codex',
      kind: 'codex',
      format: 'toml',
      containerKey: 'mcp_servers',
      files: [path.join(codexHome, 'config.toml')],
      detectPaths: [path.join(codexHome, 'config.toml'), codexHome, path.join(home, '.local', 'bin', 'codex')],
      detectCommands: ['codex'],
    },
    {
      id: 'cursor',
      name: 'Cursor',
      kind: 'cursor',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(cursorConfigDir, 'mcp.json')],
      detectPaths: [
        path.join(cursorConfigDir, 'mcp.json'),
        cursorConfigDir,
        ...(platform === 'darwin' && home === os.homedir() ? ['/Applications/Cursor.app'] : []),
      ],
      detectCommands: ['cursor'],
    },
    {
      id: 'antigravity',
      name: 'Antigravity',
      kind: 'antigravity',
      format: 'json',
      containerKey: 'mcpServers',
      files: [
        path.join(geminiConfigDir, 'config', 'mcp_config.json'),
        path.join(geminiConfigDir, 'antigravity', 'mcp_config.json'),
      ],
      detectPaths: [
        path.join(geminiConfigDir, 'config', 'mcp_config.json'),
        path.join(geminiConfigDir, 'config'),
        path.join(geminiConfigDir, 'antigravity', 'mcp_config.json'),
        path.join(geminiConfigDir, 'antigravity'),
      ],
      detectCommands: ['agy', 'antigravity'],
    },
    {
      id: 'opencode',
      name: 'OpenCode',
      kind: 'opencode',
      format: 'jsonc',
      containerKey: 'mcp',
      files: [path.join(xdgConfig, 'opencode', 'opencode.json'), path.join(xdgConfig, 'opencode', 'opencode.jsonc')],
      detectPaths: [
        path.join(xdgConfig, 'opencode', 'opencode.json'),
        path.join(xdgConfig, 'opencode', 'opencode.jsonc'),
        path.join(xdgConfig, 'opencode'),
        path.join(home, '.opencode', 'bin', 'opencode'),
      ],
      detectCommands: ['opencode'],
    },
    {
      id: 'gemini',
      name: 'Gemini CLI',
      kind: 'gemini',
      format: 'jsonc',
      containerKey: 'mcpServers',
      files: [path.join(geminiConfigDir, 'settings.json')],
      detectPaths: [path.join(geminiConfigDir, 'settings.json')],
      detectCommands: ['gemini'],
    },
    {
      id: 'vscode',
      name: 'VS Code',
      kind: 'vscode',
      format: 'jsonc',
      containerKey: 'servers',
      files: [path.join(appSupport, 'Code', 'User', 'mcp.json')],
      detectPaths: [path.join(appSupport, 'Code', 'User', 'mcp.json'), path.join(appSupport, 'Code', 'User')],
      detectCommands: ['code'],
    },
    {
      id: 'windsurf',
      name: 'Windsurf',
      kind: 'windsurf',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(home, '.codeium', 'windsurf', 'mcp_config.json')],
      detectPaths: [path.join(home, '.codeium', 'windsurf', 'mcp_config.json'), path.join(home, '.codeium', 'windsurf')],
      detectCommands: ['windsurf'],
    },
    {
      id: 'zed',
      name: 'Zed',
      kind: 'zed',
      format: 'jsonc',
      containerKey: 'context_servers',
      files: [path.join(xdgConfig, 'zed', 'settings.json')],
      detectPaths: [path.join(xdgConfig, 'zed', 'settings.json')],
      detectCommands: ['zed'],
    },
    {
      id: 'pi',
      name: 'Pi',
      kind: 'pi',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(home, '.pi', 'agent', 'mcp.json')],
      detectPaths: [path.join(home, '.pi', 'agent', 'mcp.json'), path.join(home, '.pi'), path.join(home, '.local', 'bin', 'pi')],
      detectCommands: ['pi'],
    },
    {
      id: 'kimi-code',
      name: 'Kimi',
      kind: 'kimi-code',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(home, '.kimi-code', 'mcp.json'), path.join(home, '.kimi', 'mcp.json')],
      detectPaths: [path.join(home, '.kimi-code', 'mcp.json'), path.join(home, '.kimi-code'), path.join(home, '.kimi', 'mcp.json')],
      detectCommands: ['kimi', 'kimi-code'],
    },
    {
      id: 'muse',
      name: 'Muse Code',
      kind: 'muse',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(xdgConfig, 'muse', 'settings.json')],
      detectPaths: [path.join(xdgConfig, 'muse', 'settings.json'), path.join(xdgConfig, 'muse'), path.join(home, '.local', 'bin', 'muse')],
      detectCommands: ['muse'],
      defaultRoot: { schema_version: 1 },
    },
    {
      id: 'prime-agent',
      name: 'Prime Agent',
      kind: 'prime-agent',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(primeAgentDir, 'settings.json')],
      detectPaths: [path.join(primeAgentDir, 'settings.json'), primeAgentDir, path.join(home, '.local', 'bin', 'prime-agent')],
      detectCommands: ['prime-agent'],
    },
  ];
}

export async function detectInstallableAgents({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
} = {}) {
  const targets = agentInstallTargets({ home, platform, env });
  const results = [];
  for (const target of targets) {
    let installed = false;
    for (const probe of target.detectPaths) {
      if (await exists(probe)) { installed = true; break; }
    }
    if (!installed && Array.isArray(target.detectCommands)) {
      for (const cmd of target.detectCommands) {
        if (await commandExists(cmd, env, { home, platform })) { installed = true; break; }
      }
    }
    const { filePath, fileExists } = await resolveTargetFile(target);
    results.push({
      id: target.id,
      name: target.name,
      kind: target.kind,
      installed,
      fileExists,
      configPath: displayHomePath(filePath, home),
    });
  }
  return results;
}

export async function removeLoopFromAgent(
  targetId,
  { serverName = 'loop', home = os.homedir(), platform = process.platform, env = process.env, backup = true } = {},
) {
  const cleanName = String(serverName || 'loop').trim();
  if (!SERVER_NAME_RE.test(cleanName)) {
    throw new Error('Server name must start with a letter or digit and use only letters, digits, "-" or "_".');
  }
  const target = agentInstallTargets({ home, platform, env }).find((t) => t.id === targetId);
  if (!target) throw new Error(`Unsupported agent harness "${String(targetId || '')}".`);

  const { filePath, fileExists } = await resolveTargetFile(target);
  if (!fileExists) {
    return { ok: true, id: target.id, name: target.name, removed: false, path: displayHomePath(filePath, home), backupPath: null };
  }

  const realTarget = await resolveNearestRealpath(filePath);
  await assertTargetInsideHome(realTarget, { home, env });
  const existingRaw = await readFile(realTarget, 'utf8');
  const st = await stat(realTarget);
  const existingMode = (st.mode & 0o777) || 0o600;

  let removed = false;
  let nextText = existingRaw;
  if (target.format === 'toml') {
    const res = removeTomlMcpServer(existingRaw, cleanName);
    removed = res.removed;
    nextText = res.text;
  } else if (existingRaw.trim()) {
    const parsed = parseJsoncLoose(existingRaw);
    if (!isPlainEntry(parsed)) {
      throw new Error(`Config file ${displayHomePath(filePath, home)} must contain a JSON object.`);
    }
    if (isPlainEntry(parsed[target.containerKey]) && Object.hasOwn(parsed[target.containerKey], cleanName)) {
      const container = { ...parsed[target.containerKey] };
      delete container[cleanName];
      parsed[target.containerKey] = container;
      nextText = `${extractLeadingJsoncComments(existingRaw)}${JSON.stringify(parsed, null, 2)}\n`;
      removed = true;
    }
  }

  let backupPath = null;
  if (removed) {
    backupPath = await atomicWriteAgentConfig(realTarget, nextText, { fileExists: true, existingMode, backup });
  }

  if (target.id === 'antigravity') {
    const seenReal = new Set([realTarget]);
    try { seenReal.add(realpathSync(realTarget)); } catch { /* ignore */ }
    for (const candidate of target.files) {
      if (candidate === filePath || !(await exists(candidate))) continue;
      const candReal = await resolveNearestRealpath(candidate);
      if (seenReal.has(candReal)) continue;
      seenReal.add(candReal);
      await assertTargetInsideHome(candReal, { home, env });
      const candRaw = await readFile(candReal, 'utf8');
      if (!candRaw.trim()) continue;
      const candParsed = parseJsoncLoose(candRaw);
      if (!isPlainEntry(candParsed) || !isPlainEntry(candParsed[target.containerKey])) continue;
      if (!Object.hasOwn(candParsed[target.containerKey], cleanName)) continue;
      const candContainer = { ...candParsed[target.containerKey] };
      delete candContainer[cleanName];
      candParsed[target.containerKey] = candContainer;
      const candStat = await stat(candReal);
      const candNext = `${extractLeadingJsoncComments(candRaw)}${JSON.stringify(candParsed, null, 2)}\n`;
      const candBackup = await atomicWriteAgentConfig(candReal, candNext, {
        fileExists: true,
        existingMode: (candStat.mode & 0o777) || 0o600,
        backup,
      });
      if (!backupPath && candBackup) backupPath = candBackup;
      removed = true;
    }
  }

  return { ok: true, id: target.id, name: target.name, removed, path: displayHomePath(filePath, home), backupPath: backupPath ? displayHomePath(backupPath, home) : null };
}
