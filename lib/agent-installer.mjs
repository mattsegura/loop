// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Direct, zero-dependency agent MCP config detector and atomic writer.
// Lets local Loop (one-click Connect) and the hosted Device Code CLI (`connect-agents.mjs`)
// write a scoped `Authorization: Bearer loop_...` entry straight into each installed agent's
// config file — no localhost OAuth callback server, no browser redirect handoff, no Keychain prompts.

import { randomBytes } from 'node:crypto';
import { constants as fsConstants, realpathSync } from 'node:fs';
import {
  access,
  chmod,
  mkdir,
  readdir,
  readFile,
  realpath,
  rename,
  stat,
  unlink,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { resolveAgentConfigDir } from './agents/manifest.mjs';
import { YamlLiteError, readYamlServerEntry, removeYamlMcpServers, upsertYamlMcpServer } from './agents/yaml-lite.mjs';

const SERVER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/i;
const LOOP_TOKEN_RE = /^loop_[A-Za-z0-9_-]{16,128}$/;

function isLoopbackHostname(hostname) {
  const clean = String(hostname || '').toLowerCase();
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1' || clean === '[::1]';
}

function validateInstallInputs({ url, token = null, oauth = false, serverName = 'loop' }) {
  const cleanName = String(serverName || 'loop').trim();
  if (!SERVER_NAME_RE.test(cleanName)) {
    throw new Error('Server name must start with a letter or digit and use only letters, digits, "-" or "_".');
  }
  const isOauth = Boolean(oauth);
  const cleanToken = String(token || '').trim();
  if (!isOauth && !LOOP_TOKEN_RE.test(cleanToken)) {
    throw new Error('Agent token must be a valid Loop bearer token.');
  }
  const rawUrl = String(url || '').trim();
  if (!rawUrl || /[\r\n\u0000-\u001f"\\]/.test(rawUrl)) {
    throw new Error('Loop MCP URL is invalid.');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Loop MCP URL must be a valid http or https URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Loop MCP URL must not contain embedded credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHostname(parsed.hostname))) {
    throw new Error('Loop MCP URL must use https:// (or http:// on loopback).');
  }
  return { serverName: cleanName, url: parsed.href, token: isOauth ? null : cleanToken, oauth: isOauth };
}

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

function escapeTomlString(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"');
}

function formatTomlKey(seg) {
  return /^[A-Za-z0-9_-]+$/.test(seg) ? seg : `"${escapeTomlString(seg)}"`;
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
      if (ch === '\\') {
        i += 1;
        continue;
      }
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

const TOML_MANAGED_OR_AUTH_KEYS = new Set([
  'url',
  'http_headers',
  'headers',
  'bearer_token_env_var',
  'env_http_headers',
  'default_tools_approval_mode',
]);

function isTomlInsideMultiline(state) {
  return state.mlQuote !== null || state.bracketDepth > 0 || state.braceDepth > 0;
}

function advanceTomlMultilineState(line, state) {
  let inDouble = false;
  let inSingle = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (state.mlQuote === '"""') {
      if (ch === '\\') {
        i += 1;
        continue;
      }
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
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '#') break;
    if (ch === '"' && line[i + 1] === '"' && line[i + 2] === '"') {
      state.mlQuote = '"""';
      i += 2;
    } else if (ch === "'" && line[i + 1] === "'" && line[i + 2] === "'") {
      state.mlQuote = "'''";
      i += 2;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '[') {
      state.bracketDepth += 1;
    } else if (ch === ']') {
      state.bracketDepth = Math.max(0, state.bracketDepth - 1);
    } else if (ch === '{') {
      state.braceDepth += 1;
    } else if (ch === '}') {
      state.braceDepth = Math.max(0, state.braceDepth - 1);
    }
  }
}

/**
 * Surgically replaces (or appends) `[mcp_servers.<serverName>]` in a Codex `config.toml`
 * while preserving comments, unrelated tables, and existing non-auth keys like `default_tools_approval_mode`.
 */
export function upsertTomlMcpServer(rawText, serverName, { url, token = null, oauth = false } = {}) {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = stripUtf8Bom(rawText).split(/\r?\n/);
  const kept = [];
  let inTargetSection = false;
  let inTargetHeaderSubtable = false;
  let existingApprovalMode = null;
  const preservedLines = [];
  const mlState = { mlQuote: null, bracketDepth: 0, braceDepth: 0 };
  let mlAction = null; // 'keep' | 'preserve' | 'drop'

  for (const line of lines) {
    if (isTomlInsideMultiline(mlState)) {
      if (mlAction === 'preserve') preservedLines.push(line);
      else if (mlAction === 'keep') kept.push(line);
      advanceTomlMultilineState(line, mlState);
      if (!isTomlInsideMultiline(mlState)) mlAction = null;
      continue;
    }

    const code = stripTomlLineComment(line).trim();
    const tableMatch = /^\[(\[?)(.+?)(\]?)\]$/.exec(code);
    if (tableMatch) {
      const segs = parseTomlHeaderSegments(tableMatch[2]);
      const isTargetRoot = segs[0] === 'mcp_servers' && segs[1] === serverName && segs.length === 2;
      const isTargetSub = segs[0] === 'mcp_servers' && segs[1] === serverName && segs.length > 2;
      const isTargetAuthSub = isTargetSub && (segs[2] === 'http_headers' || segs[2] === 'headers' || segs[2] === 'env_http_headers');
      inTargetSection = isTargetRoot;
      inTargetHeaderSubtable = isTargetAuthSub;
      if (isTargetRoot || isTargetAuthSub) continue;
      kept.push(line);
      continue;
    }

    let action = 'keep';
    if (inTargetHeaderSubtable) {
      action = 'drop';
    } else if (inTargetSection) {
      const modeMatch = /^default_tools_approval_mode\s*=\s*"([^"\r\n\\]{1,32})"/.exec(code);
      if (modeMatch) {
        existingApprovalMode = modeMatch[1];
        action = 'drop';
      } else {
        const eqIdx = code.indexOf('=');
        if (eqIdx > 0) {
          const keySegs = parseTomlHeaderSegments(code.slice(0, eqIdx));
          const topKey = keySegs[0] || '';
          action = TOML_MANAGED_OR_AUTH_KEYS.has(topKey) ? 'drop' : 'preserve';
        } else {
          action = 'drop';
        }
      }
    } else {
      // Also drop top-level dotted keys targeting mcp_servers.<serverName>.*
      const eqIdx = code.indexOf('=');
      if (eqIdx > 0) {
        const lhsSegs = parseTomlHeaderSegments(code.slice(0, eqIdx));
        if (lhsSegs[0] === 'mcp_servers' && lhsSegs[1] === serverName) {
          action = 'drop';
        }
      }
    }

    if (action === 'preserve') preservedLines.push(line);
    else if (action === 'keep') kept.push(line);
    advanceTomlMultilineState(line, mlState);
    mlAction = isTomlInsideMultiline(mlState) ? action : null;
  }

  while (kept.length > 0 && kept[kept.length - 1].trim() === '') kept.pop();

  const cleanToken = String(token || '').trim();
  const isOauth = Boolean(oauth) || !cleanToken;
  const approvalMode = existingApprovalMode || 'approve';
  const block = [
    `[mcp_servers.${formatTomlKey(serverName)}]`,
    `url = "${escapeTomlString(url)}"`,
    ...(isOauth ? [] : [`http_headers = { Authorization = "Bearer ${escapeTomlString(cleanToken)}" }`]),
    `default_tools_approval_mode = "${escapeTomlString(approvalMode)}"`,
    ...preservedLines,
  ];

  const prefix = kept.length > 0 ? `${kept.join(eol)}${eol}${eol}` : '';
  return `${prefix}${block.join(eol)}${eol}`;
}

export function removeTomlMcpServer(rawText, serverName) {
  const eol = rawText.includes('\r\n') ? '\r\n' : '\n';
  const lines = stripUtf8Bom(rawText).split(/\r?\n/);
  const kept = [];
  let inTargetSection = false;
  let removed = false;
  const mlState = { mlQuote: null, bracketDepth: 0, braceDepth: 0 };
  let mlAction = null; // 'keep' | 'drop'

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
      if (isTarget) {
        removed = true;
        continue;
      }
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
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

export async function commandExists(
  cmd,
  env = process.env,
  { home = os.homedir(), platform = process.platform } = {},
) {
  const cleanCmd = String(cmd || '').trim();
  if (!cleanCmd || /[/\\]/.test(cleanCmd)) return false;

  const dirs = [];
  const seenDirs = new Set();
  const addDir = (dir) => {
    const clean = String(dir || '').trim();
    if (!clean || seenDirs.has(clean)) return;
    seenDirs.add(clean);
    dirs.push(clean);
  };

  const resolvedHome = home ? path.resolve(home) : '';
  const resolvedOsHome = path.resolve(os.homedir());
  const customHome = Boolean(resolvedHome && resolvedHome !== resolvedOsHome);
  const inDir = (dir, root) => dir === root || dir.startsWith(root.endsWith(path.sep) ? root : `${root}${path.sep}`);

  const pathEnv = typeof env?.PATH === 'string' ? env.PATH : typeof env?.Path === 'string' ? env.Path : '';
  for (const rawDir of pathEnv.split(path.delimiter)) {
    const dir = String(rawDir || '').trim();
    if (!dir) continue;
    // When probing a custom/isolated HOME, never leak binaries from the real host user's home via inherited PATH.
    if (customHome) {
      const resolvedDir = path.resolve(dir);
      if (inDir(resolvedDir, resolvedOsHome) && !inDir(resolvedDir, resolvedHome)) continue;
    }
    addDir(dir);
  }

  // Check standard macOS/Linux CLI locations when probing the real user environment (avoid leaking
  // host Homebrew binaries into synthetic tmpdir tests that pass a fake home and empty env).
  if (!customHome && resolvedHome) {
    addDir('/opt/homebrew/bin');
    addDir('/usr/local/bin');
  }
  if (home) addDir(path.join(home, '.local', 'bin'));

  const exts =
    platform === 'win32'
      ? (env?.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)
      : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, ext ? `${cleanCmd}${ext}` : cleanCmd);
      try {
        const st = await stat(candidate);
        if (!st.isFile()) continue;
        if (platform !== 'win32') {
          await access(candidate, fsConstants.X_OK);
        }
        return true;
      } catch {
        // Not executable or does not exist in this directory.
      }
    }
  }
  return false;
}

export const INSTALLABLE_HARNESSES = Object.freeze([
  'muse',
  'prime-agent',
  'claude-code',
  'codex',
  'cursor',
  'antigravity',
  'pi',
  'opencode',
  'gemini',
  'vscode',
  'windsurf',
  'kimi-code',
  'zed',
  'hermes',
]);

export function agentInstallTargets({ home = os.homedir(), platform = process.platform, env = process.env } = {}) {
  const xdgConfig = env.XDG_CONFIG_HOME || path.join(home, '.config');
  const appSupport =
    platform === 'darwin'
      ? path.join(home, 'Library', 'Application Support')
      : xdgConfig;
  const codexHome = env.CODEX_HOME || path.join(home, '.codex');
  const claudeConfigDir = env.CLAUDE_CONFIG_DIR ? path.resolve(env.CLAUDE_CONFIG_DIR) : null;
  const geminiConfigDir = env.GEMINI_CONFIG_DIR ? path.resolve(env.GEMINI_CONFIG_DIR) : path.join(home, '.gemini');
  const cursorConfigDir = env.CURSOR_CONFIG_DIR ? path.resolve(env.CURSOR_CONFIG_DIR) : path.join(home, '.cursor');
  const primeAgentDir = env.PRIME_AGENT_DIR ? path.resolve(env.PRIME_AGENT_DIR) : path.join(home, '.prime', 'agent');
  // Hermes: $HERMES_HOME, else ~/.hermes; its MCP servers are under mcp_servers in config.yaml.
  const hermesHome = resolveAgentConfigDir('hermes', { home, env });

  return [
    {
      id: 'muse',
      name: 'Muse Code',
      kind: 'muse',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(xdgConfig, 'muse', 'settings.json')],
      detectPaths: [
        path.join(xdgConfig, 'muse', 'settings.json'),
        path.join(xdgConfig, 'muse'),
        path.join(home, '.local', 'bin', 'muse'),
      ],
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
      detectPaths: [
        path.join(primeAgentDir, 'settings.json'),
        primeAgentDir,
        path.join(home, '.prime'),
        path.join(home, '.local', 'bin', 'prime-agent'),
      ],
      detectCommands: ['prime-agent'],
    },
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
      detectPaths: [
        path.join(codexHome, 'config.toml'),
        codexHome,
        path.join(home, '.local', 'bin', 'codex'),
      ],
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
      id: 'pi',
      name: 'Pi',
      kind: 'pi',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(home, '.pi', 'agent', 'mcp.json')],
      detectPaths: [
        path.join(home, '.pi', 'agent', 'mcp.json'),
        path.join(home, '.pi'),
        path.join(home, '.local', 'bin', 'pi'),
      ],
      detectCommands: ['pi'],
    },
    {
      id: 'opencode',
      name: 'OpenCode',
      kind: 'opencode',
      format: 'jsonc',
      containerKey: 'mcp',
      files: [
        path.join(xdgConfig, 'opencode', 'opencode.json'),
        path.join(xdgConfig, 'opencode', 'opencode.jsonc'),
      ],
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
      detectPaths: [
        path.join(appSupport, 'Code', 'User', 'mcp.json'),
        path.join(appSupport, 'Code', 'User'),
      ],
      detectCommands: ['code'],
    },
    {
      id: 'windsurf',
      name: 'Windsurf',
      kind: 'windsurf',
      format: 'json',
      containerKey: 'mcpServers',
      files: [path.join(home, '.codeium', 'windsurf', 'mcp_config.json')],
      detectPaths: [
        path.join(home, '.codeium', 'windsurf', 'mcp_config.json'),
        path.join(home, '.codeium', 'windsurf'),
      ],
      detectCommands: ['windsurf'],
    },
    {
      id: 'kimi-code',
      name: 'Kimi',
      kind: 'kimi-code',
      format: 'json',
      containerKey: 'mcpServers',
      files: [
        path.join(home, '.kimi-code', 'mcp.json'),
        path.join(home, '.kimi', 'mcp.json'),
      ],
      detectPaths: [
        path.join(home, '.kimi-code', 'mcp.json'),
        path.join(home, '.kimi-code'),
        path.join(home, '.kimi', 'mcp.json'),
      ],
      detectCommands: ['kimi', 'kimi-code'],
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
      id: 'hermes',
      name: 'Hermes',
      kind: 'hermes',
      format: 'yaml',
      containerKey: 'mcp_servers',
      files: [path.join(hermesHome, 'config.yaml')],
      detectPaths: [
        path.join(hermesHome, 'config.yaml'),
        hermesHome,
        path.join(home, '.local', 'bin', 'hermes'),
      ],
      detectCommands: ['hermes'],
    },
  ];
}

// What Loop offers, in one sentence. Pi shows it in its system prompt and ranks the tools of Loop by it.
export const LOOP_SERVER_DESCRIPTION =
  'Loop: the gateway that every agent of this user shares, with their connected apps and accounts, Profiles, Skills, Memory and Vault. '
  + 'Find a tool or an item with loop__search, inspect it with loop__inspect, run it with loop__run, resume paused calls with loop__resume, write with loop__write, and hand off to the user with loop__handoff.';

// The tools of Loop that the model of Pi must see without a search. The default exposure of Pi ("codemode")
// declares no MCP tool to the model, so a model there never learns that Loop exists.
export const PI_DIRECT_TOOLS = Object.freeze([
  'loop__search',
  'loop__inspect',
  'loop__run',
  'loop__resume',
  'loop__write',
  'loop__handoff',
]);

// Retired Loop tools pruned from Pi toolExposure on reinstall/repair so legacy overrides do not linger.
const PI_RETIRED_LOOP_TOOLS = new Set([
  'loop__save',
  'loop__work',
  'loop__request_credential',
]);

// Settings of a Pi server entry that the user can change in Pi (/mcp). A new install of Loop keeps them.
const PI_KEPT_SETTINGS = Object.freeze(['enabled', 'exposure', 'timeout', 'protocol']);
// Muse Code's validated MCP server settings (Muse warns on unknown keys like description/toolExposure).
const MUSE_KEPT_SETTINGS = Object.freeze(['enabled', 'required', 'startup_timeout_sec', 'tool_timeout_sec', 'enabled_tools', 'disabled_tools']);

function isPlainEntry(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/** `existing`: the entry that the agent app has for Loop now, for the settings of the user that a new install keeps. */
export function buildServerEntry(harnessId, { url, token = null, oauth = false, serverName = 'loop', existing = null } = {}) {
  const cleanToken = String(token || '').trim();
  const isOauth = Boolean(oauth) || !cleanToken;
  const authFields = isOauth ? {} : { headers: { Authorization: `Bearer ${cleanToken}` } };
  const cleanServerName = String(serverName || 'loop').trim();
  switch (harnessId) {
    case 'pi': {
      const before = isPlainEntry(existing) ? existing : {};
      const kept = Object.fromEntries(PI_KEPT_SETTINGS.filter((key) => before[key] !== undefined).map((key) => [key, before[key]]));
      // The choice of the user for one tool stays; retired legacy Loop tools are pruned and active ones default to "direct".
      const ownExposure = isPlainEntry(before.toolExposure)
        ? Object.fromEntries(
            Object.entries(before.toolExposure).filter(
              ([name, value]) => typeof value === 'string' && !PI_RETIRED_LOOP_TOOLS.has(name),
            ),
          )
        : {};
      return {
        url,
        ...authFields,
        description: LOOP_SERVER_DESCRIPTION,
        ...kept,
        toolExposure: { ...Object.fromEntries(PI_DIRECT_TOOLS.map((name) => [name, 'direct'])), ...ownExposure },
      };
    }
    case 'muse': {
      const before = isPlainEntry(existing) ? existing : {};
      const kept = Object.fromEntries(MUSE_KEPT_SETTINGS.filter((key) => before[key] !== undefined).map((key) => [key, before[key]]));
      return {
        type: 'streamable-http',
        url,
        ...authFields,
        enabled: true,
        ...kept,
      };
    }
    case 'prime-agent':
      return {
        type: 'http',
        url,
        ...(isOauth ? { oauth: true } : authFields),
      };
    case 'claude-code':
    case 'vscode':
      return {
        type: 'http',
        url,
        ...authFields,
      };
    case 'opencode':
      return {
        type: 'remote',
        url,
        ...authFields,
        enabled: true,
      };
    case 'gemini':
      return {
        httpUrl: url,
        ...authFields,
      };
    case 'antigravity':
      return {
        serverUrl: url,
        ...authFields,
        ...(cleanServerName === 'loop'
          ? {
              tools: {
                loop__search: { eager: true },
                loop__run: { eager: true },
              },
            }
          : {}),
      };
    case 'windsurf':
      return {
        serverUrl: url,
        ...authFields,
      };
    default:
      return {
        url,
        ...authFields,
      };
  }
}

export function normalizeEndpointForMatch(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    const host = isLoopbackHostname(u.hostname) ? '127.0.0.1' : u.hostname.toLowerCase();
    const port = u.port || (u.protocol === 'https:' ? '443' : '80');
    const pathname = u.pathname.replace(/\/+$/, '') || '/';
    return `${u.protocol}//${host}:${port}${pathname}`;
  } catch {
    return '';
  }
}

function inspectTomlLoopEntry(text, serverName, expectedEndpoint) {
  const lines = stripUtf8Bom(text).split(/\r?\n/);
  let inTarget = false;
  let url = '';
  let hasLoopToken = false;
  for (const line of lines) {
    const code = stripTomlLineComment(line).trim();
    const tableMatch = /^\[(\[?)(.+?)(\]?)\]$/.exec(code);
    if (tableMatch) {
      const segs = parseTomlHeaderSegments(tableMatch[2]);
      inTarget = segs[0] === 'mcp_servers' && segs[1] === serverName;
      continue;
    }
    if (!inTarget) continue;
    const urlMatch = /^url\s*=\s*"([^"]+)"/.exec(code);
    if (urlMatch) url = urlMatch[1];
    if (/Authorization\s*=\s*"Bearer\s+loop_[A-Za-z0-9_-]{16,128}"/.test(code)) {
      hasLoopToken = true;
    }
  }
  if (!url) return { hasEntry: false, matchesEndpoint: false, hasLoopToken: false, configuredUrl: null };
  const matchesEndpoint = !expectedEndpoint || normalizeEndpointForMatch(url) === normalizeEndpointForMatch(expectedEndpoint);
  return { hasEntry: true, matchesEndpoint, hasLoopToken, configuredUrl: url };
}

function inspectJsonLoopEntry(parsed, containerKey, serverName, expectedEndpoint) {
  const container = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed[containerKey] : null;
  const entry = container && typeof container === 'object' && !Array.isArray(container) ? container[serverName] : null;
  if (!entry || typeof entry !== 'object') {
    return { hasEntry: false, matchesEndpoint: false, hasLoopToken: false, configuredUrl: null };
  }
  const url = String(entry.url || entry.httpUrl || entry.serverUrl || '').trim();
  const headers = entry.headers && typeof entry.headers === 'object' ? entry.headers : {};
  const auth = String(headers.Authorization || headers.authorization || '');
  const hasLoopToken = /^Bearer\s+loop_[A-Za-z0-9_-]{16,128}$/i.test(auth.trim());
  const matchesEndpoint = !expectedEndpoint || (Boolean(url) && normalizeEndpointForMatch(url) === normalizeEndpointForMatch(expectedEndpoint));
  return { hasEntry: Boolean(url), matchesEndpoint, hasLoopToken, configuredUrl: url || null };
}

function inspectRawTargetContent(raw, target, serverName, expectedEndpoint) {
  if (target.format === 'toml') {
    return { status: inspectTomlLoopEntry(raw, serverName, expectedEndpoint), parsed: null };
  }
  if (target.format === 'yaml') {
    const entry = readYamlServerEntry(raw, serverName, { container: target.containerKey });
    const parsed = entry ? { [target.containerKey]: { [serverName]: entry } } : {};
    return { status: inspectJsonLoopEntry(parsed, target.containerKey, serverName, expectedEndpoint), parsed };
  }
  const parsed = raw.trim() ? parseJsoncLoose(raw) : {};
  return { status: inspectJsonLoopEntry(parsed, target.containerKey, serverName, expectedEndpoint), parsed };
}

async function resolveTargetFile(target) {
  for (const candidate of target.files) {
    if (await exists(candidate)) return { filePath: candidate, fileExists: true };
  }
  return { filePath: target.files[0], fileExists: false };
}

function displayHomePath(filePath, home) {
  if (!home || !filePath) return filePath;
  const prefix = home.endsWith(path.sep) ? home : `${home}${path.sep}`;
  return filePath.startsWith(prefix) ? `~/${filePath.slice(prefix.length)}` : filePath;
}

export async function detectInstallableAgents({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  endpoint = '',
  serverName = 'loop',
} = {}) {
  const targets = agentInstallTargets({ home, platform, env });
  const results = [];

  for (const target of targets) {
    let installed = false;
    for (const probe of target.detectPaths) {
      if (await exists(probe)) {
        installed = true;
        break;
      }
    }
    if (!installed && Array.isArray(target.detectCommands)) {
      for (const cmd of target.detectCommands) {
        if (await commandExists(cmd, env, { home, platform })) {
          installed = true;
          break;
        }
      }
    }
    const { filePath, fileExists } = await resolveTargetFile(target);
    let status = { hasEntry: false, matchesEndpoint: false, hasLoopToken: false, configuredUrl: null };
    let parsedPrimary = null;
    let parseError = null;
    if (fileExists) {
      try {
        const raw = await readFile(filePath, 'utf8');
        const inspected = inspectRawTargetContent(raw, target, serverName, endpoint);
        status = inspected.status;
        parsedPrimary = inspected.parsed;
      } catch (err) {
        parseError = err?.message || 'Could not parse config file';
      }
    }

    const extraLoopEntries = [];

    if (target.id === 'antigravity') {
      const seenReal = new Set();
      if (fileExists) {
        const primaryReal = await realpath(filePath).catch(() => path.resolve(filePath));
        seenReal.add(primaryReal);
      }
      for (const candidate of target.files) {
        if (candidate === filePath) continue;
        if (!(await exists(candidate))) continue;
        const candReal = await realpath(candidate).catch(() => path.resolve(candidate));
        if (seenReal.has(candReal)) continue;
        seenReal.add(candReal);
        try {
          const candRaw = await readFile(candReal, 'utf8');
          const { status: candStatus } = inspectRawTargetContent(candRaw, target, serverName, endpoint);
          if (!candStatus.hasEntry) continue;
          const primaryNorm = status.configuredUrl ? normalizeEndpointForMatch(status.configuredUrl) : '';
          const candNorm = candStatus.configuredUrl ? normalizeEndpointForMatch(candStatus.configuredUrl) : '';
          const disagreesWithPrimary = !status.hasEntry || candNorm !== primaryNorm;
          const disagreesWithEndpoint = Boolean(endpoint) && !candStatus.matchesEndpoint;
          if (disagreesWithPrimary || disagreesWithEndpoint) {
            extraLoopEntries.push({
              scope: displayHomePath(candidate, home),
              key: serverName,
              url: candStatus.configuredUrl,
            });
          }
        } catch {
          // Ignore unreadable secondary candidate; primary parseError already reports primary failures.
        }
      }
    }

    if (target.id === 'claude-code' && isPlainEntry(parsedPrimary?.projects)) {
      for (const [projectPath, projectCfg] of Object.entries(parsedPrimary.projects)) {
        if (!isPlainEntry(projectCfg)) continue;
        const projStatus = inspectJsonLoopEntry(projectCfg, target.containerKey, serverName, endpoint);
        if (!projStatus.hasEntry) continue;
        const mismatchesEndpoint = Boolean(endpoint) && !projStatus.matchesEndpoint;
        const mismatchesTopLevel = !endpoint && Boolean(status.configuredUrl)
          && normalizeEndpointForMatch(projStatus.configuredUrl) !== normalizeEndpointForMatch(status.configuredUrl);
        if (mismatchesEndpoint || mismatchesTopLevel) {
          extraLoopEntries.push({
            scope: `project:${displayHomePath(projectPath, home)}`,
            key: serverName,
            url: projStatus.configuredUrl,
          });
        }
      }
    }

    const oauthConfigured = Boolean(status.hasEntry && status.matchesEndpoint && !status.hasLoopToken);
    results.push({
      id: target.id,
      name: target.name,
      kind: target.kind,
      installed,
      fileExists,
      configPath: displayHomePath(filePath, home),
      connected: Boolean(status.hasEntry && status.matchesEndpoint && status.hasLoopToken),
      configuredWithoutToken: oauthConfigured,
      oauthConfigured,
      configuredUrl: status.configuredUrl || null,
      endpointMismatch: Boolean(status.hasEntry && !status.matchesEndpoint),
      extraLoopEntries,
      ...(parseError ? { parseError } : {}),
    });
  }

  return results;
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
    env.HERMES_HOME,
  ].filter((p) => typeof p === 'string' && p.trim());
  const resolvedRoots = [];
  for (const r of roots) {
    resolvedRoots.push(await resolveNearestRealpath(r));
  }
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
  return m && /\/\/|\/\*/.test(m[1]) ? m[1].trimEnd() + '\n' : '';
}

export async function preflightInstallLoopIntoAgent(
  harnessId,
  {
    url,
    token,
    oauth = false,
    serverName = 'loop',
    home = os.homedir(),
    platform = process.platform,
    env = process.env,
  } = {},
) {
  const effectiveToken = token === undefined && !oauth ? 'loop_preflight_placeholder_token_0000' : token;
  const valid = validateInstallInputs({ url, token: effectiveToken, oauth, serverName });
  const targets = agentInstallTargets({ home, platform, env });
  const target = targets.find((t) => t.id === harnessId);
  if (!target) {
    throw new Error(`Unsupported agent harness "${String(harnessId || '')}".`);
  }
  const { filePath, fileExists } = await resolveTargetFile(target);
  const realTarget = await resolveNearestRealpath(filePath);
  await assertTargetInsideHome(realTarget, { home, env });
  let existingRaw = '';
  if (fileExists) {
    existingRaw = await readFile(realTarget, 'utf8');
    if ((target.format === 'json' || target.format === 'jsonc') && existingRaw.trim()) {
      const parsed = parseJsoncLoose(existingRaw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`Config file ${displayHomePath(filePath, home)} must contain a JSON object.`);
      }
    }
  }
  if (target.format === 'yaml') {
    if (valid.oauth) {
      return { valid, target, filePath, fileExists, realTarget, existingRaw, unsupportedOauth: true };
    }
    // A YAML file that Loop cannot edit safely stops here, before a backup or a write.
    try {
      upsertYamlMcpServer(existingRaw, valid.serverName, { url: valid.url, token: valid.token }, { container: target.containerKey });
    } catch (err) {
      if (!(err instanceof YamlLiteError)) throw err;
      // `invalid`: YAML does not allow the file, so the agent cannot read it either. Else Loop cannot edit it safely.
      const next = err.kind === 'invalid' ? `${target.name} cannot read the file either. Fix it, then try again.` : `Add Loop under ${target.containerKey} by hand.`;
      throw new Error(`Config file ${displayHomePath(filePath, home)}: ${err.message} ${next}`);
    }
  }
  return { valid, target, filePath, fileExists, realTarget, existingRaw, unsupportedOauth: false };
}

// A backup of an agent config can hold a credential (a Loop token, the keys of other MCP servers). Each backup is
// next to its config file as `<config file>.loop-backup-<time>`, only the owner can read it (0600 from the
// moment that the file exists), and Loop keeps the newest AGENT_CONFIG_BACKUP_KEEP of each config file.
export const AGENT_CONFIG_BACKUP_KEEP = 5;
const AGENT_CONFIG_BACKUP_MARK = '.loop-backup-';

async function writePrivateAgentConfigBackup(realTarget) {
  const data = await readFile(realTarget);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const backupPath = `${realTarget}${AGENT_CONFIG_BACKUP_MARK}${stamp}${attempt ? `-${attempt}` : ''}`;
    try {
      // `wx`: never write through a file or a link that is there already. The mode holds from creation, so
      // the copy is at no time readable by other users (copyFile would give it the mode of the config file).
      await writeFile(backupPath, data, { mode: 0o600, flag: 'wx' });
    } catch (err) {
      if (err?.code === 'EEXIST') continue;
      throw err;
    }
    await chmod(backupPath, 0o600).catch(() => {});
    return backupPath;
  }
  throw new Error(`Could not make a backup of ${path.basename(realTarget)}: too many backups have the same time.`);
}

/**
 * Removes the backups of one config file beyond the newest `keep`. A fault here never stops the install:
 * the config write is the job, the cleanup is not.
 */
export async function pruneAgentConfigBackups(realTarget, { keep = AGENT_CONFIG_BACKUP_KEEP } = {}) {
  const dir = path.dirname(realTarget);
  const prefix = `${path.basename(realTarget)}${AGENT_CONFIG_BACKUP_MARK}`;
  const removed = [];
  let names;
  try {
    names = await readdir(dir);
  } catch {
    return removed;
  }
  // The time in the name is ISO 8601 with fixed width, so the order of the names is the order of the times.
  const backups = names.filter((name) => name.startsWith(prefix) && name.length > prefix.length).sort();
  const limit = Math.max(1, Number.isInteger(keep) ? keep : AGENT_CONFIG_BACKUP_KEEP);
  const stale = backups.slice(0, Math.max(0, backups.length - limit));
  for (const name of stale) {
    const file = path.join(dir, name);
    try {
      await unlink(file);
      removed.push(file);
    } catch {
      // Another process removed it, or the folder is read-only: leave it.
    }
  }
  return removed;
}

async function atomicWriteAgentConfig(realTarget, nextText, { fileExists, existingMode, backup }) {
  let backupPath = null;
  if (fileExists && backup) {
    backupPath = await writePrivateAgentConfigBackup(realTarget);
    await pruneAgentConfigBackups(realTarget).catch(() => {});
  }
  const tmpPath = `${realTarget}.loop-tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  try {
    // Files holding a Loop Bearer token stay owner-only (0600) if newly created or stricter.
    const writeMode = fileExists ? (existingMode & 0o600) || 0o600 : 0o600;
    await writeFile(tmpPath, nextText, { encoding: 'utf8', mode: writeMode });
    await chmod(tmpPath, writeMode).catch(() => {});
    await rename(tmpPath, realTarget);
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
  return backupPath;
}

export async function installLoopIntoAgent(
  harnessId,
  {
    url,
    token = null,
    oauth = false,
    serverName = 'loop',
    home = os.homedir(),
    platform = process.platform,
    env = process.env,
    backup = true,
    unifyScopes = false,
  } = {},
) {
  const { valid, target, filePath, fileExists, realTarget, existingRaw, unsupportedOauth } = await preflightInstallLoopIntoAgent(
    harnessId,
    { url, token, oauth, serverName, home, platform, env },
  );
  if (unsupportedOauth) {
    return {
      ok: false,
      id: target.id,
      name: target.name,
      kind: target.kind,
      serverName: valid.serverName,
      unsupportedOauth: true,
      error: 'Hermes requires a token',
    };
  }
  await mkdir(path.dirname(realTarget), { recursive: true, mode: 0o700 });

  let existingMode = 0o600;
  if (fileExists) {
    const st = await stat(realTarget);
    existingMode = (st.mode & 0o777) || 0o600;
  }

  let previousUrl = null;
  if (fileExists && existingRaw.trim()) {
    try {
      previousUrl = inspectRawTargetContent(existingRaw, target, valid.serverName, valid.url).status.configuredUrl;
    } catch {
      previousUrl = null;
    }
  }

  let nextText;
  const unifiedScopes = [];
  if (target.format === 'toml') {
    nextText = upsertTomlMcpServer(existingRaw, valid.serverName, {
      url: valid.url,
      token: valid.token,
      oauth: valid.oauth,
    });
  } else if (target.format === 'yaml') {
    nextText = upsertYamlMcpServer(existingRaw, valid.serverName, { url: valid.url, token: valid.token }, { container: target.containerKey });
  } else {
    let root = target.defaultRoot ? { ...target.defaultRoot } : {};
    const leadingComments = existingRaw.trim() ? extractLeadingJsoncComments(existingRaw) : '';
    if (existingRaw.trim()) {
      const parsed = parseJsoncLoose(existingRaw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`Config file ${displayHomePath(filePath, home)} must contain a JSON object.`);
      }
      root = parsed;
    }
    const existingContainer = root[target.containerKey];
    const container =
      existingContainer && typeof existingContainer === 'object' && !Array.isArray(existingContainer)
        ? { ...existingContainer }
        : {};
    container[valid.serverName] = buildServerEntry(target.id, {
      url: valid.url,
      token: valid.token,
      oauth: valid.oauth,
      serverName: valid.serverName,
      existing: container[valid.serverName],
    });
    root[target.containerKey] = container;

    if (target.id === 'claude-code' && unifyScopes && isPlainEntry(root.projects)) {
      for (const [projectPath, projectCfg] of Object.entries(root.projects)) {
        if (!isPlainEntry(projectCfg) || !isPlainEntry(projectCfg[target.containerKey])) continue;
        const projContainer = projectCfg[target.containerKey];
        if (!isPlainEntry(projContainer[valid.serverName])) continue;
        const projInfo = inspectJsonLoopEntry(projectCfg, target.containerKey, valid.serverName, valid.url);
        if (projInfo.hasEntry && !projInfo.matchesEndpoint) {
          projContainer[valid.serverName] = buildServerEntry(target.id, {
            url: valid.url,
            token: valid.token,
            oauth: valid.oauth,
            serverName: valid.serverName,
            existing: projContainer[valid.serverName],
          });
          unifiedScopes.push(`project:${displayHomePath(projectPath, home)}`);
        }
      }
    }

    nextText = `${leadingComments}${JSON.stringify(root, null, 2)}\n`;
  }

  const backupPath = await atomicWriteAgentConfig(realTarget, nextText, { fileExists, existingMode, backup });

  const additionalUpdatedPaths = [];
  if (target.id === 'antigravity') {
    let primaryRealSync = realTarget;
    try {
      primaryRealSync = realpathSync(realTarget);
    } catch {
      primaryRealSync = realTarget;
    }
    const seenReal = new Set([realTarget, primaryRealSync]);
    for (const candidate of target.files) {
      if (candidate === filePath) continue;
      if (!(await exists(candidate))) continue;
      let candReal;
      try {
        candReal = realpathSync(candidate);
      } catch {
        candReal = await resolveNearestRealpath(candidate);
      }
      if (seenReal.has(candReal)) continue;
      seenReal.add(candReal);
      await assertTargetInsideHome(candReal, { home, env });
      const candRaw = await readFile(candReal, 'utf8');
      const candParsed = candRaw.trim() ? parseJsoncLoose(candRaw) : {};
      if (!isPlainEntry(candParsed)) continue;
      const candContainer = isPlainEntry(candParsed[target.containerKey]) ? { ...candParsed[target.containerKey] } : {};
      candContainer[valid.serverName] = buildServerEntry(target.id, {
        url: valid.url,
        token: valid.token,
        oauth: valid.oauth,
        serverName: valid.serverName,
        existing: candContainer[valid.serverName],
      });
      candParsed[target.containerKey] = candContainer;
      const candLeading = candRaw.trim() ? extractLeadingJsoncComments(candRaw) : '';
      const candNext = `${candLeading}${JSON.stringify(candParsed, null, 2)}\n`;
      const candStat = await stat(candReal);
      const candMode = (candStat.mode & 0o777) || 0o600;
      await atomicWriteAgentConfig(candReal, candNext, { fileExists: true, existingMode: candMode, backup });
      additionalUpdatedPaths.push(displayHomePath(candidate, home));
    }
  }

  const endpointChanged = Boolean(
    previousUrl && normalizeEndpointForMatch(previousUrl) !== normalizeEndpointForMatch(valid.url),
  );

  return {
    ok: true,
    id: target.id,
    name: target.name,
    kind: target.kind,
    serverName: valid.serverName,
    oauth: valid.oauth,
    configPath: displayHomePath(filePath, home),
    realPath: realTarget,
    ...(backupPath ? { backupPath: displayHomePath(backupPath, home) } : {}),
    ...(previousUrl ? { previousUrl } : {}),
    ...(endpointChanged ? { endpointChanged: true } : {}),
    ...(additionalUpdatedPaths.length ? { additionalUpdatedPaths } : {}),
    ...(unifiedScopes.length ? { unifiedScopes } : {}),
  };
}

export async function removeLoopFromAgent(
  targetId,
  {
    serverName = 'loop',
    home = os.homedir(),
    platform = process.platform,
    env = process.env,
    backup = true,
  } = {},
) {
  const cleanName = String(serverName || 'loop').trim();
  if (!SERVER_NAME_RE.test(cleanName)) {
    throw new Error('Server name must start with a letter or digit and use only letters, digits, "-" or "_".');
  }
  const targets = agentInstallTargets({ home, platform, env });
  const target = targets.find((t) => t.id === targetId);
  if (!target) {
    throw new Error(`Unsupported agent harness "${String(targetId || '')}".`);
  }

  const { filePath, fileExists } = await resolveTargetFile(target);
  if (!fileExists) {
    return {
      ok: true,
      id: target.id,
      name: target.name,
      removed: false,
      path: displayHomePath(filePath, home),
      backupPath: null,
    };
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
  } else if (target.format === 'yaml') {
    nextText = removeYamlMcpServers(existingRaw, [cleanName], { container: target.containerKey });
    removed = nextText !== existingRaw;
  } else if (existingRaw.trim()) {
    const parsed = parseJsoncLoose(existingRaw);
    if (!isPlainEntry(parsed)) {
      throw new Error(`Config file ${displayHomePath(filePath, home)} must contain a JSON object.`);
    }
    if (isPlainEntry(parsed[target.containerKey]) && Object.hasOwn(parsed[target.containerKey], cleanName)) {
      const container = { ...parsed[target.containerKey] };
      delete container[cleanName];
      parsed[target.containerKey] = container;
      const leadingComments = extractLeadingJsoncComments(existingRaw);
      nextText = `${leadingComments}${JSON.stringify(parsed, null, 2)}\n`;
      removed = true;
    }
  }

  let backupPath = null;
  if (removed) {
    backupPath = await atomicWriteAgentConfig(realTarget, nextText, { fileExists: true, existingMode, backup });
  }

  const additionalRemovedPaths = [];
  if (target.id === 'antigravity') {
    let primaryRealSync = realTarget;
    try {
      primaryRealSync = realpathSync(realTarget);
    } catch {
      primaryRealSync = realTarget;
    }
    const seenReal = new Set([realTarget, primaryRealSync]);
    for (const candidate of target.files) {
      if (candidate === filePath) continue;
      if (!(await exists(candidate))) continue;
      let candReal;
      try {
        candReal = realpathSync(candidate);
      } catch {
        candReal = await resolveNearestRealpath(candidate);
      }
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
      const candLeading = extractLeadingJsoncComments(candRaw);
      const candNext = `${candLeading}${JSON.stringify(candParsed, null, 2)}\n`;
      const candStat = await stat(candReal);
      const candMode = (candStat.mode & 0o777) || 0o600;
      const candBackup = await atomicWriteAgentConfig(candReal, candNext, { fileExists: true, existingMode: candMode, backup });
      if (!backupPath && candBackup) backupPath = candBackup;
      removed = true;
      additionalRemovedPaths.push(displayHomePath(candidate, home));
    }
  }

  return {
    ok: true,
    id: target.id,
    name: target.name,
    removed,
    path: displayHomePath(filePath, home),
    backupPath: backupPath ? displayHomePath(backupPath, home) : null,
    ...(additionalRemovedPaths.length ? { additionalRemovedPaths } : {}),
  };
}

export async function planMultiAgentInstall({
  url,
  serverName = 'loop',
  oauth = true,
  token = null,
  preserveExistingAuth = false,
  agents = null,
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
} = {}) {
  const cleanServerName = String(serverName || 'loop').trim();
  const isOauth = Boolean(oauth);
  const detected = await detectInstallableAgents({
    endpoint: url,
    serverName: cleanServerName,
    home,
    platform,
    env,
  });
  const byId = new Map(detected.map((entry) => [entry.id, entry]));

  let selected;
  if (Array.isArray(agents) && agents.length > 0) {
    selected = agents.map((rawId) => {
      const id = String(rawId || '').trim().toLowerCase();
      return byId.get(id) || { id, name: id, kind: id, installed: false, unknown: true, configPath: null };
    });
  } else {
    selected = detected.filter((entry) => entry.installed);
  }

  const targets = selected.map((entry) => {
    if (entry.unknown) {
      return {
        id: entry.id,
        name: entry.name,
        installed: false,
        action: 'skip',
        configuredUrl: null,
        path: null,
        reason: `Unsupported agent "${entry.id}"`,
      };
    }
    if (!entry.installed) {
      return {
        id: entry.id,
        name: entry.name,
        installed: false,
        action: 'skip',
        configuredUrl: entry.configuredUrl || null,
        path: entry.configPath,
        reason: `${entry.name} is not installed`,
      };
    }
    if (isOauth && entry.kind === 'hermes') {
      if (preserveExistingAuth && entry.configuredUrl && !entry.endpointMismatch && entry.connected) {
        return {
          id: entry.id,
          name: entry.name,
          installed: true,
          action: 'keep',
          configuredUrl: entry.configuredUrl || null,
          path: entry.configPath,
          reason: 'Already configured with Loop token at target URL',
        };
      }
      return {
        id: entry.id,
        name: entry.name,
        installed: true,
        action: 'skip',
        configuredUrl: entry.configuredUrl || null,
        path: entry.configPath,
        reason: 'Hermes requires a token',
      };
    }
    if (entry.parseError) {
      return {
        id: entry.id,
        name: entry.name,
        installed: true,
        action: 'skip',
        configuredUrl: entry.configuredUrl || null,
        path: entry.configPath,
        reason: `Config parse error: ${entry.parseError}`,
      };
    }

    let action;
    let reason;
    if (entry.endpointMismatch) {
      action = 'unify';
      reason = `Configured URL (${entry.configuredUrl}) differs from target URL (${url})`;
    } else if (entry.configuredUrl) {
      const keepExistingToken = Boolean(isOauth && preserveExistingAuth && entry.connected && !entry.oauthConfigured);
      const matchesAuthMode = isOauth ? (entry.oauthConfigured || keepExistingToken) : entry.connected;
      if (Array.isArray(entry.extraLoopEntries) && entry.extraLoopEntries.length > 0) {
        action = 'unify';
        reason = `Secondary scope points to a different URL (${entry.extraLoopEntries[0].url})`;
      } else if (matchesAuthMode) {
        action = 'keep';
        reason = isOauth && entry.oauthConfigured
          ? 'Already configured for OAuth at target URL'
          : 'Already configured with Loop token at target URL';
      } else {
        action = 'update';
        reason = isOauth
          ? 'Matches target URL but uses a static token instead of OAuth'
          : 'Matches target URL but has no static Loop token';
      }
    } else {
      action = 'create';
      reason = `No "${cleanServerName}" MCP server entry found`;
    }

    return {
      id: entry.id,
      name: entry.name,
      installed: true,
      action,
      configuredUrl: entry.configuredUrl || null,
      path: entry.configPath,
      reason,
    };
  });

  return {
    url,
    serverName: cleanServerName,
    oauth: isOauth,
    targets,
  };
}
