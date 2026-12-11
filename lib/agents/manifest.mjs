// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Single declarative manifest of AI agent harnesses supported by Loop.
// Used across importers, installers, hooks, skills, and memory discovery so agent IDs,
// server config keys, and environment variable overrides stay consistent everywhere.
//
// The folders where each agent app reads Skills come from one table, lib/agents/agent-paths.json: a snapshot of
// vercel-labs/skills (MIT) that scripts/check-agent-paths.mjs compares with its source each week.
import os from 'node:os';
import path from 'node:path';
import AGENT_PATHS from './agent-paths.json' with { type: 'json' };

export const AGENT_MANIFEST = Object.freeze([
  Object.freeze({
    id: 'claude-code',
    label: 'Claude Code',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: 'CLAUDE_CONFIG_DIR',
    defaultSubdir: '.claude',
    supportsHooks: true,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'claude-desktop',
    label: 'Claude Desktop',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: null,
    supportsHooks: false,
    supportsSkillLink: false,
  }),
  Object.freeze({
    id: 'codex',
    label: 'Codex',
    format: 'toml',
    serverKey: 'mcp_servers',
    envDirVar: 'CODEX_HOME',
    defaultSubdir: '.codex',
    supportsHooks: true,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'cursor',
    label: 'Cursor',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: '.cursor',
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'antigravity',
    label: 'Antigravity',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: path.join('.gemini', 'config'),
    supportsHooks: true,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'gemini',
    label: 'Gemini CLI',
    format: 'jsonc',
    serverKey: 'mcpServers',
    envDirVar: 'GEMINI_CONFIG_DIR',
    defaultSubdir: '.gemini',
    supportsHooks: true,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'vscode',
    label: 'VS Code',
    format: 'jsonc',
    serverKey: 'servers',
    envDirVar: null,
    defaultSubdir: null,
    supportsHooks: false,
    supportsSkillLink: false,
  }),
  Object.freeze({
    id: 'windsurf',
    label: 'Windsurf',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: path.join('.codeium', 'windsurf'),
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'opencode',
    label: 'OpenCode',
    format: 'jsonc',
    serverKey: 'mcp',
    envDirVar: 'XDG_CONFIG_HOME',
    defaultSubdir: path.join('.config', 'opencode'),
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'zed',
    label: 'Zed',
    format: 'jsonc',
    serverKey: 'context_servers',
    envDirVar: 'XDG_CONFIG_HOME',
    defaultSubdir: path.join('.config', 'zed'),
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'kimi-code',
    label: 'Kimi Code',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: '.kimi',
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  Object.freeze({
    id: 'muse',
    label: 'Muse Code',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: '.muse',
    supportsHooks: false,
    supportsSkillLink: false,
  }),
  // Pi (earendil-works/pi): mcpServers in ~/.pi/agent/mcp.json. Its default exposure hides the tools of an MCP
  // server from the model, so Loop sets its three tools to "direct" (lib/agents/installer.mjs). Pi reads Skills
  // from ~/.agents/skills.
  Object.freeze({
    id: 'pi',
    label: 'Pi',
    format: 'json',
    serverKey: 'mcpServers',
    envDirVar: null,
    defaultSubdir: '.pi',
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  // Hermes (Nous Research): mcp_servers in $HERMES_HOME/config.yaml (lib/agents/yaml-lite.mjs). It does not read the
  // instructions of an MCP server, so the tool descriptions carry what an agent must know.
  // It reads Skills from $HERMES_HOME/skills, and one memory provider (plugins/hermes-loop-memory).
  Object.freeze({
    id: 'hermes',
    label: 'Hermes',
    format: 'yaml',
    serverKey: 'mcp_servers',
    envDirVar: 'HERMES_HOME',
    defaultSubdir: '.hermes',
    supportsHooks: false,
    supportsSkillLink: true,
  }),
  // OpenClaw: a gateway for many senders (chat channels). Its MCP servers are under mcp.servers of its own config,
  // which only its CLI changes: `openclaw mcp set <name> '<json>'`, then `openclaw mcp login <name>` for the shared
  // sign-in. Loop does not edit that file (`format: 'cli'`); lib/agents/host-identities.mjs makes the commands.
  // One Loop identity for each sender: `oauth.identity: "per-requester"` (docs/agent-identities.md).
  Object.freeze({
    id: 'openclaw',
    label: 'OpenClaw',
    format: 'cli',
    serverKey: 'mcp.servers',
    envDirVar: null,
    defaultSubdir: '.openclaw',
    supportsHooks: false,
    supportsSkillLink: true,
    setCommand: 'openclaw mcp set',
    loginCommand: 'openclaw mcp login',
  }),
  // Orca: an app that runs many agents and bots. A server in its Settings is signed in once for all of them, so
  // each bot gets Loop as a server that only it has, with its own key or a Fleet enrollment
  // (lib/agents/host-identities.mjs; docs/agent-identities.md). Loop writes no file of Orca (`format: 'host'`).
  Object.freeze({
    id: 'orca',
    label: 'Orca',
    format: 'host',
    serverKey: null,
    envDirVar: null,
    defaultSubdir: null,
    supportsHooks: false,
    supportsSkillLink: false,
  }),
]);

export const AGENT_MANIFEST_BY_ID = Object.freeze(
  Object.fromEntries(AGENT_MANIFEST.map((entry) => [entry.id, entry])),
);

export const JSON_SERVER_KEY_MAP = Object.freeze(
  Object.fromEntries(
    AGENT_MANIFEST
      .filter((entry) => entry.format === 'json' || entry.format === 'jsonc')
      .map((entry) => [entry.id, entry.serverKey]),
  ),
);

export function resolveAgentConfigDir(id, { home = os.homedir(), env = process.env } = {}) {
  const spec = AGENT_MANIFEST_BY_ID[id];
  if (!spec) return null;
  if (spec.envDirVar && env?.[spec.envDirVar]) {
    const base = String(env[spec.envDirVar]).trim();
    if (base) {
      if (spec.envDirVar === 'XDG_CONFIG_HOME') return path.join(base, id);
      return base;
    }
  }
  return spec.defaultSubdir ? path.join(home, spec.defaultSubdir) : null;
}

/* ---------------- The folders of Skills (lib/agents/agent-paths.json) ---------------- */

export const AGENT_PATH_TABLE = AGENT_PATHS;

// A path of the table: `~` is the home folder, and ${VAR:-fallback} is an environment variable, else the fallback.
function expandAgentPath(template, { home, env }) {
  const text = String(template || '').replace(/\$\{([A-Za-z0-9_]+):-([^}]*)\}/g, (_match, name, fallback) => {
    const value = typeof env?.[name] === 'string' ? env[name].trim() : '';
    return value || fallback;
  });
  if (!text) return '';
  if (text === '~') return path.resolve(home);
  if (text.startsWith('~/')) return path.resolve(home, text.slice(2));
  return path.resolve(text);
}

function agentPathEntry(id) {
  const key = String(id || '').trim().toLowerCase();
  if (!key) return null;
  return AGENT_PATHS.agents.find((agent) => agent.id === key) || AGENT_PATHS.agents.find((agent) => agent.upstream === key) || null;
}

/**
 * The global folders where agent apps read Skills, for Loop to read Skills from and to link its own Skill into.
 * Gives [{ id, label, dir, agents, legacy }], one entry for each folder: two entries that are the same folder on
 * this computer (for example CODEX_HOME=~/.agents) become one, the first that is not legacy. `agents`: the ids of
 * the agent apps of the table that read the folder. `legacy`: the folder of an older version of the app
 * (`codex`: $CODEX_HOME/skills; Codex reads ~/.agents/skills now), which `includeLegacy: false` leaves out.
 * Pass `env: {}` for the folders with no environment override.
 */
export function getGlobalSkillDirs({ home = os.homedir(), env = process.env, includeLegacy = true } = {}) {
  const context = { home, env };
  const readers = new Map();
  const reads = (dir, agentId) => {
    if (!readers.has(dir)) readers.set(dir, []);
    if (!readers.get(dir).includes(agentId)) readers.get(dir).push(agentId);
  };
  for (const agent of AGENT_PATHS.agents) {
    reads(expandAgentPath(agent.globalSkillsDir, context), agent.id);
    for (const legacy of agent.legacyGlobalSkillsDirs || []) reads(expandAgentPath(legacy, context), agent.id);
  }
  const byDir = new Map();
  for (const entry of AGENT_PATHS.globalSkillDirs) {
    const legacy = entry.legacy === true;
    if (legacy && !includeLegacy) continue;
    const dir = expandAgentPath(entry.path, context);
    const found = byDir.get(dir);
    const next = { id: entry.id, label: entry.label, dir, agents: [...(readers.get(dir) || [])], legacy };
    // The same folder twice: the entry that is not legacy names it.
    if (!found || (found.legacy && !legacy)) byDir.set(dir, next);
  }
  // In the sequence of the table, which starts with the folders that Loop always had.
  const order = new Map(AGENT_PATHS.globalSkillDirs.map((entry, index) => [entry.id, index]));
  return [...byDir.values()].sort((a, b) => order.get(a.id) - order.get(b.id));
}

/**
 * The folders of Skills of one agent app, by its Loop id (or its name in the source table, such as "hermes-agent").
 * Gives { id, label, globalDir, legacyGlobalDirs, projectDirs }, or null for an app that the table does not have.
 * `projectDirs`: the folders of a project, in `cwd`.
 */
export function getAgentSkillPaths(id, { home = os.homedir(), env = process.env, cwd = process.cwd() } = {}) {
  const agent = agentPathEntry(id);
  if (!agent) return null;
  const context = { home, env };
  return {
    id: agent.id,
    label: agent.label,
    globalDir: expandAgentPath(agent.globalSkillsDir, context),
    legacyGlobalDirs: (agent.legacyGlobalSkillsDirs || []).map((dir) => expandAgentPath(dir, context)),
    projectDirs: (agent.projectSkillsDirs || []).map((dir) => path.resolve(cwd, dir)),
  };
}

/* ---------------- Canonical Harness Registry (clients, assignees, runners) ---------------- */

export const HARNESS_REGISTRY = Object.freeze([
  Object.freeze({
    id: 'claude-desktop',
    label: 'Claude Desktop',
    clientLabel: 'Claude Desktop',
    aliases: Object.freeze(['claude desktop', 'claude-desktop', 'claude-ai']),
    clientPatterns: Object.freeze([/^claude-ai$|^claude[-_ ]?desktop$/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'claude-code',
    label: 'Claude Code',
    clientLabel: 'Claude Code',
    aliases: Object.freeze(['claude', 'claudecode', 'claude code', 'claude-code', 'claude-cli']),
    clientPatterns: Object.freeze([/^claude[-_ ]?code([-_ ]|$)/i, /^claude[-_ ]?cli$/i]),
    runnerIds: Object.freeze(['claude-cli', 'claude-code']),
  }),
  Object.freeze({
    id: 'codex',
    label: 'Codex',
    clientLabel: 'Codex',
    aliases: Object.freeze(['codex', 'openai codex', 'openai-codex', 'codex-cli', 'codex-mcp-client']),
    clientPatterns: Object.freeze([/^codex/i, /^openai[-_ ]?codex/i]),
    runnerIds: Object.freeze(['codex-cli', 'codex']),
  }),
  Object.freeze({
    id: 'cursor',
    label: 'Cursor',
    clientLabel: 'Cursor',
    aliases: Object.freeze(['cursor', 'cursor-agent', 'cursor-cli']),
    clientPatterns: Object.freeze([/^cursor/i]),
    runnerIds: Object.freeze(['cursor-cli', 'cursor']),
  }),
  Object.freeze({
    id: 'antigravity',
    label: 'Antigravity',
    clientLabel: 'Antigravity',
    aliases: Object.freeze(['antigravity', 'agy', 'antigravity-cli']),
    clientPatterns: Object.freeze([/^antigravity/i, /^agy$/i]),
    runnerIds: Object.freeze(['antigravity-cli', 'agy']),
  }),
  Object.freeze({
    id: 'gemini',
    label: 'Gemini CLI',
    clientLabel: 'Gemini CLI',
    aliases: Object.freeze(['gemini', 'gemini cli', 'gemini-cli']),
    clientPatterns: Object.freeze([/^gemini/i]),
    runnerIds: Object.freeze(['gemini-cli', 'gemini']),
  }),
  Object.freeze({
    id: 'meta-muse',
    label: 'Meta Muse',
    clientLabel: 'Meta Muse',
    aliases: Object.freeze(['meta muse', 'meta-muse', 'muse agent', 'muse-agent']),
    clientPatterns: Object.freeze([/^meta[-_ ]?muse/i, /^muse[-_ ]?agent/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'muse',
    label: 'Muse Code',
    clientLabel: 'Muse Code',
    aliases: Object.freeze(['muse', 'muse code', 'muse-code', 'muse-cli']),
    clientPatterns: Object.freeze([/^muse([-_ ]?(code|cli))?$/i]),
    runnerIds: Object.freeze(['muse-cli', 'muse']),
  }),
  Object.freeze({
    id: 'prime-agent',
    label: 'Prime Agent',
    clientLabel: 'Prime Agent',
    aliases: Object.freeze(['prime', 'prime agent', 'prime-agent', 'prime_agent']),
    clientPatterns: Object.freeze([/^prime[-_ ]?agent/i]),
    runnerIds: Object.freeze(['prime-agent']),
  }),
  Object.freeze({
    id: 'pi',
    label: 'Pi',
    clientLabel: 'Pi',
    aliases: Object.freeze(['pi', 'pi-agent', 'pi agent']),
    clientPatterns: Object.freeze([/^pi([-_ ]|$)/i]),
    runnerIds: Object.freeze(['pi-cli', 'pi']),
  }),
  Object.freeze({
    id: 'opencode',
    label: 'OpenCode',
    clientLabel: 'OpenCode',
    aliases: Object.freeze(['opencode', 'open code', 'open-code']),
    clientPatterns: Object.freeze([/^open[-_ ]?code/i]),
    runnerIds: Object.freeze(['opencode-cli', 'opencode']),
  }),
  Object.freeze({
    id: 'hermes',
    label: 'Hermes',
    clientLabel: 'Hermes',
    aliases: Object.freeze(['hermes', 'hermes agent', 'hermes-agent']),
    clientPatterns: Object.freeze([/^hermes([-_ ]|$)/i]),
    runnerIds: Object.freeze(['hermes-cli', 'hermes']),
  }),
  Object.freeze({
    id: 'windsurf',
    label: 'Windsurf',
    clientLabel: 'Windsurf',
    aliases: Object.freeze(['windsurf', 'codeium windsurf']),
    clientPatterns: Object.freeze([/^windsurf/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'zed',
    label: 'Zed',
    clientLabel: 'Zed',
    aliases: Object.freeze(['zed', 'zed editor']),
    clientPatterns: Object.freeze([/^zed([-_ ]|$)/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'kimi-code',
    label: 'Kimi Code',
    clientLabel: 'Kimi',
    aliases: Object.freeze(['kimi', 'kimi code', 'kimi-code', 'kimi-cli', 'kimi cli']),
    clientPatterns: Object.freeze([/^kimi/i]),
    runnerIds: Object.freeze(['kimi-cli', 'kimi-code']),
  }),
  Object.freeze({
    id: 'vscode',
    label: 'VS Code',
    clientLabel: 'VS Code',
    aliases: Object.freeze(['vscode', 'vs code', 'vs-code', 'visual studio code']),
    clientPatterns: Object.freeze([/^(visual studio code|vs[-_ ]?code)/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'imessage',
    label: 'Loop Text',
    clientLabel: 'Loop Text',
    aliases: Object.freeze(['imessage', 'loop text', 'loop text (imessage)', 'loop-text', 'sms']),
    clientPatterns: Object.freeze([/^(imessage|loop[-_ ]?text|sms)\b/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'openclaw',
    label: 'OpenClaw',
    clientLabel: 'OpenClaw',
    aliases: Object.freeze(['openclaw', 'open claw', 'open-claw']),
    clientPatterns: Object.freeze([/^open[-_ ]?claw/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'orca',
    label: 'Orca',
    clientLabel: 'Orca',
    aliases: Object.freeze(['orca', 'orca-bridge', 'orca bridge']),
    clientPatterns: Object.freeze([/^orca([-_ ]|$)/i]),
    runnerIds: Object.freeze(['orca-bridge', 'orca']),
  }),
  Object.freeze({
    id: 'grok-bot',
    label: 'Grok Bot',
    clientLabel: 'Grok Bot',
    aliases: Object.freeze(['grok-bot', 'grok bot', 'grokbot']),
    clientPatterns: Object.freeze([/^grok[-_ ]?bot/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'mausbot',
    label: 'MausBot',
    clientLabel: 'MausBot',
    aliases: Object.freeze(['mausbot', 'maus bot', 'maus-bot', 'openmausbot', 'open mausbot', 'open-mausbot']),
    clientPatterns: Object.freeze([/^(open)?maus[-_ ]?bot/i]),
    runnerIds: Object.freeze(['mausbot']),
  }),
  Object.freeze({
    id: 't3-code',
    label: 'T3 Code',
    clientLabel: 'T3 Code',
    aliases: Object.freeze(['t3-code', 't3 code']),
    clientPatterns: Object.freeze([/^t3[-_ ]?code/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'mcp-inspector',
    label: 'MCP Inspector',
    clientLabel: 'MCP Inspector',
    aliases: Object.freeze(['mcp-inspector', 'mcp inspector', 'inspector']),
    clientPatterns: Object.freeze([/^mcp-inspector|^inspector/i]),
    runnerIds: Object.freeze([]),
  }),
  Object.freeze({
    id: 'other',
    label: 'Other',
    clientLabel: 'Other',
    aliases: Object.freeze(['other']),
    clientPatterns: Object.freeze([]),
    runnerIds: Object.freeze([]),
  }),
]);

export const HARNESS_REGISTRY_BY_ID = Object.freeze(
  Object.fromEntries(HARNESS_REGISTRY.map((entry) => [entry.id, entry])),
);

/** Labels of apps that Loop knows by name. Any other label is text that an unknown app gave for itself. */
export const KNOWN_CLIENT_LABELS = new Set(
  HARNESS_REGISTRY
    .filter((entry) => entry.id !== 'other')
    .flatMap((entry) => (entry.clientLabel && entry.clientLabel !== entry.label ? [entry.clientLabel, entry.label] : [entry.label])),
);

function normalizeLookupKey(raw) {
  return String(raw || '').trim().toLowerCase().replace(/\s+/g, ' ');
}

/** Canonical map from lowercased assignee/harness aliases to canonical harness id. */
export const KNOWN_ASSIGNEE_ALIASES = Object.freeze(
  Object.fromEntries(
    HARNESS_REGISTRY.flatMap((entry) => {
      const keys = new Set([entry.id, normalizeLookupKey(entry.label), normalizeLookupKey(entry.clientLabel), ...(entry.aliases || [])]);
      return [...keys].filter(Boolean).map((key) => [key, entry.id]);
    }),
  ),
);

function extractRawHarnessText(raw) {
  if (raw && typeof raw === 'object') {
    const picked = raw.kind || raw.name || raw.clientName || raw.title || '';
    return String(picked || '').trim();
  }
  return String(raw || '').trim();
}

function matchHarnessEntry(raw) {
  const clean = normalizeLookupKey(raw);
  if (!clean) return null;
  if (Object.hasOwn(KNOWN_ASSIGNEE_ALIASES, clean)) {
    return HARNESS_REGISTRY_BY_ID[KNOWN_ASSIGNEE_ALIASES[clean]] || null;
  }
  for (const entry of HARNESS_REGISTRY) {
    for (const pattern of entry.clientPatterns || []) {
      if (pattern.test(clean)) return entry;
    }
  }
  return null;
}

function formatDynamicLabel(raw) {
  return raw
    .replace(/[-_]+/g, ' ')
    .replace(/\b(mcp|client)\b/gi, '')
    .trim()
    .replace(/\s+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase()) || raw;
}

function formatDynamicSlug(raw) {
  const withoutNoise = raw
    .replace(/[-_]+/g, ' ')
    .replace(/\b(mcp|client)\b/gi, '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (withoutNoise) return withoutNoise.slice(0, 64);
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

/**
 * Resolves a harness name, assignee token, runner id, or MCP clientInfo into a canonical harness id.
 * Unknown clients normalize into a clean lowercase slug instead of dropping or breaking unknown agents.
 */
export function resolveHarnessKind(raw) {
  const text = extractRawHarnessText(raw);
  if (!text) return 'other';
  const matched = matchHarnessEntry(text);
  if (matched) return matched.id;
  return formatDynamicSlug(text) || 'other';
}

/**
 * Returns the display label for an MCP clientInfo object or client name string.
 * Known harnesses map to their canonical label; unknown clients normalize into a clean human label.
 */
export function labelForClient(clientInfo) {
  const name = typeof clientInfo === 'string' ? clientInfo.trim() : String(clientInfo?.name || '').trim();
  const title = typeof clientInfo === 'object' && clientInfo !== null ? String(clientInfo?.title || '').trim() : '';
  const primary = name || title;
  if (!primary) return 'Unknown app';
  const matched = matchHarnessEntry(primary) || (title && title !== primary ? matchHarnessEntry(title) : null);
  if (matched && matched.id !== 'other') return matched.clientLabel || matched.label;
  return formatDynamicLabel(title || primary);
}
