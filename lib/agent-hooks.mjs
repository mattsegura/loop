// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Installs Loop's hooks into supported AI coding agents: a stateless SessionStart hook and the `loop` skill link
// for Claude Code, Codex, Antigravity and Gemini CLI.
//
// Turn recall, turn capture and the stop and compact hooks were removed. An install or a refresh takes away the
// entries that an older Loop added for them (the per-turn events, the `loop__turn_recall` mcp_tool); other keys
// and third-party hooks stay.

import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, chmod, copyFile, cp, lstat, mkdir, readdir, readFile, readlink, realpath, rename, rmdir, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { commandExists } from './agent-installer.mjs';
import { AGENT_PATH_TABLE, getAgentSkillPaths, getGlobalSkillDirs } from './agents/manifest.mjs';

export const HOOK_SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'hooks', 'loop-hook.mjs');
export const LOOP_SKILL_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'skills', 'loop');

/**
 * The folder of the released agent files (hook, session-start.json, skill) that a hosted Loop publishes and
 * the hook keeps current. `scripts/connect-agents.mjs` writes it; a checkout never does.
 */
export function releaseAgentFilesDir({ home = os.homedir(), env = process.env } = {}) {
  return path.join(env?.LOOP_HOME || path.join(home, '.loop'), 'agent-files');
}

/**
 * Stable executable shim path (`~/.loop/bin/loop-hook`) used by `hookCommand()` on POSIX
 * so hook entries never embed a volatile `process.execPath` across shells (e.g. nvm/hermes/homebrew)
 * and never trigger Codex "Hooks need review" on reinstall from a different shell.
 */
export function hookRunnerPath({ home = os.homedir(), env = process.env } = {}) {
  return path.join(env?.LOOP_HOME || path.join(home, '.loop'), 'bin', 'loop-hook');
}

const HOOK_RUNNER_SHIM_CONTENT = [
  '#!/usr/bin/env sh',
  'PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$HOME/.volta/bin:$HOME/.fnm/current/bin:$HOME/.asdf/shims:$HOME/.mise/shims"',
  'export PATH',
  'NODE_BIN="$(command -v node 2>/dev/null || true)"',
  'if [ -z "$NODE_BIN" ]; then',
  '  NODE_PATH_FILE="$(dirname "$0")/node-path"',
  '  if [ -r "$NODE_PATH_FILE" ]; then',
  '    CANDIDATE="$(cat "$NODE_PATH_FILE" 2>/dev/null || true)"',
  '    if [ -n "$CANDIDATE" ] && [ -x "$CANDIDATE" ]; then',
  '      NODE_BIN="$CANDIDATE"',
  '    fi',
  '  fi',
  'fi',
  'if [ -z "$NODE_BIN" ]; then',
  '  for CANDIDATE in /opt/homebrew/bin/node /usr/local/bin/node /usr/bin/node; do',
  '    if [ -x "$CANDIDATE" ]; then',
  '      NODE_BIN="$CANDIDATE"',
  '      break',
  '    fi',
  '  done',
  'fi',
  'if [ -z "$NODE_BIN" ]; then',
  '  exit 0',
  'fi',
  'case "$1" in',
  '  *.mjs|*.js)',
  '    exec "$NODE_BIN" "$@"',
  '    ;;',
  '  *)',
  '    exec "$NODE_BIN" "${LOOP_HOME:-$HOME/.loop}/agent-files/loop-hook.mjs" "$@"',
  '    ;;',
  'esac',
  '',
].join('\n');

export async function ensureHookRunnerShim({
  home = os.homedir(),
  env = process.env,
  node = process.execPath,
  dryRun = false,
} = {}) {
  if (process.platform === 'win32') return node || process.execPath;
  const shimPath = hookRunnerPath({ home, env });
  if (dryRun) return shimPath;
  const binDir = path.dirname(shimPath);
  await mkdir(binDir, { recursive: true });
  let needsWrite = true;
  try {
    const existing = await readFile(shimPath, 'utf8');
    if (existing === HOOK_RUNNER_SHIM_CONTENT) {
      await access(shimPath, fsConstants.X_OK);
      needsWrite = false;
    }
  } catch {
    needsWrite = true;
  }
  if (needsWrite) {
    const suffix = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
    const tmp = `${shimPath}.loop-tmp-${suffix}`;
    await writeFile(tmp, HOOK_RUNNER_SHIM_CONTENT, { mode: 0o755 });
    await chmod(tmp, 0o755);
    await rename(tmp, shimPath);
  }
  // Keep a fallback executable node path next to the shim for stripped-PATH environments (e.g. GUI/launchd).
  const fallbackNode = typeof node === 'string' && node.trim() ? node.trim() : process.execPath;
  if (fallbackNode) {
    const nodePathFile = path.join(binDir, 'node-path');
    let keepExisting = false;
    try {
      const recorded = (await readFile(nodePathFile, 'utf8')).trim();
      if (recorded) {
        await access(recorded, fsConstants.X_OK);
        keepExisting = true;
      }
    } catch {
      keepExisting = false;
    }
    if (!keepExisting) {
      const tmp = `${nodePathFile}.loop-tmp-${process.pid}-${Date.now()}`;
      await writeFile(tmp, `${fallbackNode}\n`, { mode: 0o644 });
      await rename(tmp, nodePathFile);
    }
  }
  return shimPath;
}

const TURN_TOOL = 'loop__turn_recall';
const MARKER = 'loop-hook.mjs';
const SHIM_RE = /(?:^|[/\\])bin[/\\]loop-hook(?=["'\s]|$)/;
const isLoopHookCommand = (cmd) => typeof cmd === 'string' && (cmd.includes(MARKER) || SHIM_RE.test(cmd));

// The per-turn `mcp_tool` entry of an older Loop: a Loop entry that a refresh takes away.
const turnMcp = (h) => h?.type === 'mcp_tool' && h.server === 'loop' && h.tool === TURN_TOOL;

const EVENTS = [['SessionStart', 'session-start']];
const LEGACY_EVENTS = ['UserPromptSubmit'];
const ALL_MANAGED_EVENTS = ['SessionStart', 'UserPromptSubmit', 'BeforeAgent', 'PreInvocation', 'Stop', 'AfterAgent', 'PreCompact', 'PreCompress'];

function allTargetDefs({ home = os.homedir(), env = process.env } = {}) {
  const claudeDir = env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  const codexDir = env.CODEX_HOME || path.join(home, '.codex');
  const geminiDir = env.GEMINI_CONFIG_DIR || path.join(home, '.gemini');
  const agyDir = path.join(geminiDir, 'config');
  return [
    {
      id: 'claude-code',
      label: 'Claude Code',
      dir: claudeDir,
      file: path.join(claudeDir, 'settings.json'),
      skillLink: path.join(claudeDir, 'skills', 'loop'),
      format: 'grouped',
      sessionStart: true,
      recallEvent: 'UserPromptSubmit',
      stopEvent: 'Stop',
      compactEvent: 'PreCompact',
    },
    {
      id: 'codex',
      label: 'Codex',
      dir: codexDir,
      file: path.join(codexDir, 'hooks.json'),
      skillLink: path.join(codexDir, 'skills', 'loop'),
      format: 'grouped',
      sessionStart: true,
      recallEvent: 'UserPromptSubmit',
      stopEvent: 'Stop',
      compactEvent: 'PreCompact',
    },
    {
      id: 'antigravity',
      label: 'Antigravity',
      dir: agyDir,
      file: path.join(agyDir, 'hooks.json'),
      skillLink: path.join(agyDir, 'skills', 'loop'),
      format: 'antigravity',
      sessionStart: true,
      recallEvent: 'PreInvocation',
      stopEvent: 'Stop',
    },
    {
      id: 'gemini',
      label: 'Gemini CLI',
      dir: geminiDir,
      file: path.join(geminiDir, 'settings.json'),
      skillLink: null,
      format: 'grouped',
      sessionStart: true,
      recallEvent: 'BeforeAgent',
      stopEvent: 'AfterAgent',
      compactEvent: 'PreCompress',
    },
  ];
}

export function agentHookTargets({ home = os.homedir(), env = process.env } = {}) {
  return allTargetDefs({ home, env });
}

function selectTargets(opts = {}) {
  const only = Array.isArray(opts.agents) && opts.agents.length ? new Set(opts.agents) : null;
  return agentHookTargets(opts).filter((t) => !only || only.has(t.id));
}

const sameDir = async (a, b) => {
  try {
    return (await realpath(a)) === (await realpath(b));
  } catch {
    return false;
  }
};

/**
 * What is at an agent's skills/loop path:
 *   'missing' nothing there
 *   'linked'  a symlink to this checkout's skill
 *   'broken'  a symlink to a skills/loop folder that no longer exists (a moved Loop checkout)
 *   'other'   anything else: a real folder or file, or a link to somewhere else
 */
async function skillLinkState(link, skillDir, { home = os.homedir() } = {}) {
  if (!link) return 'missing';
  let info;
  try {
    info = await lstat(link);
  } catch (err) {
    if (err?.code === 'ENOENT') return 'missing';
    throw err;
  }
  if (!info.isSymbolicLink()) return 'other';
  const validTargets = [
    skillDir,
    path.join(home, '.agents', 'skills', 'loop'),
    path.join(home, '.loop', 'agent-files', 'skills', 'loop'),
  ];
  for (const candidate of validTargets) {
    if (candidate && (await sameDir(link, candidate))) return 'linked';
  }
  const target = (await readlink(link).catch(() => '')).replace(/[\\/]+$/, '');
  const dangling = await realpath(link).then(() => false, () => true);
  return dangling && target.split(/[\\/]/).slice(-2).join('/') === 'skills/loop' ? 'broken' : 'other';
}

// mode: true = link it (or repair a broken link); 'repair' = only repair; 'remove' = take our link away.
async function applySkillLink(target, mode, skillDir, { home = os.homedir() } = {}) {
  if (!target.skillLink) return {};
  const out = { skillPath: target.skillLink };
  try {
    const state = await skillLinkState(target.skillLink, skillDir, { home });
    if (mode === 'remove') {
      if (state === 'linked' || state === 'broken') {
        await unlink(target.skillLink);
        return { ...out, skill: 'removed' };
      }
      return { ...out, skill: state === 'other' ? 'kept' : 'missing' };
    }
    if (state === 'linked') return { ...out, skill: 'linked' };
    if (state === 'other') return { ...out, skill: 'kept', skillReason: 'Something else is already at this path; left alone.' };
    if (state === 'missing' && mode === 'repair') return { ...out, skill: 'missing' };
    if (state === 'broken') await unlink(target.skillLink);
    await mkdir(path.dirname(target.skillLink), { recursive: true });
    await symlink(skillDir, target.skillLink, process.platform === 'win32' ? 'junction' : 'dir');
    return { ...out, skill: state === 'broken' ? 'repaired' : 'created' };
  } catch (err) {
    return { ...out, skill: 'error', skillReason: err.message };
  }
}

const quote = (value) => {
  const s = String(value);
  return process.platform === 'win32'
    ? `"${s.replace(/"/g, '\\"')}"`
    : `"${s.replace(/(["\\$`])/g, '\\$1')}"`;
};
const safeArg = (value) => (/^[a-zA-Z0-9._-]+$/.test(value) ? value : quote(value));
// Gemini CLI measures hook timeout in milliseconds; Claude Code, Codex, and Antigravity use seconds.
const hookTimeoutFor = (target, seconds) => (target?.id === 'gemini' ? seconds * 1000 : seconds);

export function hookCommand(
  arg,
  { node = null, script = HOOK_SCRIPT, client = null, home = os.homedir(), env = process.env } = {},
) {
  const runner = node || (process.platform === 'win32' ? process.execPath : hookRunnerPath({ home, env }));
  const parts = [quote(runner), quote(script), arg];
  if (client) parts.push('--client', safeArg(String(client)));
  return parts.join(' ');
}

const isLoopHook = (hook) => turnMcp(hook) || isLoopHookCommand(hook?.command);

// Drops Loop's own entries from one event's groups (or Antigravity flat handler list), keeping everything else.
function withoutLoop(groups, format = 'grouped') {
  if (format === 'antigravity') {
    return (Array.isArray(groups) ? groups : []).filter((hook) => !isLoopHook(hook));
  }
  const kept = [];
  for (const group of Array.isArray(groups) ? groups : []) {
    if (!Array.isArray(group?.hooks)) {
      kept.push(group);
      continue;
    }
    const hooks = group.hooks.filter((hook) => !isLoopHook(hook));
    if (hooks.length === group.hooks.length) kept.push(group);
    else if (hooks.length) kept.push({ ...group, hooks });
  }
  return kept;
}

async function readJson(file) {
  let raw;
  try {
    raw = await readFile(file, 'utf8');
  } catch (err) {
    if (err?.code === 'ENOENT') return { exists: false, data: {} };
    throw err;
  }
  if (!raw.trim()) return { exists: true, data: {} };
  const data = JSON.parse(raw); // A file we cannot parse is never overwritten.
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(`${file} is not a JSON object.`);
  return { exists: true, data };
}

async function writeJson(file, data, { backup }) {
  await mkdir(path.dirname(file), { recursive: true });
  // Preserve the original pre-Loop backup (never overwrite an existing .before-loop-hooks file).
  if (backup) await copyFile(file, `${file}.before-loop-hooks`, fsConstants.COPYFILE_EXCL).catch(() => {});
  const suffix = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  const tmp = `${file}.loop-tmp-${suffix}`;
  await writeFile(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  await rename(tmp, file);
}

async function dirExists(dir) {
  try {
    await readFile(path.join(dir, '.')); // EISDIR when present
    return true;
  } catch (err) {
    return err?.code === 'EISDIR';
  }
}

// Gemini CLI and Antigravity share ~/.gemini, so that folder alone does not show that Gemini CLI is on this
// computer. Without this check, an install made a settings.json for a Gemini CLI that is not there.
async function agentPresent(target, { home = os.homedir(), env = process.env } = {}) {
  if (!(await dirExists(target.dir))) return false;
  if (target.id !== 'gemini') return true;
  if (await stat(target.file).then((s) => s.isFile(), () => false)) return true;
  return commandExists('gemini', env, { home });
}

function flatHooks(data, event, target = null) {
  if (target?.format === 'antigravity') {
    const entries = data?.loop?.[event];
    return Array.isArray(entries) ? entries : [];
  }
  const groups = data?.hooks?.[event];
  return (Array.isArray(groups) ? groups : []).flatMap((g) => (Array.isArray(g?.hooks) ? g.hooks : []));
}

function hasLoopHook(data, event, target = null) {
  return flatHooks(data, event, target).some(isLoopHook);
}

// A hook of the released agent files: <LOOP_HOME>/agent-files/loop-hook.mjs (a checkout has hooks/loop-hook.mjs).
function isStandaloneHookPath(value) {
  if (typeof value !== 'string') return false;
  if (/(?:^|[/\\])agent-files[/\\]loop-hook\.mjs\b/i.test(value)) return true;
  return SHIM_RE.test(value) && !value.includes(MARKER);
}

// Loop's own hooks in one agent's file: the events that hold one, and the hook files that they run.
function loopHookSummary(container, target) {
  const data = target.format === 'antigravity' ? { loop: container } : { hooks: container };
  const events = [];
  const scripts = new Set();
  for (const event of ALL_MANAGED_EVENTS) {
    const own = flatHooks(data, event, target).filter(isLoopHook);
    if (!own.length) continue;
    events.push(event);
    for (const hook of own) {
      const cmd = typeof hook?.command === 'string' ? hook.command : '';
      const match = /"([^"]*loop-hook\.mjs)"/.exec(cmd) || /"([^"]*[/\\]bin[/\\]loop-hook)"/.exec(cmd);
      if (match) scripts.add(match[1]);
    }
  }
  return { events, scripts: [...scripts] };
}

// One line that says what an install changes in an agent's hooks.
function describeHookChange(before, after) {
  if (!before.events.length) return `add ${after.events.join(', ')}`;
  const parts = [];
  if (after.scripts.length && after.scripts.join('|') !== before.scripts.join('|')) parts.push(`run ${after.scripts[0]}`);
  const added = after.events.filter((event) => !before.events.includes(event));
  const removed = before.events.filter((event) => !after.events.includes(event));
  if (added.length) parts.push(`add ${added.join(', ')}`);
  if (removed.length) parts.push(`remove ${removed.join(', ')}`);
  return parts.join('; ') || 'refresh the hook entries';
}

function hasStandaloneLoopHook(data, target = null) {
  return ALL_MANAGED_EVENTS.some((event) =>
    flatHooks(data, event, target).some((hook) => isLoopHook(hook) && isStandaloneHookPath(hook?.command)),
  );
}

export async function agentHookStatus(opts = {}) {
  const out = [];
  for (const target of selectTargets(opts)) {
    const present = await agentPresent(target, opts);
    let installed = false;
    let partlyInstalled = false;
    let standalone = false;
    let scripts = [];
    let error = null;
    if (present) {
      try {
        const { data } = await readJson(target.file);
        scripts = loopHookSummary(data?.[target.format === 'antigravity' ? 'loop' : 'hooks'], target).scripts;
        const hasCurrent = target.sessionStart ? EVENTS.every(([event]) => hasLoopHook(data, event, target)) : true;
        // A Loop entry on a per-turn event is from an older Loop: the hook is not current until a refresh takes it away.
        const hasLegacy = [...new Set([...LEGACY_EVENTS, target.recallEvent].filter(Boolean))]
          .some((event) => flatHooks(data, event, target).some(isLoopHook));
        installed = hasCurrent && !hasLegacy;
        partlyInstalled = ALL_MANAGED_EVENTS.some((event) => hasLoopHook(data, event, target));
        standalone = hasStandaloneLoopHook(data, target);
      } catch (err) {
        error = err.message;
      }
    }
    const skill = present && target.skillLink
      ? await skillLinkState(target.skillLink, opts.skillDir || LOOP_SKILL_DIR, { home: opts.home || os.homedir() }).catch(() => 'missing')
      : 'missing';
    out.push({
      id: target.id,
      label: target.label,
      file: target.file,
      agentInstalled: present,
      installed,
      partlyInstalled,
      standalone,
      scripts,
      error,
      skill,
      skillPath: target.skillLink,
    });
  }
  return out;
}

// `skillMode` (see applySkillLink) is applied to each agent whose hook file was handled
// without an error; `opts.skill === false` leaves skills alone entirely.
// `opts.dryRun`: writes nothing; an agent that the same call would change comes back as 'would-update'.
async function apply(opts, edit, skillMode = null) {
  const results = [];
  const dryRun = Boolean(opts.dryRun);
  for (const target of selectTargets(opts)) {
    const base = { id: target.id, label: target.label, file: target.file };
    if (!(await agentPresent(target, opts))) {
      results.push({ ...base, status: 'skipped', reason: `${target.label} is not installed.` });
      continue;
    }
    try {
      const { exists, data } = await readJson(target.file);
      const before = JSON.stringify(data);
      const containerKey = target.format === 'antigravity' ? 'loop' : 'hooks';
      const hooks =
        data[containerKey] && typeof data[containerKey] === 'object' && !Array.isArray(data[containerKey])
          ? { ...data[containerKey] }
          : {};
      const summaryBefore = loopHookSummary(hooks, target);
      edit(hooks, target);
      const next = { ...data, [containerKey]: hooks };
      if (!Object.keys(hooks).length) delete next[containerKey];
      const changed = JSON.stringify(next) !== before;
      if (changed && !dryRun) await writeJson(target.file, next, { backup: exists });
      const skill = !dryRun && skillMode && opts.skill !== false && target.skillLink
        ? await applySkillLink(target, skillMode, opts.skillDir || LOOP_SKILL_DIR, { home: opts.home || os.homedir() })
        : {};
      results.push({
        ...base,
        status: changed ? (dryRun ? 'would-update' : 'updated') : 'unchanged',
        ...(changed ? { change: describeHookChange(summaryBefore, loopHookSummary(hooks, target)) } : {}),
        ...skill,
      });
    } catch (err) {
      results.push({ ...base, status: 'error', reason: err.message });
    }
  }
  return results;
}

/**
 * Adds (or refreshes) Loop's hook in each installed agent, and links the `loop` skill next to
 * it. Safe to run repeatedly. `opts.skill`: false leaves skills alone; 'repair' only fixes a
 * link that broke (what startup uses, so starting Loop never adds a new file to an agent).
 */
export async function installAgentHooks(opts = {}) {
  if (!opts.node) {
    await ensureHookRunnerShim({
      home: opts.home || os.homedir(),
      env: opts.env || process.env,
      dryRun: Boolean(opts.dryRun),
    });
  }
  return apply(opts, (hooks, target) => {
    const cmdOpts = { ...opts, client: target.id };
    const isAgy = target.format === 'antigravity';
    if (target.sessionStart) {
      for (const [event, arg] of EVENTS) {
        const handler = {
          ...(target.id === 'gemini' ? { name: 'loop-session-start' } : {}),
          type: 'command',
          command: hookCommand(arg, cmdOpts),
          timeout: hookTimeoutFor(target, 5),
        };
        hooks[event] = isAgy
          ? [...withoutLoop(hooks[event], 'antigravity'), handler]
          : [...withoutLoop(hooks[event]), { hooks: [handler] }];
      }
    }
    // Turn recall was removed: Loop installs only the SessionStart hook, and takes its old entries away.
    const eventsToClean = new Set([
      ...LEGACY_EVENTS,
      ...(target.recallEvent ? [target.recallEvent] : []),
      ...(target.stopEvent ? [target.stopEvent] : []),
      ...(target.compactEvent ? [target.compactEvent] : []),
    ]);
    for (const event of eventsToClean) {
      if (!(event in hooks)) continue;
      const kept = withoutLoop(hooks[event], target.format);
      if (kept.length) hooks[event] = kept;
      else delete hooks[event];
    }
  }, opts.skill === 'repair' ? 'repair' : true);
}

/**
 * What Loop runs at startup. The hook is opt-in: Loop refreshes it only in agents
 * where it is already installed (by `npm run hooks -- install` or an earlier
 * version), so a fresh install never edits another tool's settings unasked.
 * `addNew` (LOOP_AGENT_HOOKS=1) also adds it, and the skill link, to every other installed agent.
 * Agents left alone come back with status 'not-enabled'.
 */
export async function refreshAgentHooks(opts = {}, { addNew = false } = {}) {
  if (addNew) return installAgentHooks(opts);
  const status = await agentHookStatus(opts);
  const targetIsStandalone = isStandaloneHookPath(opts.script);
  const preserved = status.filter((s) => s.standalone && !targetIsStandalone);
  const preservedIds = new Set(preserved.map((s) => s.id));
  const enabled = status.filter((s) => s.partlyInstalled && !preservedIds.has(s.id)).map((s) => s.id);
  // A refresh keeps what is there working; it does not add the skill where it was never linked,
  // and a local checkout never overwrites standalone hosted Loop hooks (~/.loop/agent-files/).
  const results = enabled.length
    ? await installAgentHooks({ ...opts, agents: enabled, skill: opts.skill === false ? false : 'repair' })
    : [];
  for (const s of status) {
    if (enabled.includes(s.id)) continue;
    if (preservedIds.has(s.id)) {
      results.push({ id: s.id, label: s.label, file: s.file, status: 'unchanged', reason: 'Managed by standalone Loop (~/.loop/agent-files/loop-hook.mjs).' });
      continue;
    }
    const reason = s.error || (s.agentInstalled ? 'Loop hook not enabled.' : `${s.label} is not installed.`);
    const state = s.error ? 'error' : s.agentInstalled ? 'not-enabled' : 'skipped';
    results.push({ id: s.id, label: s.label, file: s.file, status: state, reason });
  }
  return results;
}

/** Removes only Loop's hook entries, and the skill link if it is Loop's. */
export function uninstallAgentHooks(opts = {}) {
  return apply(opts, (hooks, target) => {
    for (const event of ALL_MANAGED_EVENTS) {
      if (!(event in hooks)) continue;
      const kept = withoutLoop(hooks[event], target.format);
      if (kept.length) hooks[event] = kept;
      else delete hooks[event];
    }
  }, 'remove');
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

async function sha256File(filePath) {
  try {
    const buf = await readFile(filePath);
    return createHash('sha256').update(buf).digest('hex');
  } catch {
    return null;
  }
}

function isLoopSkillSymlinkTarget(rawTarget) {
  const clean = String(rawTarget || '').replace(/[\\/]+$/, '');
  if (!clean) return false;
  const parts = clean.split(/[\\/]/).filter(Boolean);
  return parts.length >= 2 && parts[parts.length - 2] === 'skills' && parts[parts.length - 1] === 'loop';
}

function makeSkillBackupPath(home, stamp, usedPaths, agentTag = '') {
  const backupRoot = path.join(home, '.agents', '.loop-skill-backups');
  let candidate = path.join(backupRoot, `loop-${stamp}`);
  if (usedPaths.has(candidate)) {
    const suffix = agentTag ? `-${agentTag.replace(/[^a-z0-9_-]/gi, '')}` : `-${usedPaths.size + 1}`;
    candidate = path.join(backupRoot, `loop-${stamp}${suffix}`);
  }
  while (usedPaths.has(candidate)) {
    candidate = `${candidate}-${usedPaths.size + 1}`;
  }
  usedPaths.add(candidate);
  return candidate;
}

function collectCandidateSkillRoots({ home, env }) {
  const candidates = [];
  const seenDeclared = new Set();
  const add = (agent, skillsDir) => {
    const resolved = path.resolve(skillsDir);
    if (seenDeclared.has(resolved)) return;
    seenDeclared.add(resolved);
    candidates.push({ agent, skillsDir: resolved });
  };

  for (const entry of getGlobalSkillDirs({ home, env, includeLegacy: true })) {
    add(entry.id, entry.dir);
  }
  for (const agent of AGENT_PATH_TABLE.agents || []) {
    const paths = getAgentSkillPaths(agent.id, { home, env });
    if (paths?.globalDir) add(agent.id, paths.globalDir);
    for (const legacyDir of paths?.legacyGlobalDirs || []) add(agent.id, legacyDir);
  }

  // Explicit overrides and extra separate-root agents not yet in agent-paths.json.
  if (env?.CLAUDE_CONFIG_DIR) add('claude-code', path.join(path.resolve(env.CLAUDE_CONFIG_DIR), 'skills'));
  if (env?.GEMINI_CONFIG_DIR) {
    add('antigravity', path.join(path.resolve(env.GEMINI_CONFIG_DIR), 'config', 'skills'));
    add('gemini', path.join(path.resolve(env.GEMINI_CONFIG_DIR), 'skills'));
  }
  if (env?.CURSOR_CONFIG_DIR) add('cursor', path.join(path.resolve(env.CURSOR_CONFIG_DIR), 'skills'));
  add('claude-code', path.join(home, '.claude', 'skills'));
  add('antigravity', path.join(home, '.gemini', 'config', 'skills'));
  add('cursor', path.join(home, '.cursor', 'skills'));
  add('droid', path.join(home, '.factory', 'skills'));
  add('grok', path.join(home, '.grok', 'skills'));

  return candidates;
}

// True for a canonical folder that holds only an unchanged SKILL.md of Loop: a copy that Loop can make again.
async function isPristineSkillCopy(dir, knownHashes) {
  const names = await readdir(dir).catch(() => null);
  if (!names || names.length !== 1 || names[0] !== 'SKILL.md') return false;
  const hash = await sha256File(path.join(dir, 'SKILL.md'));
  return Boolean(hash) && knownHashes.filter(Boolean).includes(hash);
}

/**
 * Installs Loop's skill into the canonical root (`~/.agents/skills/loop`) and creates
 * relative symlinks from every detected separate-root agent skill folder to it.
 *
 * `source`:
 *   'auto'    (default) copy the skill of this Loop install (`repoRoot`), else of the released agent files.
 *   'release' link the canonical root to the released agent files (`<LOOP_HOME>/agent-files/skills/loop`).
 *             A hosted Loop keeps that folder current, so every agent reads the released skill with no new
 *             install, and `connect.mjs --update` sees its own links as correct.
 */
export async function installCanonicalLoopSkill({
  repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'),
  home = os.homedir(),
  env = process.env,
  dryRun = false,
  force = false,
  source = 'auto',
} = {}) {
  const repoSkillDir = path.join(path.resolve(repoRoot), 'skills', 'loop');
  const standaloneSkillDir = path.join(releaseAgentFilesDir({ home, env }), 'skills', 'loop');
  const linkMode = source === 'release';

  let sourceDir = null;
  let sourceHash = null;
  if (linkMode) {
    sourceDir = standaloneSkillDir;
    sourceHash = await sha256File(path.join(standaloneSkillDir, 'SKILL.md'));
    // A dry run can plan before the first download of the released files.
    if (!sourceHash && !dryRun) throw new Error(`Released Loop skill not found (${standaloneSkillDir}).`);
  } else {
    sourceHash = await sha256File(path.join(repoSkillDir, 'SKILL.md'));
    if (sourceHash) {
      sourceDir = repoSkillDir;
    } else {
      sourceHash = await sha256File(path.join(standaloneSkillDir, 'SKILL.md'));
      if (sourceHash) sourceDir = standaloneSkillDir;
    }
    if (!sourceDir || !sourceHash) {
      throw new Error(`Loop skill source not found (checked ${repoSkillDir} and ${standaloneSkillDir}).`);
    }
  }

  const canonicalDir = path.join(home, '.agents', 'skills', 'loop');
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const usedBackupPaths = new Set();

  let canonicalAction = 'keep';
  let canonicalReason = 'Canonical Loop skill is already up to date';
  let canonicalExistsAfter = true;

  let canonicalStat = null;
  try {
    canonicalStat = await lstat(canonicalDir);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  // The canonical path with the links of its parent folders resolved, but not its own link.
  const canonicalParentReal = await resolveNearestRealpath(path.dirname(canonicalDir));
  const canonicalKey = path.join(canonicalParentReal, path.basename(canonicalDir));
  const sourceReal = await resolveNearestRealpath(sourceDir);

  if (linkMode) {
    const linkValue = process.platform === 'win32'
      ? path.resolve(sourceReal)
      : (path.relative(canonicalParentReal, sourceReal) || sourceReal);
    const linkCanonical = async () => {
      await mkdir(path.dirname(canonicalDir), { recursive: true });
      await symlink(linkValue, canonicalDir, process.platform === 'win32' ? 'junction' : 'dir');
    };
    const moveAside = async (backupPath) => {
      await mkdir(path.dirname(backupPath), { recursive: true });
      await rename(canonicalDir, backupPath);
    };
    if (!canonicalStat) {
      canonicalAction = 'create';
      canonicalReason = dryRun ? 'Would link the canonical root to the released Loop skill' : 'Linked the canonical root to the released Loop skill';
      if (!dryRun) await linkCanonical();
    } else if (canonicalStat.isSymbolicLink()) {
      const rawLink = await readlink(canonicalDir).catch(() => '');
      const currentReal = await realpath(canonicalDir).catch(() => null);
      if (currentReal && currentReal === sourceReal) {
        canonicalAction = 'keep';
        canonicalReason = 'Canonical root already links to the released Loop skill';
      } else if (isLoopSkillSymlinkTarget(rawLink)) {
        canonicalAction = 'update';
        canonicalReason = dryRun ? 'Would point the canonical link at the released Loop skill' : 'Pointed the canonical link at the released Loop skill';
        if (!dryRun) {
          await unlink(canonicalDir);
          await linkCanonical();
        }
      } else if (force) {
        const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, 'canonical');
        canonicalAction = 'replace';
        canonicalReason = dryRun
          ? `Would back up canonical path to ${backupPath} and link the released Loop skill`
          : `Backed up canonical path to ${backupPath} and linked the released Loop skill`;
        if (!dryRun) {
          await moveAside(backupPath);
          await linkCanonical();
        }
      } else {
        canonicalAction = 'leave';
        canonicalReason = `Canonical path is a non-Loop symlink (${rawLink}); left alone`;
      }
    } else if (canonicalStat.isDirectory() && (await sha256File(path.join(canonicalDir, 'SKILL.md')))) {
      // A copy that an earlier install made. It moves out in one step (so the path never holds half a skill),
      // then the link takes its place. An unchanged copy is then deleted; a changed one stays in the backups.
      const repoHash = await sha256File(path.join(repoSkillDir, 'SKILL.md'));
      const pristine = await isPristineSkillCopy(canonicalDir, [sourceHash, repoHash]);
      const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, 'canonical');
      canonicalAction = 'update';
      canonicalReason = `${dryRun ? 'Would replace' : 'Replaced'} the skill copy with a link to the released Loop skill${pristine ? '' : ` (old copy: ${backupPath})`}`;
      if (!dryRun) {
        await moveAside(backupPath);
        await linkCanonical();
        if (pristine) {
          await unlink(path.join(backupPath, 'SKILL.md')).catch(() => {});
          await rmdir(backupPath).catch(() => {});
          await rmdir(path.dirname(backupPath)).catch(() => {}); // Only goes when no other backup is in it.
        }
      }
    } else if (force) {
      const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, 'canonical');
      canonicalAction = 'replace';
      canonicalReason = dryRun
        ? `Would back up canonical path to ${backupPath} and link the released Loop skill`
        : `Backed up canonical path to ${backupPath} and linked the released Loop skill`;
      if (!dryRun) {
        await moveAside(backupPath);
        await linkCanonical();
      }
    } else {
      canonicalAction = 'leave';
      canonicalReason = 'Canonical path holds a non-Loop file or directory; left alone';
    }
  } else if (!canonicalStat) {
    canonicalAction = 'create';
    canonicalReason = dryRun ? 'Would copy Loop skill to canonical root' : 'Copied Loop skill to canonical root';
    if (!dryRun) {
      await mkdir(path.dirname(canonicalDir), { recursive: true });
      await cp(sourceDir, canonicalDir, { recursive: true });
    } else {
      canonicalExistsAfter = false;
    }
  } else if (await sameDir(sourceDir, canonicalDir)) {
    canonicalAction = 'keep';
    canonicalReason = 'Source is already the canonical Loop skill';
  } else if (canonicalStat.isSymbolicLink()) {
    const rawLink = await readlink(canonicalDir).catch(() => '');
    const currentHash = await sha256File(path.join(canonicalDir, 'SKILL.md'));
    if (currentHash && currentHash === sourceHash) {
      canonicalAction = 'keep';
      canonicalReason = 'Canonical Loop skill symlink matches current SKILL.md';
    } else if (isLoopSkillSymlinkTarget(rawLink)) {
      canonicalAction = 'update';
      canonicalReason = dryRun ? 'Would replace older Loop skill symlink with canonical copy' : 'Replaced older Loop skill symlink with canonical copy';
      if (!dryRun) {
        await unlink(canonicalDir);
        await cp(sourceDir, canonicalDir, { recursive: true });
      }
    } else if (force) {
      const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, 'canonical');
      canonicalAction = 'replace';
      canonicalReason = dryRun
        ? `Would back up canonical path to ${backupPath} and copy Loop skill`
        : `Backed up canonical path to ${backupPath} and copied Loop skill`;
      if (!dryRun) {
        await mkdir(path.dirname(backupPath), { recursive: true });
        await rename(canonicalDir, backupPath);
        await cp(sourceDir, canonicalDir, { recursive: true });
      }
    } else {
      canonicalAction = 'leave';
      canonicalReason = `Canonical path is a non-Loop symlink (${rawLink}); left alone`;
      canonicalExistsAfter = false;
    }
  } else if (canonicalStat.isDirectory()) {
    const currentHash = await sha256File(path.join(canonicalDir, 'SKILL.md'));
    if (currentHash && currentHash === sourceHash) {
      canonicalAction = 'keep';
      canonicalReason = 'Canonical Loop skill matches current SKILL.md';
    } else if (currentHash) {
      canonicalAction = 'update';
      canonicalReason = dryRun ? 'Would update canonical Loop skill copy' : 'Updated canonical Loop skill copy';
      if (!dryRun) {
        await cp(sourceDir, canonicalDir, { recursive: true, force: true });
      }
    } else if (force) {
      const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, 'canonical');
      canonicalAction = 'replace';
      canonicalReason = dryRun
        ? `Would back up non-Loop directory to ${backupPath} and copy Loop skill`
        : `Backed up non-Loop directory to ${backupPath} and copied Loop skill`;
      if (!dryRun) {
        await mkdir(path.dirname(backupPath), { recursive: true });
        await rename(canonicalDir, backupPath);
        await cp(sourceDir, canonicalDir, { recursive: true });
      }
    } else {
      canonicalAction = 'leave';
      canonicalReason = 'Canonical path holds a non-Loop directory; left alone';
      canonicalExistsAfter = false;
    }
  } else if (force) {
    const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, 'canonical');
    canonicalAction = 'replace';
    canonicalReason = dryRun
      ? `Would back up existing file to ${backupPath} and copy Loop skill`
      : `Backed up existing file to ${backupPath} and copied Loop skill`;
    if (!dryRun) {
      await mkdir(path.dirname(backupPath), { recursive: true });
      await rename(canonicalDir, backupPath);
      await cp(sourceDir, canonicalDir, { recursive: true });
    }
  } else {
    canonicalAction = 'leave';
    canonicalReason = 'Canonical path holds a non-Loop file; left alone';
    canonicalExistsAfter = false;
  }

  // Where the canonical root resolves to after this call. A dry run in link mode names the released folder,
  // so an agent link that already resolves there is planned as 'keep'.
  let canonicalReal = canonicalKey;
  if (linkMode) {
    if (canonicalAction !== 'leave') canonicalReal = sourceReal;
  } else if (canonicalExistsAfter) {
    canonicalReal = await realpath(canonicalDir).catch(() => canonicalKey);
  }

  const seenTargetKeys = new Set([canonicalKey]);
  const targets = [];

  for (const { agent, skillsDir } of collectCandidateSkillRoots({ home, env })) {
    const parentConfigDir = path.dirname(skillsDir);
    if (!(await dirExists(parentConfigDir))) continue;

    const targetPath = path.join(skillsDir, 'loop');
    const skillsParentReal = await resolveNearestRealpath(skillsDir);
    const targetKey = path.join(skillsParentReal, 'loop');
    if (seenTargetKeys.has(targetKey)) continue;
    seenTargetKeys.add(targetKey);

    if (canonicalAction === 'leave') {
      targets.push({
        agent,
        path: targetPath,
        action: 'leave',
        reason: 'Canonical root was left alone',
      });
      continue;
    }

    // An agent link points at the canonical path (not at what that path resolves to), so the canonical root
    // stays the one place that decides which skill every agent reads. Windows NTFS junctions require absolute paths.
    const relTarget = process.platform === 'win32'
      ? path.resolve(canonicalKey)
      : path.relative(skillsParentReal, canonicalKey);

    let info = null;
    try {
      info = await lstat(targetPath);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }

    if (!info) {
      if (!dryRun) {
        await mkdir(path.dirname(targetPath), { recursive: true });
        await symlink(relTarget, targetPath, process.platform === 'win32' ? 'junction' : 'dir');
      }
      targets.push({
        agent,
        path: targetPath,
        action: 'create',
        reason: dryRun ? `Would link to ${relTarget}` : `Linked to ${relTarget}`,
      });
      continue;
    }

    if (info.isSymbolicLink()) {
      const rawLink = await readlink(targetPath).catch(() => '');
      const resolvedLink = await realpath(targetPath).catch(() => null);
      const pointsToCanonical = Boolean(
        (resolvedLink && resolvedLink === canonicalReal) ||
        path.resolve(skillsParentReal, rawLink) === canonicalKey,
      );
      if (pointsToCanonical) {
        targets.push({
          agent,
          path: targetPath,
          action: 'keep',
          reason: 'Already linked to canonical Loop skill',
        });
        continue;
      }
      if (isLoopSkillSymlinkTarget(rawLink) || (resolvedLink && isLoopSkillSymlinkTarget(resolvedLink))) {
        if (!dryRun) {
          await unlink(targetPath);
          await symlink(relTarget, targetPath, process.platform === 'win32' ? 'junction' : 'dir');
        }
        targets.push({
          agent,
          path: targetPath,
          action: 'update',
          reason: dryRun ? `Would update Loop symlink to ${relTarget}` : `Updated Loop symlink to ${relTarget}`,
        });
        continue;
      }
      if (!force) {
        targets.push({
          agent,
          path: targetPath,
          action: 'leave',
          reason: `Existing non-Loop symlink (${rawLink}); left alone`,
        });
        continue;
      }
      const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, agent);
      if (!dryRun) {
        await mkdir(path.dirname(backupPath), { recursive: true });
        await rename(targetPath, backupPath);
        await symlink(relTarget, targetPath, process.platform === 'win32' ? 'junction' : 'dir');
      }
      targets.push({
        agent,
        path: targetPath,
        action: 'replace',
        reason: dryRun
          ? `Would back up to ${backupPath} and link to ${relTarget}`
          : `Backed up to ${backupPath} and linked to ${relTarget}`,
      });
      continue;
    }

    if (!force) {
      targets.push({
        agent,
        path: targetPath,
        action: 'leave',
        reason: 'Existing non-Loop file or directory; left alone',
      });
      continue;
    }

    const backupPath = makeSkillBackupPath(home, stamp, usedBackupPaths, agent);
    if (!dryRun) {
      await mkdir(path.dirname(backupPath), { recursive: true });
      await rename(targetPath, backupPath);
      await symlink(relTarget, targetPath, process.platform === 'win32' ? 'junction' : 'dir');
    }
    targets.push({
      agent,
      path: targetPath,
      action: 'replace',
      reason: dryRun
        ? `Would back up to ${backupPath} and link to ${relTarget}`
        : `Backed up to ${backupPath} and linked to ${relTarget}`,
    });
  }

  return {
    canonical: canonicalDir,
    canonicalAction,
    canonicalReason,
    action: canonicalAction,
    source: sourceDir,
    mode: linkMode ? 'link' : 'copy',
    dryRun: Boolean(dryRun),
    targets,
  };
}
