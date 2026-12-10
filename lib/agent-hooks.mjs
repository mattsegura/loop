// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Manages Loop's canonical `loop` skill installation (`~/.agents/skills/loop` + agent symlinks)
// and cleans up any legacy Loop hook entries that an older Loop installed in Claude Code, Codex,
// Antigravity, or Gemini CLI. Third-party hooks and other config keys are never modified.

import { createHash } from 'node:crypto';
import { chmod, cp, lstat, mkdir, readdir, readFile, readlink, realpath, rename, rmdir, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { commandExists } from './agent-installer.mjs';
import { AGENT_PATH_TABLE, getAgentSkillPaths, getGlobalSkillDirs } from './agents/manifest.mjs';

export const LOOP_SKILL_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'skills', 'loop');

/**
 * The folder of the released agent skill (`skills/loop/SKILL.md`) that a hosted Loop publishes.
 * `scripts/connect-agents.mjs` writes it; a checkout never does.
 */
export function releaseAgentFilesDir({ home = os.homedir(), env = process.env } = {}) {
  return path.join(env?.LOOP_HOME || path.join(home, '.loop'), 'agent-files');
}

const TURN_TOOL = 'loop__turn_recall';
const MARKER = 'loop-hook.mjs';
const SHIM_RE = /(?:^|[/\\])bin[/\\]loop-hook(?=["'\s]|$)/;
const isLoopHookCommand = (cmd) => typeof cmd === 'string' && (cmd.includes(MARKER) || SHIM_RE.test(cmd));

// The per-turn `mcp_tool` entry of an older Loop: a Loop entry that cleanup removes.
const turnMcp = (h) => h?.type === 'mcp_tool' && h.server === 'loop' && h.tool === TURN_TOOL;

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
    },
    {
      id: 'codex',
      label: 'Codex',
      dir: codexDir,
      file: path.join(codexDir, 'hooks.json'),
      skillLink: path.join(codexDir, 'skills', 'loop'),
      format: 'grouped',
    },
    {
      id: 'antigravity',
      label: 'Antigravity',
      dir: agyDir,
      file: path.join(agyDir, 'hooks.json'),
      skillLink: path.join(agyDir, 'skills', 'loop'),
      format: 'antigravity',
    },
    {
      id: 'gemini',
      label: 'Gemini CLI',
      dir: geminiDir,
      file: path.join(geminiDir, 'settings.json'),
      skillLink: null,
      format: 'grouped',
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

async function removeSkillLink(target, skillDir, { home = os.homedir() } = {}) {
  if (!target.skillLink) return {};
  const out = { skillPath: target.skillLink };
  try {
    const state = await skillLinkState(target.skillLink, skillDir, { home });
    if (state === 'linked' || state === 'broken') {
      await unlink(target.skillLink);
      return { ...out, skill: 'removed' };
    }
    return { ...out, skill: state === 'other' ? 'kept' : 'missing' };
  } catch (err) {
    return { ...out, skill: 'error', skillReason: err.message };
  }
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
  if (backup) {
    try {
      const raw = await readFile(file);
      const backupFile = `${file}.before-loop-hooks`;
      await writeFile(backupFile, raw, { mode: 0o600, flag: 'wx' });
      await chmod(backupFile, 0o600).catch(() => {});
    } catch {
      // Preserve an existing backup untouched or ignore missing source.
    }
  }
  const suffix = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  const tmp = `${file}.loop-tmp-${suffix}`;
  await writeFile(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
  await chmod(tmp, 0o600).catch(() => {});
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

async function agentPresent(target, { home = os.homedir(), env = process.env } = {}) {
  if (!(await dirExists(target.dir))) return false;
  if (target.id !== 'gemini') return true;
  if (await stat(target.file).then((s) => s.isFile(), () => false)) return true;
  return commandExists('gemini', env, { home });
}

/**
 * Removes any legacy Loop hook entries from supported agents (leaving all third-party hooks intact).
 * When `opts.skill !== false`, also removes Loop's own skill symlink for each target.
 */
export async function uninstallAgentHooks(opts = {}) {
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
      for (const event of ALL_MANAGED_EVENTS) {
        if (!(event in hooks)) continue;
        const kept = withoutLoop(hooks[event], target.format);
        if (kept.length) hooks[event] = kept;
        else delete hooks[event];
      }
      const next = { ...data, [containerKey]: hooks };
      if (!Object.keys(hooks).length) delete next[containerKey];
      const changed = JSON.stringify(next) !== before;
      if (changed && !dryRun) await writeJson(target.file, next, { backup: exists });
      const skill = !dryRun && opts.skill !== false && target.skillLink
        ? await removeSkillLink(target, opts.skillDir || LOOP_SKILL_DIR, { home: opts.home || os.homedir() })
        : {};
      results.push({
        ...base,
        status: changed ? (dryRun ? 'would-update' : 'updated') : 'unchanged',
        ...skill,
      });
    } catch (err) {
      results.push({ ...base, status: 'error', reason: err.message });
    }
  }
  if (!dryRun) {
    const loopHome = opts.env?.LOOP_HOME || path.join(opts.home || os.homedir(), '.loop');
    const staleFiles = [
      path.join(loopHome, 'bin', 'loop-hook'),
      path.join(loopHome, 'bin', 'node-path'),
      path.join(loopHome, 'agent-files', 'loop-hook.mjs'),
      path.join(loopHome, 'agent-files', 'loop-hook.mjs.prev'),
      path.join(loopHome, 'agent-files', 'session-start.json'),
      path.join(loopHome, 'agent-files', 'update-state.json'),
    ];
    await Promise.all(staleFiles.map((f) => unlink(f).catch(() => {})));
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

async function sha256File(filePath) {
  try {
    const buf = await readFile(filePath);
    return createHash('sha256').update(buf).digest('hex');
  } catch {
    return null;
  }
}

function hasLoopSkillSuffix(rawTarget) {
  const clean = String(rawTarget || '').replace(/[\\/]+$/, '');
  if (!clean) return false;
  const parts = clean.split(/[\\/]/).filter(Boolean);
  return parts.length >= 2 && parts[parts.length - 2] === 'skills' && parts[parts.length - 1] === 'loop';
}

async function isLoopSkillSymlinkTarget(rawTarget, {
  linkPath = '',
  home = os.homedir(),
  env = process.env,
  repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'),
} = {}) {
  const clean = String(rawTarget || '').replace(/[\\/]+$/, '');
  if (!clean) return false;
  const loopHome = path.resolve(env?.LOOP_HOME || path.join(home, '.loop'));
  const canonicalDir = path.join(home, '.agents', 'skills', 'loop');
  const standaloneDir = path.join(releaseAgentFilesDir({ home, env }), 'skills', 'loop');
  const repoSkillDir = path.join(path.resolve(repoRoot), 'skills', 'loop');
  const ownedRoots = await Promise.all([
    canonicalDir,
    standaloneDir,
    path.join(home, '.loop', 'agent-files', 'skills', 'loop'),
    repoSkillDir,
    LOOP_SKILL_DIR,
  ].map((dir) => resolveNearestRealpath(dir).catch(() => path.resolve(dir))));
  const ownedAppRoot = await resolveNearestRealpath(path.join(loopHome, 'app')).catch(() => path.join(loopHome, 'app'));

  const matchesOwned = (resolved) => {
    if (!resolved) return false;
    if (ownedRoots.includes(resolved)) return true;
    const rel = path.relative(ownedAppRoot, resolved);
    return Boolean(rel && !rel.startsWith('..') && !path.isAbsolute(rel) && hasLoopSkillSuffix(resolved));
  };

  if (linkPath) {
    const resolved = await realpath(linkPath).catch(() => null);
    if (resolved) {
      if (matchesOwned(resolved)) return true;
      const linkParent = await resolveNearestRealpath(path.dirname(linkPath)).catch(() => path.dirname(linkPath));
      const directTarget = await resolveNearestRealpath(path.resolve(linkParent, clean)).catch(() => path.resolve(linkParent, clean));
      return matchesOwned(directTarget);
    }
    // Only allow suffix matching for dangling symlinks (whose target was already deleted).
    return hasLoopSkillSuffix(clean);
  }
  const resolvedDirect = await realpath(clean).catch(() => null);
  if (resolvedDirect) return matchesOwned(resolvedDirect);
  return hasLoopSkillSuffix(clean);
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
      } else if (await isLoopSkillSymlinkTarget(rawLink, { linkPath: canonicalDir, home, env, repoRoot })) {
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
    } else if (await isLoopSkillSymlinkTarget(rawLink, { linkPath: canonicalDir, home, env, repoRoot })) {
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
      if (await isLoopSkillSymlinkTarget(rawLink, { linkPath: targetPath, home, env, repoRoot })) {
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

/**
 * Safely removes Loop-owned skill symlinks (and canonical `~/.agents/skills/loop` when `agents` is omitted).
 * Never deletes user-authored non-Loop skill files.
 */
export async function uninstallCanonicalLoopSkill({
  repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'),
  home = os.homedir(),
  env = process.env,
  dryRun = false,
  agents = null,
} = {}) {
  const canonicalDir = path.join(home, '.agents', 'skills', 'loop');
  const wantedAgents = Array.isArray(agents) && agents.length > 0 ? new Set(agents) : null;
  const repoHash = await sha256File(path.join(path.resolve(repoRoot), 'skills', 'loop', 'SKILL.md'));
  const releaseHash = await sha256File(path.join(releaseAgentFilesDir({ home, env }), 'skills', 'loop', 'SKILL.md'));
  const knownHashes = [repoHash, releaseHash].filter(Boolean);

  const targets = [];
  const seen = new Set();
  for (const { agent, skillsDir } of collectCandidateSkillRoots({ home, env })) {
    if (wantedAgents && !wantedAgents.has(agent)) continue;
    const targetPath = path.join(skillsDir, 'loop');
    if (path.resolve(targetPath) === path.resolve(canonicalDir)) continue;
    if (seen.has(targetPath)) continue;
    seen.add(targetPath);
    const info = await lstat(targetPath).catch(() => null);
    if (!info) continue;
    if (!info.isSymbolicLink()) {
      targets.push({ agent, path: targetPath, action: 'leave', reason: 'Non-symlink skill directory; left alone' });
      continue;
    }
    const rawLink = await readlink(targetPath).catch(() => '');
    if (!(await isLoopSkillSymlinkTarget(rawLink, { linkPath: targetPath, home, env, repoRoot }))) {
      targets.push({ agent, path: targetPath, action: 'leave', reason: `Non-Loop symlink (${rawLink}); left alone` });
      continue;
    }
    if (!dryRun) await unlink(targetPath);
    targets.push({
      agent,
      path: targetPath,
      action: dryRun ? 'would_remove' : 'removed',
      reason: dryRun ? 'Would unlink Loop skill symlink' : 'Unlinked Loop skill symlink',
    });
  }

  let canonicalAction = 'keep';
  let canonicalReason = 'Canonical Loop skill not present';
  if (!wantedAgents) {
    const info = await lstat(canonicalDir).catch(() => null);
    if (info) {
      if (info.isSymbolicLink()) {
        const rawLink = await readlink(canonicalDir).catch(() => '');
        if (await isLoopSkillSymlinkTarget(rawLink, { linkPath: canonicalDir, home, env, repoRoot })) {
          if (!dryRun) await unlink(canonicalDir);
          canonicalAction = dryRun ? 'would_remove' : 'removed';
          canonicalReason = dryRun ? 'Would unlink canonical Loop skill' : 'Unlinked canonical Loop skill';
        } else {
          canonicalAction = 'leave';
          canonicalReason = `Canonical path is a non-Loop symlink (${rawLink}); left alone`;
        }
      } else if (info.isDirectory()) {
        const repoSkillDir = path.join(path.resolve(repoRoot), 'skills', 'loop');
        const standaloneSkillDir = path.join(releaseAgentFilesDir({ home, env }), 'skills', 'loop');
        const isSourceDir = (await sameDir(canonicalDir, repoSkillDir)) || (await sameDir(canonicalDir, standaloneSkillDir));
        const pristine = !isSourceDir && knownHashes.length > 0 && await isPristineSkillCopy(canonicalDir, knownHashes);
        if (pristine) {
          if (!dryRun) {
            await unlink(path.join(canonicalDir, 'SKILL.md'));
            await rmdir(canonicalDir);
          }
          canonicalAction = dryRun ? 'would_remove' : 'removed';
          canonicalReason = dryRun ? 'Would remove canonical Loop skill copy' : 'Removed canonical Loop skill copy';
        } else {
          canonicalAction = 'leave';
          canonicalReason = isSourceDir
            ? 'Canonical path is the Loop skill source directory; left alone'
            : 'Canonical path contains non-Loop files; left alone';
        }
      }
    }
  }

  return {
    canonical: canonicalDir,
    canonicalAction,
    canonicalReason,
    dryRun: Boolean(dryRun),
    targets,
  };
}
