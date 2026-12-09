// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Thin local SKILL.md pointer stubs for pinned Loop skills.
//
// Design invariants:
// - Loop stays the single source of truth: each stub stores only the skill name,
//   description, and a pointer to `loop__inspect({ type: "skill", id })`.
// - Only Loop-managed stubs (marked with `<!-- loop-skill-stub:v1 ... -->`) and
//   symlinks pointing into `~/.loop/agent-files/skills/<slug>` are ever updated or removed.
// - Never touch `~/.loop/agent-files/skills/loop` or any non-Loop local skill folder.

import { lstat, mkdir, readFile, readlink, realpath, rm, symlink, unlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { AGENT_MANIFEST, getAgentSkillPaths, resolveAgentConfigDir } from './agents/manifest.mjs';
import { atomicWriteFile } from './json-file-store.mjs';
import { LEGACY_SLUG_PATTERN, SLUG_PATTERN } from './skills.mjs';

export const SKILL_STUB_MARKER_PREFIX = '<!-- loop-skill-stub:v1';
const STATE_SCHEMA_VERSION = 1;
const MAX_STUB_DESCRIPTION_CHARS = 320;

function isSafeStubSlug(raw) {
  const slug = String(raw || '').trim();
  if (!slug || slug.toLowerCase() === 'loop') return false;
  if (slug.includes('/') || slug.includes('\\') || slug.includes('\0') || slug === '.' || slug === '..') return false;
  return SLUG_PATTERN.test(slug) || LEGACY_SLUG_PATTERN.test(slug);
}

function isPathWithin(childPath, parentPath) {
  if (!childPath || !parentPath) return false;
  const rel = path.relative(parentPath, childPath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

async function dirExists(dirPath) {
  if (!dirPath) return false;
  try {
    const info = await lstat(dirPath);
    if (info.isDirectory()) return true;
    if (info.isSymbolicLink()) {
      const target = await realpath(dirPath);
      return (await lstat(target)).isDirectory();
    }
    return false;
  } catch {
    return false;
  }
}

export function resolveStubsRoot({ home = os.homedir(), env = process.env } = {}) {
  const loopHome = typeof env?.LOOP_HOME === 'string' && env.LOOP_HOME.trim()
    ? path.resolve(env.LOOP_HOME.trim())
    : path.join(home, '.loop');
  const agentFilesDir = path.join(loopHome, 'agent-files');
  return {
    loopHome,
    agentFilesDir,
    stubsDir: path.join(agentFilesDir, 'skills'),
    stateFile: path.join(agentFilesDir, 'skill-stubs.json'),
  };
}

/**
 * Resolve installed agent skill directories that should receive thin Loop skill stub symlinks.
 * Always includes `~/.agents/skills` (shared across Codex, Antigravity, Claude, etc.) when present
 * or creatable, plus every manifest agent with `supportsSkillLink: true` whose config folder exists.
 */
export async function resolveStubLinkDirs({ home = os.homedir(), env = process.env } = {}) {
  const targets = [];
  const seen = new Set();

  const addDir = (id, label, dir) => {
    if (!dir) return;
    const resolved = path.resolve(dir);
    if (seen.has(resolved)) return;
    seen.add(resolved);
    targets.push({ id, label, dir: resolved });
  };

  // Shared agents skills directory (`~/.agents/skills`), used directly by Codex and shared stubs.
  addDir('shared-agents', 'Shared Agents (~/.agents)', path.join(home, '.agents', 'skills'));

  for (const agent of AGENT_MANIFEST) {
    if (!agent.supportsSkillLink) continue;
    const configDir = resolveAgentConfigDir(agent.id, { home, env });
    if (!configDir || !(await dirExists(configDir))) continue;

    const skillPaths = getAgentSkillPaths(agent.id, { home, env });
    if (skillPaths?.globalDir) {
      addDir(agent.id, agent.label, skillPaths.globalDir);
    }
    // Also link legacy skill directories (for example `~/.codex/skills`) when the parent exists,
    // so both current and legacy agent builds discover the pinned stub.
    for (const legacyDir of skillPaths?.legacyGlobalDirs || []) {
      if (await dirExists(path.dirname(legacyDir))) {
        addDir(`${agent.id}-legacy`, `${agent.label} (legacy)`, legacyDir);
      }
    }
    // Fallback if agent-paths.json has no entry for a manifest agent with supportsSkillLink.
    if (!skillPaths?.globalDir) {
      addDir(agent.id, agent.label, path.join(configDir, 'skills'));
    }
  }

  return targets;
}

/**
 * Render a minimal SKILL.md pointer stub that loads live instructions from Loop on demand.
 */
export function renderSkillStubMarkdown(skill) {
  const slug = String(skill?.id || '').trim();
  if (!isSafeStubSlug(slug)) {
    throw new Error(`Invalid skill slug for local stub: "${slug}".`);
  }
  const title = String(skill?.name || slug).trim() || slug;
  const rawDesc = String(skill?.description || '').replace(/\s+/g, ' ').trim();
  const baseDesc = rawDesc
    ? rawDesc.slice(0, MAX_STUB_DESCRIPTION_CHARS)
    : `Load and follow the "${title}" skill from Loop.`;
  const desc = /loop/i.test(baseDesc)
    ? baseDesc
    : `${baseDesc} (Loads live instructions from Loop.)`;

  const lines = [
    '---',
    `name: ${JSON.stringify(slug)}`,
    `description: ${JSON.stringify(desc)}`,
    '---',
    `${SKILL_STUB_MARKER_PREFIX} id=${JSON.stringify(slug)} -->`,
    `# ${title}`,
    '',
    `This local stub loads the live \`${slug}\` skill from Loop so Loop stays the single source of truth.`,
    '',
    '1. Load the live skill from Loop:',
    '   ```js',
    `   loop__inspect({ type: "skill", id: ${JSON.stringify(slug)} })`,
    '   ```',
    '2. Follow the live instructions returned by Loop.',
    '3. If the skill lists auxiliary files, read only the files you need with `loop__inspect({ type: "skill", id: ' +
      `${JSON.stringify(slug)}, file: "<path>" })`.trim() +
      '.',
    '',
  ];
  return lines.join('\n');
}

async function isManagedStubDir(dirPath) {
  try {
    const md = await readFile(path.join(dirPath, 'SKILL.md'), 'utf8');
    return md.includes(SKILL_STUB_MARKER_PREFIX);
  } catch {
    return false;
  }
}

async function readStubState(stateFile) {
  try {
    const raw = await readFile(stateFile, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.slugs)) {
      return parsed.slugs.filter((s) => typeof s === 'string' && isSafeStubSlug(s));
    }
  } catch {
    // Missing or unreadable state file -> treat as empty.
  }
  return [];
}

async function linkStateForStub(linkPath, stubDir, stubsDir, slug) {
  let info;
  try {
    info = await lstat(linkPath);
  } catch (err) {
    if (err?.code === 'ENOENT') return 'missing';
    throw err;
  }
  if (!info.isSymbolicLink()) return 'other';
  try {
    const [realLink, realStub] = await Promise.all([realpath(linkPath), realpath(stubDir)]);
    if (realLink === realStub) return 'linked';
    return isPathWithin(realLink, stubsDir) ? 'managed_other' : 'other';
  } catch {
    const rawTarget = (await readlink(linkPath).catch(() => '')).replace(/[\\/]+$/, '');
    const normalized = rawTarget.replace(/\\/g, '/');
    const expectedSuffix = `/agent-files/skills/${slug}`;
    return normalized === stubDir.replace(/\\/g, '/') || normalized.endsWith(expectedSuffix)
      ? 'broken_managed'
      : 'other';
  }
}

async function linkStubIntoTargets(slug, stubDir, stubsDir, targets, { dryRun = false } = {}) {
  const results = [];
  for (const target of targets) {
    const linkPath = path.join(target.dir, slug);
    try {
      const state = await linkStateForStub(linkPath, stubDir, stubsDir, slug);
      if (state === 'linked') {
        results.push({ target: target.id, path: linkPath, status: 'linked' });
        continue;
      }
      if (state === 'other') {
        results.push({ target: target.id, path: linkPath, status: 'kept', reason: 'Non-Loop skill already exists at path.' });
        continue;
      }
      if (!dryRun) {
        if (state === 'broken_managed' || state === 'managed_other') {
          await unlink(linkPath).catch(() => {});
        }
        await mkdir(target.dir, { recursive: true });
        await symlink(stubDir, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
      }
      results.push({
        target: target.id,
        path: linkPath,
        status: state === 'missing' ? 'created' : 'repaired',
      });
    } catch (err) {
      results.push({ target: target.id, path: linkPath, status: 'error', reason: err?.message || String(err) });
    }
  }
  return results;
}

async function unlinkStubFromTargets(slug, stubDir, stubsDir, targets, { dryRun = false } = {}) {
  const removed = [];
  for (const target of targets) {
    const linkPath = path.join(target.dir, slug);
    try {
      const state = await linkStateForStub(linkPath, stubDir, stubsDir, slug);
      if (state === 'linked' || state === 'broken_managed' || state === 'managed_other') {
        if (!dryRun) await unlink(linkPath).catch(() => {});
        removed.push({ target: target.id, path: linkPath, status: 'removed' });
      }
    } catch {
      // Best-effort cleanup of stale symlinks.
    }
  }
  return removed;
}

/**
 * Synchronize thin local SKILL.md pointer stubs for all pinned user skills in `skills`.
 * Unpinned or removed skills that were previously synced are cleanly unlinked and deleted.
 */
export async function syncPinnedSkillStubs(
  skills,
  { home = os.homedir(), env = process.env, dryRun = false, includeAllUser = false } = {},
) {
  const { stubsDir, stateFile } = resolveStubsRoot({ home, env });
  const targets = await resolveStubLinkDirs({ home, env });
  const previousSlugs = await readStubState(stateFile);

  const selected = (Array.isArray(skills) ? skills : [])
    .filter((s) => s && !s.bundled && isSafeStubSlug(s.id) && (includeAllUser || s.pinned === true))
    .sort((a, b) => String(a.id).localeCompare(String(b.id)));

  const nextSlugs = [];
  const created = [];
  const updated = [];
  const unchanged = [];
  const skipped = [];
  const links = {};

  if (!dryRun) {
    await mkdir(stubsDir, { recursive: true, mode: 0o700 });
  }

  for (const skill of selected) {
    const slug = String(skill.id).trim();
    const stubDir = path.join(stubsDir, slug);
    if (!isPathWithin(stubDir, stubsDir)) continue;

    const mdPath = path.join(stubDir, 'SKILL.md');
    const desiredMd = renderSkillStubMarkdown(skill);
    let existingMd = null;
    try {
      existingMd = await readFile(mdPath, 'utf8');
    } catch {
      existingMd = null;
    }

    if (existingMd !== null && !existingMd.includes(SKILL_STUB_MARKER_PREFIX)) {
      skipped.push({ slug, reason: 'Non-stub SKILL.md already exists in agent-files/skills.' });
      continue;
    }

    if (existingMd === null) {
      if (!dryRun) {
        await mkdir(stubDir, { recursive: true, mode: 0o700 });
        await atomicWriteFile(mdPath, desiredMd, { mode: 0o600 });
      }
      created.push(slug);
    } else if (existingMd !== desiredMd) {
      if (!dryRun) {
        await atomicWriteFile(mdPath, desiredMd, { mode: 0o600 });
      }
      updated.push(slug);
    } else {
      unchanged.push(slug);
    }

    nextSlugs.push(slug);
    links[slug] = await linkStubIntoTargets(slug, stubDir, stubsDir, targets, { dryRun });
  }

  const nextSet = new Set(nextSlugs);
  const removed = [];
  for (const oldSlug of previousSlugs) {
    if (nextSet.has(oldSlug)) continue;
    const stubDir = path.join(stubsDir, oldSlug);
    if (!isPathWithin(stubDir, stubsDir)) continue;
    await unlinkStubFromTargets(oldSlug, stubDir, stubsDir, targets, { dryRun });
    if (await isManagedStubDir(stubDir)) {
      if (!dryRun) {
        await rm(stubDir, { recursive: true, force: true }).catch(() => {});
      }
      removed.push(oldSlug);
    }
  }

  if (!dryRun) {
    const statePayload = JSON.stringify(
      {
        schemaVersion: STATE_SCHEMA_VERSION,
        updatedAt: new Date().toISOString(),
        slugs: nextSlugs,
      },
      null,
      2,
    ) + '\n';
    await atomicWriteFile(stateFile, statePayload, { mode: 0o600 });
  }

  return {
    ok: true,
    dryRun: Boolean(dryRun),
    stubsDir,
    targets: targets.map((t) => ({ id: t.id, label: t.label, dir: t.dir })),
    pinned: nextSlugs,
    created,
    updated,
    unchanged,
    removed,
    skipped,
    links,
  };
}

export async function syncLocalSkillStubs(skillStore, opts = {}) {
  if (!skillStore || typeof skillStore.list !== 'function') {
    return { ok: false, error: 'Skill store is unavailable.' };
  }
  const skills = await skillStore.list();
  return syncPinnedSkillStubs(skills, opts);
}
