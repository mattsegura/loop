// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Per-folder capability scoping (`.loop.json` walk-up + operator-owned `~/.loop/connect/scopes.json`).
//
// First-principles model:
//   - ONE global machine daemon (`~/.loop/connect/connect.sock`) holds paired peers, add-ons, and Vault.
//   - Any project folder may define `.loop.json` (`{ allow, deny, pin }`) acting as a clean lens +
//     least-privilege boundary for that folder.
//   - Operators can also lock a folder path inside `~/.loop/connect/scopes.json` (`--lock`) so an
//     autonomous agent with shell access inside the repo cannot widen its own policy.
//   - When both exist: `allow` is intersected (project can narrow operator scope, never widen it)
//     and `deny` is unioned.

import { existsSync } from 'node:fs';
import { readFile, unlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { atomicWriteFile } from '../base/json-file-store.mjs';

export const PROJECT_SCOPE_FILENAME = '.loop.json';

function escapeRegex(str) {
  return String(str).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}

/** Matches a glob pattern (`*` wildcard, case-insensitive) against a string value. */
export function matchesGlobPattern(pattern, value) {
  const pat = String(pattern || '').trim().toLowerCase();
  const val = String(value || '').trim().toLowerCase();
  if (!pat || !val) return false;
  if (pat === '*') return true;
  const re = new RegExp(`^${pat.split('*').map(escapeRegex).join('.*')}$`);
  return re.test(val);
}

/**
 * Matches a capability pattern against a capability entry (`{ target, capabilityId, serviceId, handle }`).
 * Supports:
 *   - Full target globs: `MacMini/models/*`, `MacMini/a2a.coder/send`
 *   - Bare capability globs: `models/*`, `skills/read`, `mcp.postgres/*`
 *   - Service prefix shorthand: `skills`, `models`, `mcp.postgres`
 */
export function matchesCapabilityPattern(pattern, item) {
  const pat = String(pattern || '').trim();
  if (!pat) return false;
  if (pat === '*') return true;
  const target = typeof item === 'string' ? item : String(item?.target || '');
  const capId = typeof item === 'string' ? item : String(item?.capabilityId || '');
  const svcId = typeof item === 'string' ? '' : String(item?.serviceId || '');

  if (target && matchesGlobPattern(pat, target)) return true;
  if (capId && matchesGlobPattern(pat, capId)) return true;
  if (svcId && !pat.includes('/') && matchesGlobPattern(pat, svcId)) return true;
  return false;
}

function normalizePatternList(raw) {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.map((s) => String(s || '').trim()).filter(Boolean))];
}

function parseScopeObject(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const allow = raw.allow !== undefined ? normalizePatternList(raw.allow) : null;
  const deny = normalizePatternList(raw.deny);
  const pin = normalizePatternList(raw.pin);
  if (allow === null && deny.length === 0 && pin.length === 0) return null;
  return { allow, deny, pin };
}

/** Walks up from `cwd` looking for the nearest `.loop.json` (stops above `$HOME` or at fs root). */
export async function findProjectScopeFile(cwd, { home = os.homedir() } = {}) {
  if (!cwd) return null;
  let dir = path.resolve(String(cwd));
  const homeDir = home ? path.resolve(home) : null;
  const homeParent = homeDir ? path.dirname(homeDir) : null;

  for (let depth = 0; depth < 32; depth += 1) {
    const candidate = path.join(dir, PROJECT_SCOPE_FILENAME);
    if (existsSync(candidate)) {
      try {
        const parsed = JSON.parse(await readFile(candidate, 'utf8'));
        const scope = parseScopeObject(parsed);
        if (scope) return { file: candidate, dir, ...scope };
      } catch {
        // Ignore malformed `.loop.json` rather than crashing unrelated tools? No — fail closed!
        return {
          file: candidate,
          dir,
          allow: [],
          deny: ['*'],
          pin: [],
          parseError: `Malformed ${candidate}`,
        };
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    if (homeParent && parent === homeParent && dir === homeDir) break;
    dir = parent;
  }
  return null;
}

export function operatorScopesPath(connectDir) {
  return path.join(path.resolve(connectDir), 'scopes.json');
}

export async function readOperatorScopes(connectDir) {
  const file = operatorScopesPath(connectDir);
  if (!existsSync(file)) return {};
  try {
    const parsed = JSON.parse(await readFile(file, 'utf8'));
    return parsed?.scopes && typeof parsed.scopes === 'object' && !Array.isArray(parsed.scopes)
      ? parsed.scopes
      : {};
  } catch {
    return {};
  }
}

export async function writeOperatorScope(connectDir, dirPath, scopeObj) {
  const file = operatorScopesPath(connectDir);
  const all = await readOperatorScopes(connectDir);
  const key = path.resolve(dirPath);
  if (!scopeObj) {
    delete all[key];
  } else {
    all[key] = scopeObj;
  }
  await atomicWriteFile(file, `${JSON.stringify({ v: 1, scopes: all }, null, 2)}\n`, { mode: 0o600 });
  return { file, dir: key, scope: all[key] || null };
}

export async function findOperatorScopeForDir(cwd, connectDir) {
  if (!cwd || !connectDir) return null;
  const all = await readOperatorScopes(connectDir);
  const normCwd = path.resolve(String(cwd));

  let bestDir = null;
  for (const rawDir of Object.keys(all)) {
    const normRuleDir = path.resolve(rawDir);
    if (normCwd === normRuleDir || normCwd.startsWith(`${normRuleDir}${path.sep}`)) {
      if (!bestDir || normRuleDir.length > bestDir.length) {
        bestDir = normRuleDir;
      }
    }
  }
  if (!bestDir) return null;
  const parsed = parseScopeObject(all[bestDir]);
  if (!parsed) return null;
  return { file: operatorScopesPath(connectDir), dir: bestDir, ...parsed };
}

/**
 * Resolves the effective scope for `cwd` by combining operator-owned `scopes.json` (hard ceiling)
 * with project `.loop.json` (can only narrow operator allowlist, never widen it).
 */
export async function resolveFolderScope({ cwd = null, connectDir = null, home = os.homedir() } = {}) {
  if (!cwd) return null;
  const [op, proj] = await Promise.all([
    connectDir ? findOperatorScopeForDir(cwd, connectDir) : null,
    findProjectScopeFile(cwd, { home }),
  ]);

  if (!op && !proj) return null;

  const layers = [];
  if (op) layers.push({ source: 'operator', ...op });
  if (proj) layers.push({ source: 'project', ...proj });

  const sources = layers.map((l) => l.source);
  const files = layers.map((l) => l.file);
  const deny = [...new Set(layers.flatMap((l) => l.deny || []))];
  const pin = [...new Set(layers.flatMap((l) => l.pin || []))];
  const allowLayers = layers.filter((l) => Array.isArray(l.allow)).map((l) => l.allow);

  return {
    cwd: path.resolve(String(cwd)),
    source: sources.join('+'),
    file: files[files.length - 1],
    files,
    dir: (proj || op).dir,
    allowLayers, // Every layer in `allowLayers` must match (logical AND = strict intersection!)
    allow: allowLayers.length === 1 ? allowLayers[0] : allowLayers.flat(),
    deny,
    pin,
    ...(proj?.parseError ? { parseError: proj.parseError } : {}),
  };
}

/** Fail-closed evaluation of one capability entry against a resolved folder scope. */
export function isTargetAllowedByScope(scope, item) {
  if (!scope) return true;
  for (const d of scope.deny || []) {
    if (matchesCapabilityPattern(d, item)) return false;
  }
  if (Array.isArray(scope.allowLayers) && scope.allowLayers.length > 0) {
    for (const layerPatterns of scope.allowLayers) {
      if (layerPatterns.length === 0) return false;
      const ok = layerPatterns.some((pat) => matchesCapabilityPattern(pat, item));
      if (!ok) return false;
    }
  }
  return true;
}

/** Writes/updates `.loop.json` in `dirPath` (or deletes it when `clear: true`). */
export async function updateProjectScopeFile(dirPath, { allow = null, deny = null, pin = null, replace = false, clear = false } = {}) {
  const file = path.join(path.resolve(dirPath), PROJECT_SCOPE_FILENAME);
  if (clear) {
    await unlink(file).catch(() => {});
    return { file, cleared: true, scope: null };
  }

  let prev = {};
  if (!replace && existsSync(file)) {
    try {
      prev = JSON.parse(await readFile(file, 'utf8')) || {};
    } catch {
      prev = {};
    }
  }

  const next = {};
  const mergedAllow = allow !== null
    ? normalizePatternList(replace ? allow : [...(Array.isArray(prev.allow) ? prev.allow : []), ...allow])
    : Array.isArray(prev.allow)
      ? normalizePatternList(prev.allow)
      : null;
  const mergedDeny = deny !== null
    ? normalizePatternList(replace ? deny : [...(Array.isArray(prev.deny) ? prev.deny : []), ...deny])
    : normalizePatternList(prev.deny);
  const mergedPin = pin !== null
    ? normalizePatternList(replace ? pin : [...(Array.isArray(prev.pin) ? prev.pin : []), ...pin])
    : normalizePatternList(prev.pin);

  if (mergedAllow !== null) next.allow = mergedAllow;
  if (mergedDeny.length > 0) next.deny = mergedDeny;
  if (mergedPin.length > 0) next.pin = mergedPin;

  await atomicWriteFile(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o644 });
  return { file, cleared: false, scope: next };
}
