// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Shared Profile normalization, validation, and visibility rules across
// Connections, Skills, Memory, Vault, and Agents.

export const MAX_PROFILES = 50;
export const PROFILE_ID_MAX = 60;
export const PROFILE_NAME_MAX = 60;
export const PROFILE_DESC_MAX = 200;
export const PROFILE_REPO_URL_MAX = 500;
export const MAX_PROFILE_REPOS = 20;

export const FORBIDDEN_PROFILE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const PROFILE_CONTROL_RE = /[\r\n\0]/;
export const SCP_GIT_URL_RE = /^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+$/;
const REPO_VAULT_REF_RE = /\{\{vault:[^}]+\}\}/i;
const SCP_WITH_PASS_RE = /^[^@:\s/]+:[^@\s/]+@([A-Za-z0-9.-]+:[^\s]+)$/;
const SCP_PARSE_RE = /^[A-Za-z0-9._-]+(?::[^@\s/]*)?@([A-Za-z0-9.-]+):([^\s?#]+)$/;

function cleanCanonicalRepoPath(rawPath) {
  let clean = String(rawPath || '').trim().replace(/^\/+|\/+$/g, '');
  if (!clean || /[\s\\?#]/.test(clean) || PROFILE_CONTROL_RE.test(clean)) return '';
  if (clean.toLowerCase().endsWith('.git')) clean = clean.slice(0, -4).replace(/\/+$/g, '');
  if (!clean) return '';
  const parts = clean.split('/').filter(Boolean);
  if (!parts.length || parts.some((seg) => seg === '.' || seg === '..')) return '';
  return parts.join('/').toLowerCase();
}

function validRepoHost(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host || !host.includes('.') || host.startsWith('.') || host.endsWith('.')) return '';
  if (!/^[a-z0-9.-]+$/.test(host) || host.includes('..')) return '';
  return host;
}

/**
 * Canonical repo key (`host/owner/repo`, lowercased, no scheme, credentials, port, or `.git`)
 * so HTTPS, SSH, and SCP remote URLs for the same Git repository always match identically.
 */
export function canonicalRepoKey(raw) {
  if (typeof raw !== 'string') return '';
  if (PROFILE_CONTROL_RE.test(raw)) return '';
  const clean = raw.trim();
  if (!clean || clean.length > PROFILE_REPO_URL_MAX || REPO_VAULT_REF_RE.test(clean)) return '';

  const scp = SCP_PARSE_RE.exec(clean);
  if (scp && !clean.includes('://')) {
    const host = validRepoHost(scp[1]);
    const repoPath = cleanCanonicalRepoPath(scp[2]);
    return host && repoPath ? `${host}/${repoPath}` : '';
  }

  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    return '';
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && proto !== 'http:' && proto !== 'ssh:' && proto !== 'git:') return '';
  const host = validRepoHost(parsed.hostname);
  const repoPath = cleanCanonicalRepoPath(parsed.pathname);
  return host && repoPath ? `${host}/${repoPath}` : '';
}

/** Strips embedded credentials/userinfo from a Git remote URL before logging or tracing. */
export function scrubRepoUrlCredentials(raw) {
  if (typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (!trimmed) return raw;
  const scpPass = SCP_WITH_PASS_RE.exec(trimmed);
  if (scpPass && !trimmed.includes('://')) return `***@${scpPass[1]}`;
  if (trimmed.includes('://')) {
    try {
      const parsed = new URL(trimmed);
      const proto = parsed.protocol.toLowerCase();
      let changed = false;
      if (parsed.password) {
        parsed.password = '';
        changed = true;
      }
      if (parsed.username && (proto !== 'ssh:' || parsed.username !== 'git')) {
        parsed.username = '';
        changed = true;
      }
      if (changed) return parsed.toString();
      return raw;
    } catch {
      return raw.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s@]+@/gi, '$1***@');
    }
  }
  return raw;
}

/** Ordered, canonical-key-deduplicated Git repo URLs listed on a Profile record. */
export function profileRepositoryUrls(profileOrRec) {
  if (!profileOrRec || typeof profileOrRec !== 'object') return [];
  const rawList = [];
  if (Array.isArray(profileOrRec.repositoryUrls)) rawList.push(...profileOrRec.repositoryUrls);
  if (typeof profileOrRec.repositoryUrl === 'string' && profileOrRec.repositoryUrl.trim()) {
    rawList.push(profileOrRec.repositoryUrl);
  }
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
    if (out.length >= MAX_PROFILE_REPOS) break;
    if (typeof item !== 'string') continue;
    const clean = item.trim();
    if (!clean) continue;
    const key = canonicalRepoKey(clean);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(clean);
  }
  return out;
}

/**
 * Matches one or more Git remote URLs against visible Profiles by canonical repo key.
 * Returns { status: 'invalid' | 'none' | 'matched' | 'ambiguous', keys, matches, project?, matchedKey? }.
 */
export function matchProjectsByRepos(projects = [], rawRepos = []) {
  const input = Array.isArray(rawRepos) ? rawRepos : typeof rawRepos === 'string' ? [rawRepos] : [];
  const keys = [];
  const keySet = new Set();
  for (const item of input) {
    if (keys.length >= MAX_PROFILE_REPOS) break;
    const key = canonicalRepoKey(item);
    if (!key || keySet.has(key)) continue;
    keySet.add(key);
    keys.push(key);
  }
  if (!keys.length) return { status: 'invalid', keys: [], matches: [] };

  const matches = [];
  let matchedKey = '';
  for (const project of Array.isArray(projects) ? projects : []) {
    const projectKeys = new Set(profileRepositoryUrls(project).map((url) => canonicalRepoKey(url)).filter(Boolean));
    const hit = keys.find((k) => projectKeys.has(k));
    if (hit) {
      matches.push(project);
      if (!matchedKey) matchedKey = hit;
    }
  }
  if (matches.length === 0) return { status: 'none', keys, matches: [] };
  if (matches.length === 1) return { status: 'matched', project: matches[0], matchedKey, keys, matches };
  return { status: 'ambiguous', keys, matches };
}

export function normalizeProfileTag(tag) {
  const clean = String(tag || '')
    .toLowerCase()
    .trim()
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9_-]/g, '')
    .replace(/^-+|-+$/g, '')
    .slice(0, PROFILE_ID_MAX);
  if (!clean || FORBIDDEN_PROFILE_KEYS.has(clean)) return '';
  return clean;
}

// Every named project: saved records, plus ids that exist only as a tag or an exact tool grant on
// an item. Search, enter and session start all use this list, so any project that search shows opens.
export function listNamedProjects(records = [], items = []) {
  const byId = new Map();
  const add = (rawId, { name = '', description = '', repositoryUrl = '', repositoryUrls = null } = {}) => {
    const id = normalizeProfileTag(rawId);
    if (id && id !== 'all' && !byId.has(id)) {
      const repos = profileRepositoryUrls({ repositoryUrl, repositoryUrls });
      byId.set(id, {
        id,
        name: name || id,
        description,
        ...(repos.length ? { repositoryUrl: repos[0], repositoryUrls: repos } : {}),
      });
    }
  };
  for (const record of records) add(record?.id, record);
  for (const item of items) {
    for (const tag of Array.isArray(item?.profiles) ? item.profiles : []) add(tag);
    for (const tag of Object.keys(item?.projectToolGrants || {})) add(tag);
  }
  return [...byId.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

// Connection profiles preserve the ['all', ...sortedTags] storage format
// used by config.json and existing store tests.
export function normalizeConnectionProfiles(profiles) {
  const raw = Array.isArray(profiles)
    ? profiles
    : typeof profiles === 'string'
      ? [profiles]
      : [];
  const tags = new Set();
  for (const item of raw) {
    const clean = normalizeProfileTag(item);
    if (clean && clean !== 'all') tags.add(clean);
  }
  return ['all', ...Array.from(tags).sort((a, b) => a.localeCompare(b))];
}

// Item profiles for Skills, Memory, and Vault:
// - undefined / null -> ['all'] (Default profile only; strictly excluded from named profiles)
// - [] -> [] (unassigned: visible only in workspace-wide 'all' view, never in named profiles)
// - ['all'] -> ['all'] (Default profile only; never implicitly shared into named profiles)
// - ['work', ...] -> sorted unique specific profile IDs (visible in those profiles + 'all' view)
export function normalizeItemProfiles(profiles) {
  if (profiles === undefined || profiles === null) return ['all'];
  const raw = Array.isArray(profiles)
    ? profiles
    : typeof profiles === 'string'
      ? [profiles]
      : [];
  if (Array.isArray(profiles) && profiles.length === 0) return [];
  const tags = new Set();
  let sawAll = false;
  for (const item of raw) {
    const clean = normalizeProfileTag(item);
    if (!clean) continue;
    if (clean === 'all') sawAll = true;
    else tags.add(clean);
  }
  if (tags.size > 0) return Array.from(tags).sort((a, b) => a.localeCompare(b));
  return sawAll ? ['all'] : [];
}

// Removes a deleted profile ID from an item's profiles list without widening
// exclusivity into 'all' (a single-profile item becomes [] / unassigned).
export function stripProfileFromItemProfiles(profiles, deletedId) {
  const cleanDeleted = normalizeProfileTag(deletedId);
  if (!cleanDeleted || cleanDeleted === 'all') return normalizeItemProfiles(profiles);
  const current = normalizeItemProfiles(profiles);
  if (current.includes('all')) return ['all'];
  const next = current.filter((p) => p !== cleanDeleted);
  return next;
}

export function connectionMatchesProfile(conn, profile, { requireEnabled = true } = {}) {
  if (!conn) return false;
  if (requireEnabled && !conn.enabled) return false;
  const target = normalizeProfileTag(profile) || 'all';
  if (target === 'all') return true;
  return Array.isArray(conn.profiles) && conn.profiles.includes(target);
}

// Strict profile matching across Skills, Memory, and Vault:
// - When profile is 'all' (default workspace / no profile selected): matches everything.
// - When profile is a specific named profile (e.g. 'work'): matches ONLY items whose
//   `profiles` explicitly include that profile. No implicit sharing across profiles.
export function itemMatchesProfile(itemOrProfiles, profile) {
  const target = normalizeProfileTag(profile) || 'all';
  if (target === 'all') return true;
  const list = Array.isArray(itemOrProfiles)
    ? itemOrProfiles
    : itemOrProfiles && typeof itemOrProfiles === 'object'
      ? (Array.isArray(itemOrProfiles.profiles) ? itemOrProfiles.profiles : itemOrProfiles.projects)
      : undefined;
  return Array.isArray(list) && list.includes(target);
}

// True for workspace-wide / global Library & Skill items (`['all']`).
// Unassigned items (`[]`) and named-project items (`['work']`) return false.
export function isGlobalItemProfiles(itemOrProfiles) {
  const list = Array.isArray(itemOrProfiles)
    ? itemOrProfiles
    : itemOrProfiles && typeof itemOrProfiles === 'object'
      ? (Array.isArray(itemOrProfiles.profiles) ? itemOrProfiles.profiles : itemOrProfiles.projects)
      : undefined;
  return Array.isArray(list) && list.length === 1 && list[0] === 'all';
}

// Matches an item for a read view:
// - profile === 'all': matches everything.
// - includeGlobal === false: strict profile match (only items in `profile`).
// - includeGlobal === true: open-project focus match (items in `profile` OR global `['all']`).
// Items belonging exclusively to other named projects never match.
export function itemMatchesProfileView(itemOrProfiles, profile, { includeGlobal = false } = {}) {
  if (itemMatchesProfile(itemOrProfiles, profile)) return true;
  return Boolean(includeGlobal && isGlobalItemProfiles(itemOrProfiles));
}

// True when a Connection belongs to the active project focus for automatic prompt recall:
// - Untagged workspace-wide connections (`['all']` only) always match.
// - Connections tagged to `project` (or with per-tool grants in `project`) match.
// - Connections explicitly tagged ONLY to other project(s) (`['all', 'other']`) do not match.
export function connectionMatchesProjectFocus(conn, project) {
  const target = normalizeProfileTag(project);
  if (!target || target === 'all') return true;
  if (!conn || typeof conn !== 'object') return false;
  const list = Array.isArray(conn.profiles) ? conn.profiles : ['all'];
  const named = list.filter((p) => p && p !== 'all');
  if (named.length === 0) return true;
  if (named.includes(target)) return true;
  const grants = conn.projectToolGrants;
  return Boolean(grants && Object.hasOwn(grants, target) && Array.isArray(grants[target]) && grants[target].length > 0);
}

// Strict ownership check for mutations/deletes by an agent restricted to a named profile.
// A scoped agent may only edit/delete items exclusively belonging to its profile.
export function itemEditableInProfile(itemOrProfiles, agentProfile) {
  const target = normalizeProfileTag(agentProfile) || 'all';
  if (target === 'all') return true;
  const list = Array.isArray(itemOrProfiles)
    ? itemOrProfiles
    : itemOrProfiles && typeof itemOrProfiles === 'object' && 'profiles' in itemOrProfiles
      ? itemOrProfiles.profiles
      : undefined;
  if (!Array.isArray(list)) return false;
  return list.length === 1 && list[0] === target;
}

// Exact per-tool grants are separate from whole-connection membership. Never feed
// a projected connection back into a write, or use it to authorize non-tool reads.
export function normalizeProjectToolGrants(raw) {
  const grants = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return grants;
  for (const [id, names] of Object.entries(raw)) {
    if (id === 'all' || id !== normalizeProfileTag(id) || !id || !Array.isArray(names)) continue;
    const valid = [...new Set(names.filter((n) => typeof n === 'string' && n.trim()))].sort();
    if (valid.length) grants[id] = valid;
  }
  return grants;
}

export function projectToolConnection(conn, profile = 'all') {
  const id = normalizeProfileTag(profile);
  if (!conn || !id) return null;
  if (connectionMatchesProfile(conn, id, { requireEnabled: false })) return conn;
  const grants = conn.projectToolGrants;
  if (!conn.enabled || !grants || !Object.hasOwn(grants, id) || !Array.isArray(grants[id])) return null;
  const names = new Set(grants[id]);
  const tools = (conn.tools || []).filter(({ name }) => names.has(name)
    && (!conn.allowedTools?.length || conn.allowedTools.includes(name)) && !conn.disabledTools?.includes(name));
  // An empty allowedTools list is unrestricted in the legacy format. Never
  // return an empty narrow view, including when the last tool is revoked.
  if (!tools.length) return null;
  const toolNames = tools.map((tool) => tool.name);
  const { projectToolGrants: _, ...base } = conn;
  return { ...base, profiles: [id], tools, toolNames, allowedTools: toolNames,
    pinnedTools: (conn.pinnedTools || []).filter((n) => toolNames.includes(n)), disabledTools: [],
    prompts: [], resources: [], serverInstructions: '', syncWarnings: [] };
}

// What an agent reads says `profile` and `profiles`, as the tools do. Some stores still keep the old names
// `project` and `projects` (or both). This gives the item with the new names only: the old name goes away, and
// its value moves to the new name when the item has no such name.
const AGENT_NAMES = new Map([['project', 'profile'], ['projects', 'profiles']]);
export function profileNames(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
  const named = [];
  for (const [key, value] of Object.entries(item)) {
    const name = AGENT_NAMES.get(key);
    if (!name) named.push([key, value]);
    else if (!Object.hasOwn(item, name)) named.push([name, value]);
  }
  return Object.fromEntries(named);
}
