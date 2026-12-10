// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop Skills Hub: local skill store, cross-agent discovery, import, and safe cleanup.

import { YOU, actorIn } from './actor.mjs';
import { normalizeAddedBy } from './context-names.mjs';
import { createHash, randomBytes } from 'node:crypto';
import {
  chmod,
  lstat,
  mkdir,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rm,
  rmdir,
  stat,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseDocument } from 'yaml';
import * as agentManifest from './agents/manifest.mjs';
import { atomicWriteFile, createWriteQueue } from './json-file-store.mjs';
import { escapeMarkdown, formatCodeList, pluralize } from './markdown.mjs';
import {
  MAX_PROFILES,
  PROFILE_CONTROL_RE,
  itemMatchesProfile,
  normalizeItemProfiles,
  normalizeProfileTag,
  stripProfileFromItemProfiles,
} from './profiles.mjs';
import { defaultDataDir } from './data-dir.mjs';
import { ProfileHistory } from './profile-history.mjs';
import { normalizeSkillNeeds, storedSkillNeeds } from './skill-needs.mjs';
import { hasSecret, hasSecretInBytes, secretInSkill, textsOfBytes } from './skill-secrets.mjs';
import { SkillVersions } from './skill-versions.mjs';

export const DEFAULT_BUNDLED_SKILLS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  'skills',
);

// Shipped bundled skills under the app's own `skills/` folder are read-only assets; caching
// their parsed metadata avoids re-reading and walking every bundled SKILL.md on every request.
let bundledDefaultIdsCache = null;
const bundledDefaultSkillCache = new Map();

export const MAX_SKILL_FILES = 500;
export const MAX_SKILL_BYTES = 10 * 1024 * 1024;
const MAX_VERSION_BYTES = 512 * 1024; // of a skill with all its files: a version of a larger one has SKILL.md only
const MAX_TEXT_FILE_BYTES = 256 * 1024; // of a file that comes with the text of a skill
export const HOST_ONLY_BUNDLED_SKILLS = Object.freeze(['sync-agents']);

// Adding a local package must not silently publish host instructions in cloud workspaces.
// These are the five core skills (skills/). A name that is not here does not exist on a hosted Loop.
const CLOUD_BUNDLED_SKILLS = new Set([
  'connect-computer', 'connect-tool', 'loop', 'profiles-and-skills', 'vault-and-approvals',
]);

// The skills that the five core skills replaced. An old reference (the notes of an agent, its copy of an old
// skill, a guide link in the dashboard) opens the skill that has that guidance now.
const BUNDLED_SKILL_ALIASES = Object.freeze({
  'capability-ladder': 'connect-tool',
  connections: 'connect-tool',
  'find-capability': 'connect-tool',
  'fix-connection': 'connect-tool',
  'sync-agents': 'connect-computer',
  'create-template': 'profiles-and-skills',
  'learn-workflow': 'profiles-and-skills',
  'setup-profile': 'profiles-and-skills',
  'setup-project': 'profiles-and-skills',
  skills: 'profiles-and-skills',
  'use-template': 'profiles-and-skills',
  vault: 'vault-and-approvals',
});

// AgentSkills specification naming rules: 1-64 lowercase alphanumeric chars and single hyphens,
// with no leading, trailing, or consecutive hyphens.
export const MAX_SKILL_SLUG_LENGTH = 64;
export const SLUG_PATTERN = /^(?=.{1,64}$)[a-z0-9]+(?:-[a-z0-9]+)*$/;
// Legacy permissive pattern used strictly when reading/listing/removing pre-existing directories on disk.
export const LEGACY_SLUG_PATTERN = /^[a-z0-9][a-z0-9._-]{0,99}$/i;
const SKIP_COPY_NAMES = new Set(['.git', 'node_modules', '.DS_Store', '.venv', 'venv', '__pycache__', '.pytest_cache', '.mypy_cache']);
const SKIP_LIST_NAMES = new Set(SKIP_COPY_NAMES);

const NATIVE_PATH_MARKERS = [
  '/builtin/skills/',
  '/Applications/',
  '/openai-bundled/',
  '/.codex/skills/.system/',
];

const FRONTMATTER_RE = /^\uFEFF?\s*---[ \t]*\r?\n(?:([\s\S]*?)\r?\n)??---[ \t]*(?:\r?\n|$)/;

const YAML_DOUBLE_QUOTE_ESCAPES = Object.freeze({
  '0': '\0',
  a: '\x07',
  b: '\b',
  t: '\t',
  '\t': '\t',
  n: '\n',
  v: '\v',
  f: '\f',
  r: '\r',
  e: '\x1b',
  ' ': ' ',
  '"': '"',
  '/': '/',
  '\\': '\\',
});

function codepointSort(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPathWithin(childPath, parentPath) {
  if (!childPath || !parentPath) return false;
  const rel = path.relative(parentPath, childPath);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function publicSkillMeta(skill, { stripPaths = false } = {}) {
  if (!skill || typeof skill !== 'object') return skill;
  if (!stripPaths) return { ...skill };
  const {
    path: _path,
    dir: _dir,
    filePath: _filePath,
    resolvedPath: _resolvedPath,
    symlinkTarget: _symlinkTarget,
    ...rest
  } = skill;
  return rest;
}

/* ---------------- Skill source definitions ---------------- */

function fallbackGlobalSkillDirs({ home = os.homedir(), env = process.env } = {}) {
  const claudeBase = env?.CLAUDE_CONFIG_DIR ? String(env.CLAUDE_CONFIG_DIR).trim() : '';
  const codexBase = env?.CODEX_HOME ? String(env.CODEX_HOME).trim() : '';
  return [
    { id: 'claude-code', label: 'Claude Code', dir: path.join(claudeBase || path.join(home, '.claude'), 'skills') },
    { id: 'codex', label: 'Codex', dir: path.join(codexBase || path.join(home, '.codex'), 'skills') },
    { id: 'antigravity', label: 'Antigravity', dir: path.join(home, '.gemini', 'config', 'skills') },
    { id: 'cursor', label: 'Cursor', dir: path.join(home, '.cursor', 'skills') },
    { id: 'shared-agents', label: 'Shared Agents (~/.agents)', dir: path.join(home, '.agents', 'skills') },
  ];
}

export function skillSourceDefinitions({ home = os.homedir(), env = process.env, manifest = agentManifest } = {}) {
  if (typeof manifest?.getGlobalSkillDirs === 'function') {
    return manifest.getGlobalSkillDirs({ home, env }).map(({ id, label, dir }) => ({ id, label, dir }));
  }
  return fallbackGlobalSkillDirs({ home, env });
}

/* ---------------- Frontmatter & classification helpers ---------------- */

function decodeYamlDoubleQuoted(inner) {
  return inner.replace(/\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2}|.)/g, (match, seq) => {
    if (seq.startsWith('u') || seq.startsWith('U') || seq.startsWith('x')) {
      const cp = parseInt(seq.slice(1), 16);
      try {
        return String.fromCodePoint(cp);
      } catch {
        return match;
      }
    }
    if (Object.hasOwn(YAML_DOUBLE_QUOTE_ESCAPES, seq)) {
      return YAML_DOUBLE_QUOTE_ESCAPES[seq];
    }
    return match;
  });
}

function stripYamlTrailingComment(raw) {
  const s = String(raw || '');
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '#' && (i === 0 || s[i - 1] === ' ' || s[i - 1] === '\t')) {
      return s.slice(0, i).trimEnd();
    }
  }
  return s.trimEnd();
}

function parseYamlQuotedScalar(raw) {
  const s = String(raw || '').trim();
  if (s.startsWith('"')) {
    let i = 1;
    while (i < s.length) {
      if (s[i] === '\\' && i + 1 < s.length) {
        i += 2;
        continue;
      }
      if (s[i] === '"') {
        const trailing = s.slice(i + 1).trim();
        if (!trailing || trailing.startsWith('#')) {
          return { matched: true, value: decodeYamlDoubleQuoted(s.slice(1, i)) };
        }
        return { matched: false, value: null };
      }
      i += 1;
    }
    return { matched: false, value: null };
  }
  if (s.startsWith("'")) {
    let i = 1;
    while (i < s.length) {
      if (s[i] === "'") {
        if (s[i + 1] === "'") {
          i += 2;
          continue;
        }
        const trailing = s.slice(i + 1).trim();
        if (!trailing || trailing.startsWith('#')) {
          return { matched: true, value: s.slice(1, i).replace(/''/g, "'") };
        }
        return { matched: false, value: null };
      }
      i += 1;
    }
    return { matched: false, value: null };
  }
  return { matched: false, value: null };
}

function unquoteYamlScalar(raw) {
  const quoted = parseYamlQuotedScalar(raw);
  if (quoted.matched) return quoted.value;
  return stripYamlTrailingComment(String(raw || '').trim());
}

function foldYamlBlock(lines, style) {
  let minIndent = Infinity;
  for (const line of lines) {
    if (line.trim().length === 0) continue;
    const match = line.match(/^([ \t]*)/);
    if (match && match[1].length < minIndent) minIndent = match[1].length;
  }
  if (!Number.isFinite(minIndent)) minIndent = 0;

  const dedented = lines.map((line) => (line.trim().length === 0 ? '' : line.slice(minIndent)));

  if (style === '|') {
    return dedented.join('\n').trim();
  }

  // Folded scalar ('>'): join consecutive non-blank lines with spaces, keep paragraph breaks.
  const out = [];
  let paragraph = [];
  for (const line of dedented) {
    if (line.trim().length === 0) {
      if (paragraph.length > 0) {
        out.push(paragraph.join(' '));
        paragraph = [];
      }
    } else {
      paragraph.push(line.trim());
    }
  }
  if (paragraph.length > 0) out.push(paragraph.join(' '));
  return out.join('\n').trim();
}

const FORBIDDEN_YAML_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function toSafePlainValue(value, depth = 0) {
  if (depth > 8 || value === null || value === undefined) return null;
  const t = typeof value;
  if (t === 'string' || t === 'boolean') return value;
  if (t === 'number') return Number.isFinite(value) ? value : String(value);
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) {
    return value.map((item) => toSafePlainValue(item, depth + 1));
  }
  if (t === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_YAML_KEYS.has(k)) continue;
      out[k] = toSafePlainValue(v, depth + 1);
    }
    return out;
  }
  return String(value);
}

function scalarToTrimmedString(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' || typeof value === 'boolean') return String(value).trim();
  return '';
}

function normalizeMetadataMap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (FORBIDDEN_YAML_KEYS.has(k)) continue;
    const key = String(k).trim();
    if (!key) continue;
    if (v === null || v === undefined) {
      out[key] = '';
    } else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      out[key] = String(v);
    } else {
      out[key] = toSafePlainValue(v, 1);
    }
  }
  return Object.keys(out).length > 0 ? out : null;
}

export function parseAllowedTools(raw) {
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item ?? '').trim()).filter(Boolean);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    // Split on whitespace outside parentheses so entries like `Bash(git:*) Read` or `Bash(git commit)` stay intact.
    const tokens = [];
    let current = '';
    let depth = 0;
    for (let i = 0; i < trimmed.length; i += 1) {
      const ch = trimmed[i];
      if (ch === '(') {
        depth += 1;
        current += ch;
      } else if (ch === ')' && depth > 0) {
        depth -= 1;
        current += ch;
      } else if (/\s/.test(ch) && depth === 0) {
        if (current) {
          tokens.push(current);
          current = '';
        }
      } else {
        current += ch;
      }
    }
    if (current) tokens.push(current);
    return tokens;
  }
  return [];
}

function parseFrontmatterLegacyLines(yamlBlock) {
  const lines = yamlBlock.split(/\r?\n/);
  const fields = { name: '', description: '' };

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^[ \t]*#/.test(line)) {
      i += 1;
      continue;
    }
    const keyMatch = line.match(/^(name|description|license|compatibility|allowed-tools)[ \t]*:[ \t]*(.*)$/);
    if (!keyMatch) {
      i += 1;
      continue;
    }

    const key = keyMatch[1];
    const rest = keyMatch[2].trim();
    const blockHeader = stripYamlTrailingComment(rest).trim();

    if (/^[>|][+-]?\d*$/.test(blockHeader)) {
      const style = blockHeader[0];
      const block = [];
      i += 1;
      while (i < lines.length) {
        const next = lines[i];
        if (next.trim().length === 0 || /^[ \t]+/.test(next)) {
          block.push(next);
          i += 1;
        } else {
          break;
        }
      }
      const folded = foldYamlBlock(block, style);
      if (key === 'name' || key === 'description' || folded) {
        fields[key] = folded;
      }
      continue;
    }

    const quoted = parseYamlQuotedScalar(rest);
    if (quoted.matched) {
      const val = quoted.value.trim();
      if (key === 'name' || key === 'description' || val) {
        fields[key] = val;
      }
      i += 1;
      continue;
    }

    const firstPart = stripYamlTrailingComment(rest).trim();
    const parts = firstPart ? [firstPart] : [];
    i += 1;
    while (i < lines.length) {
      const next = lines[i];
      if (/^[ \t]*#/.test(next)) {
        i += 1;
        continue;
      }
      if (/^[ \t]+\S/.test(next)) {
        const cleaned = stripYamlTrailingComment(next.trim()).trim();
        if (cleaned) parts.push(cleaned);
        i += 1;
      } else {
        break;
      }
    }
    const value = unquoteYamlScalar(parts.join(' ')).trim();
    if (key === 'name' || key === 'description' || value) {
      fields[key] = value;
    }
  }

  if (fields['allowed-tools']) {
    const list = parseAllowedTools(fields['allowed-tools']);
    if (list.length > 0) fields.allowedTools = list;
  }

  return fields;
}

export function parseFrontmatter(md) {
  const text = String(md || '');
  const match = text.match(FRONTMATTER_RE);
  if (!match) return { name: '', description: '' };
  if (match[1] === undefined || match[1].trim().length === 0) {
    return { name: '', description: '' };
  }

  const rawYaml = match[1];
  let parsed = null;
  try {
    const doc = parseDocument(rawYaml, {
      version: '1.2',
      schema: 'core',
      maxAliasCount: 50,
      uniqueKeys: false,
    });
    if (doc.errors.length === 0) {
      const js = doc.toJS({ mapAsMap: false, maxAliasCount: 50 });
      if (js && typeof js === 'object' && !Array.isArray(js)) {
        parsed = js;
      }
    }
  } catch {
    parsed = null;
  }

  if (!parsed) {
    return parseFrontmatterLegacyLines(rawYaml);
  }

  const fields = {
    name: scalarToTrimmedString(parsed.name),
    description: scalarToTrimmedString(parsed.description),
  };

  for (const [key, rawVal] of Object.entries(parsed)) {
    if (FORBIDDEN_YAML_KEYS.has(key) || key === 'name' || key === 'description') continue;
    if (key === 'license') {
      const val = scalarToTrimmedString(rawVal);
      if (val) fields.license = val;
    } else if (key === 'compatibility') {
      const val = scalarToTrimmedString(rawVal);
      if (val) fields.compatibility = val;
    } else if (key === 'metadata') {
      const meta = normalizeMetadataMap(rawVal);
      if (meta) fields.metadata = meta;
    } else if (key === 'allowed-tools' || key === 'allowedTools') {
      const list = parseAllowedTools(rawVal);
      if (list.length > 0) {
        fields['allowed-tools'] = typeof rawVal === 'string' ? rawVal.trim() : list.join(' ');
        fields.allowedTools = list;
      }
    } else if (rawVal !== undefined && rawVal !== null) {
      const safe = toSafePlainValue(rawVal);
      if (safe !== null && safe !== '') fields[key] = safe;
    }
  }

  return fields;
}

/**
 * Validates parsed SKILL.md frontmatter against the AgentSkills specification.
 * Returns { valid, errors, warnings }.
 */
export function validateSkillFrontmatter(frontmatter, { dirName = null } = {}) {
  const fm = frontmatter && typeof frontmatter === 'object' ? frontmatter : {};
  const errors = [];
  const warnings = [];

  const name = typeof fm.name === 'string' ? fm.name.trim() : '';
  if (!name) {
    errors.push('Frontmatter "name" is required.');
  } else {
    if (name.length > MAX_SKILL_SLUG_LENGTH) {
      errors.push(`Frontmatter "name" exceeds ${MAX_SKILL_SLUG_LENGTH} characters.`);
    }
    if (!SLUG_PATTERN.test(name)) {
      errors.push('Frontmatter "name" must use lowercase letters, digits, and single hyphens (no leading, trailing, or consecutive hyphens).');
    }
    if (typeof dirName === 'string' && dirName && name !== dirName) {
      errors.push(`Frontmatter "name" ("${name}") must match directory name ("${dirName}").`);
    }
  }

  const description = typeof fm.description === 'string' ? fm.description.trim() : '';
  if (!description) {
    errors.push('Frontmatter "description" is required.');
  } else if (description.length > 1024) {
    errors.push('Frontmatter "description" exceeds 1024 characters.');
  }

  if (fm.compatibility !== undefined) {
    if (typeof fm.compatibility !== 'string') {
      errors.push('Frontmatter "compatibility" must be a string.');
    } else if (fm.compatibility.length > 500) {
      errors.push('Frontmatter "compatibility" exceeds 500 characters.');
    }
  }

  if (fm.license !== undefined && typeof fm.license !== 'string') {
    errors.push('Frontmatter "license" must be a string.');
  }

  if (fm.metadata !== undefined && (typeof fm.metadata !== 'object' || fm.metadata === null || Array.isArray(fm.metadata))) {
    errors.push('Frontmatter "metadata" must be a key-value mapping.');
  }

  return { valid: errors.length === 0, errors, warnings };
}

/**
 * Ensures SKILL.md YAML frontmatter declares `name: <targetName>` so an installed skill's
 * frontmatter name always matches its directory name per the AgentSkills specification.
 * Preserves all other frontmatter fields (description, license, compatibility, metadata, allowed-tools) and body.
 */
export function alignSkillFrontmatterName(md, targetName) {
  const cleanTarget = String(targetName || '').trim();
  const text = String(md || '');
  if (!cleanTarget) return text;

  const match = text.match(FRONTMATTER_RE);
  if (!match) {
    return `---\nname: ${cleanTarget}\n---\n\n${text}`;
  }

  const fm = parseFrontmatter(text);
  if (fm.name === cleanTarget) return text;

  const rawBlock = match[1] ?? '';
  const newline = text.includes('\r\n') ? '\r\n' : '\n';
  const body = text.slice(match[0].length);
  const lines = rawBlock.length > 0 ? rawBlock.split(/\r?\n/) : [];
  const nextLines = [];
  let replaced = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!replaced && /^name[ \t]*:/.test(line)) {
      nextLines.push(`name: ${cleanTarget}`);
      replaced = true;
      // Skip any indented continuation lines belonging to a multi-line `name:` scalar.
      while (i + 1 < lines.length && /^[ \t]+\S/.test(lines[i + 1])) {
        i += 1;
      }
      continue;
    }
    nextLines.push(line);
  }

  if (!replaced) {
    nextLines.unshift(`name: ${cleanTarget}`);
  }

  return `---${newline}${nextLines.join(newline)}${newline}---${newline}${body}`;
}

function normalizePosixPath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/\/+$/, '');
}

export function isNativeOrSystemSkill(entryName, resolvedPath) {
  const name = String(entryName || '');
  if (name.startsWith('.')) {
    return 'Native built-in to this harness (never imported)';
  }
  const normalized = normalizePosixPath(resolvedPath);
  for (const marker of NATIVE_PATH_MARKERS) {
    if (normalized.includes(marker)) {
      return 'Native built-in to this harness (never imported)';
    }
  }
  return null;
}

export function isLoopSelfSkill(entryName, resolvedPath) {
  if (String(entryName || '').toLowerCase() === 'loop') return true;
  const normalized = normalizePosixPath(resolvedPath).toLowerCase();
  return normalized.endsWith('/loop/skills/loop');
}

/* ---------------- Filesystem utilities ---------------- */

export function isValidSlug(id) {
  if (typeof id !== 'string') return false;
  if (!SLUG_PATTERN.test(id)) return false;
  if (id === '.' || id === '..' || id.includes('/') || id.includes('\\')) return false;
  return true;
}

export function isReadableSlug(id) {
  if (typeof id !== 'string') return false;
  if (!LEGACY_SLUG_PATTERN.test(id)) return false;
  if (id === '.' || id === '..' || id.includes('/') || id.includes('\\')) return false;
  return true;
}

export function sanitizeSlug(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, MAX_SKILL_SLUG_LENGTH)
    .replace(/-+$/g, '');
  return isValidSlug(cleaned) ? cleaned : null;
}

async function resolveConfinedEntry(fullPath, resolvedRoot) {
  let lst;
  try {
    lst = await lstat(fullPath);
  } catch {
    return null;
  }

  if (lst.isSymbolicLink()) {
    let real;
    try {
      real = await realpath(fullPath);
    } catch {
      return null;
    }
    if (!isPathWithin(real, resolvedRoot)) {
      return { escaped: true, real, isDir: false, isFile: false, st: null };
    }
    let st;
    try {
      st = await stat(real);
    } catch {
      return null;
    }
    return { escaped: false, real, isDir: st.isDirectory(), isFile: st.isFile(), st };
  }

  if (lst.isDirectory()) {
    let real;
    try {
      real = await realpath(fullPath);
    } catch {
      return null;
    }
    if (!isPathWithin(real, resolvedRoot)) {
      return { escaped: true, real, isDir: false, isFile: false, st: null };
    }
    return { escaped: false, real, isDir: true, isFile: false, st: lst };
  }

  if (lst.isFile()) {
    return { escaped: false, real: fullPath, isDir: false, isFile: true, st: lst };
  }

  return null;
}

// Deterministically SHA-256 hashes an array of { path, content } (or { rel, buffer }) file entries
// using the exact same length-prefixed framing and codepoint ordering as hashSkillTree.
export function hashSkillFiles(files) {
  const normalized = [];
  for (const entry of Array.isArray(files) ? files : []) {
    const rawRel = entry?.rel ?? entry?.path;
    if (typeof rawRel !== 'string' || !rawRel) continue;
    const rel = rawRel.replace(/\\/g, '/').replace(/^\/+/, '');
    const buf = Buffer.isBuffer(entry.buffer)
      ? entry.buffer
      : Buffer.isBuffer(entry.content)
        ? entry.content
        : Buffer.from(String(entry.content ?? ''), 'utf8');
    normalized.push({ rel, buf });
  }
  normalized.sort((a, b) => codepointSort(a.rel, b.rel));

  const hash = createHash('sha256');
  for (const item of normalized) {
    const relBuf = Buffer.from(item.rel, 'utf8');
    hash.update(`F:${relBuf.length}:`);
    hash.update(relBuf);
    hash.update(`:${item.buf.length}:`);
    hash.update(item.buf);
    hash.update('\n');
  }
  return hash.digest('hex');
}

// Reads all confined files in a skill tree, or gives null for more than `maxBytes`. Skips .git / node_modules /
// .DS_Store and any symlink whose target escapes dirPath.
async function readSkillTree(dirPath, { maxBytes = Infinity } = {}) {
  const resolvedRoot = await realpath(dirPath);
  const visitedDirs = new Set([resolvedRoot]);
  const files = [];
  let totalBytes = 0;

  async function walk(currentDir, relPrefix) {
    let entries;
    try {
      entries = await readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => codepointSort(a.name, b.name));

    for (const entry of entries) {
      if (SKIP_COPY_NAMES.has(entry.name)) continue;
      const full = path.join(currentDir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;

      const resolved = await resolveConfinedEntry(full, resolvedRoot);
      if (!resolved || resolved.escaped) continue;

      if (resolved.isDir) {
        if (visitedDirs.has(resolved.real)) continue;
        visitedDirs.add(resolved.real);
        await walk(full, rel);
      } else if (resolved.isFile) {
        files.push({ rel, real: resolved.real, runs: Boolean(resolved.st.mode & 0o100) });
        totalBytes += resolved.st.size;
      }
    }
  }

  await walk(resolvedRoot, '');
  if (totalBytes > maxBytes) return null;
  return Promise.all(
    files.map(async ({ rel, real, runs }) => ({ rel, buffer: await readFile(real), runs })),
  );
}

// Deterministically SHA-256 hashes all confined files (relative paths + bytes) in a skill tree.
export async function hashSkillTree(dirPath) {
  return hashSkillFiles(await readSkillTree(dirPath));
}

// The files of a skill as plain JSON, for lib/undo.mjs and lib/skill-versions.mjs, and back.
const packFiles = (files) => files.map(({ rel, buffer, runs }) => ({ path: rel, data: buffer.toString('base64'), ...(runs ? { runs: true } : {}) }));
const unpackFiles = (files) => files.map(({ path: rel, data, runs }) => ({ path: rel, buffer: Buffer.from(data, 'base64'), runs: runs === true }));

const badFile = (message, status = 400) => Object.assign(new Error(message), { status, code: 'SKILL_FILE' });

// The files that change with the text of a skill: [{ path, text }], and `text: null` for one that goes.
function normalizeFileChanges(raw) {
  if (!Array.isArray(raw) || raw.length > MAX_SKILL_FILES) throw badFile('Send the files as a list.');
  const changes = new Map();
  for (const entry of raw) {
    const rel = normalizeSkillRelativePath(entry?.path);
    const { text } = entry;
    if (/[\x00-\x1f\x7f]/.test(rel)) throw badFile('The name of a file cannot have this character.');
    if (/^skill\.md(?:\/|$)/i.test(rel)) throw badFile('SKILL.md is the skill itself. Give the file another name.');
    if (text !== null && typeof text !== 'string') throw badFile(`"${rel}" is not a text file.`);
    if (text !== null && Buffer.byteLength(text) > MAX_TEXT_FILE_BYTES) throw badFile(`"${rel}" is larger than 256 KB.`, 413);
    changes.set(rel, text);
  }
  for (const rel of changes.keys()) {
    const inIt = [...changes.keys()].find((other) => other.startsWith(`${rel}/`));
    if (inIt) throw badFile(`"${rel}" is a file and a folder.`);
  }
  return changes;
}

// Writes and removes files in the folder of a skill. Nothing is written when one of them does not fit.
async function changeSkillFiles(dir, changes) {
  const root = await realpath(dir);
  const sizes = new Map((await readSkillTree(root)).map(({ rel, buffer }) => [rel, buffer.length]));
  const modes = new Map();
  for (const [rel, text] of changes) {
    const parts = rel.split('/');
    for (let n = 1; n <= parts.length; n += 1) { // a file can be no folder of another one, and no link leads out of the folder
      const st = await lstat(path.join(root, ...parts.slice(0, n))).catch(() => null);
      if (st && (n < parts.length ? !st.isDirectory() : !st.isFile())) throw badFile(`The skill has something else with the name "${parts.slice(0, n).join('/')}".`, 409);
      if (st && n === parts.length) modes.set(rel, st.mode & 0o100 ? 0o700 : 0o600);
    }
    if (text === null) sizes.delete(rel);
    else sizes.set(rel, Buffer.byteLength(text));
  }
  if (sizes.size > MAX_SKILL_FILES || [...sizes.values()].reduce((sum, n) => sum + n, 0) > MAX_SKILL_BYTES) throw badFile('The skill is too large with these files.', 413);
  for (const [rel, text] of changes) {
    const file = path.join(root, ...rel.split('/'));
    if (text !== null) {
      await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
      await atomicWriteFile(file, text, { mode: modes.get(rel) || 0o600 });
      continue;
    }
    await rm(file, { force: true });
    for (let up = path.dirname(file); up !== root; up = path.dirname(up)) if (!(await rmdir(up).then(() => true, () => false))) break; // an empty folder goes, too
  }
}

// Copies a skill directory into destDir while confining all symlinks strictly within resolvedSrc
// and enforcing file count and byte size caps (G6-25).
async function copySkillDirConfined(
  resolvedSrc,
  destDir,
  { maxFiles = MAX_SKILL_FILES, maxBytes = MAX_SKILL_BYTES } = {},
) {
  await mkdir(destDir, { recursive: true, mode: 0o700 });
  const visitedDirs = new Set([resolvedSrc]);
  let fileCount = 0;
  let totalBytes = 0;

  async function walk(srcCurrent, destCurrent) {
    const entries = await readdir(srcCurrent, { withFileTypes: true });
    entries.sort((a, b) => codepointSort(a.name, b.name));

    for (const entry of entries) {
      if (SKIP_COPY_NAMES.has(entry.name)) continue;
      const srcFull = path.join(srcCurrent, entry.name);
      const destFull = path.join(destCurrent, entry.name);

      const resolved = await resolveConfinedEntry(srcFull, resolvedSrc);
      if (!resolved || resolved.escaped) {
        // Skip broken symlinks, special files, and any symlink escaping resolvedSrc.
        continue;
      }

      if (resolved.isDir) {
        if (visitedDirs.has(resolved.real)) continue;
        visitedDirs.add(resolved.real);
        await mkdir(destFull, { recursive: true, mode: 0o700 });
        await walk(srcFull, destFull);
      } else if (resolved.isFile) {
        fileCount += 1;
        if (fileCount > maxFiles) {
          const err = new Error(`Skill exceeds maximum file limit (${maxFiles} files).`);
          err.status = 400;
          throw err;
        }
        if (totalBytes + resolved.st.size > maxBytes) {
          const err = new Error(
            `Skill exceeds maximum size limit (${Math.round(maxBytes / (1024 * 1024))} MiB).`,
          );
          err.status = 400;
          throw err;
        }
        const buf = await readFile(resolved.real);
        totalBytes += buf.length;
        if (totalBytes > maxBytes) {
          const err = new Error(
            `Skill exceeds maximum size limit (${Math.round(maxBytes / (1024 * 1024))} MiB).`,
          );
          err.status = 400;
          throw err;
        }
        if (hasSecretInBytes([buf])) throw secretInSkill();
        const mode = resolved.st.mode & 0o100 ? 0o700 : 0o600;
        await writeFile(destFull, buf, { mode });
        await chmod(destFull, mode);
      }
    }
  }

  await walk(resolvedSrc, destDir);
}

async function listAuxiliaryFiles(rootDir) {
  let resolvedRoot;
  try {
    resolvedRoot = await realpath(rootDir);
  } catch {
    return [];
  }
  const files = [];
  const visitedDirs = new Set([resolvedRoot]);

  async function walk(currentDir, relPrefix) {
    let entries;
    try {
      entries = await readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (SKIP_LIST_NAMES.has(entry.name)) continue;
      if (!relPrefix && entry.name === 'SKILL.md') continue;

      const full = path.join(currentDir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;

      const resolved = await resolveConfinedEntry(full, resolvedRoot);
      if (!resolved || resolved.escaped) continue;

      if (resolved.isDir) {
        if (visitedDirs.has(resolved.real)) continue;
        visitedDirs.add(resolved.real);
        await walk(full, rel);
      } else if (resolved.isFile) {
        files.push(rel);
      }
    }
  }

  await walk(resolvedRoot, '');
  files.sort((a, b) => a.localeCompare(b));
  return files;
}

// G6-18: Match sources strictly by exact def.id (case-insensitive).
// An explicit empty array [] selects zero agents (never all agents).
function filterSkillSourceDefs(defs, sourceFilter) {
  if (sourceFilter === null || sourceFilter === undefined) return defs;
  if (Array.isArray(sourceFilter)) {
    const wanted = new Set(
      sourceFilter.map((s) => String(s ?? '').trim().toLowerCase()).filter(Boolean),
    );
    if (wanted.size === 0) return [];
    return defs.filter((d) => wanted.has(d.id.toLowerCase()));
  }
  if (typeof sourceFilter === 'string') {
    const norm = sourceFilter.trim().toLowerCase();
    if (!norm) return defs;
    return defs.filter((d) => d.id.toLowerCase() === norm);
  }
  return [];
}

async function resolveProtectedLoopRoots(skillStore) {
  const candidates = [skillStore?.dir, skillStore?.skillsDir, skillStore?.bundledDir].filter(Boolean);
  const roots = new Set();
  for (const dir of candidates) {
    const resolved = await realpath(dir).catch(() => path.resolve(dir));
    roots.add(resolved);
  }
  return [...roots];
}

function isInsideAnyRoot(targetReal, protectedRoots) {
  if (!targetReal) return false;
  return protectedRoots.some((root) => isPathWithin(targetReal, root));
}

function overlapsProtectedLoopRoot(targetReal, protectedRoots) {
  if (!targetReal) return false;
  return protectedRoots.some((root) => isPathWithin(targetReal, root) || isPathWithin(root, targetReal));
}

function isAllProfiles(profiles) {
  return Array.isArray(profiles) && profiles.length === 1 && profiles[0] === 'all';
}

function profilesEqual(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function validateSkillProfiles(raw) {
  if (typeof raw === 'string') {
    if (PROFILE_CONTROL_RE.test(raw)) {
      throw Object.assign(new Error('Skill profiles cannot contain control characters.'), { status: 400 });
    }
    return normalizeItemProfiles(raw);
  }
  if (!Array.isArray(raw)) {
    throw Object.assign(new Error('Skill profiles must be a string or an array of strings.'), { status: 400 });
  }
  if (raw.length > MAX_PROFILES) {
    throw Object.assign(new Error(`A skill can belong to at most ${MAX_PROFILES} profiles.`), { status: 400 });
  }
  for (const item of raw) {
    if (typeof item !== 'string') {
      throw Object.assign(new Error('Each skill profile must be a string.'), { status: 400 });
    }
    if (PROFILE_CONTROL_RE.test(item)) {
      throw Object.assign(new Error('Skill profiles cannot contain control characters.'), { status: 400 });
    }
  }
  return normalizeItemProfiles(raw);
}

// The Connections that a Skill needs (lib/skill-needs.mjs) stay in the meta of the Skill, also when its
// text changes or it is imported again: they are about this workspace, not about the text.
const PROVENANCE_STRING_FIELDS = [
  'kind',
  'source',
  'sourceUrl',
  'templateSlug',
  'templateKind',
  'releaseId',
  'releaseHash',
  'skillHash',
  'installedAt',
  'updatedAt',
  'publishedAt',
  'author',
  'origin',
];

export function normalizeSkillProvenance(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  for (const field of PROVENANCE_STRING_FIELDS) {
    const val = raw[field];
    if (typeof val === 'string' && val.trim()) {
      out[field] = val.trim().slice(0, 500);
    }
  }
  if (Number.isInteger(raw.release) && raw.release > 0) {
    out.release = raw.release;
  }
  return Object.keys(out).length > 0 ? out : null;
}

function withMetaProvenance(meta, provenance) {
  const normalized = normalizeSkillProvenance(provenance);
  if (normalized) meta.provenance = normalized;
  else delete meta.provenance;
  return meta;
}

function normalizeSkillRelativePath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath || rawPath.length > 512) {
    throw Object.assign(new Error(`Invalid skill file path "${rawPath}".`), { status: 400 });
  }
  if (rawPath.includes('\0') || rawPath.includes('\\') || rawPath.startsWith('/')) {
    throw Object.assign(new Error(`Invalid skill file path "${rawPath}".`), { status: 400 });
  }
  const segments = rawPath.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..' || SKIP_COPY_NAMES.has(seg))) {
    throw Object.assign(new Error(`Invalid skill file path "${rawPath}".`), { status: 400 });
  }
  return segments.join('/');
}

function withMetaNeeds(meta, needs) {
  const list = storedSkillNeeds(needs);
  if (list.length > 0) meta.needs = list;
  else delete meta.needs;
  return meta;
}

function withMetaPinned(meta, pinned) {
  if (pinned === true) meta.pinned = true;
  else delete meta.pinned;
  return meta;
}

function withMetaProfiles(metaEntry, profiles) {
  const next = { ...(metaEntry && typeof metaEntry === 'object' && !Array.isArray(metaEntry) ? metaEntry : {}) };
  const normalized = normalizeItemProfiles(profiles);
  if (isAllProfiles(normalized)) {
    delete next.profiles;
  } else {
    next.profiles = normalized;
  }
  return next;
}

// Who saved a skill last: "You", or the name of an agent.
const writerOf = (meta) => meta?.updatedBy || (meta?.addedBy?.kind === 'agent' ? meta.addedBy.name : YOU);

/* ---------------- SkillStore ---------------- */

export class SkillStore {
  constructor(dir = defaultDataDir(), options = {}) {
    const opts = options && typeof options === 'object' ? options : {};
    this.dir = dir;
    this.versions = new SkillVersions(dir);
    this.coverVersionSecrets = opts.coverVersionSecrets;
    this.history = new ProfileHistory(dir);
    this.skillsDir = path.join(dir, 'skills');
    this.metaFile = path.join(dir, 'skills-meta.json');
    this.personal = Boolean(opts.personal);
    this.cloud = this.personal || Boolean(opts.hosted);
    this.stripPaths = opts.stripPaths !== undefined ? Boolean(opts.stripPaths) : Boolean(this.personal || opts.hosted);
    this.bundledDir =
      opts.bundledDir === undefined ? DEFAULT_BUNDLED_SKILLS_DIR : opts.bundledDir || null;

    if (opts.excludeBundled !== undefined && opts.excludeBundled !== null) {
      const list = Array.isArray(opts.excludeBundled)
        ? opts.excludeBundled
        : opts.excludeBundled instanceof Set
          ? [...opts.excludeBundled]
          : [];
      this.excludeBundled = new Set(list.map((s) => String(s).trim().toLowerCase()).filter(Boolean));
    } else if (this.personal) {
      this.excludeBundled = new Set(HOST_ONLY_BUNDLED_SKILLS);
    } else {
      this.excludeBundled = new Set();
    }

    // These guides describe host operations and are never useful on cloud workspaces.
    if (this.cloud) {
      for (const id of HOST_ONLY_BUNDLED_SKILLS) this.excludeBundled.add(id);
    }
    this._withQueue = createWriteQueue();
  }

  _withLock(fn) {
    return this._withQueue(fn);
  }

  async _readMeta() {
    try {
      const raw = await readFile(this.metaFile, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rawMap =
          parsed.skills && typeof parsed.skills === 'object' && !Array.isArray(parsed.skills)
            ? parsed.skills
            : parsed;
        // Deduplicate any legacy case-insensitive key collisions in metadata (G6-15).
        const out = {};
        const seenLower = new Set();
        for (const [k, v] of Object.entries(rawMap)) {
          const lower = k.toLowerCase();
          if (seenLower.has(lower)) continue;
          seenLower.add(lower);
          out[k] = v;
        }
        return out;
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        // Corrupted or unreadable meta file degrades gracefully to empty metadata.
      }
    }
    return {};
  }

  async _writeMeta(skillsMeta) {
    const payload = JSON.stringify({ version: 1, skills: skillsMeta }, null, 2) + '\n';
    await atomicWriteFile(this.metaFile, payload, { mode: 0o600 });
  }

  async _assertNoCaseCollision(slug, metaMap) {
    const slugLower = slug.toLowerCase();
    const existingDirs = await this._listSkillDirs(this.skillsDir);
    for (const existingId of existingDirs) {
      if (existingId.toLowerCase() === slugLower && existingId !== slug) {
        const err = new Error(
          `Skill "${slug}" conflicts with existing skill "${existingId}" (skill IDs are case-insensitive).`,
        );
        err.status = 409;
        err.code = 'SKILL_ID_CONFLICT';
        throw err;
      }
    }
    for (const metaId of Object.keys(metaMap || {})) {
      if (metaId.toLowerCase() === slugLower && metaId !== slug) {
        const err = new Error(
          `Skill "${slug}" conflicts with existing skill "${metaId}" (skill IDs are case-insensitive).`,
        );
        err.status = 409;
        err.code = 'SKILL_ID_CONFLICT';
        throw err;
      }
    }
  }

  async _readSkillRecordFrom(baseDir, id, { meta = null, bundled = false, includeContent = false } = {}) {
    const skillDir = path.join(baseDir, id);
    const mdPath = path.join(skillDir, 'SKILL.md');
    const useBundledCache = bundled && baseDir === DEFAULT_BUNDLED_SKILLS_DIR;
    let parsed = useBundledCache ? bundledDefaultSkillCache.get(id) : undefined;
    if (parsed === undefined) {
      let content;
      try {
        // System provenance comes from a regular packaged file, never a path alias.
        if (bundled && (!(await lstat(skillDir)).isDirectory() || !(await lstat(mdPath)).isFile())) {
          if (useBundledCache) bundledDefaultSkillCache.set(id, null);
          return null;
        }
        content = await readFile(mdPath, 'utf8');
      } catch (err) {
        if (useBundledCache && (err?.code === 'ENOENT' || err?.code === 'ENOTDIR')) {
          bundledDefaultSkillCache.set(id, null);
        }
        return null;
      }

      const fm = parseFrontmatter(content);
      const files = await listAuxiliaryFiles(skillDir);
      parsed = {
        name: fm.name || id,
        description: fm.description || '',
        license: fm.license || '',
        compatibility: fm.compatibility || '',
        metadata: fm.metadata || null,
        allowedTools: Array.isArray(fm.allowedTools) && fm.allowedTools.length > 0 ? fm.allowedTools : null,
        files,
        content,
      };
      if (useBundledCache) bundledDefaultSkillCache.set(id, parsed);
    }
    if (!parsed) return null;

    const record = {
      id,
      name: parsed.name,
      description: parsed.description,
      namespace: bundled ? 'system' : 'user',
      source: bundled ? 'Loop built-in' : meta?.source || 'Local',
      files: [...parsed.files],
      importedAt: bundled ? null : meta?.importedAt || null,
      profiles: normalizeItemProfiles(meta?.profiles),
      path: skillDir,
    };
    if (parsed.license) record.license = parsed.license;
    if (parsed.compatibility) record.compatibility = parsed.compatibility;
    if (parsed.metadata) record.metadata = { ...parsed.metadata };
    if (parsed.allowedTools) record.allowedTools = [...parsed.allowedTools];
    if (!bundled && typeof meta?.contentHash === 'string' && meta.contentHash) {
      record.contentHash = meta.contentHash;
    }
    const provenance = bundled ? null : normalizeSkillProvenance(meta?.provenance);
    if (provenance) record.provenance = provenance;
    const addedBy = bundled ? null : normalizeAddedBy(meta?.addedBy);
    if (addedBy) record.addedBy = addedBy;
    if (!bundled) {
      record.createdBy = meta?.createdBy || writerOf(meta);
      record.updatedBy = writerOf(meta);
      record.updatedAt = record.importedAt;
      if (meta?.unseen === true) record.unseen = true;
      if (meta?.seenAt) record.seenAt = meta.seenAt;
      if (meta?.scriptsRead && meta.scriptsRead === meta.contentHash) record.scriptsRead = true;
    }
    const needs = bundled ? [] : storedSkillNeeds(meta?.needs);
    if (needs.length > 0) record.needs = needs;
    if (!bundled && meta?.pinned === true) record.pinned = true;
    if (bundled) {
      record.bundled = true;
      record.systemId = `system:${id}`;
    }
    if (includeContent) {
      record.content = parsed.content;
    }
    return this.stripPaths ? publicSkillMeta(record, { stripPaths: true }) : record;
  }

  async _readSkillRecord(id, metaMap, includeContent = false) {
    return this._readSkillRecordFrom(this.skillsDir, id, {
      meta: metaMap[id] || {},
      bundled: false,
      includeContent,
    });
  }

  async _listSkillDirs(baseDir, { excludeNames = null } = {}) {
    if (!baseDir) return [];
    let entries;
    try {
      entries = await readdir(baseDir, { withFileTypes: true });
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') return [];
      throw err;
    }

    const ids = [];
    for (const entry of entries) {
      if (entry.name.startsWith('.')) continue;
      if (!isReadableSlug(entry.name)) continue;
      const lower = entry.name.toLowerCase();
      if (excludeNames && excludeNames.has(lower)) continue;

      const full = path.join(baseDir, entry.name);
      let isDir = entry.isDirectory();
      if (entry.isSymbolicLink()) {
        try {
          isDir = (await stat(full)).isDirectory();
        } catch {
          continue;
        }
      }
      if (!isDir) continue;
      ids.push(entry.name);
    }
    return ids;
  }

  async _listBundledDirs() {
    let ids;
    if (this.bundledDir === DEFAULT_BUNDLED_SKILLS_DIR) {
      if (!bundledDefaultIdsCache) {
        bundledDefaultIdsCache = await this._listSkillDirs(this.bundledDir);
      }
      ids = this.excludeBundled?.size
        ? bundledDefaultIdsCache.filter((id) => !this.excludeBundled.has(id.toLowerCase()))
        : [...bundledDefaultIdsCache];
    } else {
      ids = await this._listSkillDirs(this.bundledDir, { excludeNames: this.excludeBundled });
    }
    return this.cloud ? ids.filter((id) => CLOUD_BUNDLED_SKILLS.has(id)) : ids;
  }

  async list({ profile = 'all', includeContent = false } = {}) {
    const [metaMap, bundledIds, userIds] = await Promise.all([
      this._readMeta(),
      this._listBundledDirs(),
      this._listSkillDirs(this.skillsDir),
    ]);

    // Preserve legacy user IDs; disambiguate only a colliding built-in's catalog ID.
    const userKeys = new Set(userIds.map((id) => id.toLowerCase()));
    const records = await Promise.all([
      ...bundledIds.map((id) =>
        this._readSkillRecordFrom(this.bundledDir, id, {
          meta: metaMap[`system:${id}`] || (!userKeys.has(id.toLowerCase()) && metaMap[id]) || null,
          bundled: true,
          includeContent,
        }),
      ),
      ...userIds.map((id) => this._readSkillRecord(id, metaMap, includeContent)),
    ]);
    const byId = new Map();
    for (const record of records) {
      if (!record) continue;
      if (record.bundled && userKeys.has(record.id.toLowerCase())) record.id = record.systemId;
      byId.set(record.id.toLowerCase(), record);
    }

    let out = [...byId.values()];
    if (profile && profile !== 'all') {
      out = out.filter((skill) => itemMatchesProfile(skill, profile));
    }
    out.sort((a, b) => a.id.localeCompare(b.id));
    return out;
  }

  async _resolveSkillLocation(ref) {
    const systemOnly = typeof ref === 'string' && ref.startsWith('system:');
    const rawId = systemOnly ? ref.slice(7) : ref;
    if (!isReadableSlug(rawId)) return null;
    const [metaMap, userIds] = await Promise.all([this._readMeta(), this._listSkillDirs(this.skillsDir)]);
    if (!systemOnly && userIds.includes(rawId)) {
      const skillDir = path.join(this.skillsDir, rawId);
      const record = await this._readSkillRecord(rawId, metaMap, false);
      return record ? { skillDir, record, bundled: false } : null;
    }
    if (this.excludeBundled?.has(rawId.toLowerCase())) return null;
    const id = BUNDLED_SKILL_ALIASES[rawId] || rawId;
    const bundledIds = await this._listBundledDirs();
    if (!bundledIds.includes(id)) return null;
    const shadowed = userIds.some((key) => key.toLowerCase() === id.toLowerCase());
    if (shadowed && !systemOnly) return null;
    const skillDir = path.join(this.bundledDir, id);
    const record = await this._readSkillRecordFrom(this.bundledDir, id, {
      meta: metaMap[`system:${id}`] || (!shadowed && metaMap[id]) || null,
      bundled: true,
      includeContent: false,
    });
    if (!record) return null;
    if (shadowed) record.id = record.systemId;
    return { skillDir, record, bundled: true };
  }

  // Lists every confined file in a Skill directory (SKILL.md first) with byte sizes and SHA-256 digests.
  async listSkillManifestFiles(ref, { maxFiles = 512, maxBytes = 16 * 1024 * 1024, maskText = null } = {}) {
    const loc = await this._resolveSkillLocation(ref);
    if (!loc) return null;
    let resolvedRoot;
    try {
      resolvedRoot = await realpath(loc.skillDir);
    } catch {
      return null;
    }
    const visitedDirs = new Set([resolvedRoot]);
    const rawFiles = [];

    async function walk(currentDir, relPrefix) {
      let entries;
      try {
        entries = await readdir(currentDir, { withFileTypes: true });
      } catch {
        return;
      }
      entries.sort((a, b) => codepointSort(a.name, b.name));
      for (const entry of entries) {
        if (SKIP_LIST_NAMES.has(entry.name)) continue;
        const full = path.join(currentDir, entry.name);
        const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
        const resolved = await resolveConfinedEntry(full, resolvedRoot);
        if (!resolved || resolved.escaped) continue;
        if (resolved.isDir) {
          if (visitedDirs.has(resolved.real)) continue;
          visitedDirs.add(resolved.real);
          await walk(full, rel);
        } else if (resolved.isFile) {
          rawFiles.push({ rel, real: resolved.real });
        }
      }
    }

    await walk(resolvedRoot, '');
    rawFiles.sort((a, b) => {
      if (a.rel === 'SKILL.md') return -1;
      if (b.rel === 'SKILL.md') return 1;
      return codepointSort(a.rel, b.rel);
    });

    const files = [];
    let totalBytes = 0;
    for (const item of rawFiles) {
      if (files.length >= maxFiles) break;
      let buf;
      try {
        buf = await readFile(item.real);
      } catch {
        continue;
      }
      if (typeof maskText === 'function') {
        const rawText = buf.toString('utf8');
        const maskedText = maskText(item.rel, rawText);
        if (maskedText !== rawText) {
          buf = Buffer.from(maskedText, 'utf8');
        }
      }
      if (totalBytes + buf.byteLength > maxBytes) continue;
      totalBytes += buf.byteLength;
      const digest = `sha256:${createHash('sha256').update(buf).digest('hex')}`;
      files.push({ rel: item.rel, size: buf.byteLength, digest });
    }
    return { skill: loc.record, files };
  }

  // Reads one confined file from a Skill directory. Rejects traversal, backslashes, and escaped symlinks.
  async readSkillFile(ref, rawRelPath, { maxBytes = 16 * 1024 * 1024 } = {}) {
    if (typeof rawRelPath !== 'string' || !rawRelPath || rawRelPath.length > 512) {
      return { ok: false, code: 'invalid_path' };
    }
    if (rawRelPath.includes('\0') || rawRelPath.includes('\\') || rawRelPath.startsWith('/')) {
      return { ok: false, code: 'invalid_path' };
    }
    const segments = rawRelPath.split('/');
    if (segments.some((seg) => !seg || seg === '.' || seg === '..' || SKIP_LIST_NAMES.has(seg))) {
      return { ok: false, code: 'invalid_path' };
    }
    const relPath = segments.join('/');
    const loc = await this._resolveSkillLocation(ref);
    if (!loc) return { ok: false, code: 'not_found' };
    let resolvedRoot;
    try {
      resolvedRoot = await realpath(loc.skillDir);
    } catch {
      return { ok: false, code: 'not_found' };
    }
    const full = path.join(resolvedRoot, ...segments);
    const resolved = await resolveConfinedEntry(full, resolvedRoot);
    if (!resolved || resolved.escaped || !resolved.isFile) {
      return { ok: false, code: 'not_found' };
    }
    let buffer;
    try {
      buffer = await readFile(resolved.real);
    } catch {
      return { ok: false, code: 'not_found' };
    }
    if (buffer.byteLength > maxBytes) {
      return { ok: false, code: 'too_large' };
    }
    const digest = `sha256:${createHash('sha256').update(buffer).digest('hex')}`;
    return { ok: true, skill: loc.record, relPath, buffer, size: buffer.byteLength, digest };
  }

  async get(ref) {
    const systemOnly = typeof ref === 'string' && ref.startsWith('system:');
    const rawId = systemOnly ? ref.slice(7) : ref;
    if (!isReadableSlug(rawId)) return null;
    const [metaMap, userIds] = await Promise.all([this._readMeta(), this._listSkillDirs(this.skillsDir)]);
    if (!systemOnly && userIds.includes(rawId)) return this._readSkillRecord(rawId, metaMap, true);
    if (this.excludeBundled?.has(rawId.toLowerCase())) return null;
    const id = BUNDLED_SKILL_ALIASES[rawId] || rawId;
    const bundledIds = await this._listBundledDirs();
    if (!bundledIds.includes(id)) return null;
    const shadowed = userIds.some((key) => key.toLowerCase() === id.toLowerCase());
    if (shadowed && !systemOnly) return null;
    const record = await this._readSkillRecordFrom(this.bundledDir, id, {
      meta: metaMap[`system:${id}`] || (!shadowed && metaMap[id]) || null, bundled: true, includeContent: true,
    });
    if (record && shadowed) record.id = record.systemId;
    return record;
  }

  async search(query = '', { profile = 'all' } = {}) {
    const all = await this.list({ profile });
    const q = String(query || '').trim().toLowerCase();
    if (!q) {
      return all.map(({ id, name, description, source, profiles, namespace, systemId, bundled }) =>
        bundled
          ? { id, name, description, source, profiles, namespace, systemId, bundled: true }
          : { id, name, description, source, profiles, namespace },
      );
    }

    const tokens = q.split(/\s+/).filter(Boolean);
    const scored = [];

    for (const skill of all) {
      const idLower = skill.id.toLowerCase();
      const nameLower = skill.name.toLowerCase();
      const descLower = skill.description.toLowerCase();
      const srcLower = skill.source.toLowerCase();
      const haystack = `${idLower} ${nameLower} ${descLower} ${srcLower}`;

      const exactPhrase = haystack.includes(q);
      const allTokens = tokens.every((t) => haystack.includes(t));
      if (!exactPhrase && !allTokens) continue;

      let score = 1;
      if (idLower === q || nameLower === q) score = 4;
      else if (idLower.includes(q) || nameLower.includes(q)) score = 3;
      else if (exactPhrase) score = 2;

      scored.push({
        score,
        item: {
          id: skill.id,
          name: skill.name,
          description: skill.description,
          source: skill.source,
          profiles: skill.profiles,
          namespace: skill.namespace,
          ...(skill.bundled ? { bundled: true, systemId: skill.systemId } : {}),
        },
      });
    }

    scored.sort((a, b) => b.score - a.score || a.item.id.localeCompare(b.item.id));
    return scored.map((s) => s.item);
  }

  async saveFromDir(
    slug,
    srcDir,
    {
      source = 'Imported',
      maxFiles = MAX_SKILL_FILES,
      maxBytes = MAX_SKILL_BYTES,
      profiles,
      addedBy,
      provenance,
      expectedHash = null,
    } = {},
  ) {
    if (!isReadableSlug(slug)) {
      throw Object.assign(new Error(`Invalid skill slug "${slug}".`), {
        status: 400,
        code: 'INVALID_SKILL_SLUG',
      });
    }
    if (slug.toLowerCase() === 'loop') {
      throw new Error('Skill slug "loop" is reserved.');
    }
    const validatedProfiles = profiles !== undefined ? validateSkillProfiles(profiles) : undefined;

    let resolvedSrc;
    try {
      resolvedSrc = await realpath(srcDir);
    } catch {
      throw new Error(`Skill source directory not found: ${srcDir}`);
    }

    const skillMdEntry = await resolveConfinedEntry(path.join(resolvedSrc, 'SKILL.md'), resolvedSrc);
    if (!skillMdEntry || skillMdEntry.escaped || !skillMdEntry.isFile) {
      throw new Error(
        skillMdEntry?.escaped
          ? `Skill SKILL.md symlink escapes skill directory: ${srcDir}`
          : `Skill directory is missing a readable SKILL.md: ${srcDir}`,
      );
    }

    let skillMdBuf;
    try {
      skillMdBuf = await readFile(skillMdEntry.real);
    } catch {
      throw new Error(`Skill directory is missing a readable SKILL.md: ${srcDir}`);
    }

    return this._withLock(async () => {
      await mkdir(this.skillsDir, { recursive: true, mode: 0o700 });
      const metaMap = await this._readMeta();
      await this._assertNoCaseCollision(slug, metaMap);
      if (!isValidSlug(slug)) {
        throw Object.assign(
          new Error(
            `Invalid skill slug "${slug}". Skill names must be 1-${MAX_SKILL_SLUG_LENGTH} lowercase letters, digits, and single hyphens.`,
          ),
          { status: 400, code: 'INVALID_SKILL_SLUG' },
        );
      }
      if (!Object.hasOwn(metaMap, slug) && Object.keys(metaMap).length >= 200) {
        throw Object.assign(new Error('Workspace skill limit (200 skills) reached. Delete unused skills first.'), {
          status: 409,
          code: 'SKILLS_CAPACITY',
        });
      }

      if (hasSecretInBytes([skillMdBuf])) throw secretInSkill();
      const skillMdFm = parseFrontmatter(skillMdBuf.toString('utf8'));
      if (hasSecret([skillMdFm.name, skillMdFm.description])) throw secretInSkill();

      const destDir = path.join(this.skillsDir, slug);

      let sameDir = false;
      try {
        sameDir = (await realpath(destDir)) === resolvedSrc;
      } catch {
        sameDir = false;
      }

      let contentHash;
      if (!sameDir) {
        const tmpDir = path.join(
          this.skillsDir,
          `.tmp-${slug}-${process.pid}-${randomBytes(4).toString('hex')}`,
        );
        try {
          await copySkillDirConfined(resolvedSrc, tmpDir, { maxFiles, maxBytes });
          contentHash = await hashSkillTree(tmpDir);
          if (expectedHash && contentHash !== expectedHash) {
            throw Object.assign(
              new Error(`Skill "${slug}" content hash mismatch (expected ${expectedHash}, got ${contentHash}).`),
              { status: 422, code: 'SKILL_INTEGRITY_MISMATCH', expectedHash, actualHash: contentHash },
            );
          }
          await this._keepVersion(slug, metaMap[slug]);
          await rm(destDir, { recursive: true, force: true });
          await rename(tmpDir, destDir);
        } catch (err) {
          await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
          throw err;
        }
      } else {
        const files = await readSkillTree(destDir);
        if (hasSecretInBytes(files.map((f) => f.buffer))) throw secretInSkill();
        contentHash = hashSkillFiles(files);
        if (expectedHash && contentHash !== expectedHash) {
          throw Object.assign(
            new Error(`Skill "${slug}" content hash mismatch (expected ${expectedHash}, got ${contentHash}).`),
            { status: 422, code: 'SKILL_INTEGRITY_MISMATCH', expectedHash, actualHash: contentHash },
          );
        }
        await this._keepVersion(slug, metaMap[slug]);
      }

      const effectiveProfiles = validatedProfiles !== undefined
        ? validatedProfiles
        : normalizeItemProfiles(metaMap[slug]?.profiles);
      const effectiveProvenance = provenance !== undefined ? provenance : metaMap[slug]?.provenance;
      return this._saved(slug, metaMap, withMetaPinned(
        withMetaProvenance(
          withMetaNeeds(
            withMetaProfiles(
              {
                source: String(source || 'Imported'),
                importedAt: new Date().toISOString(),
                contentHash,
                ...(normalizeAddedBy(addedBy) ? { addedBy: normalizeAddedBy(addedBy) } : {}),
              },
              effectiveProfiles,
            ),
            metaMap[slug]?.needs,
          ),
          effectiveProvenance,
        ),
        metaMap[slug]?.pinned === true,
      ));
    });
  }

  async saveSkillFiles(
    slug,
    files,
    {
      source = 'Local',
      maxFiles = MAX_SKILL_FILES,
      maxBytes = MAX_SKILL_BYTES,
      profiles,
      addedBy,
      needs,
      pinned,
      provenance,
      expectedHash = null,
      removed = null, // { meta, versions } of a removed skill that comes back (putBack)
      again = false, // files that the skill had before: one that could run (`runs`) can run again
    } = {},
  ) {
    if (typeof slug === 'string' && slug.trim().startsWith('system:')) {
      throw new Error('Bundled Loop skills are read-only.');
    }
    if (!isReadableSlug(slug)) {
      throw Object.assign(new Error(`Invalid skill slug "${slug}".`), {
        status: 400,
        code: 'INVALID_SKILL_SLUG',
      });
    }
    if (slug.toLowerCase() === 'loop') {
      throw new Error('Skill slug "loop" is reserved.');
    }
    if (!Array.isArray(files) || files.length === 0) {
      throw Object.assign(new Error('Skill files must be a non-empty array.'), { status: 400 });
    }
    const validatedProfiles = profiles !== undefined ? validateSkillProfiles(profiles) : undefined;
    const validatedNeeds = needs !== undefined ? normalizeSkillNeeds(needs) : undefined;

    const normalizedFiles = [];
    const seenPaths = new Set();
    let totalBytes = 0;
    for (const entry of files) {
      const rel = normalizeSkillRelativePath(entry?.path ?? entry?.rel);
      if (seenPaths.has(rel)) {
        throw Object.assign(new Error(`Duplicate skill file "${rel}".`), { status: 400 });
      }
      seenPaths.add(rel);
      if (normalizedFiles.length + 1 > maxFiles) {
        throw Object.assign(new Error(`Skill exceeds maximum file limit (${maxFiles} files).`), { status: 400 });
      }
      const buf = Buffer.isBuffer(entry?.buffer)
        ? entry.buffer
        : Buffer.isBuffer(entry?.content)
          ? entry.content
          : Buffer.from(String(entry?.content ?? ''), 'utf8');
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        throw Object.assign(
          new Error(`Skill exceeds maximum size limit (${Math.round(maxBytes / (1024 * 1024))} MiB).`),
          { status: 400 },
        );
      }
      normalizedFiles.push({ rel, buffer: buf, mode: again && entry.runs === true ? 0o700 : 0o600 });
    }
    if (!seenPaths.has('SKILL.md')) {
      throw Object.assign(new Error('Skill files must include SKILL.md.'), { status: 400 });
    }

    const plannedHash = hashSkillFiles(normalizedFiles);
    if (expectedHash && plannedHash !== expectedHash) {
      throw Object.assign(
        new Error(`Skill "${slug}" content hash mismatch (expected ${expectedHash}, got ${plannedHash}).`),
        { status: 422, code: 'SKILL_INTEGRITY_MISMATCH', expectedHash, actualHash: plannedHash },
      );
    }

    return this._withLock(async () => {
      await mkdir(this.skillsDir, { recursive: true, mode: 0o700 });
      const metaMap = await this._readMeta();
      await this._assertNoCaseCollision(slug, metaMap);
      if (!isValidSlug(slug) && !again) {
        throw Object.assign(
          new Error(
            `Invalid skill slug "${slug}". Skill names must be 1-${MAX_SKILL_SLUG_LENGTH} lowercase letters, digits, and single hyphens.`,
          ),
          { status: 400, code: 'INVALID_SKILL_SLUG' },
        );
      }
      if (!Object.hasOwn(metaMap, slug) && Object.keys(metaMap).length >= 200) {
        throw Object.assign(new Error('Workspace skill limit (200 skills) reached. Delete unused skills first.'), {
          status: 409,
          code: 'SKILLS_CAPACITY',
        });
      }

      if (again) {
        const there = Object.hasOwn(metaMap, slug) || (await this._listSkillDirs(this.skillsDir)).includes(slug);
        if (removed && there) {
          throw Object.assign(new Error(`There is another "${slug}" in Loop now. Remove that one first.`), {
            status: 409,
            code: 'SKILL_EXISTS',
          });
        }
        if (!removed && !there) throw Object.assign(new Error('Skill not found.'), { status: 404 });
      }
      if (removed) this._putVersionsBack(slug, removed.versions);
      else await this._keepVersion(slug, metaMap[slug]);

      const destDir = path.join(this.skillsDir, slug);
      const tmpDir = path.join(
        this.skillsDir,
        `.tmp-${slug}-${process.pid}-${randomBytes(4).toString('hex')}`,
      );
      let contentHash;
      try {
        await mkdir(tmpDir, { recursive: true, mode: 0o700 });
        for (const item of normalizedFiles) {
          const outPath = path.join(tmpDir, ...item.rel.split('/'));
          await mkdir(path.dirname(outPath), { recursive: true, mode: 0o700 });
          await writeFile(outPath, item.buffer, { mode: item.mode });
          await chmod(outPath, item.mode);
        }
        contentHash = await hashSkillTree(tmpDir);
        if (expectedHash && contentHash !== expectedHash) {
          throw Object.assign(
            new Error(`Skill "${slug}" content hash mismatch (expected ${expectedHash}, got ${contentHash}).`),
            { status: 422, code: 'SKILL_INTEGRITY_MISMATCH', expectedHash, actualHash: contentHash },
          );
        }
        await rm(destDir, { recursive: true, force: true });
        await rename(tmpDir, destDir);
      } catch (err) {
        await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
        throw err;
      }

      const effectiveProfiles = validatedProfiles !== undefined
        ? validatedProfiles
        : normalizeItemProfiles(metaMap[slug]?.profiles);
      const effectiveProvenance = provenance !== undefined ? provenance : metaMap[slug]?.provenance;
      const effectivePinned = pinned !== undefined ? Boolean(pinned) : metaMap[slug]?.pinned === true;
      if (removed) return this._saved(slug, metaMap, withMetaProfiles({ ...removed.meta, contentHash }, effectiveProfiles), { asItWas: true });
      return this._saved(slug, metaMap, withMetaPinned(
        withMetaProvenance(
          withMetaNeeds(
            withMetaProfiles(
              {
                source: String(again ? metaMap[slug]?.source || 'Local' : source || 'Local'),
                importedAt: new Date().toISOString(),
                contentHash,
                ...(normalizeAddedBy(addedBy) ? { addedBy: normalizeAddedBy(addedBy) } : {}),
              },
              effectiveProfiles,
            ),
            validatedNeeds !== undefined ? validatedNeeds : metaMap[slug]?.needs,
          ),
          effectiveProvenance,
        ),
        effectivePinned,
      ));
    });
  }

  async saveSkillMarkdown(
    rawSlug,
    {
      name = '',
      description = '',
      content = '',
      source = 'Local',
      profiles,
      addedBy,
      needs,
      pinned,
      provenance,
      files, // the files of its folder that change, too: [{ path, text }], text null = it goes
      expectedHash = null,
      strictSlug = false,
      createOnly = false,
    } = {},
  ) {
    const explicitRaw = typeof rawSlug === 'string' ? rawSlug.trim() : '';
    const candidate = explicitRaw || String(name || '').trim();
    if (candidate.startsWith('system:')) throw new Error('Bundled Loop skills are read-only.');
    if (explicitRaw && (explicitRaw.includes('/') || explicitRaw.includes('\\') || explicitRaw.includes('\0') || explicitRaw === '.' || explicitRaw === '..')) {
      throw Object.assign(new Error(`Invalid skill slug "${explicitRaw}".`), {
        status: 400,
        code: 'INVALID_SKILL_SLUG',
      });
    }
    if (strictSlug && explicitRaw && !isValidSlug(explicitRaw)) {
      throw Object.assign(
        new Error(
          `Invalid skill slug "${explicitRaw}". Skill names must be 1-${MAX_SKILL_SLUG_LENGTH} lowercase letters, digits, and single hyphens.`,
        ),
        { status: 400, code: 'INVALID_SKILL_SLUG' },
      );
    }
    const sanitizedSlug = isValidSlug(candidate) ? candidate : sanitizeSlug(candidate);
    if (!sanitizedSlug && !(explicitRaw && isReadableSlug(explicitRaw))) {
      throw new Error('Skill id or name is required and must contain letters or numbers.');
    }
    if ((sanitizedSlug || explicitRaw).toLowerCase() === 'loop') {
      throw new Error('Skill slug "loop" is reserved.');
    }
    const validatedProfiles = profiles !== undefined ? validateSkillProfiles(profiles) : undefined;
    // undefined keeps what the Skill needs now; null or [] removes it.
    const validatedNeeds = needs !== undefined ? normalizeSkillNeeds(needs) : undefined;
    const fileChanges = files !== undefined ? normalizeFileChanges(files) : new Map();

    const rawBody = String(content ?? '');
    const hasFm = FRONTMATTER_RE.test(rawBody);

    return this._withLock(async () => {
      await mkdir(this.skillsDir, { recursive: true, mode: 0o700 });
      const metaMap = await this._readMeta();
      const existingDirs = await this._listSkillDirs(this.skillsDir);

      // Preserve case-insensitive collision rejection (G6-15) before sanitizing uppercase input.
      if (explicitRaw && isReadableSlug(explicitRaw)) {
        await this._assertNoCaseCollision(explicitRaw, metaMap);
      }

      // Allow updating an already-existing legacy skill directory in place; enforce strict spec slugs for new skills.
      const slug =
        explicitRaw && isReadableSlug(explicitRaw) && existingDirs.includes(explicitRaw)
          ? explicitRaw
          : sanitizedSlug;
      if (!slug) {
        throw new Error('Skill id or name is required and must contain letters or numbers.');
      }
      await this._assertNoCaseCollision(slug, metaMap);
      // The caller checked that no Skill has this id. Under the write lock that must still be true.
      if (createOnly && existingDirs.includes(slug)) {
        throw Object.assign(new Error(`A Skill with the id "${slug}" already exists.`), {
          status: 409,
          code: 'SKILL_EXISTS',
        });
      }

      const cleanName = String(name || slug).trim();
      const cleanDesc = String(description || '').trim();
      let md;
      if (hasFm) {
        md = rawBody.endsWith('\n') ? rawBody : `${rawBody}\n`;
      } else {
        const fmLines = ['---', `name: ${JSON.stringify(cleanName)}`];
        if (cleanDesc) fmLines.push(`description: ${JSON.stringify(cleanDesc)}`);
        fmLines.push('---', '');
        const body = rawBody.trim();
        md = `${fmLines.join('\n')}${body ? `${body}\n` : ''}`;
      }

      if (Buffer.byteLength(md, 'utf8') > 256 * 1024) {
        throw Object.assign(new Error('Skill markdown exceeds the 256 KB limit.'), { status: 413, code: 'SKILL_TOO_LARGE' });
      }
      if (expectedHash) {
        const mdHash = hashSkillFiles([{ path: 'SKILL.md', content: md }]);
        if (mdHash !== expectedHash) {
          throw Object.assign(
            new Error(`Skill "${slug}" content hash mismatch (expected ${expectedHash}, got ${mdHash}).`),
            { status: 422, code: 'SKILL_INTEGRITY_MISMATCH', expectedHash, actualHash: mdHash },
          );
        }
      }

      if (!Object.hasOwn(metaMap, slug) && Object.keys(metaMap).length >= 200) {
        throw Object.assign(new Error('Workspace skill limit (200 skills) reached. Delete unused skills first.'), {
          status: 409,
          code: 'SKILLS_CAPACITY',
        });
      }

      await this._keepVersion(slug, metaMap[slug]);
      const destDir = path.join(this.skillsDir, slug);
      await mkdir(destDir, { recursive: true, mode: 0o700 });
      if (fileChanges.size) await changeSkillFiles(destDir, fileChanges).catch(async (err) => { await rmdir(destDir).catch(() => {}); throw err; });
      await atomicWriteFile(path.join(destDir, 'SKILL.md'), md, { mode: 0o600 });

      const contentHash = await hashSkillTree(destDir);
      const effectiveProfiles = validatedProfiles !== undefined
        ? validatedProfiles
        : normalizeItemProfiles(metaMap[slug]?.profiles);
      const effectiveProvenance = provenance !== undefined ? provenance : metaMap[slug]?.provenance;
      const effectivePinned = pinned !== undefined ? Boolean(pinned) : metaMap[slug]?.pinned === true;
      return this._saved(slug, metaMap, withMetaPinned(
        withMetaProvenance(
          withMetaNeeds(
            withMetaProfiles(
              {
                source: String(source || 'Local'),
                importedAt: new Date().toISOString(),
                contentHash,
                ...(normalizeAddedBy(addedBy) ? { addedBy: normalizeAddedBy(addedBy) } : {}),
              },
              effectiveProfiles,
            ),
            validatedNeeds !== undefined ? validatedNeeds : metaMap[slug]?.needs,
          ),
          effectiveProvenance,
        ),
        effectivePinned,
      ));
    });
  }

  async verifyIntegrity(id, { expectedHash = null } = {}) {
    if (!isReadableSlug(id)) {
      return { ok: false, id: String(id || ''), liveHash: null, recordedHash: null, expectedHash, reason: 'invalid_slug' };
    }
    const [metaMap, userIds] = await Promise.all([this._readMeta(), this._listSkillDirs(this.skillsDir)]);
    if (!userIds.includes(id)) {
      return { ok: false, id, liveHash: null, recordedHash: null, expectedHash, reason: 'not_found' };
    }
    const skillDir = path.join(this.skillsDir, id);
    let liveHash = null;
    try {
      liveHash = await hashSkillTree(skillDir);
    } catch {
      return { ok: false, id, liveHash: null, recordedHash: metaMap[id]?.contentHash || null, expectedHash, reason: 'unreadable' };
    }
    const recordedHash = typeof metaMap[id]?.contentHash === 'string' && metaMap[id].contentHash ? metaMap[id].contentHash : null;
    if (expectedHash && liveHash !== expectedHash) {
      return { ok: false, id, liveHash, recordedHash, expectedHash, reason: 'expected_hash_mismatch' };
    }
    if (recordedHash && liveHash !== recordedHash) {
      return { ok: false, id, liveHash, recordedHash, expectedHash, reason: 'recorded_hash_mismatch' };
    }
    return { ok: true, id, liveHash, recordedHash, expectedHash, reason: null };
  }

  async updateMeta(id, patch = {}) {
    if (typeof id !== 'string') return null;
    const ref = id.trim();
    const systemOnly = ref.startsWith('system:');
    const cleanId = systemOnly ? ref.slice(7) : ref;
    if (!isReadableSlug(cleanId)) return null;
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw Object.assign(new Error('Skill metadata patch must be an object.'), { status: 400 });
    }
    const patchProfiles = Object.hasOwn(patch, 'profiles') && patch.profiles !== undefined
      ? validateSkillProfiles(patch.profiles)
      : undefined;
    let patchPinned;
    if (Object.hasOwn(patch, 'pinned') && patch.pinned !== undefined) {
      if (typeof patch.pinned !== 'boolean') {
        throw Object.assign(new Error('Skill pinned flag must be a boolean.'), { status: 400 });
      }
      patchPinned = patch.pinned;
    }

    return this._withLock(async () => {
      const [metaMap, userIds, bundledIds] = await Promise.all([
        this._readMeta(),
        this._listSkillDirs(this.skillsDir),
        this._listBundledDirs(),
      ]);

      const inUser = !systemOnly && userIds.includes(cleanId);
      const inBundled = !inUser && bundledIds.includes(cleanId);
      if (!inUser && !inBundled) return null;
      if (!inUser && patchPinned !== undefined) {
        throw Object.assign(new Error('Bundled Loop skills cannot be pinned.'), { status: 400 });
      }

      // Existing clients persist unshadowed, plain-ID profile tags at the plain key.
      // Once a canonical override exists, keep using its distinct metadata slot.
      const canonical = `system:${cleanId}`;
      const metaId = inBundled && (systemOnly || Object.hasOwn(metaMap, canonical)) ? canonical : cleanId;
      const previous = metaMap[metaId] || metaMap[cleanId] || {};
      const existingRecord = await this._readSkillRecordFrom(
        inUser ? this.skillsDir : this.bundledDir,
        cleanId,
        {
          meta: previous,
          bundled: !inUser,
          includeContent: false,
        },
      );
      if (!existingRecord) return null;

      const seen = patch.seen === true && inUser && previous.unseen === true;
      const read = patch.scriptsRead === true && inUser && existingRecord.scriptsRead !== true;
      if (patchProfiles !== undefined || patchPinned !== undefined || seen || read) {
        let nextMeta = { ...(inUser ? previous : {}) };
        if (seen) {
          delete nextMeta.unseen;
          nextMeta.seenAt = existingRecord.importedAt;
        }
        if (read) nextMeta.scriptsRead = previous.contentHash;
        if (patchProfiles !== undefined) {
          nextMeta = withMetaProfiles(nextMeta, patchProfiles);
          // An explicit all-profiles choice must not fall back to legacy metadata.
          if (metaId === canonical && !nextMeta.profiles) nextMeta.profiles = ['all'];
        }
        if (patchPinned !== undefined) {
          nextMeta = withMetaPinned(nextMeta, patchPinned);
        }
        if (Object.keys(nextMeta).length > 0) {
          metaMap[metaId] = nextMeta;
        } else {
          delete metaMap[metaId];
        }
        await this._writeMeta(metaMap);
        if (inUser) this.history.skillSaved(existingRecord, { was: existingRecord.profiles, now: normalizeItemProfiles(nextMeta.profiles) });
      }

      return this.get(ref);
    });
  }

  async stripProfile(profileId) {
    const cleanId = normalizeProfileTag(profileId);
    if (!cleanId || cleanId === 'all') return { updated: 0 };

    return this._withLock(async () => {
      const metaMap = await this._readMeta();
      let updated = 0;
      for (const [slug, meta] of Object.entries(metaMap)) {
        if (!meta || typeof meta !== 'object' || Array.isArray(meta)) continue;
        if (!Array.isArray(meta.profiles)) continue;
        const current = normalizeItemProfiles(meta.profiles);
        if (isAllProfiles(current)) continue;
        const next = stripProfileFromItemProfiles(current, cleanId);
        if (profilesEqual(current, next)) continue;
        metaMap[slug] = withMetaProfiles(meta, next);
        updated += 1;
      }
      if (updated > 0) {
        await this._writeMeta(metaMap);
      }
      return { updated };
    });
  }

  async remove(id) {
    if (!isReadableSlug(id)) return false;

    return this._withLock(async () => {
      const [existingDirs, bundledIds, metaMap] = await Promise.all([
        this._listSkillDirs(this.skillsDir),
        this._listBundledDirs(),
        this._readMeta(),
      ]);
      const dirExists = existingDirs.includes(id);
      if (!dirExists && bundledIds.includes(id)) return false;

      const metaExists = Object.prototype.hasOwnProperty.call(metaMap, id);

      if (!dirExists && !metaExists) return false;

      const record = await this._readSkillRecord(id, metaMap);
      if (dirExists) {
        const destDir = path.join(this.skillsDir, id);
        await rm(destDir, { recursive: true, force: true });
      }
      if (metaExists) {
        delete metaMap[id];
        await this._writeMeta(metaMap);
      }
      try { this.versions.forget(id); } catch (err) { console.error(`[loop-skills] Could not forget the versions of "${id}":`, err?.message || err); }
      if (record) this.history.skillSaved(record, { was: record.profiles });
      return true;
    });
  }

  /** A skill of the person as plain JSON, to keep it when it is removed (lib/undo.mjs). Null when it is too large. */
  async packed(id) {
    if (!isReadableSlug(id) || !(await this._listSkillDirs(this.skillsDir)).includes(id)) return null;
    const files = await readSkillTree(path.join(this.skillsDir, id), { maxBytes: MAX_SKILL_BYTES });
    return files && { files: packFiles(files), meta: (await this._readMeta())[id] || {}, versions: this.versions.packed(id) };
  }

  /** Brings a removed skill back as it was, in `profiles`. Never over a skill that is there now. */
  async putBack(id, { files, meta, versions }, { profiles }) {
    return this.saveSkillFiles(id, unpackFiles(files), { removed: { meta, versions }, again: true, profiles });
  }

  /** The versions of a skill, newest first: the first one is the skill as it is now. Null when there is no such skill. */
  async listVersions(id) {
    if (!isReadableSlug(id)) return null;
    return this._withLock(async () => {
      if (!(await this._listSkillDirs(this.skillsDir)).includes(id)) return null;
      const isNow = await this._keepVersion(id, (await this._readMeta())[id]);
      this._forgetSecretVersions(id);
      return this.versions.list(id).map(({ id: versionId, at, who, files }, i) => {
        const content = unpackFiles(files.filter((f) => f.path === 'SKILL.md'))[0].buffer.toString('utf8');
        const { name, description } = parseFrontmatter(content);
        return { id: versionId, at: new Date(at).toISOString(), by: who, current: isNow && i === 0, name: name || id, description: description || '', content };
      });
    });
  }

  /**
   * Saves an older version of a skill again: it becomes the newest one. Null when there is no such version.
   * A version with a key in it (from before Loop kept no such version) does not come back: SECRET_IN_SKILL.
   */
  async restoreVersion(id, versionId) {
    const version = isReadableSlug(id) ? this.versions.get(id, versionId) : null;
    if (!version) return null;
    const files = unpackFiles(version.files);
    // A version of a large skill has SKILL.md only: the other files stay as they are.
    if (!version.whole) files.push(...(await readSkillTree(path.join(this.skillsDir, id))).filter((f) => f.rel !== 'SKILL.md'));
    if (hasSecretInBytes(files.map((f) => f.buffer))) throw secretInSkill();
    const cover = await this.coverVersionSecrets?.();
    if (cover && files.some((f) => textsOfBytes(f.buffer).some((text) => cover(text) !== text))) throw secretInSkill();
    return this.saveSkillFiles(id, files, { again: true, addedBy: { kind: 'owner' } });
  }

  // The end of each save, under the lock: what Loop knows of the skill, and its new version. What an agent saved is
  // `unseen` until the person looks at it, or saves the skill; `seenAt` is the save that they saw last, and `scriptsRead`
  // the text whose scripts they read. `asItWas`: it was removed and comes back.
  async _saved(slug, metaMap, meta, { asItWas = false } = {}) {
    const before = metaMap[slug];
    const changed = before?.contentHash !== meta.contentHash;
    const updatedBy = actorIn(this.dir);
    const unseen = meta.addedBy?.kind === 'agent' && (before?.unseen === true || changed);
    metaMap[slug] = asItWas ? meta : {
      ...meta,
      createdBy: before ? before.createdBy || writerOf(before) : updatedBy,
      updatedBy,
      ...(unseen ? { unseen } : {}),
      ...(before?.seenAt ? { seenAt: before.seenAt } : {}),
      ...(before?.scriptsRead ? { scriptsRead: before.scriptsRead } : {}),
    };
    await this._writeMeta(metaMap);
    const was = this._textOf(slug);
    await this._keepVersion(slug, metaMap[slug]);
    const summary = await this._readSkillRecord(slug, metaMap, false);
    if (!summary) {
      throw new Error(`Saved skill "${slug}" could not be read back.`);
    }
    this.history.skillSaved(summary, {
      was: before ? normalizeItemProfiles(before.profiles) : [],
      now: summary.profiles,
      text: changed ? { was, now: this._textOf(slug) } : null,
    });
    return summary;
  }

  // The hash of the newest version of a skill, or ''.
  _textOf(slug) {
    try {
      return this.versions.newest(slug)?.hash || '';
    } catch {
      return '';
    }
  }

  // Under the lock: the skill as it is now becomes its newest version, if it is not that already. True when it is.
  // A save must never fail because of it. A skill with a key in it (from before Loop refused such a skill) is never
  // a version: the key would stay there, in clear text, after the person moved it to the Vault. The versions that
  // have one from that time go at the same moment.
  async _keepVersion(slug, meta) {
    try {
      const dir = path.join(this.skillsDir, slug);
      const whole = await readSkillTree(dir, { maxBytes: MAX_VERSION_BYTES });
      const files = whole || [{ rel: 'SKILL.md', buffer: await readFile(path.join(dir, 'SKILL.md')), runs: false }];
      if (!files.some((f) => f.rel === 'SKILL.md' && f.buffer.length <= MAX_VERSION_BYTES)) return false;
      if (hasSecretInBytes(files.map((f) => f.buffer))) {
        this._forgetSecretVersions(slug);
        return false;
      }
      const saved = Date.parse(meta?.importedAt) || Date.now();
      // The last save is a version already? Then a person changed the files in the folder since.
      const byHand = this.versions.newest(slug)?.at >= saved;
      this.versions.add(slug, {
        ...(byHand ? { who: YOU, at: Date.now() } : { who: writerOf(meta), at: saved }),
        hash: hashSkillFiles(files),
        whole: Boolean(whole),
        files: packFiles(files),
      });
      return true;
    } catch (err) {
      if (err?.code !== 'ENOENT') console.error(`[loop-skills] Could not keep a version of "${slug}":`, err?.message || err);
      return false;
    }
  }

  // Takes out the versions of a skill that have a key in them.
  _forgetSecretVersions(slug) {
    try {
      for (const { id, files } of this.versions.list(slug)) {
        if (hasSecretInBytes(unpackFiles(files).map((f) => f.buffer))) this.versions.remove(slug, id);
      }
    } catch (err) {
      console.error(`[loop-skills] Could not look for keys in the versions of "${slug}":`, err?.message || err);
    }
  }

  _putVersionsBack(slug, versions) {
    try {
      this.versions.putBack(slug, versions || []);
    } catch (err) {
      console.error(`[loop-skills] Could not bring back the versions of "${slug}":`, err?.message || err);
    }
  }
}

/* ---------------- Cross-agent skill discovery ---------------- */

export async function discoverSkillSources(skillStore, ctx = {}) {
  const defs = ctx.sources || skillSourceDefinitions({ home: ctx.home, env: ctx.env });
  const [existing, protectedRoots] = await Promise.all([
    skillStore.list(),
    resolveProtectedLoopRoots(skillStore),
  ]);
  const existingIds = new Set(
    existing.filter((s) => !s.bundled).map((s) => s.id.toLowerCase()),
  );
  const seen = new Map();

  const sources = [];
  const summary = {
    totalFound: 0,
    newCount: 0,
    existsCount: 0,
    duplicateCount: 0,
    nativeCount: 0,
  };

  for (const def of defs) {
    const sourceReport = {
      id: def.id,
      label: def.label,
      dir: def.dir,
      found: false,
      error: null,
      skills: [],
    };

    const defDirReal = await realpath(def.dir).catch(() => null);
    if (defDirReal && isInsideAnyRoot(defDirReal, protectedRoots)) {
      sources.push(sourceReport);
      continue;
    }

    let entries;
    try {
      entries = await readdir(def.dir, { withFileTypes: true });
      sourceReport.found = true;
    } catch (err) {
      if (err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR') {
        sourceReport.error = err?.message || 'Could not read skills directory.';
      }
      sources.push(sourceReport);
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.name === '.DS_Store') continue;

      const entryPath = path.join(def.dir, entry.name);
      const isSymlink = entry.isSymbolicLink();
      let symlinkTarget = null;
      let resolvedPath = entryPath;
      let brokenSymlink = false;

      if (isSymlink) {
        symlinkTarget = await readlink(entryPath).catch(() => null);
        try {
          resolvedPath = await realpath(entryPath);
        } catch {
          brokenSymlink = true;
        }
      } else {
        resolvedPath = await realpath(entryPath).catch(() => entryPath);
      }

      // Determine whether the entry is a directory (following symlinks).
      let isDir = entry.isDirectory();
      if (isSymlink && !brokenSymlink) {
        try {
          isDir = (await stat(resolvedPath)).isDirectory();
        } catch {
          isDir = false;
        }
      }

      // Dot-folders like .system are native built-in harness directories (never imported).
      if (entry.name.startsWith('.')) {
        if (!isDir) continue;
        const item = {
          key: `${def.id}::${entry.name}`,
          id: entry.name,
          entryName: entry.name,
          name: entry.name,
          description: '',
          source: def.id,
          sourceLabel: def.label,
          path: entryPath,
          resolvedPath,
          isSymlink,
          symlinkTarget,
          status: 'native',
          reason: 'Native built-in to this harness (never imported)',
        };
        sourceReport.skills.push(item);
        summary.totalFound += 1;
        summary.nativeCount += 1;
        continue;
      }

      // Loop's own skill is always kept and never imported as a user skill.
      if (isLoopSelfSkill(entry.name, resolvedPath)) {
        let fm = { name: entry.name, description: '' };
        if (!brokenSymlink && isDir) {
          const md = await readFile(path.join(resolvedPath, 'SKILL.md'), 'utf8').catch(() => null);
          if (md !== null) fm = parseFrontmatter(md);
        }
        const item = {
          key: `${def.id}::${entry.name}`,
          id: entry.name,
          entryName: entry.name,
          name: fm.name || entry.name,
          description: fm.description || '',
          source: def.id,
          sourceLabel: def.label,
          path: entryPath,
          resolvedPath,
          isSymlink,
          symlinkTarget,
          status: 'self',
          reason: 'Loop skill (always kept)',
        };
        sourceReport.skills.push(item);
        summary.totalFound += 1;
        continue;
      }

      // G6-14: Never treat Loop's own store or bundled directory as an external agent skill.
      if (!brokenSymlink && overlapsProtectedLoopRoot(resolvedPath, protectedRoots)) {
        continue;
      }

      if (brokenSymlink || !isDir) continue;

      let mdText;
      try {
        mdText = await readFile(path.join(resolvedPath, 'SKILL.md'), 'utf8');
      } catch {
        // Skip directories without a readable SKILL.md.
        continue;
      }

      const slug = isValidSlug(entry.name) ? entry.name : sanitizeSlug(entry.name);
      if (!slug) continue;

      const fm = parseFrontmatter(mdText);
      const displayName = fm.name || slug;
      const slugKey = slug.toLowerCase();

      const item = {
        key: `${def.id}::${encodeURIComponent(entry.name)}`,
        id: slug,
        entryName: entry.name,
        name: displayName,
        description: fm.description || '',
        source: def.id,
        sourceLabel: def.label,
        path: entryPath,
        resolvedPath,
        isSymlink,
        symlinkTarget,
        status: 'new',
        reason: null,
      };

      const nativeReason = isNativeOrSystemSkill(entry.name, resolvedPath);
      if (nativeReason) {
        item.status = 'native';
        item.reason = nativeReason;
        summary.nativeCount += 1;
      } else if (existingIds.has(slugKey)) {
        item.status = 'exists';
        item.reason = 'Already in Loop';
        summary.existsCount += 1;
      } else if (seen.has(slugKey)) {
        const first = seen.get(slugKey);
        item.status = 'duplicate';
        item.reason = `Same skill as ${first.label}`;
        summary.duplicateCount += 1;
      } else {
        item.status = 'new';
        item.reason = null;
        seen.set(slugKey, { sourceId: def.id, label: def.label, name: displayName });
        summary.newCount += 1;
      }

      sourceReport.skills.push(item);
      summary.totalFound += 1;
    }

    sources.push(sourceReport);
  }

  return { sources, summary };
}

/* ---------------- Before -> After Markdown Visual ---------------- */

export function buildSkillsBeforeAfterVisual(agentRows, totalLoopSkills, { dryRun = false } = {}) {
  const active = (agentRows || []).filter((a) => Array.isArray(a.beforeNames) && a.beforeNames.length > 0);
  const totalBefore = active.reduce((n, a) => n + a.beforeNames.length, 0);
  const lines = [];

  lines.push(
    `### Before — ${pluralize(totalBefore, 'scattered user skill')} across ${pluralize(active.length, 'app')}`,
  );
  lines.push('');
  if (active.length === 0) {
    lines.push('- No scattered user skills found.');
  } else {
    for (const a of active) {
      const preview = formatCodeList(a.beforeNames, 4);
      lines.push(`- **${escapeMarkdown(a.label)}** (${a.beforeNames.length}): ${preview}`);
    }
  }

  lines.push('');
  lines.push(`### After Loop${dryRun ? ' (preview)' : ''}`);
  lines.push('');
  lines.push('_Each agent keeps only native built-ins + `loop`._');
  lines.push('');
  if (active.length === 0) {
    lines.push('- All agents are clean.');
  } else {
    for (const a of active) {
      const otherKept = (a.afterNames || []).filter((n) => !/^loop$/i.test(n));
      const hasNative = Array.isArray(a.nativeNames) && a.nativeNames.length > 0;
      const base = a.hasLoop
        ? hasNative
          ? '`native + loop`'
          : '`loop`'
        : hasNative
          ? 'native only'
          : 'ready for `loop`';

      if (otherKept.length === 0) {
        lines.push(`- **${escapeMarkdown(a.label)}**: ${base} — clean`);
      } else {
        const keptPreview = formatCodeList(otherKept, 3);
        lines.push(`- **${escapeMarkdown(a.label)}**: ${base} — still kept: ${keptPreview}`);
      }
    }
  }

  const count = Number(totalLoopSkills) || 0;
  lines.push('');
  lines.push('### Loop Skills');
  lines.push('');
  lines.push(
    `**${pluralize(count, 'shared skill')} ready** — available to every agent via \`loop__search({ type: "skills" })\`.`,
  );

  return lines.join('\n');
}

/* ---------------- Import skills into Loop ---------------- */

function buildImportAgentRows(sources, importedSlugs, existingSlugs) {
  return sources.map((s) => {
    const userSkills = s.skills.filter(
      (sk) => sk.status === 'new' || sk.status === 'exists' || sk.status === 'duplicate',
    );
    const nativeNames = s.skills
      .filter((sk) => sk.status === 'native')
      .map((sk) => sk.entryName || sk.id);
    const hasLoop = s.skills.some((sk) => sk.status === 'self');
    const beforeNames = userSkills.map((sk) => sk.id);
    const afterNames = userSkills
      .filter((sk) => {
        const lower = sk.id.toLowerCase();
        return !importedSlugs.has(lower) && !existingSlugs.has(lower);
      })
      .map((sk) => sk.id);

    return {
      id: s.id,
      label: s.label,
      beforeNames,
      afterNames,
      hasLoop,
      nativeNames,
    };
  });
}

export async function importSkillsFromAgents(
  skillStore,
  { source = null, dryRun = false, keys = null, ctx = {} } = {},
) {
  const existingBefore = await skillStore.list();
  const before = { skills: existingBefore.length };
  const existingSlugs = new Set(existingBefore.filter((s) => !s.bundled).map((s) => s.id.toLowerCase()));

  const allDefs = ctx.sources || skillSourceDefinitions({ home: ctx.home, env: ctx.env });
  const scopedDefs = filterSkillSourceDefs(allDefs, source);
  const discovered = await discoverSkillSources(skillStore, { ...ctx, sources: scopedDefs });
  const filteredSources = discovered.sources;
  const summary = discovered.summary;

  const keySet = Array.isArray(keys) ? new Set(keys.map((k) => String(k))) : null;

  if (dryRun) {
    const plannedSlugs = new Set();
    for (const s of filteredSources) {
      for (const sk of s.skills) {
        if (sk.status !== 'new') continue;
        if (keySet && !keySet.has(sk.key) && !keySet.has(sk.id)) continue;
        plannedSlugs.add(sk.id.toLowerCase());
      }
    }
    const agentRows = buildImportAgentRows(filteredSources, plannedSlugs, existingSlugs);
    const projectedTotal = before.skills + plannedSlugs.size;
    const visual = buildSkillsBeforeAfterVisual(agentRows, projectedTotal, { dryRun: true });
    return {
      before,
      sources: filteredSources,
      summary,
      visual,
    };
  }

  const imported = [];
  const skipped = [];
  const importedSlugs = new Set();

  for (const s of filteredSources) {
    for (const sk of s.skills) {
      if (sk.status !== 'new') {
        skipped.push({
          id: sk.id,
          name: sk.name,
          source: s.label,
          status: sk.status,
          reason: sk.reason || `Skipped (${sk.status})`,
        });
        continue;
      }

      if (keySet && !keySet.has(sk.key) && !keySet.has(sk.id)) {
        skipped.push({
          id: sk.id,
          name: sk.name,
          source: s.label,
          status: 'unselected',
          reason: 'Not selected in keys filter',
        });
        continue;
      }

      try {
        const saved = await skillStore.saveFromDir(sk.id, sk.resolvedPath || sk.path, {
          source: s.label,
        });
        importedSlugs.add(saved.id.toLowerCase());
        imported.push({
          id: saved.id,
          name: saved.name,
          description: saved.description,
          source: s.label,
          files: saved.files,
          key: sk.key,
        });
      } catch (err) {
        skipped.push({
          id: sk.id,
          name: sk.name,
          source: s.label,
          status: 'error',
          reason: err?.message || 'Could not import skill',
        });
      }
    }
  }

  const afterList = await skillStore.list();
  const after = { skills: afterList.length };
  const agentRows = buildImportAgentRows(filteredSources, importedSlugs, existingSlugs);
  const visual = buildSkillsBeforeAfterVisual(agentRows, after.skills, { dryRun: false });

  return {
    before,
    after,
    summary: {
      imported: imported.length,
      skipped: skipped.length,
    },
    imported,
    skipped,
    visual,
  };
}
