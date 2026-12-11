// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Built-in Adapter Manifest (`loop.addon.json`) and SHA-256 Integrity Verification for Loop Core.

import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readdir, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { REMOTE_ACCESS_MODES } from './grants.mjs';

const ADDON_ID_RE = /^[a-z0-9](?:[a-z0-9._-]{0,46}[a-z0-9])?$/;
const FORBIDDEN_IDS = new Set(['__proto__', 'constructor', 'prototype', 'core', 'system', 'loop']);
const REMOTE_ACCESS_SET = new Set(REMOTE_ACCESS_MODES);
const VAULT_REF_RE = /^\{\{\s*vault:[A-Za-z0-9_.-]+\s*\}\}$/;

export const BUILTIN_ADDONS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../addons');

export class AddonManifestError extends Error {
  constructor(message, code = 'INVALID_ADDON_MANIFEST') {
    super(message);
    this.name = 'AddonManifestError';
    this.code = code;
  }
}

/** Validates and normalizes a `loop.addon.json` manifest. Fail-closed on traversal or bad shapes. */
export function validateAddonManifest(raw, addonDir) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new AddonManifestError('loop.addon.json must be a JSON object.');
  }
  const id = String(raw.id || '').trim().toLowerCase();
  if (!ADDON_ID_RE.test(id) || FORBIDDEN_IDS.has(id)) {
    throw new AddonManifestError(`Invalid add-on id "${raw.id}". Use lowercase letters, numbers, ".", "_", or "-".`);
  }
  const version = String(raw.version || '0.1.0').trim().slice(0, 40);
  const name = String(raw.name || id).trim().slice(0, 80);
  const description = String(raw.description || '').trim().slice(0, 300);
  const entry = String(raw.entry || './index.mjs').trim();
  if (!entry || path.isAbsolute(entry) || entry.includes('\0')) {
    throw new AddonManifestError(`Add-on "${id}" entry must be a safe relative path.`);
  }
  const resolvedRoot = path.resolve(addonDir);
  const resolvedEntry = path.resolve(resolvedRoot, entry);
  if (resolvedEntry !== resolvedRoot && !resolvedEntry.startsWith(`${resolvedRoot}${path.sep}`)) {
    throw new AddonManifestError(`Add-on "${id}" entry "${entry}" escapes the add-on folder.`);
  }
  if (!existsSync(resolvedEntry)) {
    throw new AddonManifestError(`Add-on "${id}" entry file not found: ${entry}`);
  }

  const remoteAccess = String(raw.remoteAccess || 'ask_approval').trim().toLowerCase();
  if (!REMOTE_ACCESS_SET.has(remoteAccess)) {
    throw new AddonManifestError(
      `Add-on "${id}" remoteAccess must be one of: ${REMOTE_ACCESS_MODES.join(', ')}.`,
    );
  }

  const secrets = Array.isArray(raw.secrets)
    ? raw.secrets.map((s) => String(s || '').trim()).filter(Boolean)
    : [];
  for (const s of secrets) {
    if (!VAULT_REF_RE.test(s)) {
      throw new AddonManifestError(
        `Add-on "${id}" secret declaration "${s}" must use {{vault:KEY}} format (never plaintext).`,
      );
    }
  }

  const provides = Array.isArray(raw.provides)
    ? raw.provides.map((p) => String(p || '').trim()).filter(Boolean).slice(0, 32)
    : [];

  const perms = raw.permissions && typeof raw.permissions === 'object' ? raw.permissions : {};
  const permissions = {
    network: Array.isArray(perms.network) ? perms.network.map(String).slice(0, 16) : [],
    spawn: Boolean(perms.spawn),
    fs: Array.isArray(perms.fs) ? perms.fs.map(String).slice(0, 16) : [],
  };

  return {
    id,
    version,
    name,
    description,
    entry,
    entryPath: resolvedEntry,
    remoteAccess,
    secrets,
    provides,
    permissions,
    defaultConfig: raw.defaultConfig && typeof raw.defaultConfig === 'object' && !Array.isArray(raw.defaultConfig)
      ? raw.defaultConfig
      : {},
  };
}

/** Computes a deterministic SHA-256 integrity hash over all files in an add-on folder. */
export async function computeAddonDigest(addonDir) {
  const root = await realpath(addonDir);
  const files = [];

  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (ent.name === '.git' || ent.name === 'node_modules' || ent.name === '.DS_Store') continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        await walk(full);
      } else if (ent.isFile()) {
        files.push(full);
      }
    }
  }

  await walk(root);
  const hash = createHash('sha256');
  for (const file of files) {
    const rel = path.relative(root, file).replace(/\\/g, '/');
    const data = await readFile(file);
    hash.update(`file:${rel}:${data.length}\0`);
    hash.update(data);
    hash.update('\0');
  }
  return hash.digest('hex');
}

/** Reads and validates `loop.addon.json` from a folder. */
export async function loadAddonManifest(addonDir) {
  const manifestPath = path.join(addonDir, 'loop.addon.json');
  if (!existsSync(manifestPath)) {
    throw new AddonManifestError(`No loop.addon.json found in "${addonDir}".`);
  }
  let parsed;
  try {
    parsed = JSON.parse(await readFile(manifestPath, 'utf8'));
  } catch (err) {
    throw new AddonManifestError(`Failed to parse ${manifestPath}: ${err.message}`);
  }
  const manifest = validateAddonManifest(parsed, addonDir);
  const sha256 = await computeAddonDigest(addonDir);
  return { ...manifest, dir: path.resolve(addonDir), sha256 };
}

/** Lists all built-in add-ons shipped under `lib/addons/`. */
export async function listBuiltinAddons(builtinDir = BUILTIN_ADDONS_DIR) {
  if (!existsSync(builtinDir)) return [];
  const entries = await readdir(builtinDir, { withFileTypes: true });
  const out = [];
  for (const ent of entries) {
    if (!ent.isDirectory()) continue;
    const dir = path.join(builtinDir, ent.name);
    if (!existsSync(path.join(dir, 'loop.addon.json'))) continue;
    try {
      const m = await loadAddonManifest(dir);
      out.push({
        id: m.id,
        version: m.version,
        name: m.name,
        description: m.description,
        remoteAccess: m.remoteAccess,
        provides: m.provides,
        builtin: true,
        dir: m.dir,
      });
    } catch {
      // Skip malformed directory
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Resolves a built-in Loop capability adapter (`mcp`, `a2a`, `cmd`),
 * validates `loop.addon.json`, and returns its verified SHA-256 digest.
 */
export async function installAddonFromSource(source, { addonsDir, builtinDir = BUILTIN_ADDONS_DIR } = {}) {
  const cleanSource = String(source || '').trim().toLowerCase();
  if (!cleanSource) throw new AddonManifestError('Adapter name is required (mcp, a2a, or cmd).');
  if (addonsDir) await mkdir(addonsDir, { recursive: true, mode: 0o700 });

  const maybeBuiltin = path.join(builtinDir, cleanSource);
  if (!ADDON_ID_RE.test(cleanSource) || !existsSync(path.join(maybeBuiltin, 'loop.addon.json'))) {
    const builtins = (await listBuiltinAddons(builtinDir)).map((b) => b.id);
    const listText = builtins.length ? builtins.join(', ') : 'mcp, a2a, cmd';
    throw new AddonManifestError(
      `Adapter "${source}" is not built into Loop. Available adapters: ${listText}.`,
    );
  }

  const manifest = await loadAddonManifest(maybeBuiltin);
  return {
    manifest,
    source: cleanSource,
    sourceKind: 'builtin',
    installDir: manifest.dir,
  };
}
