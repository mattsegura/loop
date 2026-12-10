// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The public catalog: the apps, skills and profiles that anyone can add to a Loop. It lives in a public repository
// (github.com/mattsegura/loop-catalog), whose CI publishes one file, catalog.json. This module reads that file for the
// page at /catalog and turns a listing into something Loop already knows how to add:
//   an app      -> the Add field (#add?q=<name>), which signs in or asks for the person's own key
//   a skill     -> the skill page (#skills/add?q=<SKILL.md link>), where the person reads it before it is saved
//   a profile   -> an install link (#install=v1.…), the one-click Profile install with its checks (lib/profile-import.mjs)
// Loop lends no credentials here: a provider in the catalog is a way in, never an account of Loop.
//
//   GET  /api/public-catalog                          the catalog (cached; a copy that ships with Loop when GitHub is down)
//   GET  /api/public-catalog/install-link?profile=o/id the install link of a profile
//   GET  /api/public-catalog/skill?id=o/name          the SKILL.md of a skill, for the page to show
//   POST /api/public-catalog/publish-link              (signed in) { skillId, github, shelf } -> a GitHub page that proposes it

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERIFIED_CATALOG } from './app-catalog.mjs';
import { readJsonBody, sendJson } from './http/transport.mjs';
import { containsSecretValue } from './memory.mjs';
import { BUNDLE_SCHEMA, LOCAL_PATH_RE, SECRET_LINE, TOKEN_SHAPE_RE, bundleDigest } from './profile-export.mjs';
import { encodeInstallLink } from './profile-import.mjs';

export const CATALOG_REPO = 'mattsegura/loop-catalog';
export const CATALOG_REPO_URL = `https://github.com/${CATALOG_REPO}`;
const DEFAULT_BASE = 'https://mattsegura.github.io/loop-catalog';
const FRESH_MS = 10 * 60 * 1000;
const TIMEOUT_MS = 6000;
const MAX_CATALOG_BYTES = 2 * 1024 * 1024;
const MAX_SKILL_BYTES = 64 * 1024;
const SNAPSHOT_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public-catalog-snapshot.json');
const ID_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const OWNED_ID_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*\/[a-z0-9]+(?:-[a-z0-9]+)*$/;
const GITHUB_USER_RE = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$/i;

const fail = (message, status = 400) => Object.assign(new Error(message), { status });

function readSnapshot() {
  try { return JSON.parse(fs.readFileSync(SNAPSHOT_FILE, 'utf8')); } catch { return null; }
}

async function fetchCapped(url, { fetchImpl, max, accept }) {
  const res = await fetchImpl(url, { headers: { accept }, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw fail(`The catalog answered ${res.status}.`, 502);
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > max) throw fail('The catalog file is too large.', 502);
  return text;
}

function isCatalog(data) {
  return Boolean(data && typeof data === 'object' && /^loop-catalog\/0\./.test(String(data.format || ''))
    && Array.isArray(data.apps) && Array.isArray(data.skills) && Array.isArray(data.profiles) && Array.isArray(data.providers));
}

/** One reader of the catalog for this process. `base` is where CI publishes it (env LOOP_PUBLIC_CATALOG_BASE). */
export function createPublicCatalog({ base = process.env.LOOP_PUBLIC_CATALOG_BASE || DEFAULT_BASE, fetchImpl = globalThis.fetch, now = Date.now } = {}) {
  const root = String(base).replace(/\/+$/, '');
  let cached = null;
  let cachedAt = 0;
  let pending = null;
  const skills = new Map();

  async function refresh() {
    try {
      const data = JSON.parse(await fetchCapped(`${root}/catalog.json`, { fetchImpl, max: MAX_CATALOG_BYTES, accept: 'application/json' }));
      if (!isCatalog(data)) throw fail('The catalog file is not in the catalog format.', 502);
      cached = { data, source: 'live' };
      cachedAt = now();
    } catch {
      // The last good copy, then the copy that ships with Loop. A page with yesterday's list beats an error.
      if (!cached) {
        const snap = readSnapshot();
        if (isCatalog(snap)) cached = { data: snap, source: 'snapshot' };
      }
      cachedAt = now() - FRESH_MS + 60_000; // try again in a minute
    }
    return cached;
  }

  async function get() {
    if (cached && now() - cachedAt < FRESH_MS) return cached;
    if (!pending) pending = refresh().finally(() => { pending = null; });
    const got = await pending;
    if (!got) throw fail('The catalog is not available right now. Try again in a minute.', 503);
    return got;
  }

  /** The text of a skill that the catalog lists. Only ids from the catalog: the caller never names an address. */
  async function skillText(id) {
    const { data } = await get();
    const skill = data.skills.find((s) => s.id === id);
    if (!skill || !OWNED_ID_RE.test(id)) throw fail('That skill is not in the catalog.', 404);
    const hit = skills.get(id);
    if (hit && now() - hit.at < FRESH_MS) return hit.text;
    const text = await fetchCapped(`${root}/skills/${id}/SKILL.md`, { fetchImpl, max: MAX_SKILL_BYTES, accept: 'text/markdown, text/plain' });
    skills.set(id, { text, at: now() });
    return text;
  }

  return { get, skillText, base: root };
}

let shared = null;
/** The reader of this process (one cache for every workspace). */
export function sharedPublicCatalog() {
  if (!shared) shared = createPublicCatalog();
  return shared;
}

/** The way Loop uses for an app: an app of Loop's own Catalog first, then the first hub way, then an official address. */
export function wayOf(app) {
  const ways = Array.isArray(app?.ways) ? app.ways : [];
  if (VERIFIED_CATALOG.some((item) => item.id === app.id && !item.hubProvider) && ways.some((w) => w.provider === 'official')) {
    return { kind: 'catalog', catalogId: app.id };
  }
  const hub = ways.find((w) => (w.provider === 'composio' || w.provider === 'treg') && w.app);
  if (hub) return { kind: 'hub', provider: hub.provider, app: hub.app };
  const official = ways.find((w) => w.provider === 'official' && w.remote?.url);
  if (official) return { kind: 'remote', url: official.remote.url, transport: official.remote.type === 'sse' ? 'sse' : 'http' };
  return null;
}

/** A Profile of the catalog as a loop.profile.v1 bundle: what the Profile install page reads. */
export async function profileBundle(data, id, skillText) {
  if (!OWNED_ID_RE.test(String(id || ''))) throw fail('Name a profile as owner/id.', 400);
  const profile = data.profiles.find((p) => p.id === id);
  if (!profile) throw fail('That profile is not in the catalog.', 404);
  const refOf = new Map();
  const connections = [];
  for (const appId of profile.apps || []) {
    const app = data.apps.find((a) => a.id === appId);
    const way = app && wayOf(app);
    if (!way) continue;
    const ref = `c${connections.length + 1}`;
    refOf.set(appId, ref);
    const base = { ref, name: String(app.name).slice(0, 80) };
    if (way.kind === 'catalog') connections.push({ ...base, kind: 'catalog', catalog: { id: way.catalogId } });
    else if (way.kind === 'hub') connections.push({ ...base, kind: 'hub', hub: { provider: way.provider, app: way.app } });
    else connections.push({ ...base, kind: 'remote', remote: { transport: way.transport, url: way.url } });
  }
  const skills = [];
  for (const skillId of profile.skills || []) {
    const skill = data.skills.find((s) => s.id === skillId);
    if (!skill) continue;
    const needs = (skill.requires || []).filter((r) => r.kind === 'app' && refOf.has(r.id)).map((r) => refOf.get(r.id));
    skills.push({
      id: skill.name,
      name: skill.name,
      description: String(skill.description || '').slice(0, 240),
      content: await skillText(skill.id),
      needs: [...new Set(needs)],
      omittedFiles: 0,
    });
  }
  const local = id.split('/')[1];
  const bundle = {
    schema: BUNDLE_SCHEMA,
    createdAt: new Date(0).toISOString(), // the same profile gives the same link
    generator: { app: 'loop-catalog', source: `${CATALOG_REPO_URL}/blob/main/profiles/${id}.json` },
    profile: { id: local, name: String(profile.name).slice(0, 60), description: String(profile.summary || '').slice(0, 200) },
    instructions: String(profile.instructions || ''),
    skills,
    connections,
    vaultKeys: [],
    jobDefaults: [],
    ...(profile.approvals ? { approvalPosture: { reads: 'allow', writes: profile.approvals.writes === 'allow' ? 'allow' : 'ask', destructive: profile.approvals.destructive === 'allow' ? 'allow' : 'ask' } } : {}),
  };
  bundle.integrity = { alg: 'sha256', digest: bundleDigest(bundle) };
  return bundle;
}

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const VAULT_ANY_RE = /\{\{\s*vault:[^}]*\}\}|\bvault:[A-Za-z0-9_.-]+/gi;

/** The text of a skill without what is private: secrets, Vault references, email addresses and folders. */
export function scrubSkillText(text) {
  const removed = { secrets: 0, vaultRefs: 0, emails: 0, paths: 0 };
  let out = String(text || '').replace(VAULT_ANY_RE, () => { removed.vaultRefs += 1; return '[one of your keys]'; });
  out = out.split('\n').map((line) => {
    if (TOKEN_SHAPE_RE.test(line) || containsSecretValue(line)) { removed.secrets += 1; return SECRET_LINE; }
    return line;
  }).join('\n');
  out = out.replace(EMAIL_RE, () => { removed.emails += 1; return '[an email address]'; });
  out = out.replace(LOCAL_PATH_RE, () => { removed.paths += 1; return '[a folder]'; });
  return { text: out, removed };
}

const FRONT_RE = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/;
const slugOf = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64).replace(/-+$/, '');
const yamlString = (s) => JSON.stringify(String(s || ''));

/** A SKILL.md for the catalog, and the GitHub page that proposes it as a pull request. */
export function publishDraft({ skill, github, shelf, shelves = [], requires = [] }) {
  const owner = String(github || '').trim().replace(/^@/, '');
  if (!GITHUB_USER_RE.test(owner)) throw fail('Type your GitHub username.', 400);
  const shelfId = String(shelf || '').trim();
  if (!ID_RE.test(shelfId) || (shelves.length && !shelves.some((s) => s.id === shelfId))) throw fail('Choose a shelf.', 400);
  const name = slugOf(skill?.name || skill?.id);
  if (!name) throw fail('This skill has no name.', 400);
  const description = String(skill?.description || '').replace(/\s+/g, ' ').trim().slice(0, 1024);
  if (!description) throw fail('Give the skill a description first: agents choose a skill by it.', 400);
  const body = String(skill?.content || '').replace(FRONT_RE, '').trim();
  const scrubbed = scrubSkillText(body);
  const desc = scrubSkillText(description);
  const needs = requires.filter((r) => ID_RE.test(r)).map((r) => `app:${r}`).join(' ');
  const text = [
    '---',
    `name: ${name}`,
    `description: ${yamlString(desc.text)}`,
    'license: MIT',
    'metadata:',
    `  sh.useloop.shelf: ${shelfId}`,
    '  sh.useloop.version: "1"',
    `  sh.useloop.requires: ${yamlString(needs)}`,
    '---',
    '',
    scrubbed.text,
    '',
  ].join('\n');
  const removed = Object.fromEntries(Object.keys(scrubbed.removed).map((k) => [k, scrubbed.removed[k] + desc.removed[k]]));
  const filename = `skills/${owner.toLowerCase()}/${name}/SKILL.md`;
  const url = `${CATALOG_REPO_URL}/new/main?filename=${encodeURIComponent(filename)}&value=${encodeURIComponent(text)}`;
  return { url, filename, text, removed };
}

/** The routes that need no sign-in. False for another address. */
export async function handlePublicCatalog(req, res, { pathname, url, catalog, mayLook }) {
  if (pathname !== '/api/public-catalog' && pathname !== '/api/public-catalog/install-link' && pathname !== '/api/public-catalog/skill') return false;
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET' }), true;
  if (mayLook && !(await mayLook())) return sendJson(res, 429, { error: 'That was too fast. Wait a minute, then try again.' }), true;
  try {
    const { data, source } = await catalog.get();
    if (pathname === '/api/public-catalog') {
      return sendJson(res, 200, { ...data, source, repo: CATALOG_REPO_URL }, { 'Cache-Control': 'public, max-age=300' }), true;
    }
    if (pathname === '/api/public-catalog/skill') {
      const id = url.searchParams.get('id') || '';
      if (!data.skills.some((sk) => sk.id === id)) throw fail('That skill is not in the catalog.', 404);
      return sendJson(res, 200, { id, text: await catalog.skillText(id) }, { 'Cache-Control': 'public, max-age=300' }), true;
    }
    const bundle = await profileBundle(data, url.searchParams.get('profile'), (id) => catalog.skillText(id));
    return sendJson(res, 200, { link: encodeInstallLink(bundle) }, { 'Cache-Control': 'public, max-age=300' }), true;
  } catch (err) {
    if (!err?.status) throw err;
    return sendJson(res, err.status, { error: err.message }), true;
  }
}

/** The routes of a signed-in Loop. False for another address. */
export async function handlePublicCatalogOwner(req, res, { pathname, method, catalog, skillStore }) {
  if (pathname !== '/api/public-catalog/publish-link') return false;
  if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' }), true;
  try {
    const body = await readJsonBody(req);
    const skillId = typeof body?.skillId === 'string' ? body.skillId : '';
    const skill = skillId ? await skillStore.get(skillId) : null;
    if (!skill || skill.bundled) throw fail('Choose one of your own skills.', 404);
    const { data } = await catalog.get().catch(() => ({ data: { shelves: [], apps: [] } }));
    const appIds = new Set((data.apps || []).map((a) => a.id));
    const requires = (Array.isArray(body?.requires) ? body.requires : []).filter((r) => typeof r === 'string' && appIds.has(r)).slice(0, 10);
    return sendJson(res, 200, publishDraft({ skill, github: body?.github, shelf: body?.shelf, shelves: data.shelves || [], requires })), true;
  } catch (err) {
    if (!err?.status) throw err;
    return sendJson(res, err.status, { error: err.message }), true;
  }
}
