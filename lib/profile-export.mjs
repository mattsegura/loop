// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One Profile as plain JSON plus a Markdown `prompt` that a person can paste into another agent or Loop.
// It replaces the Templates CMS: GET /api/profiles/:id/export (lib/routes/memory-and-profiles.mjs).
//
// Security invariant: the export names things and never carries them. It has no Vault values, no OAuth tokens
// or sign-ins, no URLs, headers, commands, arguments or environment of a Connection, no computer names or Places,
// and no Memory notes. Text that the owner wrote (instructions, descriptions) loses local file paths, each value
// that is in the Vault, and each line that looks like a secret (a key that someone typed into the instructions).
//
// The portable bundle `loop.profile.v1` (buildProfileBundle, below) follows the same rule, with one change: it
// carries the full text of each Skill. It is built from an allow-list, every text goes through the same
// cleaning, and a last scan of the finished bundle stops the export when it still finds a secret (fail closed).

import { createHash } from 'node:crypto';
import os from 'node:os';
import { extractUrlSecrets } from './connection-admission.mjs';
import { VERIFIED_CATALOG } from './catalog-routes.mjs';
import { detectHubParent, normalizeHubApp, normalizeHubProvider } from './hubs/index.mjs';
import { isRelayConnection, parseRelayUrl } from './loop-connect.mjs';
import { PEM_END_PRIVATE_KEY_RE, PEM_PRIVATE_KEY_RE, containsSecretValue } from './memory.mjs';
import { isPrivateOrLocalUrl } from './outbound-policy.mjs';
import { connectionMatchesProfile, itemMatchesProfile, normalizeProfileTag } from './profiles.mjs';
import { connectionSecretKeys, isInternalVaultKey } from './secret-refs.mjs';
import { serviceKeyOf } from './services.mjs';
import { transportInfo } from './transports.mjs';

const MAX_TEXT = 4000;
const MAX_LINE = 300;

// Absolute paths of a computer (macOS, Linux, Windows, home-relative) give away a user name or a folder layout.
export const LOCAL_PATH_RE = /(?:~|\/(?:Users|home|private|tmp|var|opt|Volumes|mnt|root|etc|Library|Applications))(?:\/[^\s'"`<>()[\]{}]+)+|\b[A-Za-z]:\\[^\s'"`<>]+/g;

export const SECRET_LINE = '[removed: looks like a secret]';

// `redact` takes the values of the Vault out of a text (lib/mcp/handlers/shared.mjs: vaultCover).
function cleanText(value, max = MAX_LINE, redact = null) {
  const covered = typeof redact === 'function' ? String(redact(String(value || '')) ?? '') : String(value || '');
  return covered
    .replace(/[\0\r]/g, '')
    // A private key is a block of lines: only its first line fits a pattern of one line.
    .replace(PEM_PRIVATE_KEY_RE, SECRET_LINE)
    .split('\n')
    .map((line) => (containsSecretValue(line) ? SECRET_LINE : line))
    .join('\n')
    .replace(LOCAL_PATH_RE, '[path]')
    .trim()
    .slice(0, max);
}

const oneLine = (value, max = MAX_LINE, redact = null) => cleanText(value, max, redact).replace(/\s+/g, ' ');

// A tool of a paired computer has the name "<tool> (<computer>)", and its id is made from that name. The export
// gives the tool only: the name of a computer is often the name of a person. The cut is at the first " (", so
// that no part of the computer name stays when that name has brackets of its own.
function relayToolName(conn) {
  const local = parseRelayUrl(conn?.url)?.connId || '';
  const raw = String(conn?.name || '');
  const cut = raw.includes(' (') ? raw.slice(0, raw.indexOf(' (')).trim() : '';
  return { id: local || 'local-tool', name: cut || local || 'Local tool' };
}

// What kind of Connection this is, in words that mean the same on every computer.
function connectionKind(conn) {
  if (detectHubParent(conn)) return 'hub';
  // A tool of a paired computer is a local program there: a new owner runs it on a computer of their own.
  if (isRelayConnection(conn)) return 'local';
  const info = transportInfo(conn?.transport);
  if (info?.api) return 'api';
  if (info?.remote) return 'remote';
  return 'local';
}

function vaultKeyName(key) {
  return typeof key === 'string' && key && !isInternalVaultKey(key) ? key : '';
}

/**
 * The export of one Profile. `connections`, `skills` and `secrets` are the lists of the workspace; `secrets` is
 * the metadata of `vault.list()`, never values. Returns null for an unknown Profile.
 */
export function buildProfileExport({ profile, connections = [], skills = [], secrets = [], redact = null }) {
  const id = normalizeProfileTag(profile?.id);
  if (!id || id === 'all') return null;

  const picked = connections
    .filter((c) => c?.id && (connectionMatchesProfile(c, id, { requireEnabled: false }) || Array.isArray(c?.projectToolGrants?.[id])));
  const conns = picked
    .map((c) => {
      const relay = isRelayConnection(c) ? relayToolName(c) : null;
      return {
        id: relay ? relay.id : String(c.id),
        name: oneLine(relay ? relay.name : c.name || c.id, 80, redact),
        transport: String(c.transport || 'http'),
        kind: connectionKind(c),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));

  const skillRows = skills
    .filter((s) => s && !s.bundled && itemMatchesProfile(s, id))
    .map((s) => ({ id: String(s.id), name: oneLine(s.name || s.id, 80, redact), description: oneLine(s.description, 240, redact) }))
    .sort((a, b) => a.id.localeCompare(b.id));

  // Key names only: the keys tagged to the Profile and the keys that its Connections refer to.
  const keys = new Set();
  for (const sec of secrets) {
    if (itemMatchesProfile(sec, id)) keys.add(vaultKeyName(sec?.key));
  }
  for (const conn of picked) {
    for (const key of connectionSecretKeys(conn)) keys.add(vaultKeyName(key));
  }
  keys.delete('');
  const vaultKeys = [...keys].sort();

  const out = {
    profile: {
      id,
      name: oneLine(profile.name || id, 80, redact),
      description: oneLine(profile.description, 200, redact),
    },
    instructions: cleanText(profile.instructions, MAX_TEXT, redact),
    connections: conns,
    skills: skillRows,
    vaultKeys,
  };
  return { ...out, prompt: profileExportPrompt(out) };
}

/** Copy-ready Markdown: what the Profile is, what it uses, and what a new owner must add. */
export function profileExportPrompt({ profile, instructions, connections, skills, vaultKeys }) {
  const { name, description } = profile;
  const lines = [`# Profile: ${name}`];
  if (description) lines.push('', description);
  if (instructions) lines.push('', '## Instructions', '', instructions);
  lines.push('', '## Connections');
  // Accounts of one service often share a name: those rows name the Connection id too.
  const repeated = new Set(connections.filter((c, i) => connections.findIndex((o) => o.name === c.name) !== i).map((c) => c.name));
  lines.push(...(connections.length
    ? connections.map((c) => `- ${c.name} (${repeated.has(c.name) ? `${c.id}; ` : ''}${c.kind}, ${c.transport})`)
    : ['- None']));
  lines.push('', '## Skills');
  lines.push(...(skills.length ? skills.map((s) => `- ${s.name}${s.description ? `: ${s.description}` : ''}`) : ['- None']));
  if (vaultKeys.length) {
    lines.push('', '## Vault keys to add', '', 'Add a value for each key in your own Vault. This export has no values.');
    lines.push(...vaultKeys.map((k) => `- ${k}`));
  }
  lines.push('', 'To use this setup: connect the services above in Loop, add the Skills, then work in this Profile.');
  return lines.join('\n');
}

/* ------------------------------------------------------------------------------------------------------------
   The portable bundle `loop.profile.v1`. Install reads it back in lib/profile-import.mjs.
   ------------------------------------------------------------------------------------------------------------ */

export const BUNDLE_SCHEMA = 'loop.profile.v1';
export const BUNDLE_LIMITS = Object.freeze({
  skills: 20,
  connections: 15,
  vaultKeys: 15,
  jobDefaults: 20,
  skillBytes: 60 * 1024,
  instructions: MAX_TEXT,
  jsonBytes: 256 * 1024,
  inflatedBytes: 512 * 1024,
  linkBytes: 24 * 1024,
});

// Token shapes that the general secret check does not name (ya29. is a Google token).
export const TOKEN_SHAPE_RE = /\b(?:ya29\.[A-Za-z0-9._-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/;
export const VAULT_REF_RE = /\{\{\s*vault:[^}]*\}\}/g;
const NAME_STOPLIST = new Set(['mac', 'home', 'user', 'users', 'loop', 'admin', 'root', 'main', 'local', 'work', 'this computer']);

/** The same JSON for the same data: keys in order. The digest of a bundle is made from it. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().filter((k) => value[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/** SHA-256 (hex) of the bundle without its own `integrity` field. It finds copy errors, not authors. */
export function bundleDigest(bundle) {
  const { integrity: _integrity, ...rest } = bundle || {};
  return createHash('sha256').update(canonicalJson(rest)).digest('hex');
}

/** Words that name this person or this computer: the user name, the home folder, the paired computers. */
export function localNames(places = null) {
  const out = new Set();
  try { out.add(os.userInfo().username); } catch { /* no user name */ }
  try { out.add(os.homedir().split(/[\\/]/).filter(Boolean).pop()); } catch { /* no home folder */ }
  for (const d of Array.isArray(places?.devices) ? places.devices : []) if (typeof d?.name === 'string') out.add(d.name);
  return [...out].filter((n) => typeof n === 'string' && n.trim().length >= 4 && !NAME_STOPLIST.has(n.trim().toLowerCase()));
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// One text of a bundle. `ctx.tally` counts what was removed, for the receipt.
function bundleText(value, max, ctx, oneLineText = false) {
  const { tally } = ctx;
  let text = String(value ?? '');
  if (typeof ctx.redact === 'function') {
    const covered = String(ctx.redact(text) ?? '');
    if (covered !== text) tally.secretLines += 1;
    text = covered;
  }
  text = text.replace(/[\0\r]/g, '');
  text = text.replace(VAULT_REF_RE, () => { tally.secretLines += 1; return ''; });
  text = text.replace(PEM_PRIVATE_KEY_RE, () => { tally.secretLines += 1; return SECRET_LINE; });
  text = text.split('\n').map((line) => {
    if (containsSecretValue(line) || TOKEN_SHAPE_RE.test(line)) {
      tally.secretLines += 1;
      return SECRET_LINE;
    }
    return line;
  }).join('\n');
  text = text.replace(LOCAL_PATH_RE, () => { tally.paths += 1; return '[path]'; });
  for (const name of ctx.names) text = text.replace(new RegExp(`\\b${escapeRe(name)}\\b`, 'gi'), '[name]');
  text = text.trim().slice(0, max);
  return oneLineText ? text.replace(/\s+/g, ' ') : text;
}

// The address of a Connection, only when it is safe to give it away: https, no user name, no raw secret,
// no private host, and the outbound policy of this Loop accepts it. A query string that holds only
// `param={{vault:KEY}}` placeholders is stripped to the clean base URL so `authOf()` carries the param separately.
async function exportUrl(raw, policy, tally) {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!value) return null;
  const drop = () => { tally.urlsDropped += 1; return null; };
  let cleaned = value;
  if (cleaned.includes('?')) {
    const qIdx = cleaned.indexOf('?');
    const base = cleaned.slice(0, qIdx);
    const qs = cleaned.slice(qIdx + 1).split('#')[0];
    const parts = qs.split('&').filter(Boolean);
    const allVaultParams = parts.length > 0 && parts.every((part) => /^[A-Za-z0-9_-]{1,40}=\{\{vault:[A-Za-z0-9_.-]{1,100}\}\}$/.test(part));
    if (allVaultParams) cleaned = base;
  }
  let u;
  try { u = new URL(cleaned); } catch { return drop(); }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || cleaned.includes('{{')) return drop();
  if (isPrivateOrLocalUrl(u) || new RegExp(LOCAL_PATH_RE.source).test(u.pathname)) return drop();
  if (extractUrlSecrets(cleaned).secrets.length > 0) return drop();
  if (typeof policy?.assertConnectionUrl === 'function') {
    try { await policy.assertConnectionUrl(u.href); } catch { return drop(); }
  }
  return `${u.origin}${u.pathname}`;
}

const catalogIdOf = (conn) => {
  const key = serviceKeyOf(conn);
  return VERIFIED_CATALOG.find((item) => item.url && !item.hubProvider && serviceKeyOf({ transport: 'http', url: item.url }) === key)?.id || '';
};

// The name of the program of a local tool, with no path and no argument.
function programHintOf(conn) {
  let program = '';
  if (conn?.command === 'loop-cli-tool') {
    const args = Array.isArray(conn.args) ? conn.args.map(String) : [];
    const at = args.indexOf('--program');
    program = at >= 0 ? args[at + 1] || '' : '';
  } else if (!isRelayConnection(conn)) {
    program = String(conn?.command || '');
  }
  program = program.split(/[\\/]/).pop() || '';
  return /^[A-Za-z0-9._-]{1,40}$/.test(program) ? program : '';
}

// The way a Connection takes its key: a header, a Bearer token or a query field. A name of a key, never a value.
function authOf(conn, keyRefOf) {
  for (const [header, value] of Object.entries(conn?.headers || {})) {
    const m = /\{\{vault:([A-Za-z0-9_.-]{1,100})\}\}/.exec(String(value));
    const keyRef = m ? keyRefOf(m[1]) : '';
    if (!keyRef || !/^[A-Za-z0-9-]{1,64}$/.test(header)) continue;
    const bearer = header.toLowerCase() === 'authorization' && /^\s*Bearer\s/i.test(String(value));
    return bearer ? { type: 'bearer', keyRef } : { type: 'header', header, keyRef };
  }
  const q = /[?&]([A-Za-z0-9_-]{1,40})=\{\{vault:([A-Za-z0-9_.-]{1,100})\}\}/.exec(String(conn?.url || ''));
  const keyRef = q ? keyRefOf(q[2]) : '';
  return keyRef ? { type: 'query', param: q[1], keyRef } : null;
}

async function describeConnection(conn, ref, ctx, keyRefOf) {
  const { tally, policy } = ctx;
  const relay = isRelayConnection(conn) ? relayToolName(conn) : null;
  const base = { ref, name: bundleText(relay ? relay.name : conn.name || conn.id, 80, ctx, true) || ref };
  const parent = detectHubParent(conn);
  if (parent?.provider) return { ...base, kind: 'catalog', catalog: { id: parent.provider } };
  if (conn.transport === 'hub') {
    const provider = normalizeHubProvider(conn.hubProvider);
    const app = normalizeHubApp(conn.hubApp, provider);
    return provider && /^[a-z0-9._-]{1,64}$/.test(app) ? { ...base, kind: 'hub', hub: { provider, app } } : null;
  }
  if (relay || conn.transport === 'stdio' || conn.command) {
    // Never a command, an argument, an environment, a folder or the name of a computer.
    tally.commandsDropped += 1;
    const program = programHintOf(conn);
    return {
      ...base,
      kind: 'local',
      local: { programHint: program, setupHint: `Install ${program || 'the program'} on your computer and sign in to it. Then add it in Loop.` },
    };
  }
  const info = transportInfo(conn.transport);
  if (info?.api && (conn.transport === 'openapi' || conn.transport === 'graphql' || conn.transport === 'rest')) {
    const specUrl = conn.transport === 'rest' ? null : await exportUrl(conn.specUrl, policy, tally);
    const url = await exportUrl(conn.url, policy, tally);
    const auth = authOf(conn, keyRefOf);
    return {
      ...base,
      kind: 'api',
      api: { transport: conn.transport, ...(specUrl ? { specUrl } : {}), url, ...(auth ? { auth } : {}) },
      ...(!specUrl && !url ? { hint: 'The author did not share the address. Ask the author for it.' } : {}),
    };
  }
  if (!info?.remote || !info.mcp) return null;
  const catalogId = catalogIdOf(conn);
  if (catalogId) return { ...base, kind: 'catalog', catalog: { id: catalogId } };
  const url = await exportUrl(conn.url, policy, tally);
  const auth = authOf(conn, keyRefOf);
  return {
    ...base,
    kind: 'remote',
    remote: { transport: conn.transport === 'sse' ? 'sse' : 'http', url, ...(auth ? { auth } : {}) },
    ...(!url ? { hint: 'The author did not share the address. Ask the author for it.' } : {}),
  };
}

/** The strings of a value, deep. */
function* eachString(value, depth = 0) {
  if (depth > 12 || value == null) return;
  if (typeof value === 'string') yield value;
  else if (Array.isArray(value)) for (const v of value) yield* eachString(v, depth + 1);
  else if (typeof value === 'object') for (const [k, v] of Object.entries(value)) { yield k; yield* eachString(v, depth + 1); }
}

/**
 * The last scan of a finished bundle (everything but `integrity`). Counts what is still in it:
 * { secrets, tokens, localPaths }. The export route sends nothing unless all three are 0.
 */
export function scanBundleLeaks(bundle, { redact = null } = {}) {
  const { integrity: _integrity, ...body } = bundle || {};
  const found = { secrets: 0, tokens: 0, localPaths: 0 };
  for (const text of eachString(body)) {
    if (new RegExp(LOCAL_PATH_RE.source).test(text)) found.localPaths += 1;
    if (new RegExp(VAULT_REF_RE.source).test(text)) found.secrets += 1;
    if (typeof redact === 'function' && String(redact(text) ?? '') !== text) found.secrets += 1;
    const withoutPem = text.replace(PEM_PRIVATE_KEY_RE, () => { found.secrets += 1; return ''; });
    if (PEM_END_PRIVATE_KEY_RE.test(withoutPem)) found.secrets += 1;
    for (const line of withoutPem.split('\n')) {
      if (TOKEN_SHAPE_RE.test(line)) found.tokens += 1;
      else if (containsSecretValue(line)) found.secrets += 1;
    }
  }
  return found;
}

const askOrAllow = (mode) => (mode === 'always_ask' || mode === 'guard' ? 'ask' : 'allow');

/**
 * The bundle of one Profile, and its security receipt. `connections`, `skills` (with `content`), `secrets` (the
 * metadata of `vault.list()`), `jobDefaults` and `policies` are the lists of the workspace; nothing is read from
 * disk or from Memory here. Returns null for an unknown Profile, throws code PROFILE_EXPORT_LEAK when the last
 * scan still finds a secret, a token or a path, and code PROFILE_BUNDLE_TOO_LARGE past 256 KB. `refs` says which
 * Connection of the workspace each `ref` of the bundle is.
 */
export async function buildProfileBundle({
  profile, connections = [], skills = [], secrets = [], jobDefaults = [], policies = null,
  redact = null, names = [], policy = null, now = new Date(),
}) {
  const id = normalizeProfileTag(profile?.id);
  if (!id || id === 'all') return null;
  const tally = { secretLines: 0, paths: 0, urlsDropped: 0, commandsDropped: 0, filesOmitted: 0 };
  const ctx = { redact, names, tally, policy };
  const text = (value, max, one = false) => bundleText(value, max, ctx, one);

  const picked = connections
    .filter((c) => c?.id && (connectionMatchesProfile(c, id, { requireEnabled: false }) || Array.isArray(c?.projectToolGrants?.[id])))
    .sort((a, b) => String(a.name || a.id).localeCompare(String(b.name || b.id)) || a.id.localeCompare(b.id))
    .slice(0, BUNDLE_LIMITS.connections);
  const refOf = new Map(picked.map((c, i) => [c.id, `c${i + 1}`]));

  // Key names: the keys that the Connections refer to, and the keys tagged to the Profile. Never a value.
  const keyFor = new Map();
  for (const conn of picked) {
    for (const key of connectionSecretKeys(conn)) {
      const name = vaultKeyName(key);
      if (name && !keyFor.has(name)) keyFor.set(name, refOf.get(conn.id));
    }
  }
  for (const sec of secrets) {
    const name = vaultKeyName(sec?.key);
    if (name && itemMatchesProfile(sec, id) && !keyFor.has(name)) keyFor.set(name, '');
  }
  const keyNames = [...keyFor.keys()].sort().slice(0, BUNDLE_LIMITS.vaultKeys);
  const keyRefByName = new Map(keyNames.map((n, i) => [n, `k${i + 1}`]));
  const metaOf = new Map(secrets.map((s) => [s?.key, s]));

  const described = [];
  for (const conn of picked) {
    const d = await describeConnection(conn, refOf.get(conn.id), ctx, (name) => keyRefByName.get(vaultKeyName(name)) || '');
    if (d) described.push(d);
  }
  const knownRefs = new Set(described.map((d) => d.ref));
  const connByLabel = new Map();
  for (const conn of picked) {
    const ref = refOf.get(conn.id);
    if (!knownRefs.has(ref)) continue;
    connByLabel.set(String(conn.id).toLowerCase(), ref);
    if (conn.name) connByLabel.set(String(conn.name).trim().toLowerCase(), ref);
  }
  const refForLabel = (label) => connByLabel.get(String(label || '').trim().toLowerCase()) || '';

  const skillRows = skills
    .filter((s) => s && !s.bundled && itemMatchesProfile(s, id))
    .sort((a, b) => String(a.id).localeCompare(String(b.id)))
    .slice(0, BUNDLE_LIMITS.skills)
    .map((s) => {
      const name = text(s.name || s.id, 80, true);
      const description = text(s.description, 240, true);
      const body = typeof s.content === 'string' && s.content.trim() ? s.content : `---\nname: ${JSON.stringify(name)}\ndescription: ${JSON.stringify(description)}\n---\n`;
      const omittedFiles = Math.max(0, (Array.isArray(s.files) ? s.files.length : 1) - 1);
      tally.filesOmitted += omittedFiles;
      const needs = [...new Set((Array.isArray(s.needs) ? s.needs : []).map(refForLabel).filter(Boolean))];
      return { id: String(s.id), name, description, content: text(body, BUNDLE_LIMITS.skillBytes), needs, omittedFiles };
    });

  const keyRows = keyNames.map((name) => {
    const forRef = keyFor.get(name);
    const description = text(metaOf.get(name)?.description || '', 160, true);
    return {
      ref: keyRefByName.get(name),
      name: text(name, 64, true),
      description,
      ...(forRef && knownRefs.has(forRef) ? { for: forRef } : {}),
    };
  });

  const defaultRows = jobDefaults
    .filter((d) => d?.profile === id && refForLabel(d.target))
    .slice(0, BUNDLE_LIMITS.jobDefaults)
    .map((d) => ({ job: text(d.job, 80, true), target: refForLabel(d.target), ...(d.note ? { note: text(d.note, 200, true) } : {}) }));

  const kinds = policies?.toolKinds || {};
  const posture = { reads: 'allow', writes: askOrAllow(kinds.write), destructive: askOrAllow(kinds.destructive) };

  const bundle = {
    schema: BUNDLE_SCHEMA,
    createdAt: new Date(now).toISOString(),
    generator: { app: 'loop', build: 'revamp' },
    profile: {
      id,
      name: text(profile.name || id, 60, true) || id,
      description: text(profile.description, 200, true),
    },
    instructions: text(profile.instructions, BUNDLE_LIMITS.instructions),
    skills: skillRows,
    connections: described,
    vaultKeys: keyRows,
    jobDefaults: defaultRows,
    ...(posture.writes === 'ask' || posture.destructive === 'ask' ? { approvalPosture: posture } : {}),
  };
  bundle.integrity = { alg: 'sha256', digest: bundleDigest(bundle) };

  const found = scanBundleLeaks(bundle, { redact });
  if (found.secrets || found.tokens || found.localPaths) {
    throw Object.assign(new Error('Export stopped. Loop found a secret in the output.'), { status: 500, code: 'PROFILE_EXPORT_LEAK' });
  }
  if (Buffer.byteLength(JSON.stringify(bundle), 'utf8') > BUNDLE_LIMITS.jsonBytes) {
    throw Object.assign(new Error('This Profile is too large to share as one file (the limit is 256 KB).'), { status: 413, code: 'PROFILE_BUNDLE_TOO_LARGE' });
  }
  return { bundle, receipt: { ...found, scrubbed: { ...tally } }, refs: Object.fromEntries([...refOf].map(([connId, ref]) => [ref, connId])) };
}
