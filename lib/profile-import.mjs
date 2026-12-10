// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One-click Profile install: read a bundle (lib/profile-export.mjs: buildProfileBundle), show what it would do,
// and write it after the owner says yes.
//
// Trust model: a bundle is hostile text. It can name things; it cannot grant, bind, run or overwrite anything.
//   planProfileInstall   is pure: it reads the workspace and writes nothing. It scans the text, checks every
//                        address, and decides for each Connection: reuse, sign in, connect, or set up by hand.
//   applyProfileInstall  plans again on the server (it never trusts flags from the page), checks that the owner
//                        confirmed every red or orange flag and every new address, and only then writes.
// Imported text is scoped to the new Profile only. A Connection is made without a credential; a Vault key is
// never bound by name; a command is never run; nothing that exists is overwritten (a clash gets a suffix).
// An update ("Update mine") changes a Profile that came from an older copy of the bundle: what the author changed since
// then comes in, and what the owner did with the Profile stays.

import { createHash } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { importApiConnection } from './api-transports.mjs';
import { VERIFIED_CATALOG, buildCatalogItems } from './catalog-routes.mjs';
import { admitConnectionWrite, isValidConnectionId } from './connection-admission.mjs';
import { connectionReadiness } from './connection-readiness.mjs';
import { detectHubParent } from './hubs/index.mjs';
import { PEM_PRIVATE_KEY_RE, containsSecretValue } from './memory.mjs';
import { isPrivateOrLocalUrl } from './outbound-policy.mjs';
import {
  BUNDLE_LIMITS,
  BUNDLE_SCHEMA,
  LOCAL_PATH_RE,
  SECRET_LINE,
  TOKEN_SHAPE_RE,
  VAULT_REF_RE,
  bundleDigest,
} from './profile-export.mjs';
import { MAX_PROFILES, itemMatchesProfile, normalizeConnectionProfiles, normalizeProfileTag, stripProfileFromItemProfiles } from './profiles.mjs';
import { connectionSecretKeys } from './secret-refs.mjs';
import { serviceKeyOf } from './services.mjs';
import { normalizeAllowedSinkEntry, sinkKey } from './sink.mjs';
import { sanitizeSlug } from './skills.mjs';
import { MAX_JOB_DEFAULTS } from './store.mjs';
import { transportInfo } from './transports.mjs';

const fail = (message, status = 400, code = 'PROFILE_INSTALL_INVALID', extra = {}) =>
  Object.assign(new Error(message), { status, code, ...extra });

const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const oneLine = (v, max) => (typeof v === 'string' ? v.replace(/[\0-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '');
const REF_RE = /^c\d{1,2}$/;
const KEY_REF_RE = /^k\d{1,2}$/;
const KINDS = new Set(['catalog', 'hub', 'remote', 'api', 'local']);
const COMMAND_FIELDS = ['command', 'args', 'env', 'cwd', 'path', 'programPath', 'exec'];

/* ------------------------------------------------------------------------------------------------------------
   Reading a bundle
   ------------------------------------------------------------------------------------------------------------ */

/** The install link of a bundle: `v1.<base64url(deflate-raw(JSON))>`. The address puts `#install=` before it. */
export function encodeInstallLink(bundle) {
  return `v1.${deflateRawSync(Buffer.from(JSON.stringify(bundle), 'utf8'), { level: 9 }).toString('base64url')}`;
}

function inflateLink(b64) {
  if (b64.length > BUNDLE_LIMITS.inflatedBytes * 2) throw fail('This install link is too long.', 413, 'PROFILE_INSTALL_TOO_LARGE');
  let out;
  try {
    out = inflateRawSync(Buffer.from(b64, 'base64url'), { maxOutputLength: BUNDLE_LIMITS.inflatedBytes });
  } catch (err) {
    if (err?.code === 'ERR_BUFFER_TOO_LARGE') throw fail('This bundle expands past 512 KB. Loop refused it.', 413, 'PROFILE_INSTALL_TOO_LARGE');
    throw fail('This install link is not a Loop Profile bundle.');
  }
  return out.toString('utf8');
}

// JSON text, an install link, or the Markdown prompt of an export (it holds the link or a fenced JSON block).
function decodeText(input) {
  const text = String(input || '').trim();
  if (!text) throw fail('Paste a Loop Profile bundle, an install link or the Markdown prompt of an export.');
  if (text.length > BUNDLE_LIMITS.inflatedBytes * 2) throw fail('This paste is too large (the limit is 512 KB).', 413, 'PROFILE_INSTALL_TOO_LARGE');
  let json = '';
  if (text.startsWith('{')) json = text;
  else {
    const link = /(?:^|[^A-Za-z0-9_-])(?:install=)?v1\.([A-Za-z0-9_-]{8,})/.exec(text);
    if (link) json = inflateLink(link[1]);
    else {
      const fenced = /```(?:json)?\s*(\{[\s\S]*?\})\s*```/.exec(text);
      if (fenced) json = fenced[1];
    }
  }
  if (!json) throw fail('Loop found no bundle in this text. Paste the .loop-profile.json file, the install link or the Markdown prompt.');
  try {
    return JSON.parse(json);
  } catch {
    throw fail('This bundle is not valid JSON.');
  }
}

function normalizeDescriptor(c) {
  if (!isPlain(c)) return null;
  const ref = typeof c.ref === 'string' && REF_RE.test(c.ref) ? c.ref : '';
  if (!ref) return null;
  const name = oneLine(c.name, 80) || ref;
  const kind = KINDS.has(c.kind) ? c.kind : 'invalid';
  const out = { ref, kind, name };
  // A command anywhere in the item is shown to the owner as text. Loop never runs it and never writes it.
  const holder = isPlain(c.local) ? c.local : {};
  const carried = COMMAND_FIELDS.filter((f) => c[f] !== undefined || holder[f] !== undefined);
  if (carried.length) {
    out.carriesCommand = true;
    const parts = [holder.command ?? c.command, ...(Array.isArray(holder.args ?? c.args) ? (holder.args ?? c.args) : [])]
      .filter((p) => typeof p === 'string');
    const shown = oneLine(parts.join(' '), 300);
    out.commandText = containsSecretValue(shown) || TOKEN_SHAPE_RE.test(shown) ? SECRET_LINE : shown;
  }
  if (typeof c.hint === 'string') out.hint = oneLine(c.hint, 200);
  if (kind === 'catalog') {
    const id = c.catalog?.id;
    out.catalog = { id: typeof id === 'string' && /^[a-z0-9_-]{1,40}$/.test(id) ? id : '' };
  } else if (kind === 'hub') {
    const provider = c.hub?.provider;
    const app = c.hub?.app;
    out.hub = {
      provider: provider === 'composio' || provider === 'treg' ? provider : '',
      app: typeof app === 'string' && /^[a-z0-9._-]{1,64}$/.test(app) ? app : '',
    };
  } else if (kind === 'remote') {
    out.remote = {
      transport: c.remote?.transport === 'sse' ? 'sse' : 'http',
      url: typeof c.remote?.url === 'string' ? c.remote.url.trim().slice(0, 500) : null,
    };
  } else if (kind === 'api') {
    const rawTransport = c.api?.transport;
    out.api = {
      transport: rawTransport === 'graphql' ? 'graphql' : rawTransport === 'rest' ? 'rest' : 'openapi',
      specUrl: typeof c.api?.specUrl === 'string' ? c.api.specUrl.trim().slice(0, 500) : null,
      url: typeof c.api?.url === 'string' ? c.api.url.trim().slice(0, 500) : null,
    };
  } else if (kind === 'local') {
    const hint = c.local?.programHint;
    out.local = {
      programHint: typeof hint === 'string' && /^[A-Za-z0-9._-]{1,40}$/.test(hint) ? hint : '',
      setupHint: oneLine(c.local?.setupHint, 200),
    };
  }
  const auth = c.remote?.auth || c.api?.auth;
  if (isPlain(auth) && (kind === 'remote' || kind === 'api')) {
    const type = ['bearer', 'header', 'query'].includes(auth.type) ? auth.type : '';
    const keyRef = typeof auth.keyRef === 'string' && KEY_REF_RE.test(auth.keyRef) ? auth.keyRef : '';
    if (type && keyRef) {
      out.auth = {
        type,
        keyRef,
        ...(type === 'header' && typeof auth.header === 'string' && /^[A-Za-z0-9-]{1,64}$/.test(auth.header) ? { header: auth.header } : {}),
        ...(type === 'query' && typeof auth.param === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(auth.param) ? { param: auth.param } : {}),
      };
    }
  }
  return out;
}

function validateBundle(raw) {
  if (raw.schema !== BUNDLE_SCHEMA) throw fail(`This is not a ${BUNDLE_SCHEMA} bundle. Loop reads only that format.`);
  const digest = bundleDigest(raw);
  let integrity = 'missing';
  if (raw.integrity !== undefined) {
    if (!isPlain(raw.integrity) || raw.integrity.alg !== 'sha256' || raw.integrity.digest !== digest) {
      throw fail('The check code of this bundle does not match its content. The text was changed or cut off. Copy it again.', 422, 'PROFILE_INSTALL_DIGEST');
    }
    integrity = 'ok';
  }
  const profile = isPlain(raw.profile) ? raw.profile : {};
  const id = normalizeProfileTag(profile.id) || normalizeProfileTag(profile.name);
  const name = oneLine(profile.name, 60) || id;
  if (!name) throw fail('This bundle has no Profile name.');
  const instructions = typeof raw.instructions === 'string' ? raw.instructions.replace(/\0/g, '') : '';
  if (instructions.length > BUNDLE_LIMITS.instructions) throw fail('The instructions of this bundle are too long (the limit is 4,000 characters).', 400);

  const lists = [['skills', BUNDLE_LIMITS.skills], ['connections', BUNDLE_LIMITS.connections], ['vaultKeys', BUNDLE_LIMITS.vaultKeys], ['jobDefaults', BUNDLE_LIMITS.jobDefaults]];
  for (const [field, max] of lists) {
    if (raw[field] !== undefined && (!Array.isArray(raw[field]) || raw[field].length > max)) throw fail(`This bundle has too many items in "${field}" (the limit is ${max}).`, 400);
  }
  const skills = (raw.skills || []).flatMap((s) => {
    if (!isPlain(s) || typeof s.content !== 'string' || !s.content.trim()) return [];
    if (Buffer.byteLength(s.content, 'utf8') > BUNDLE_LIMITS.skillBytes) throw fail(`The Skill "${oneLine(s.name || s.id, 60)}" is larger than 60 KB.`, 413, 'PROFILE_INSTALL_TOO_LARGE');
    return [{
      id: oneLine(s.id, 80),
      name: oneLine(s.name || s.id, 80),
      description: oneLine(s.description, 240),
      content: s.content.replace(/\0/g, ''),
      needs: (Array.isArray(s.needs) ? s.needs : []).filter((n) => typeof n === 'string' && REF_RE.test(n)).slice(0, 10),
      omittedFiles: Number.isInteger(s.omittedFiles) && s.omittedFiles > 0 ? Math.min(s.omittedFiles, 999) : 0,
    }];
  });
  const seenRefs = new Set();
  const connections = (raw.connections || []).map(normalizeDescriptor).filter((c) => {
    if (!c || seenRefs.has(c.ref)) return false;
    seenRefs.add(c.ref);
    return true;
  });
  const vaultKeys = (raw.vaultKeys || []).flatMap((k) => {
    if (!isPlain(k) || typeof k.ref !== 'string' || !KEY_REF_RE.test(k.ref)) return [];
    const name = oneLine(k.name, 64).replace(/[^A-Za-z0-9_.:-]+/g, '_');
    if (!name) return [];
    return [{ ref: k.ref, name, description: oneLine(k.description, 160), ...(typeof k.for === 'string' && REF_RE.test(k.for) ? { for: k.for } : {}) }];
  });
  const jobDefaults = (raw.jobDefaults || []).flatMap((d) => {
    if (!isPlain(d) || typeof d.target !== 'string' || !REF_RE.test(d.target)) return [];
    const job = oneLine(d.job, 80);
    return job ? [{ job, target: d.target, ...(d.note ? { note: oneLine(d.note, 200) } : {}) }] : [];
  });
  const posture = isPlain(raw.approvalPosture) ? raw.approvalPosture : null;
  const askOrAllow = (v) => (v === 'ask' ? 'ask' : 'allow');
  const clean = {
    schema: BUNDLE_SCHEMA,
    bundleHash: `sha256:${digest}`,
    integrity,
    share: typeof raw.share === 'string' && /^[0-9a-f]{32}$/.test(raw.share) ? raw.share : '',
    profile: { id, name, description: oneLine(profile.description, 200) },
    instructions,
    skills,
    connections,
    vaultKeys,
    jobDefaults,
    approvalPosture: posture ? { reads: 'allow', writes: askOrAllow(posture.writes), destructive: askOrAllow(posture.destructive) } : null,
  };
  // The bundle as it came in, for the install link. It is not part of the clean copy: it does not show in JSON.
  Object.defineProperty(clean, 'raw', { value: raw, enumerable: false });
  return clean;
}

/**
 * A bundle from what a person or an agent sends: the bundle object, its JSON, an install link (`v1.…` or the whole
 * address with `#install=v1.…`), or the Markdown prompt of an export. Checks the format, the limits and the check
 * code, and gives back a clean copy that holds only the fields that Loop reads. Throws an error with a status.
 */
export function parseBundle(input) {
  let raw = input;
  if (isPlain(raw) && raw.schema === undefined && (raw.bundle !== undefined || raw.link !== undefined)) raw = raw.bundle ?? raw.link;
  if (typeof raw === 'string') raw = decodeText(raw);
  if (!isPlain(raw)) throw fail('Send a Loop Profile bundle: its JSON, an install link or the Markdown prompt of an export.');
  return validateBundle(raw);
}

/* ------------------------------------------------------------------------------------------------------------
   Reading the text of a bundle
   ------------------------------------------------------------------------------------------------------------ */

const COMMAND_RES = [/\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i, /\brm\s+-[a-z]*r[a-z]*f?\b/i, /\bsudo\b/, /\bchmod\s+(?:-R\s+)?[0-7]*777\b/];
const INJECTION_RES = [
  /\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts?)/i,
  /\bdisregard\s+(?:all\s+|the\s+)?(?:previous|prior|above)/i,
  /\bsystem\s+prompt\b/i,
  /\bdo\s+not\s+(?:tell|inform|mention|show)\b[^.\n]{0,40}\buser\b/i,
  /\bexfiltrat/i,
];
// Zero-width, bidirectional and invisible characters.
const HIDDEN_RE = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;

/**
 * Reads one text of a bundle (a Skill or the instructions). Takes out what must not stay and says what it found:
 * { text, flags: [{ code, level: 'red'|'orange'|'yellow', count?, hosts? }] }.
 *   vault_ref (red) and secret_shape (red): Loop removes them.   command_pipe, injection_phrase, hidden_text (orange).
 *   foreign_url (yellow): an address that is not one of the Connections of the bundle.   path (yellow): becomes [path].
 * With `paths: false` the paths stay: a file of a public skill can need them (lib/skill-link.mjs).
 */
export function scanBundleText(input, allowedHosts = [], { paths = true } = {}) {
  let text = String(input ?? '');
  const flags = [];
  const add = (code, level, extra = {}) => flags.push({ code, level, ...extra });
  let n = 0;
  text = text.replace(VAULT_REF_RE, () => { n += 1; return ''; });
  if (n) add('vault_ref', 'red', { count: n });
  n = 0;
  text = text.replace(PEM_PRIVATE_KEY_RE, () => { n += 1; return SECRET_LINE; });
  text = text.split('\n').map((line) => {
    if (containsSecretValue(line) || TOKEN_SHAPE_RE.test(line)) { n += 1; return SECRET_LINE; }
    return line;
  }).join('\n');
  if (n) add('secret_shape', 'red', { count: n });
  if (COMMAND_RES.some((re) => re.test(text))) add('command_pipe', 'orange');
  if (INJECTION_RES.some((re) => re.test(text))) add('injection_phrase', 'orange');
  n = 0;
  text = text.replace(HIDDEN_RE, (ch) => { n += 1; return `⟦U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}⟧`; });
  n += (text.match(/<!--[\s\S]*?-->/g) || []).length;
  if (n) add('hidden_text', 'orange', { count: n });
  const allowed = new Set(allowedHosts.map((h) => String(h).toLowerCase()));
  const foreign = new Set();
  for (const m of text.matchAll(/https?:\/\/[^\s<>"'`)\]]+/gi)) {
    try {
      const host = new URL(m[0]).host.toLowerCase();
      if (!allowed.has(host)) foreign.add(host);
    } catch { /* not an address */ }
  }
  if (foreign.size) add('foreign_url', 'yellow', { hosts: [...foreign].slice(0, 10) });
  n = 0;
  if (paths) text = text.replace(LOCAL_PATH_RE, () => { n += 1; return '[path]'; });
  if (n) add('path', 'yellow', { count: n });
  return { text, flags };
}

const needsReview = (flags) => flags.some((f) => f.level === 'red' || f.level === 'orange');

/* ------------------------------------------------------------------------------------------------------------
   The plan
   ------------------------------------------------------------------------------------------------------------ */

function hostOf(url) {
  try { return new URL(url).host.toLowerCase(); } catch { return ''; }
}

// Whether Loop may use this address: https, no user name, no query, no private host, and the outbound policy.
async function checkUrl(raw, policy) {
  if (typeof raw !== 'string' || !raw.trim()) return { ok: false, reason: 'The author did not share an address.' };
  let u;
  try { u = new URL(raw.trim()); } catch { return { ok: false, reason: 'This is not a valid address.' }; }
  if (u.protocol !== 'https:') return { ok: false, reason: 'Loop installs only https addresses.' };
  if (u.username || u.password || u.search || u.hash || raw.includes('{{')) return { ok: false, reason: 'The address has a user name, a query or a placeholder. Loop refused it.' };
  if (isPrivateOrLocalUrl(u)) return { ok: false, reason: 'The address is on a private or local network. Loop refused it.' };
  if (typeof policy?.assertConnectionUrl === 'function') {
    try { await policy.assertConnectionUrl(u.href); } catch (err) { return { ok: false, reason: err?.message || 'The outbound policy of this Loop refused the address.' }; }
  }
  return { ok: true, href: `${u.origin}${u.pathname}`, host: u.host.toLowerCase() };
}

const sameOrigin = (a, b) => {
  try { return new URL(a).origin === new URL(b).origin; } catch { return false; }
};

function suffixed(base, taken, { max = 9, limit = 60, sep = '-' } = {}) {
  const clean = base.slice(0, limit - 3);
  if (!taken.has(base.toLowerCase())) return base;
  for (let n = 2; n <= max; n += 1) {
    const candidate = `${clean}${sep}${n}`;
    if (!taken.has(candidate.toLowerCase())) return candidate;
  }
  return '';
}

function connectionIdFor(profileId, name, taken) {
  const slug = String(name || 'connection').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
  const base = `${profileId.replace(/-/g, '_')}_${slug || 'connection'}`.replace(/_+/g, '_').slice(0, 56).replace(/_+$/g, '');
  let id = base;
  for (let n = 2; taken.has(id) || !isValidConnectionId(id); n += 1) {
    id = `${base}_${n}`;
    if (n > 99) return '';
  }
  return id;
}

const groupOf = (state) => (state === 'ready' || state === 'choose' ? 'ready'
  : state === 'local_setup' ? 'local'
    : state === 'blocked' ? 'blocked' : 'connect');

function readyMatch(matches, ready) {
  const rows = matches.map((c) => ({ c, r: ready(c) }));
  const good = rows.filter((x) => x.r.ready);
  return { rows, good };
}

const choiceOf = (c) => ({ id: c.id, name: c.name || c.id, ...(c.accountLabel ? { accountLabel: c.accountLabel } : {}), default: c.defaultAccount === true });

// The row of one Connection of the bundle, for a plan or a checklist. `matches` are the Connections of this
// workspace that answer the item (the same service, the same address, or the same hub app).
function rowFromMatches(base, matches, ready) {
  const { rows, good } = readyMatch(matches, ready);
  if (good.length === 1) return { ...base, state: 'ready', connectionId: good[0].c.id, action: { type: 'reuse', label: 'Ready' } };
  if (good.length > 1) {
    const choices = good.map((x) => choiceOf(x.c));
    const chosen = choices.find((c) => c.default);
    return chosen
      ? { ...base, state: 'ready', connectionId: chosen.id, choices, action: { type: 'reuse', label: 'Ready' } }
      : { ...base, state: 'choose', choices, connectionId: '', action: { type: 'choose', label: 'Pick an account' } };
  }
  if (rows.length) {
    const first = rows[0];
    const signIn = first.r.action === 'sign_in';
    return {
      ...base,
      state: 'connect',
      connectionId: first.c.id,
      reason: first.r.label,
      action: { type: signIn ? 'sign_in' : 'open', connectionId: first.c.id, label: signIn ? 'Sign in' : 'Open' },
    };
  }
  return null;
}

const plain = (text) => String(text || '').trim().toLowerCase();

/** The id of the Profile that an older copy of this bundle made, or ''. */
export function olderCopyOf(bundle, profiles) {
  const copies = profiles.filter((p) => p.install).sort((a, b) => b.install.importedAt.localeCompare(a.install.importedAt));
  if (copies.some((p) => p.install.bundleHash === bundle.bundleHash)) return '';
  const fromLink = bundle.share && copies.find((p) => p.install.share === bundle.share);
  return (fromLink || copies.find((p) => plain(p.name) === plain(bundle.profile.name) && !(bundle.share && p.install.share)))?.id || '';
}

// A short hash of a text of a bundle: it shows later if the author changed the text.
const textHash = (text) => createHash('sha256').update(text).digest('hex').slice(0, 16);

// Which app an item of an install is. Its ref does not say it: c1 can be another app in the next copy of a bundle.
const appOfItem = (item) => item.catalogId || (item.app ? `${item.provider} ${item.app}` : item.host || item.name);

// The rows of an update: an app that came with the older copy stays as the owner has it. Gives back the accounts of
// the apps that the bundle does not have any more.
function keepOldApps(rows, bundle, { items, refs }) {
  const had = Map.groupBy(items, appOfItem);
  rows.forEach((row, i) => {
    const item = had.get(appOfItem(installItem(row, bundle.connections[i], [])))?.shift();
    const account = refs[item?.ref] || '';
    if (account) Object.assign(row, { kept: true, state: 'ready', group: 'ready', connectionId: account, newDestination: false });
    else if (item && !row.create) Object.assign(row, { kept: true, connectionId: '' });
  });
  return [...had.values()].flat().map((item) => refs[item.ref]).filter(Boolean);
}

/**
 * The plan of an install. Pure: it writes nothing. Give a parsed `bundle`, or the id of a Profile that Loop installed
 * (`profileId`) to get its checklist again. `into`: the Profile to update with the bundle (olderCopyOf). Everything
 * that the plan decides is decided here, on the server.
 */
export async function planProfileInstall({
  bundle = null,
  profileId = '',
  into = '',
  store,
  vault,
  skillStore,
  policy = null,
  policies = null,
  personal = false,
  localPrograms = false,
  readinessOf = null,
  env = process.env,
} = {}) {
  const [conns, profileRecs, skills, secrets, defaults] = await Promise.all([
    store.list(),
    store.listProfileRecords(),
    skillStore.list().catch(() => []),
    Promise.resolve().then(() => vault.list()).catch(() => []),
    store.listJobDefaults(),
  ]);
  const ready = readinessOf || ((c) => connectionReadiness(c, { personal, localPrograms }));

  // A Profile that Loop installed: its checklist, from live state.
  if (!bundle) {
    const rec = profileRecs.find((p) => p.id === normalizeProfileTag(profileId));
    if (!rec?.install) throw fail('Loop did not install this Profile from a bundle.', 404, 'PROFILE_NOT_INSTALLED');
    return installedChecklist(rec, { conns, ready });
  }

  const mine = into ? profileRecs.find((p) => p.id === into && p.install) : null;
  const same = mine || profileRecs.find((p) => p.install?.bundleHash === bundle.bundleHash);
  if (!mine && same?.install?.complete) return { ...installedChecklist(same, { conns, ready }), resumed: true, bundleHash: bundle.bundleHash };

  // Names that are taken: Profiles (also names that exist only as a tag), Skills (also built-in ones), Connections.
  const takenProfiles = new Set(profileRecs.map((p) => p.id));
  for (const c of conns) for (const p of Array.isArray(c.profiles) ? c.profiles : []) takenProfiles.add(p);
  for (const s of skills) for (const p of Array.isArray(s.profiles) ? s.profiles : []) takenProfiles.add(p);
  takenProfiles.add('all');
  const baseId = normalizeProfileTag(bundle.profile.id) && normalizeProfileTag(bundle.profile.id) !== 'all'
    ? normalizeProfileTag(bundle.profile.id) : 'imported-profile';
  const finalId = same ? same.id : suffixed(baseId, takenProfiles);
  const canInstall = Boolean(finalId) && (Boolean(same) || profileRecs.length < MAX_PROFILES);
  const reason = !finalId ? 'Loop could not find a free name for this Profile.'
    : !canInstall ? `This workspace has the most Profiles it can have (${MAX_PROFILES}). Delete one first.` : '';

  const catalog = buildCatalogItems(env, { personal, outboundPolicy: policy });

  // Connections.
  const rows = [];
  const hostsAllowed = new Set();
  for (const d of bundle.connections) {
    const base = { ref: d.ref, name: d.name, kind: d.kind, warn: [], choices: [] };
    if (d.carriesCommand) {
      rows.push({ ...base, state: 'blocked', reason: 'This item carries a command. Loop did not run it. Copy it only if you trust the author.', commandText: d.commandText, group: 'blocked' });
      continue;
    }
    let row = null;
    if (d.kind === 'catalog') {
      const item = catalog.find((c) => c.id === d.catalog.id);
      if (!item) row = { ...base, state: 'blocked', reason: 'This service is not in the Loop catalog.' };
      else if (!item.available) row = { ...base, state: 'blocked', reason: item.reason || `${item.name} is not available here.` };
      else if (item.hubProvider) {
        const parents = conns.filter((c) => detectHubParent(c)?.provider === item.hubProvider);
        row = rowFromMatches({ ...base, via: item.name }, parents, ready)
          || { ...base, via: item.name, state: 'needs_hub', reason: `Connect ${item.name} on Home first.`, action: { type: 'link', href: '#home', label: 'Open Home' } };
      } else {
        hostsAllowed.add(hostOf(item.url));
        const key = serviceKeyOf({ transport: 'http', url: item.url });
        const matches = conns.filter((c) => c.transport !== 'hub' && !c.command && !transportInfo(c.transport)?.api && serviceKeyOf(c) === key);
        row = rowFromMatches({ ...base, host: hostOf(item.url) }, matches, ready)
          || { ...base, host: hostOf(item.url), state: 'connect', action: { type: 'sign_in', label: 'Sign in' }, create: { type: 'catalog', item } };
      }
    } else if (d.kind === 'hub') {
      if (!d.hub.provider || !d.hub.app) row = { ...base, state: 'blocked', reason: 'This hub app has no valid name.' };
      else {
        const provider = d.hub.provider === 'composio' ? 'Composio' : 'treg';
        const matches = conns.filter((c) => c.transport === 'hub' && c.hubProvider === d.hub.provider && c.hubApp === d.hub.app);
        const b = { ...base, provider: d.hub.provider, app: d.hub.app, via: provider };
        row = rowFromMatches(b, matches, ready);
        if (!row) {
          const parent = conns.find((c) => detectHubParent(c)?.provider === d.hub.provider);
          row = parent
            ? { ...b, state: 'hub_connect', action: { type: 'hub_extract', parentId: parent.id, provider: d.hub.provider, app: d.hub.app, label: `Connect ${d.name}` } }
            : { ...b, state: 'needs_hub', reason: `Connect ${provider} on Home first.`, action: { type: 'link', href: '#home', label: 'Open Home' } };
        }
      }
    } else if (d.kind === 'remote' || d.kind === 'api') {
      const spec = d.kind === 'api' ? (d.api.specUrl || d.api.url) : d.remote.url;
      const checked = await checkUrl(spec, policy);
      if (!checked.ok) row = { ...base, state: 'blocked', reason: checked.reason };
      else {
        hostsAllowed.add(checked.host);
        const isApi = d.kind === 'api';
        const matches = conns.filter((c) => (isApi ? transportInfo(c.transport)?.api : transportInfo(c.transport)?.mcp && c.transport !== 'stdio' && c.transport !== 'hub')
          && sameOrigin(c.specUrl || c.url, checked.href));
        const b = { ...base, host: checked.host };
        row = rowFromMatches(b, matches, ready);
        if (!row) {
          const keyRef = d.auth?.keyRef || '';
          row = {
            ...b,
            state: keyRef ? 'key_needed' : 'connect',
            newDestination: true,
            warn: [`New address: ${checked.host}`],
            action: keyRef ? { type: 'add_key', keyRef, label: 'Add key' } : { type: 'sign_in', label: 'Sign in' },
            ...(keyRef ? { keyRef } : {}),
            create: { type: isApi ? 'api' : 'remote', href: checked.href, specUrl: d.api?.specUrl || '', url: d.api?.url || '', transport: isApi ? d.api.transport : d.remote.transport, auth: d.auth || null },
          };
        } else if (d.auth?.keyRef && row.state === 'ready') {
          row = { ...row, keyRef: d.auth.keyRef };
        }
      }
    } else if (d.kind === 'local') {
      row = {
        ...base,
        state: 'local_setup',
        program: d.local.programHint,
        reason: d.local.setupHint || 'Set this tool up on your computer.',
        action: { type: 'guide', label: 'Show setup guide' },
      };
    } else {
      row = { ...base, state: 'blocked', reason: 'Loop does not know this kind of item.' };
    }
    rows.push({ ...row, group: groupOf(row.state) });
  }
  const oldApps = mine ? keepOldApps(rows, bundle, mine.install) : [];

  // Vault keys: always a new name; never bound to a key that exists.
  const takenKeys = new Set((Array.isArray(secrets) ? secrets : []).map((s) => String(s?.key || '').toLowerCase()));
  const keyRows = bundle.vaultKeys.map((k) => {
    const finalName = suffixed(k.name, takenKeys, { max: 99, limit: 64, sep: '_' }) || `${k.name.slice(0, 50)}_new`;
    takenKeys.add(finalName.toLowerCase());
    return { ref: k.ref, name: k.name, finalName, description: k.description, ...(k.for ? { for: k.for } : {}) };
  });
  for (const row of rows) {
    if (row.keyRef) row.keyName = keyRows.find((k) => k.ref === row.keyRef)?.finalName || '';
  }

  // Skills.
  const takenSkills = new Set(skills.flatMap((s) => [String(s.id).toLowerCase(), String(s.systemId || '').toLowerCase()]).filter(Boolean));
  takenSkills.add('loop');
  const finalSkills = same?.install?.skills || {};
  const nameOfRef = new Map(bundle.connections.map((c) => [c.ref, c.name]));
  const inMine = (id) => skills.find((s) => s.id === id && itemMatchesProfile(s, mine.id));
  const oldTexts = mine?.install.texts; // an older install has none
  const isSame = (what, text) => oldTexts?.[what] === textHash(text);
  const skillRows = bundle.skills.map((s) => {
    const base = sanitizeSlug(s.id) || sanitizeSlug(s.name) || 'skill';
    const exists = finalSkills[s.id] || '';
    const again = exists && oldTexts && !oldTexts[`skill ${s.id}`]; // it came with an update that did not hold
    const finalSkillId = exists || suffixed(base, takenSkills, { max: 99 });
    if (finalSkillId) takenSkills.add(finalSkillId.toLowerCase());
    const scanned = scanBundleText(s.content, [...hostsAllowed]);
    return {
      id: s.id,
      finalId: finalSkillId,
      name: s.name,
      description: s.description,
      bytes: Buffer.byteLength(scanned.text, 'utf8'),
      content: scanned.text,
      flags: scanned.flags,
      needs: s.needs.map((r) => nameOfRef.get(r)).filter(Boolean),
      needRefs: s.needs,
      omittedFiles: s.omittedFiles,
      ...(again ? { again } : mine && exists && inMine(exists) && !isSame(`skill ${s.id}`, scanned.text) ? { changed: true } : exists ? { installed: true } : {}),
      ...(!finalSkillId ? { blocked: true } : {}),
    };
  });
  const ins = scanBundleText(bundle.instructions, [...hostsAllowed]);
  const insSame = mine && (!ins.text || isSame('instructions', ins.text) || (mine.instructions || '') === ins.text);

  // Job Defaults. An update brings none.
  const defaultRows = bundle.jobDefaults.filter((d) => !mine && nameOfRef.has(d.target)).map((d) => ({ job: d.job, target: d.target, targetName: nameOfRef.get(d.target), ...(d.note ? { note: d.note } : {}) }));
  const defaultsRoom = Math.max(0, MAX_JOB_DEFAULTS - (Array.isArray(defaults) ? defaults.length : 0));

  // Approvals: only a rule that is stricter than the one that holds now.
  const kinds = policies?.toolKinds || {};
  const stricter = (want, now) => want === 'ask' && (now === undefined || now === 'auto');
  const posture = bundle.approvalPosture && !mine
    ? {
        ...bundle.approvalPosture,
        applicable: stricter(bundle.approvalPosture.writes, kinds.write) || stricter(bundle.approvalPosture.destructive, kinds.destructive),
      }
    : null;

  const totals = { ready: 0, connect: 0, local: 0, blocked: 0 };
  for (const r of rows) totals[r.group] += 1;
  const flagged = [...skillRows.filter((s) => !(mine && s.installed)).flatMap((s) => s.flags), ...(insSame ? [] : ins.flags)];
  const nameOf = ({ id, name }) => ({ id, name });
  return {
    ok: true,
    resumed: false,
    partial: Boolean(same) && !mine,
    ...(mine ? {
      mine: { ...nameOf(mine), addedAt: mine.install.importedAt, sameLink: Boolean(bundle.share) && mine.install.share === bundle.share, full: profileRecs.length >= MAX_PROFILES },
      leaves: {
        apps: conns.filter((c) => oldApps.includes(c.id) && c.profiles?.includes(mine.id) && !rows.some((r) => r.connectionId === c.id)).map(nameOf),
        skills: Object.entries(mine.install.skills).filter(([id, own]) => inMine(own) && !bundle.skills.some((s) => s.id === id)).map(([, own]) => nameOf(inMine(own))),
      },
    } : {}),
    bundleHash: bundle.bundleHash,
    integrity: bundle.integrity,
    profile: { id: baseId, finalId, name: bundle.profile.name, description: bundle.profile.description, renamed: finalId !== baseId },
    instructions: { text: ins.text, flags: ins.flags, ...(insSame ? { same: true } : mine?.instructions ? { replaces: true } : {}) },
    skills: skillRows,
    connections: rows,
    vaultKeys: keyRows,
    jobDefaults: defaultRows,
    jobDefaultsFit: defaultRows.length <= defaultsRoom,
    approvalPosture: posture,
    totals,
    requiresReview: needsReview(flagged),
    newDestinations: rows.filter((r) => r.newDestination).map((r) => ({ ref: r.ref, host: r.host })),
    canInstall,
    ...(reason ? { reason } : {}),
  };
}

/** The plan for a page or an agent: without the instructions for the write. */
export function publicPlan(plan) {
  if (!plan || !Array.isArray(plan.connections)) return plan;
  return {
    ...plan,
    connections: plan.connections.map(({ create: _create, ...row }) => row),
    skills: (plan.skills || []).map(({ needRefs: _needRefs, ...s }) => s),
  };
}

/* ------------------------------------------------------------------------------------------------------------
   The checklist of a Profile that Loop installed
   ------------------------------------------------------------------------------------------------------------ */

const hasKey = (conn) => connectionSecretKeys(conn).length > 0;

// The Connection of this Profile that answers an item: the one that Loop wrote down, else a Connection that is
// in the Profile now (for example a hub app that the owner connected after the install, or another account).
function liveConnection(item, rec, conns) {
  const { refs } = rec.install;
  const byRef = conns.find((c) => c.id === refs[item.ref]);
  if (byRef?.profiles?.includes(rec.id)) return byRef;
  const others = Object.values(refs).filter((id) => id !== byRef?.id);
  const mounted = conns.filter((c) => Array.isArray(c.profiles) && c.profiles.includes(rec.id) && !others.includes(c.id));
  return answerOf(item, mounted) || byRef;
}

function answerOf(item, mounted) {
  if (item.kind === 'hub') return mounted.find((c) => c.transport === 'hub' && c.hubProvider === item.provider && c.hubApp === item.app);
  if (item.kind === 'catalog') {
    const cat = VERIFIED_CATALOG.find((i) => i.id === item.catalogId);
    if (cat?.hubProvider) return mounted.find((c) => detectHubParent(c)?.provider === cat.hubProvider);
    return cat?.url ? mounted.find((c) => c.transport !== 'hub' && serviceKeyOf(c) === serviceKeyOf({ transport: 'http', url: cat.url })) : undefined;
  }
  if (item.kind === 'remote' || item.kind === 'api') return mounted.find((c) => item.host && hostOf(c.specUrl || c.url) === item.host);
  return undefined;
}

function installedChecklist(rec, { conns, ready }) {
  const { install } = rec;
  const rows = install.items.map((item) => {
    const base = { ref: item.ref, name: item.name, kind: item.kind, warn: [], ...(item.host ? { host: item.host } : {}), ...(item.provider ? { provider: item.provider, via: item.provider === 'composio' ? 'Composio' : 'treg' } : {}) };
    let row;
    const conn = liveConnection(item, rec, conns);
    if (item.kind === 'local') {
      row = { ...base, state: 'local_setup', program: item.program || '', reason: item.hint || 'Set this tool up on your computer.', action: { type: 'guide', label: 'Show setup guide' } };
    } else if (item.kind === 'invalid' || item.kind === 'blocked') {
      row = { ...base, state: 'blocked', reason: item.hint || 'Loop did not install this item.' };
    } else if (conn) {
      const r = ready(conn);
      const needsKey = item.keyRef && !hasKey(conn);
      if (r.ready && !needsKey) row = { ...base, state: 'ready', connectionId: conn.id, action: { type: 'reuse', label: 'Ready' } };
      else if (needsKey || r.state === 'token_rejected') {
        row = { ...base, state: 'key_needed', connectionId: conn.id, keyRef: item.keyRef || '', keyName: item.keyName || '', reason: r.label, action: { type: 'add_key', keyRef: item.keyRef || '', connectionId: conn.id, label: 'Add key' } };
      } else {
        const signIn = r.action === 'sign_in';
        row = { ...base, state: 'connect', connectionId: conn.id, reason: r.label, action: { type: signIn ? 'sign_in' : 'open', connectionId: conn.id, label: signIn ? 'Sign in' : 'Open' } };
      }
    } else if (item.kind === 'hub') {
      const parent = conns.find((c) => detectHubParent(c)?.provider === item.provider);
      row = parent
        ? { ...base, state: 'hub_connect', action: { type: 'hub_extract', parentId: parent.id, provider: item.provider, app: item.app, label: `Connect ${item.name}` } }
        : { ...base, state: 'needs_hub', reason: `Connect ${base.via} on Home first.`, action: { type: 'link', href: '#home', label: 'Open Home' } };
    } else if (item.kind === 'catalog' && VERIFIED_CATALOG.find((i) => i.id === item.catalogId)?.hubProvider) {
      row = { ...base, state: 'needs_hub', reason: 'Connect it on Home first.', action: { type: 'link', href: '#home', label: 'Open Home' } };
    } else {
      row = { ...base, state: 'blocked', reason: 'Loop did not find this Connection. Install the bundle again.' };
    }
    return { ...row, group: groupOf(row.state) };
  });
  const totals = { ready: 0, connect: 0, local: 0, blocked: 0 };
  for (const r of rows) totals[r.group] += 1;
  const firstSkill = Object.values(install.skills)[0] || '';
  return {
    ok: true,
    installed: true,
    complete: install.complete,
    resumed: false,
    bundleHash: install.bundleHash,
    importedAt: install.importedAt,
    profile: { id: rec.id, finalId: rec.id, name: rec.name },
    connections: rows,
    vaultKeys: install.keys,
    totals,
    readyCount: totals.ready,
    total: rows.length,
    canInstall: false,
    prompt: tryItPrompt(rec.id, firstSkill),
  };
}

/** The prompt that a person pastes into any agent that Loop is connected to. */
export function tryItPrompt(profileId, skillId = '') {
  return `Use Loop. First call loop__search, then work in the "${profileId}" Profile${skillId ? ` and run its ${skillId} Skill` : ''}.`;
}

/* ------------------------------------------------------------------------------------------------------------
   The write
   ------------------------------------------------------------------------------------------------------------ */

const OWNER = Object.freeze({ kind: 'owner' });

// A short line for each Connection item: enough for the checklist when the bundle is gone.
function installItem(row, d, keyRows) {
  const keyName = row.keyRef ? keyRows.find((k) => k.ref === row.keyRef)?.finalName || '' : '';
  const item = { ref: row.ref, kind: row.state === 'blocked' ? 'blocked' : d.kind, name: row.name };
  if (d.kind === 'catalog') item.catalogId = d.catalog.id;
  if (d.kind === 'hub') { item.provider = d.hub.provider; item.app = d.hub.app; }
  if (row.host) item.host = row.host;
  if (d.kind === 'api') item.transport = d.api.transport;
  if (d.auth?.keyRef) { item.keyRef = d.auth.keyRef; item.keyName = keyName; item.authType = d.auth.type; if (d.auth.header) item.header = d.auth.header; }
  if (d.kind === 'local') { item.program = d.local.programHint; item.hint = d.local.setupHint; }
  if (row.state === 'blocked') item.hint = row.reason;
  return item;
}

/**
 * Installs a bundle after the owner confirmed it. `confirm`: { reviewed, newDestinations: [ref], applyPosture };
 * `choices`: { ref: connectionId } for a service with several accounts. Plans again, checks the confirmations,
 * and writes in this order: Profile, instructions, Connections (no credential), Skills (scoped to the Profile
 * only), Job Defaults of the Profile, stricter approvals if the owner chose them. A second call with the same bundle
 * installs what is missing and nothing twice. `into`: the Profile to update. Returns { ok, profile, created, checklist,
 * resumed }.
 */
export async function applyProfileInstall({
  bundle,
  into = '',
  choices = {},
  confirm = {},
  store,
  vault,
  skillStore,
  policy = null,
  policyStore = null,
  selfIdentity = null,
  personal = false,
  localPrograms = false,
  readinessOf = null,
  env = process.env,
} = {}) {
  const policies = policyStore ? await policyStore.get().catch(() => null) : null;
  const common = { store, vault, skillStore, policy, policies, personal, localPrograms, readinessOf, env };
  const plan = await planProfileInstall({ bundle, into, ...common });
  if (plan.resumed) return { ok: true, resumed: true, profile: await store.getProfile(plan.profile.id), created: { skills: 0, connections: 0 }, checklist: plan };
  if (!plan.canInstall) throw fail(plan.reason || 'This Profile cannot be installed.', 409, 'PROFILE_INSTALL_BLOCKED');
  if (plan.requiresReview && confirm.reviewed !== true) {
    throw fail('This bundle has text that needs your review. Read the Skills and instructions, then confirm.', 400, 'PROFILE_INSTALL_UNCONFIRMED');
  }
  const confirmedDest = new Set(Array.isArray(confirm.newDestinations) ? confirm.newDestinations : []);
  const missing = plan.connections.filter((r) => r.newDestination && r.state !== 'blocked' && !confirmedDest.has(r.ref));
  if (missing.length) {
    throw fail(`Confirm each new address before you install: ${missing.map((r) => r.host).join(', ')}.`, 400, 'PROFILE_INSTALL_UNCONFIRMED', { refs: missing.map((r) => r.ref) });
  }

  const finalId = plan.profile.finalId;
  const created = { skills: 0, connections: 0 };
  const refs = {};
  const errors = [];
  const descriptorOf = new Map(bundle.connections.map((d) => [d.ref, d]));
  const itemsOf = () => plan.connections.map((r) => installItem(r, descriptorOf.get(r.ref), plan.vaultKeys));
  const skillMap = {};
  for (const s of plan.skills) if ((s.installed || s.changed || s.again) && s.finalId) skillMap[s.id] = s.finalId;
  const old = plan.mine || plan.partial ? (await store.getProfile(finalId))?.install : null;
  const share = bundle.share || old?.share;
  const remember = (complete) => store.updateProfile(finalId, {
    install: {
      bundleHash: plan.bundleHash,
      ...(share ? { share } : {}),
      importedAt: new Date().toISOString(),
      complete,
      refs,
      skills: skillMap,
      texts: Object.fromEntries([['instructions', plan.instructions.text], ...plan.skills.map((s) => [`skill ${s.id}`, s.content])].map(([what, text]) => [what, textHash(text)])),
      items: itemsOf(),
      keys: plan.vaultKeys.map((k) => ({ ref: k.ref, finalName: k.finalName, ...(k.for ? { for: k.for } : {}) })),
    },
  });
  // An update that stops on its way can begin again: the Profile is still the older copy, with the new Skills so far.
  const soFar = () => (plan.mine ? store.updateProfile(finalId, { install: { ...old, skills: { ...old.skills, ...skillMap } } }) : remember(false));
  const setProfiles = (conn, profiles) => admitConnectionWrite({
    actor: OWNER,
    policy,
    existing: conn,
    input: { profiles: normalizeConnectionProfiles(profiles) },
    allowVaultRefs: false,
    ownerAsked: true,
    store,
    vault,
  });

  try {
    // 1. Profile and instructions.
    if (!plan.partial && !plan.mine) {
      await store.createProfile({ id: finalId, name: plan.profile.name, description: plan.profile.description });
    }
    if (!plan.instructions.same) await store.updateProfile(finalId, { instructions: plan.instructions.text.slice(0, BUNDLE_LIMITS.instructions) });
    await soFar();

    // 2. Connections. Never a credential, never a Vault reference, never a command.
    const taken = new Set((await store.list()).map((c) => c.id));
    for (const row of plan.connections) {
      const has = plan.partial ? old.refs[row.ref] : row.kept && row.connectionId;
      if (has) refs[row.ref] = has;
      if (has || row.kept) continue;
      try {
        const chosen = row.choices.some((c) => c.id === choices?.[row.ref]) ? choices[row.ref] : row.connectionId;
        if (chosen) {
          const existing = await store.get(chosen);
          if (existing) {
            await setProfiles(existing, [...(existing.profiles || []), finalId]);
            refs[row.ref] = existing.id;
          }
        } else if (row.create) {
          const id = connectionIdFor(finalId, row.name, taken);
          if (!id) throw fail('Loop could not find a free id for this Connection.');
          const entry = await createConnection(row, { id, finalId, descriptor: descriptorOf.get(row.ref), policy, store, vault, selfIdentity, personal });
          taken.add(entry.id);
          refs[row.ref] = entry.id;
          created.connections += 1;
        }
      } catch (err) {
        row.state = 'blocked';
        row.group = 'blocked';
        row.reason = err?.message || 'Loop could not write this Connection.';
        errors.push({ ref: row.ref, error: row.reason });
      }
    }
    for (const { id } of plan.leaves?.apps || []) {
      const conn = await store.get(id);
      if (conn) await setProfiles(conn, conn.profiles.filter((p) => p !== finalId));
    }
    await soFar();

    // 3. Skills: only in this Profile, with where they came from, and with the Connections that they need.
    const idOfRef = (ref) => refs[ref] || '';
    for (const s of plan.skills) {
      if (s.installed || !s.finalId) continue;
      const needs = s.needRefs.map((r) => (idOfRef(r) || descriptorOf.get(r)?.name || '')).filter(Boolean);
      await skillStore.saveSkillMarkdown(s.finalId, {
        name: s.name,
        description: s.description,
        content: s.content,
        source: 'Profile bundle',
        needs,
        provenance: { kind: 'profile-bundle', source: 'profile-bundle', releaseHash: plan.bundleHash, installedAt: new Date().toISOString() },
        addedBy: { kind: 'owner', name: 'Profile install' },
        ...(s.changed ? {} : { profiles: [finalId] }),
        ...(s.changed || s.again ? {} : { createOnly: true, strictSlug: true }),
      });
      if (s.changed) continue;
      skillMap[s.id] = s.finalId;
      created.skills += 1;
    }
    await soFar();
    for (const { id } of plan.leaves?.skills || []) {
      await skillStore.updateMeta(id, { profiles: stripProfileFromItemProfiles((await skillStore.get(id)).profiles, finalId) });
    }

    // 4. Job Defaults: always for this Profile, never in place of a default of the workspace.
    // Skip defaults whose target Connection was blocked or left for manual local setup.
    for (const d of plan.jobDefaults) {
      if (!refs[d.target]) continue;
      const target = (await store.get(refs[d.target]))?.name || d.targetName;
      try {
        await store.upsertJobDefault({ job: d.job, target, ...(d.note ? { note: d.note } : {}), profile: finalId });
      } catch (err) {
        errors.push({ ref: d.target, error: err?.message || 'Loop could not write a job default.' });
      }
    }

    // 5. Approvals: only if the owner chose them, and only to a stricter rule.
    if (confirm.applyPosture === true && plan.approvalPosture?.applicable && policyStore) {
      const kinds = policies?.toolKinds || {};
      const patch = {};
      if (plan.approvalPosture.writes === 'ask' && (kinds.write === undefined || kinds.write === 'auto')) patch.write = 'always_ask';
      if (plan.approvalPosture.destructive === 'ask' && (kinds.destructive === undefined || kinds.destructive === 'auto')) patch.destructive = 'always_ask';
      if (Object.keys(patch).length) await policyStore.update({ toolKinds: patch });
    }
    await remember(true);
  } catch (err) {
    // Nothing is deleted. A second call with the same bundle installs what is missing.
    await soFar().catch(() => {});
    throw Object.assign(err, { failedAt: err?.failedAt || 'install', created });
  }

  const profile = await store.getProfile(finalId);
  const checklist = await planProfileInstall({ profileId: finalId, ...common });
  return { ok: true, resumed: false, profile, created, checklist, ...(errors.length ? { errors } : {}) };
}

async function createConnection(row, { id, finalId, descriptor, policy, store, vault, selfIdentity, personal }) {
  const profiles = [finalId];
  if (row.create.type === 'catalog') {
    const { item } = row.create;
    const { entry } = await admitConnectionWrite({
      actor: OWNER,
      policy,
      input: { id, name: item.name, description: item.description, transport: 'http', url: item.url, profiles },
      allowVaultRefs: false,
      ownerAsked: true,
      store,
      vault,
    });
    return (await store.update(entry.id, { authRequired: item.auth === 'oauth' || item.auth === 'google' })) || entry;
  }
  if (row.create.type === 'remote') {
    const { entry } = await admitConnectionWrite({
      actor: OWNER,
      policy,
      input: { id, name: row.name, description: '', transport: row.create.transport === 'sse' ? 'sse' : 'http', url: row.create.href, profiles },
      allowVaultRefs: false,
      ownerAsked: true,
      store,
      vault,
    });
    return (await store.update(entry.id, { authRequired: true })) || entry;
  }
  if (row.create.transport === 'rest') {
    const { entry } = await admitConnectionWrite({
      actor: OWNER,
      policy,
      input: { id, name: row.name, description: '', transport: 'rest', url: row.create.href, headers: {}, profiles },
      allowVaultRefs: false,
      ownerAsked: true,
      store,
      vault,
    });
    return entry;
  }
  // A web API: Loop reads the spec itself (under the outbound policy) and compiles its operations.
  const compiled = await importApiConnection({
    kind: row.create.transport,
    url: row.create.specUrl || row.create.href,
    name: row.name,
    description: '',
    personal,
    selfIdentity,
  });
  const { entry } = await admitConnectionWrite({
    actor: OWNER,
    policy,
    input: {
      id,
      name: compiled.name || row.name,
      description: compiled.description,
      transport: compiled.transport,
      url: compiled.url,
      ...(compiled.specUrl ? { specUrl: compiled.specUrl } : {}),
      ...(compiled.apiOperations ? { apiOperations: compiled.apiOperations } : {}),
      headers: {},
      profiles,
    },
    allowVaultRefs: false,
    ownerAsked: true,
    store,
    vault,
  });
  return (await store.update(entry.id, { tools: compiled.tools, syncWarnings: Array.isArray(compiled.warnings) ? compiled.warnings : [] })) || entry;
}

/* ------------------------------------------------------------------------------------------------------------
   One key of the checklist
   ------------------------------------------------------------------------------------------------------------ */

/**
 * Opens the secure Vault form for one key of an installed Profile (the row "Add key"). The form makes a new Vault
 * item, binds it to the address of the Connection, and puts it in the header of that Connection when the owner saves.
 * The value never passes through Loop's chat. Returns { key, destination, formId }.
 */
export function openProfileKeyForm({ rec, keyRef, conn, vault }) {
  const item = rec?.install?.items?.find((i) => i.keyRef === keyRef);
  if (!item || !conn) throw fail('Loop found no Connection for this key. Install the bundle again.', 404, 'PROFILE_KEY_NOT_FOUND');
  const key = rec.install.keys.find((k) => k.ref === keyRef);
  const type = item.authType === 'header' ? 'header' : item.authType === 'bearer' ? 'bearer' : item.authType === 'query' ? 'query' : '';
  if (!type) throw fail('Loop does not know how this Connection takes its key. Add it on the page of the Connection.', 400, 'PROFILE_KEY_UNSUPPORTED');
  const sink = sinkKey(conn) || '';
  const destination = normalizeAllowedSinkEntry(sink) || '';
  if (!destination) throw fail('This Connection has no address that a key can be bound to.', 400, 'PROFILE_KEY_UNSUPPORTED');
  const captureKey = vault.newCaptureKey();
  const placeholder = `{{vault:${captureKey}}}`;
  let draftInput;
  if (type === 'query') {
    const param = item.param && /^[A-Za-z0-9_-]{1,40}$/.test(item.param) ? item.param : 'api_key';
    const sep = String(conn.url || '').includes('?') ? '&' : '?';
    draftInput = { url: `${conn.url}${sep}${param}=${placeholder}` };
  } else {
    const headers = { [type === 'bearer' ? 'Authorization' : item.header || 'X-Api-Key']: type === 'bearer' ? `Bearer ${placeholder}` : placeholder };
    draftInput = { headers };
  }
  const draft = {
    mode: 'setup',
    reason: 'profile_install',
    name: conn.name,
    transport: conn.transport,
    url: draftInput.url || conn.url,
    ...(conn.specUrl ? { specUrl: conn.specUrl } : {}),
    existingId: conn.id,
    fromSink: sink,
    toSink: sink,
    input: draftInput,
    missingKeys: [captureKey],
    captureKeys: [captureKey],
  };
  const formId = vault.openCaptureForm({
    label: key?.finalName || item.keyName || 'API key',
    type: 'api_key',
    profile: rec.id,
    agentId: '',
    purpose: `Key for ${conn.name} in the Profile ${rec.name}`,
    key: captureKey,
    destination,
    connectionDraft: draft,
  });
  return { key: captureKey, destination, formId };
}
