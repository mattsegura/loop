// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Share links: anyone with the link of a profile or a skill can read it, and a person with a Loop can add a copy.
// What a link shows comes from the Loop of its owner at the moment that somebody looks, and it is what an export
// lets out (lib/profile-export.mjs): no key, no account, no note. The links of all Loops are in one list
// (cloud/share-links.mjs), so that the public page finds the Loop of a link. A Loop with no cloud/ has no links.
// Loop on the web also has a page with all the links that their owners show to everybody (/profiles).

import { buildProfileRecords } from './app/helpers.mjs';
import { VERIFIED_CATALOG } from './catalog-routes.mjs';
import { vaultCover } from './mcp/handlers/shared.mjs';
import { BUNDLE_LIMITS, buildProfileBundle, bundleDigest, localNames } from './profile-export.mjs';

const SHOWN_MS = 15 * 1000; // a copy is read again after this time
const MAX_SHOWN = 40;
const LISTED_MS = 60 * 60 * 1000; // and what the page of everybody says of it after this time
const MAX_READ = 5; // of these, each time that somebody opens the page

const refuse = (message, status) => Object.assign(new Error(message), { status });

// The address of a person does not go to everybody who has a link. ("git@github.com" is not one.)
const EMAIL_RE = /\b(?!git@)[\w.+-]{1,64}@(?!example\.)(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}\b/gi;
const noEmail = (text) => String(text || '').replace(EMAIL_RE, '[email]');

function noEmails(value) {
  if (typeof value === 'string') return noEmail(value);
  if (Array.isArray(value)) return value.map(noEmails);
  return value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([key, v]) => [key, noEmails(v)])) : value;
}

/* ---------- in the Loop of the owner ---------- */

async function partsOfProfile({ store, skillStore, memoryStore, vault, policyStore }, id) {
  const profile = await store.getProfile(id) || (await buildProfileRecords({ store, skillStore, memoryStore, vault })).profileRecords.find((p) => p.id === id);
  if (!profile) return null;
  const [connections, skills, secrets, jobDefaults, policies] = await Promise.all([
    store.list(), skillStore.list({ includeContent: true }), vault.list(), store.listJobDefaults(), policyStore.get(),
  ]);
  return { profile, connections, skills, secrets, jobDefaults, policies };
}

// A skill goes as a profile that holds only this skill, and the apps that it needs.
async function partsOfSkill({ store, skillStore }, id) {
  const skill = await skillStore.get(id);
  if (!skill || skill.bundled) return null;
  if (Buffer.byteLength(skill.content, 'utf8') > BUNDLE_LIMITS.skillBytes) throw refuse('This skill is too big for a link. A link holds 60 KB.', 413);
  const profiles = ['shared-skill'];
  const needs = (skill.needs || []).map((need) => String(need).trim().toLowerCase());
  const connections = (await store.list())
    .filter((c) => needs.includes(c.id.toLowerCase()) || needs.includes(String(c.name || '').trim().toLowerCase()))
    .map(({ projectToolGrants, ...c }) => ({ ...c, profiles }));
  return { profile: { id: profiles[0], name: skill.name, description: skill.description }, connections, skills: [{ ...skill, profiles }] };
}

// The app, and not the account: "Gmail", not "Gmail (Sam)" or "Gmail (sam@…)".
function appNameOf(part, conn) {
  const known = part.kind === 'catalog' && VERIFIED_CATALOG.find((item) => item.id === part.catalog.id);
  if (known) return known.name;
  const account = String(conn?.accountLabel || '').trim().toLowerCase();
  const at = account ? part.name.toLowerCase().lastIndexOf(account) : 0;
  const tail = at > 0 && part.name.slice(at + account.length).replace(/[)\]\s]+$/, '') === '';
  return noEmail(tail ? part.name.slice(0, at) : part.name).replace(/\[email\][)\]\s]*$/, '').replace(/[\s([·:–—-]+$/, '') || 'An app';
}

/**
 * The copy that a link of this Loop gives: { bundle, apps, by, changedAt }. Only { by } when the link ended, or when
 * the profile or the skill is not here any more.
 */
export async function copyOf(loop, { kind, id, on = true, at = new Date() }) {
  const { store, vault, listPlaces, logosFor, outboundPolicy } = loop;
  const { ownerName = '' } = await store.getSettings();
  const by = ownerName.includes('@') ? '' : ownerName;
  const parts = on ? await (kind === 'skill' ? partsOfSkill : partsOfProfile)(loop, id) : null;
  if (!parts) return { by };
  const [cover, places] = await Promise.all([vaultCover(vault), listPlaces ? listPlaces().catch(() => null) : null]);
  const built = await buildProfileBundle({ ...parts, redact: cover, names: localNames(places), policy: outboundPolicy, now: at }).catch((err) => {
    throw err?.code === 'PROFILE_EXPORT_LEAK' ? refuse('There is a secret in it. Take it out, then make the link.', 409) : err;
  });
  if (!built) return { by };
  const { bundle, refs } = built;
  const logos = await logosFor(Object.values(refs));
  const apps = new Map();
  for (const part of bundle.connections) {
    const name = appNameOf(part, parts.connections.find((c) => c.id === refs[part.ref]));
    const { logo, count = 0 } = apps.get(name.toLowerCase()) || {};
    apps.set(name.toLowerCase(), { name, logo: logo || logos[refs[part.ref]] || null, count: count + 1 });
    part.name = count ? `${name} ${count + 1}` : name; // two accounts of one app: "Gmail" and "Gmail 2"
  }
  return {
    bundle: noEmails(bundle),
    apps: [...apps.values()].map(({ name, logo }) => ({ name, logo })),
    by,
    changedAt: kind === 'profile' ? store.history.changedAt(id) : '',
  };
}

/* ---------- for everybody with the link ---------- */

/** What the public page of a link shows. */
export function publicView({ link, copy, by }) {
  if (!copy) return { kind: link.kind, name: '', by, instructions: '', apps: [], skills: [], ended: true };
  const { bundle: { profile, instructions, skills }, apps } = copy;
  return {
    kind: link.kind,
    name: profile.name,
    description: profile.description,
    by,
    instructions,
    apps,
    skills: skills.map(({ name, description, content, omittedFiles }) => ({ name, description, content, omittedFiles })),
    ended: false,
  };
}

/**
 * The bundle that a person adds to their Loop. It carries the token of its link: the import counts it, and Loop knows
 * the link again. As long as nothing changes it has the same hash, because its date is the date of the link.
 */
export function bundleToAdd({ link, copy }) {
  const bundle = { ...copy.bundle, share: link.token };
  return { ...bundle, integrity: { alg: 'sha256', digest: bundleDigest(bundle) } };
}

/** What the page of everybody says of a link. */
const aboutOf = ({ bundle: { profile, skills }, apps, by }) => ({ name: profile.name, line: profile.description, by, apps: apps.map((app) => app.name), skills: skills.map((s) => s.name) });

export class ShareLinks {
  /**
   * `links`: the list of all links. `copyFrom(link)`: copyOf() in the Loop of the link, or null when there is no such
   * Loop. `isHere(link)`: that Loop is here, and not deleted. `page`: there is a page of everybody.
   */
  constructor({ links, copyFrom, isHere, page }) {
    this.links = links;
    this.copyFrom = copyFrom;
    this.isHere = isHere;
    this.page = page;
    this._shown = new Map(); // "<token> <on>" → { until, copy }
  }

  /** Drops cached copies for a workspace (e.g. when the owner deletes their Loop). */
  evictWorkspace(workspaceId) {
    if (!workspaceId) return;
    for (const [key, entry] of this._shown) {
      if (entry.workspaceId === workspaceId) this._shown.delete(key);
    }
  }

  /** What is behind a token: { link, copy, by }, or null. `copy` is null when the link ended. */
  async open(token) {
    const link = this.links.get(token);
    if (!link) return null;
    if (typeof this.isHere === 'function' && !this.isHere(link)) {
      this.evictWorkspace(link.workspaceId);
      return { link, copy: null, by: '' };
    }
    if (!link.on) {
      this._shown.delete(`${link.token} true`);
      this._shown.delete(`${link.token} false`);
      return { link, copy: null, by: '' };
    }
    const copy = await this._copy(link);
    return { link, copy: copy?.bundle ? copy : null, by: copy?.by || '' };
  }

  /** What is on the page of everybody: [{ token, kind, name, line, by, apps, skills }], the most added first. */
  async everyone() {
    const here = (link) => typeof this.isHere !== 'function' || this.isHere(link);
    const old = this.links.listed().filter((link) => link.readAt < Date.now() - LISTED_MS && here(link)).slice(0, MAX_READ);
    await Promise.all(old.map((link) => this.describe(link)));
    return this.links.listed().filter((link) => link.about && here(link)).map(({ token, kind, about }) => ({ token, kind, ...about }));
  }

  /** Reads what the page of everybody says of a link. It stays as it is when Loop cannot read the link now. */
  async describe(link) {
    const about = await this._copy(link).then((copy) => (copy?.bundle ? aboutOf(copy) : null), () => link.about);
    this.links.describe(link.token, about ?? null);
  }

  // Many people can open one link at the same time: Loop reads it once.
  _copy(link) {
    if (!link.on) return Promise.resolve(null);
    if (typeof this.isHere === 'function' && !this.isHere(link)) {
      this.evictWorkspace(link.workspaceId);
      return Promise.resolve(null);
    }
    const now = Date.now();
    const key = `${link.token} ${link.on}`;
    const kept = this._shown.get(key);
    if (kept?.until > now) return kept.copy;
    const copy = Promise.resolve().then(() => this.copyFrom(link)).catch((err) => {
      if (err?.status >= 400 && err.status < 500) return null; // too large now, or with a secret in it: nobody gets it
      this._shown.delete(key);
      throw err;
    });
    this._shown.delete(key);
    this._shown.set(key, { until: now + SHOWN_MS, copy, workspaceId: link.workspaceId });
    if (this._shown.size > MAX_SHOWN) this._shown.delete(this._shown.keys().next().value);
    return copy;
  }
}
