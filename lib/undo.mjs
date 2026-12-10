// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Undo. Before a note, a skill, a secret, a profile, an app or an agent is removed, Loop keeps what it needs to
// bring it back (lib/removed.mjs). What comes back never replaces a thing that is in Loop now.

import { actorIn } from './actor.mjs';
import { vaultKeysMadeFor } from './connection-admission.mjs';
import { createWriteQueue } from './json-file-store.mjs';
import { MAX_PROFILES, normalizeConnectionProfiles, normalizeProfileTag } from './profiles.mjs';
import { RemovedStore } from './removed.mjs';
import { accountsOfService, pinAgentsToDefaultAccount, serviceKeyOf } from './services.mjs';
import { MAX_CONNECTIONS } from './store.mjs';

const refuse = (message, status = 409) => Object.assign(new Error(message), { status });
const inTheWay = (name) => refuse(`There is another "${name}" in Loop now. Remove that one first.`);
const plain = (text) => String(text || '').trim().toLowerCase();
const only = (map, wanted) => Object.fromEntries(Object.entries(map || {}).filter(([key]) => wanted(key)));

// The profiles that a thing had and that are there now: it never brings a deleted profile back.
async function stillThere(store, profiles) {
  const live = new Set(await store.listProfiles());
  return Array.isArray(profiles) ? profiles.filter((p) => live.has(p)) : profiles;
}

const note = {
  async keep({ memoryStore }, id) {
    const found = (await memoryStore.list({ includeArchived: true })).find((n) => n.id === id || n.key === id);
    return found && { name: found.title, record: found };
  },
  async back({ memoryStore }, record) {
    const { id } = await memoryStore.putBack(record);
    return { id, say: 'The note is back' };
  },
};

const skill = {
  async keep({ skillStore }, id) {
    const packed = await skillStore.packed(id);
    return packed && { name: (await skillStore.get(id))?.name || id, record: { id, ...packed } };
  },
  async back({ skillStore, store }, { id, ...packed }) {
    const { name } = await skillStore.putBack(id, packed, { profiles: await stillThere(store, packed.meta.profiles) });
    return { id, say: `${name} is back` };
  },
};

const secret = {
  async keep({ vault }, key) {
    const sealed = await vault.sealed([key]);
    const [meta] = vault.metaOfSealed(sealed);
    return meta && { name: meta.description || key, record: sealed };
  },
  async back({ vault, store }, sealed, { allow }) {
    const [meta] = vault.metaOfSealed(sealed);
    await allow(meta);
    const entry = sealed[meta.key];
    await vault.putBack({ [meta.key]: { ...entry, profiles: await stillThere(store, entry.profiles) } });
    return { id: meta.key, say: `${meta.description || meta.key} is back` };
  },
};

const profile = {
  async keep({ store, skillStore, memoryStore, vault }, rawId) {
    const id = normalizeProfileTag(rawId);
    if (!id || id === 'all') return null;
    const inIt = (thing) => thing.profiles?.includes(id);
    const record = await store.transaction((cfg) => structuredClone({
      id,
      profile: cfg.profiles.find((p) => p.id === id) || null,
      jobDefaults: cfg.jobDefaults.filter((d) => d.profile === id),
      isDefault: cfg.settings.defaultProfile === id,
      apps: cfg.mcps.filter((m) => inIt(m) || m.projectToolGrants?.[id]).map((m) => ({ id: m.id, tools: m.projectToolGrants?.[id] })),
      agents: cfg.agents.filter((a) => a.profile === id && a.enabled !== false).map((a) => a.id),
      filed: cfg.agents.filter((a) => a.project === id).map((a) => a.id),
    }));
    const [skills, notes, secrets] = await Promise.all([skillStore.list(), memoryStore.list({ includeArchived: true }), vault.list()]);
    record.skills = skills.filter(inIt).map((s) => s.systemId || s.id);
    record.notes = notes.filter((n) => n.alsoIn && (n.profile === id || n.alsoIn.includes(id))).map(({ id: noteId, profile: first, alsoIn }) => ({ id: noteId, profile: first, alsoIn }));
    record.secrets = secrets.filter(inIt).map((s) => s.key);
    record.history = store.history.packed(id);
    return { name: record.profile?.name || id, record };
  },
  async back({ store, skillStore, memoryStore, vault }, was) {
    const { id } = was;
    await store.transaction((cfg) => {
      const now = cfg.profiles.find((p) => p.id === id);
      if (now) throw inTheWay(now.name);
      if (cfg.profiles.length >= MAX_PROFILES) throw refuse(`Loop holds ${MAX_PROFILES} profiles. Remove one first.`);
      if (was.profile) {
        const { lead, ...rest } = was.profile;
        const leads = cfg.agents.some((a) => a.id === lead && a.profile === id);
        cfg.profiles.push(leads ? was.profile : rest);
      }
      cfg.jobDefaults.push(...was.jobDefaults);
      if (was.isDefault && cfg.settings.defaultProfile === 'all') cfg.settings.defaultProfile = id;
      for (const { id: appId, tools } of was.apps) {
        const conn = cfg.mcps.find((m) => m.id === appId);
        if (!conn) continue;
        conn.profiles = normalizeConnectionProfiles([...(conn.profiles || []), id]);
        if (tools) conn.projectToolGrants = { ...conn.projectToolGrants, [id]: tools };
      }
      // Loop turned these off when the profile went. An agent that moved since then stays as it is.
      for (const agent of cfg.agents) {
        if (was.agents.includes(agent.id) && agent.profile === id) agent.enabled = true;
        if (was.filed.includes(agent.id) && !agent.project) agent.project = id;
      }
    });
    // A thing that is for everybody now (["all"]) stays so.
    const join = async (thing, save) => {
      if (thing && !thing.profiles.includes('all') && !thing.profiles.includes(id)) await save([...thing.profiles, id]);
    };
    for (const skillId of was.skills) await join(await skillStore.get(skillId), (profiles) => skillStore.updateMeta(skillId, { profiles }));
    for (const key of was.secrets) await join(await vault.getMeta(key), (profiles) => vault.updateMeta(key, { profiles }));
    await memoryStore.rejoinProfile(id, was.notes);
    store.history.putBack(id, was.history);
    return { id, say: `${was.profile?.name || id} is back` };
  },
};

const app = {
  async keep({ store, vault, policyStore, toolSetupStore, logos, relayOf }, id) {
    const record = await store.transaction((cfg) => {
      const at = cfg.mcps.findIndex((m) => m.id === id);
      if (at < 0) return null;
      const conn = cfg.mcps[at];
      const service = serviceKeyOf(conn);
      const others = accountsOfService(cfg.mcps, service).filter((m) => m.id !== id);
      const names = [plain(conn.name), plain(id)];
      return structuredClone({
        at,
        // Its sign-in ends when it is removed (deleteConnection), so it comes back signed out.
        conn: conn.oauth ? { ...conn, oauth: null, authRequired: true, signInRejectedCall: false, signInBroken: null, lastError: 'Sign in required.' } : conn,
        signedOut: Boolean(conn.oauth),
        jobDefaults: cfg.jobDefaults.filter((d) => names.includes(plain(d.target))),
        agents: cfg.agents.map((a) => a.id),
        // The agents that use this account of the service, and the account that they get when it goes (store.remove).
        chosenBy: cfg.agents.filter((a) => a.accountChoice?.[service] === id).map((a) => a.id),
        instead: others.find((m) => !m.explicitAgentsOnly)?.id || null,
      });
    });
    if (!record) return null;
    const { conn } = record;
    const policies = await policyStore.get();
    record.rules = {
      connections: only(policies.connections, (key) => key === id),
      tools: only(policies.tools, (key) => key.startsWith(`${id}__`)),
      agentTools: only(policies.agentTools, (key) => key.split('/')[1]?.startsWith(`${id}__`)),
    };
    record.sealed = await vault.sealed(await vaultKeysMadeFor(conn, { store, vault }));
    record.setup = await toolSetupStore.get(conn.toolSetupId || relayOf(conn)?.connId || id);
    record.logo = await logos.packed(id);
    return { name: conn.name || id, record };
  },
  async back({ store, vault, policyStore, toolSetupStore, logos, relayBack }, was) {
    const { conn } = was;
    const now = await store.get(conn.id);
    if (now) throw inTheWay(now.name);
    if (!(await relayBack(conn))) throw refuse('The computer of that app is not in Loop any more. Add the computer again, and its apps come back.');
    const live = new Set(await store.listProfiles());
    await vault.putBack(was.sealed);
    try {
      // Its rules come first, so that no agent uses it for a moment without them. They never take a thing off Guard.
      await policyStore.update(was.rules).catch((err) => { if (err?.code !== 'guard_password') throw err; });
      await store.transaction((cfg) => putAppBack(cfg, was, live));
    } catch (err) {
      for (const key of Object.keys(was.sealed)) await vault.delete(key).catch(() => {});
      throw err;
    }
    if (was.setup && !(await toolSetupStore.get(was.setup.id))) await toolSetupStore.upsert(was.setup).catch(() => {});
    if (was.logo) await logos.putBack(conn.id, was.logo).catch(() => {});
    return { id: conn.id, say: was.signedOut ? `${conn.name} is back. Sign in again.` : `${conn.name} is back` };
  },
};

function putAppBack(cfg, { at, conn, jobDefaults, agents, chosenBy, instead }, live) {
  if (cfg.mcps.some((m) => m.id === conn.id)) throw inTheWay(conn.name);
  if (cfg.mcps.length >= MAX_CONNECTIONS) throw refuse(`Loop holds ${MAX_CONNECTIONS} accounts of apps. Remove one first.`);
  const service = serviceKeyOf(conn);
  const others = accountsOfService(cfg.mcps, service);
  if (others.some((m) => m.defaultAccount)) delete conn.defaultAccount;
  if (Array.isArray(conn.profiles)) conn.profiles = conn.profiles.filter((p) => live.has(p));
  if (conn.projectToolGrants) conn.projectToolGrants = only(conn.projectToolGrants, (p) => live.has(p));
  for (const agent of cfg.agents) {
    if (chosenBy.includes(agent.id) && (agent.accountChoice?.[service] || null) === instead) agent.accountChoice = { ...agent.accountChoice, [service]: conn.id };
  }
  // An agent that is new since then keeps the account that it has, as with each account that the owner adds.
  const first = others.find((m) => !m.explicitAgentsOnly);
  if (first) pinAgentsToDefaultAccount(cfg.agents.filter((a) => !agents.includes(a.id)), service, first.id, { connections: others });
  for (const child of cfg.mcps) {
    if (child.parentConnectionId === conn.id && /^Parent hub .* was removed\.$/.test(child.lastError || '')) child.lastError = null;
  }
  cfg.mcps.splice(at, 0, conn);
  cfg.jobDefaults.push(...jobDefaults.filter((d) => !d.profile || live.has(d.profile)));
}

const agent = {
  async keep({ store, policyStore, agentPictures }, id) {
    const all = await store.listAgents();
    const found = all.find((a) => a.id === id);
    if (!found || found.ephemeral) return null;
    const { tokenHash, tokenHashes, tokenExpiries, tokenHint, tokenIssuedAt, tokenPlaces, ...record } = found;
    const agentTools = only((await policyStore.get()).agentTools, (key) => key.startsWith(`${id}/`));
    return { name: found.name, record: { at: all.indexOf(found), agent: record, picture: await agentPictures.url(found), rules: { agentTools } } };
  },
  async back({ store, policyStore, agentPictures }, { at, agent: was, picture, rules = {} }) {
    const now = await store.getAgent(was.id);
    if (now) throw inTheWay(now.name);
    const live = new Set(await store.listProfiles());
    const saved = picture ? await agentPictures.save(was.id, picture).catch(() => null) : was.picture;
    await store.changeAgents((agents) => {
      if (agents.some((a) => a.id === was.id)) throw inTheWay(was.name);
      const back = { ...was, picture: saved };
      if (agents.some((a) => a.oauthClientId === was.oauthClientId)) back.oauthClientId = null;
      if (!live.has(was.profile)) back.enabled = false;
      if (!live.has(was.project)) back.project = null;
      agents.splice(at, 0, back);
    });
    await policyStore.update(rules);
    return { id: was.id, say: `${was.name} is back. It must sign in again.` };
  },
};

const KINDS = { note, skill, secret, profile, app, agent };

export class Undo {
  /**
   * `loop`: the stores of one workspace, with relayOf(conn) and relayBack(conn) for the apps of a computer, and
   * shareLinkGone(kind, id, isGone): the link of a profile or a skill is off as long as that thing is gone.
   */
  constructor(loop) {
    this.loop = loop;
    this.removed = new RemovedStore(loop.store.dir);
    this._inTurn = createWriteQueue();
  }

  /** Keeps a thing that is about to be removed. Gives the id for Undo, or null when Loop cannot keep it. */
  async keep(kind, id) {
    try {
      const kept = await KINDS[kind].keep(this.loop, id);
      return kept ? this.removed.add({ kind, name: kept.name, who: actorIn(this.loop.store.dir), record: kept.record }) : null;
    } catch (err) {
      console.error(`[loop-undo] Could not keep a removed ${kind}:`, err?.message || err);
      return null;
    }
  }

  /** Brings a thing back: { ok, kind, id, say }. `allow(meta)` throws when the secret `meta` may not come back. */
  restore(id, { allow }) {
    return this._inTurn(async () => {
      const kept = this.removed.get(id);
      if (!kept) throw refuse('Loop cannot bring that back any more. It keeps what you remove for 30 days.', 404);
      const back = await KINDS[kept.kind].back(this.loop, kept.record, { allow });
      this.removed.drop(id);
      this.loop.shareLinkGone(kept.kind, back.id, false);
      return { ok: true, kind: kept.kind, ...back };
    });
  }
}

/** Removes a thing, and keeps it for Undo. `done` is the answer of `remove`, `undo` the id to bring it back (or null). */
export async function removeWithUndo(store, kind, id, remove) {
  const undo = (await store.undo?.keep(kind, id)) || null;
  let done = null;
  try {
    done = await remove();
  } finally {
    if (undo && !done) store.undo.removed.drop(undo);
  }
  if (done) store.undo?.loop.shareLinkGone(kind, kind === 'profile' ? normalizeProfileTag(id) : id, true);
  return { done, undo: done ? undo : null };
}
