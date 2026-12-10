// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Undo for one change in the history of a profile (lib/profile-history.mjs): an app or a skill goes back in it or out
// of it, and a text is again what it was. Loop turns back only what is as the change left it.

import { normalizeConnectionProfiles } from './profiles.mjs';

const refuse = (message) => Object.assign(new Error(message), { status: 409 });

const IN_PROFILE = ['name', 'instructions', 'lead'];

// What there is now: the profile, its agents, and the profiles of each app and each skill.
async function nowOf({ store, skillStore }, id) {
  const [profile, agents, apps, skills] = await Promise.all([store.getProfile(id), store.listAgents(), store.list({ clone: false }), skillStore.list()]);
  return {
    id,
    profile,
    agents: agents.filter((a) => a.profile === id).map((a) => a.id),
    app: new Map(apps.map((a) => [a.id, a.profiles])),
    skill: new Map(skills.filter((s) => s.namespace !== 'system').map((s) => [s.id, s.profiles])),
    versions: skillStore.versions,
  };
}

// The steps that turn a change back now. None when nothing is as the change left it.
function stepsOf(change, now) {
  if (change?.all) return change.all.toReversed().flatMap((one) => stepsOf(one, now));
  if (change?.came || change?.went) {
    const put = Boolean(change.went);
    return (change.came || change.went).filter(([kind, id]) => now[kind].has(id) && now[kind].get(id).includes(now.id) !== put).map(([kind, id]) => ({ kind, id, put, none: change.none }));
  }
  if (change?.of === 'install') return change.was && now.profile?.install?.bundleHash === change.now ? [{ kind: 'text', of: 'install', text: change.was }] : [];
  if (IN_PROFILE.includes(change?.of)) {
    const same = now.profile && (now.profile[change.of] || '') === change.now;
    const fits = change.of !== 'lead' || !change.was || now.agents.includes(change.was);
    return same && fits ? [{ kind: 'text', of: change.of, text: change.was }] : [];
  }
  if (change?.of) {
    const id = change.of.replace('skill ', '');
    const version = change.was !== change.now && now.versions.newest(id)?.hash === change.now && now.versions.withHash(id, change.was);
    return version ? [{ kind: 'version', id, version }] : [];
  }
  return [];
}

/** The history of a profile, newest first: [{ id, at, by, say, undo? }]. `undo`: Loop can turn it back now. */
export async function historyOf(loop, id) {
  const now = await nowOf(loop, id);
  return loop.store.history.list(id).map(({ change, ...entry }) => ({ ...entry, ...(stepsOf(change, now).length ? { undo: true } : {}) }));
}

/** Turns one change of a profile back. */
export async function undoChange({ store, skillStore }, id, changeId) {
  const now = await nowOf({ store, skillStore }, id);
  const { change } = store.history.list(id).find((entry) => entry.id === changeId) || {};
  const steps = stepsOf(change, now);
  if (!steps.length) throw refuse('That changed again since then, so Loop cannot turn it back.');
  const run = () => turnBack(steps, now, { store, skillStore });
  await (change.all ? store.history.asOne(id, 'went back to the version before', run) : run());
}

async function turnBack(steps, now, { store, skillStore }) {
  const { id } = now;
  await store.transaction((cfg) => {
    const profile = cfg.profiles.find((p) => p.id === id);
    for (const step of steps) {
      const app = step.kind === 'app' && cfg.mcps.find((m) => m.id === step.id);
      if (app) app.profiles = normalizeConnectionProfiles(step.put ? [...(app.profiles || []), id] : (app.profiles || []).filter((p) => p !== id));
      if (step.kind === 'text' && step.text) profile[step.of] = step.text;
      if (step.kind === 'text' && !step.text) delete profile[step.of];
    }
  });
  for (const step of steps) {
    if (step.kind === 'version') await skillStore.restoreVersion(step.id, step.version);
    if (step.kind !== 'skill') continue;
    const others = now.skill.get(step.id).filter((p) => p !== id && p !== 'all');
    await skillStore.updateMeta(step.id, { profiles: step.put ? [...others, id] : others.length || step.none ? others : ['all'] });
  }
}
