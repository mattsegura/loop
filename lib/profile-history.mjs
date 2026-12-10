// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The history of the profiles of a workspace, in sentences that a person reads: "You added Twilio". The stores write
// it: lib/store.mjs for the apps, the agents and the texts of a profile, lib/skills.mjs for skills, and server.mjs for
// notes and secrets. `change` says what Loop can turn back (lib/profile-undo.mjs):
//   { came: [[kind, id]] }, { went: [[kind, id]] }   apps, or a skill (`none`: it was in no profile)
//   { of, was, now }                                 a text: name, instructions, lead, or "skill <id>" (its hashes)
//   { of: 'install', was, now }                      the link that it came from: the record, and the new hash
//   { all: [change] }                                one act that changed many things

import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import { actorIn } from './actor.mjs';
import { contextLabel } from './context-names.mjs';
import { normalizeConnectionProfiles, normalizeItemProfiles, normalizeProfileTag } from './profiles.mjs';
import { isInternalVaultKey } from './secret-refs.mjs';
import { openUnifiedWorkspaceDb } from './storage/workspace-db.mjs';

const MAX_CHANGES = 100; // of one profile
const SOON_MS = 60 * 60 * 1000; // the same change again in this time is one change, and a change back is none
const DAY_MS = 24 * SOON_MS; // the notes of a day are one change

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS profile_history (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  profile TEXT NOT NULL,
  at INTEGER NOT NULL,
  who TEXT NOT NULL,
  say TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS profile_history_of_profile ON profile_history (profile, seq);
`;

const acts = new AsyncLocalStorage(); // the act of asOne: { dir, profile, changes }

const label = (name) => contextLabel(name, 60);

// "Twilio" · "Twilio and Gmail" · "Twilio, Gmail and HubSpot" · "Twilio, Gmail and 5 more"
function namesOf(names) {
  const all = names.map(label);
  const shown = all.length > 3 ? [...all.slice(0, 2), `${all.length - 2} more`] : all;
  return shown.length < 2 ? shown.join('') : `${shown.slice(0, -1).join(', ')} and ${shown.at(-1)}`;
}

// What is in each profile: Map of the profile → Map of "<kind> <id>" → the name. "all" is everybody's, so it is no change.
function inProfiles(config) {
  const out = new Map();
  const put = (profile, kind, { id, name }) => {
    if (!profile || profile === 'all') return;
    if (!out.has(profile)) out.set(profile, new Map());
    out.get(profile).set(`${kind} ${id}`, name || id);
  };
  for (const app of config.mcps) for (const profile of normalizeConnectionProfiles(app.profiles)) put(profile, 'app', app);
  for (const agent of config.agents) if (!agent.ephemeral) put(normalizeProfileTag(agent.profile), 'agent', agent);
  return out;
}

const NONE = new Map();

// The apps of the things that `came` or `went`: Loop can turn that back.
function moved(way, things) {
  const apps = things.map(([thing]) => thing.split(' ')).filter(([kind]) => kind === 'app');
  return apps.length ? { [way]: apps } : null;
}

// The texts of a profile, and what to say of a new one.
const TEXTS = {
  name: ({ was, now }) => `changed the name from ${label(was)} to ${label(now)}`,
  instructions: () => 'changed the instructions',
  lead: ({ now }, agents) => (now ? `put ${label(agents.find((a) => a.id === now)?.name || now)} in charge` : 'put nobody in charge'),
};

const placesOfNote = (note) => (note && !note.archived ? [note.profile, ...(note.alsoIn || [])] : []);
const placesOfSecret = (secret) => (secret ? normalizeItemProfiles(secret.profiles) : []);

export class ProfileHistory {
  constructor(dir) {
    this.dir = dir;
  }

  _db() {
    const db = openUnifiedWorkspaceDb(this.dir, { initSql: SCHEMA_SQL });
    if (!this._ready && !db.prepare('PRAGMA table_info(profile_history)').all().some((column) => column.name === 'change')) {
      db.exec('ALTER TABLE profile_history ADD COLUMN change TEXT');
    }
    this._ready = true;
    return db;
  }

  /** The last changes of a profile, newest first: [{ id, at, by, say, change }]. */
  list(profile) {
    return this._db().prepare('SELECT id, at, who, say, change FROM profile_history WHERE profile = ? ORDER BY seq DESC LIMIT ?').all(profile, MAX_CHANGES)
      .map(({ id, at, who, say, change }) => ({ id, at: new Date(at).toISOString(), by: who, say, change: change && JSON.parse(change) }));
  }

  /** When a part of the profile that a copy of it holds changed last: an ISO time, or ''. */
  changedAt(profile) {
    const inCopy = (change) => Boolean(change?.came || change?.went || /^(name|instructions|skill .*)$/.test(change?.of) || change?.all?.some(inCopy));
    return this.list(profile).find((entry) => inCopy(entry.change))?.at || '';
  }

  /** The config of Loop was saved. `before` and `after` are the hot config of lib/store.mjs. */
  configSaved(before, after) {
    this._safely(() => {
      const was = new Map(before.profiles.map((p) => [p.id, p]));
      const now = new Map(after.profiles.map((p) => [p.id, p]));
      const had = inProfiles(before);
      const has = inProfiles(after);
      for (const id of new Set([...was.keys(), ...now.keys(), ...had.keys(), ...has.keys()])) {
        const [old, profile] = [was.get(id), now.get(id)];
        if (old && !profile) { this._forget(id); continue; }
        if (profile && !old) { this._forget(id); this._add(id, 'made this profile'); continue; }
        for (const [of, say] of Object.entries(profile ? TEXTS : {})) {
          const change = { of, was: old[of] || '', now: profile[of] || '' };
          if (change.was !== change.now) this._changed(id, change, (c) => say(c, after.agents));
        }
        const [link, newLink] = [old, profile].map((p) => p?.install?.bundleHash);
        if (newLink !== link && this._act(id)) this._write(id, '', { of: 'install', was: old.install, now: newLink });
        const [inIt, wasInIt] = [has.get(id) || NONE, had.get(id) || NONE];
        const gone = [...wasInIt].filter(([thing]) => !inIt.has(thing));
        const came = [...inIt].filter(([thing]) => !wasInIt.has(thing));
        if (gone.length) this._add(id, `removed ${namesOf(gone.map(([, name]) => name))}`, moved('went', gone));
        if (came.length) this._add(id, `added ${namesOf(came.map(([, name]) => name))}`, moved('came', came));
      }
    });
  }

  /** A skill was saved, or its profiles changed. `was` and `now` are its profiles; `text`: it has a new text, { was, now } hashes. */
  skillSaved({ id, name }, { was = [], now = [], text = null }) {
    this._safely(() => {
      for (const profile of new Set([...was, ...now])) {
        if (profile === 'all') continue;
        if (!now.includes(profile)) this._add(profile, `removed the skill ${label(name)}`, { went: [['skill', id]] });
        else if (!was.includes(profile)) this._add(profile, `added the skill ${label(name)}`, { came: [['skill', id]], ...(was.length ? {} : { none: true }) });
        else if (text) this._changed(profile, { of: `skill ${id}`, ...text }, () => `saved the skill ${label(name)}`);
      }
    });
  }

  /** A note was saved or removed: the note before, and after. */
  noteSaved(was, now) {
    this._thingMoved('note', (now || was).title, placesOfNote(was), placesOfNote(now));
  }

  /** The Vault was saved: its items before, and after. */
  secretsSaved(before, after) {
    for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
      const [was, now] = [before[key], after[key]];
      if (was !== now && !isInternalVaultKey(key)) this._thingMoved('secret', (now || was).description || key, placesOfSecret(was), placesOfSecret(now));
    }
  }

  /** All that `fn` changes in a profile is one change: "You took the new version". { result, id }: its id. */
  async asOne(profile, what, fn) {
    const act = { dir: this.dir, profile, changes: [] };
    const end = () => act.changes.length && this._safely(() => this._write(profile, what, { all: act.changes }));
    try {
      return { result: await acts.run(act, fn), id: end() || null };
    } catch (err) {
      end();
      throw err;
    }
  }

  /** The history of a profile that is about to be removed, as plain JSON, and back (lib/undo.mjs). */
  packed(profile) {
    return this._db().prepare('SELECT id, at, who, say, change FROM profile_history WHERE profile = ? ORDER BY seq').all(profile);
  }

  putBack(profile, rows) {
    this._safely(() => {
      this._forget(profile);
      for (const row of rows) this._insert(profile, { change: null, ...row });
    });
  }

  // A thing came into the profile, or left it.
  _add(profile, what, change = null) {
    const back = what.startsWith('added ') ? what.replace('added', 'removed') : what.startsWith('removed ') ? what.replace('removed', 'added') : '';
    const [again, undone] = [what, back].map((text) => this._recent(profile).find((r) => r.say === this._say(text)));
    this._drop(undone || again);
    if (!undone) this._write(profile, what, change);
  }

  // A text is new. More of it in a short time is one change, from the first text to the last.
  _changed(profile, change, say) {
    const last = this._recent(profile).find((r) => r.change?.of === change.of && r.change.now === change.was);
    const whole = last && last.change.was !== change.now ? { ...change, was: last.change.was } : change;
    this._drop(last);
    this._write(profile, say(whole), whole);
  }

  _thingMoved(kind, name, was, now) {
    this._safely(() => {
      for (const profile of new Set([...was, ...now])) {
        if (!profile || profile === 'all' || was.includes(profile) === now.includes(profile)) continue;
        const verb = now.includes(profile) ? 'added' : 'removed';
        const more = kind === 'note' ? this._recent(profile, DAY_MS).find((r) => r.change?.notes === verb) : null;
        const n = (more?.change.n || 0) + 1;
        this._drop(more);
        if (more) this._write(profile, `${verb} ${n} notes`, { notes: verb, n });
        else this._add(profile, `${verb} the ${kind} ${label(name)}`, kind === 'note' ? { notes: verb, n } : null);
      }
    });
  }

  _act(profile) {
    const act = acts.getStore();
    return act?.dir === this.dir && act.profile === profile ? act : null;
  }

  _say(what) {
    return `${label(actorIn(this.dir))} ${what}`;
  }

  // What the same one changed a short time ago.
  _recent(profile, within = SOON_MS) {
    const who = actorIn(this.dir);
    return this._act(profile) ? [] : this.list(profile).filter((r) => r.by === who && Date.parse(r.at) > Date.now() - within);
  }

  _drop(entry) {
    if (entry) this._db().prepare('DELETE FROM profile_history WHERE id = ?').run(entry.id);
  }

  _write(profile, what, change) {
    const act = this._act(profile);
    if (act) {
      if (change) act.changes.push(change);
      return null;
    }
    const id = `chg_${randomBytes(8).toString('hex')}`;
    this._insert(profile, {
      id,
      at: Date.now(),
      who: actorIn(this.dir),
      say: this._say(what),
      change: change && JSON.stringify(change),
    });
    this._db().prepare(`
      DELETE FROM profile_history WHERE profile = ? AND seq <= (
        SELECT seq FROM profile_history WHERE profile = ? ORDER BY seq DESC LIMIT 1 OFFSET ?
      )`).run(profile, profile, MAX_CHANGES);
    return id;
  }

  _insert(profile, { id, at, who, say, change }) {
    this._db().prepare('INSERT INTO profile_history (id, profile, at, who, say, change) VALUES (?, ?, ?, ?, ?, ?)').run(id, profile, at, who, say, change);
  }

  _forget(profile) {
    this._db().prepare('DELETE FROM profile_history WHERE profile = ?').run(profile);
  }

  // A change must never fail because Loop cannot write it down.
  _safely(fn) {
    try {
      return fn();
    } catch (err) {
      console.error('[loop-history] Could not write down a change of a profile:', err?.message || err);
      return null;
    }
  }
}
