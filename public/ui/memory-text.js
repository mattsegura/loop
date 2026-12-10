// What the pages of the notes share: who wrote a note, who reads it, where it lives, and what the server says
// about a save. It draws nothing.
import { GENERAL, appName, isGeneral, memoryOn, profileName, profilesOf } from './facts.js';
import { names } from './kit.js';
import { dayIn, dayOf } from './skills-text.js';

export const MEMORY = '/api/memory';
export const CONFIG = '/api/memory/config';
export const PROFILES = '/api/profiles';
export const MAX_LETTERS = 4000; // the server cuts a longer note

export const noteApi = (id) => `${MEMORY}/${encodeURIComponent(id)}`;
export const noteHref = (id) => `#memory/${encodeURIComponent(id)}`;

/* ---------- the words of a note ---------- */

/** "You", or the name of the agent. */
export const writerOf = (note) => (/^Owner\b/.test(note.writtenBy || 'Owner') ? 'You' : note.writtenBy);
/** "Codex, December 6", "You, today" */
export const byLine = (note) => [writerOf(note), dayOf(note.updatedAt).replace(/^(Today|Yesterday)$/, (t) => t.toLowerCase())].filter(Boolean).join(', ');
/** "Codex wrote it on December 6" */
export const wroteLine = (note) => `${writerOf(note)} wrote it ${dayIn(note.updatedAt)}`.trim();
/** The text of a note on one line, without the marks of Markdown. */
export const oneLine = (text) => String(text || '').slice(0, 400).replace(/^[ \t]*(?:#{1,6}|[-*+>])[ \t]+/gm, '').replace(/\*\*|__|`/g, '').replace(/\s+/g, ' ').trim();
/** The owner wants it always in mind. (A pin of an agent is only a question.) */
export const inMind = (note) => note.pinned === true && note.pinnedBy === 'owner';
export const asksPin = (note) => note.pinned === true && note.pinnedBy !== 'owner';
/** An agent wrote it after the last look of the person at the notes. */
export const isNew = (note, seenAt) => Boolean(seenAt) && writerOf(note) !== 'You' && Date.parse(note.updatedAt) > Date.parse(seenAt);

/* ---------- where notes live ---------- */

/** The account of the memory app that keeps the notes of a profile. '' = Loop keeps them. */
export const keeperOf = (config, profile) => (config?.mode !== 'external' ? '' : (isGeneral(profile) ? config.externalConnectionId : config.externalProfileConnections?.[profile]) || '');
/** The name of a memory app, from its account. */
export function keeperName(id, overview) {
  const account = (overview?.mcps || []).find((a) => a.id === id);
  return account ? appName(account) : id;
}
/** The profiles that keep their notes in an app: Map of account id → [profile ids]. */
export function keepersOf(config, overview) {
  const map = new Map();
  for (const profile of [GENERAL, ...profilesOf(overview).map((p) => p.id)]) {
    const id = keeperOf(config, profile);
    if (id) map.set(id, [...(map.get(id) || []), profile]);
  }
  return map;
}

/* ---------- who reads a note ---------- */

/**
 * The note as the pages show it. A deleted profile leaves its id on its notes, so that Undo brings them back. Until
 * then such a note is one of General (`lost`), and only the agents in General read it.
 */
export function settled(note, overview) {
  if (!note.profile || !overview?.profileRecords) return note;
  const was = [note.profile, ...(note.alsoIn || [])];
  const [profile, ...alsoIn] = was.filter((id) => profilesOf(overview).some((p) => p.id === id));
  if (!profile) return { ...note, profile: '', alsoIn: [], unshared: true, lost: true };
  return alsoIn.length + 1 === was.length ? note : { ...note, profile, alsoIn };
}
// facts = { overview, config, sharing: a Set of the profiles whose agents also use everything in General }

const readers = (facts) => (facts.overview?.agentKeys || []).filter((a) => a.enabled !== false && memoryOn(a));

/**
 * The agents that read a note. An agent in General reads each note. An agent in a profile reads the notes of its
 * profile, and those of General when the profile shares them. An agent whose notes live in an app reads from Loop only
 * what is always in mind.
 */
function readersOf(note, facts) {
  return readers(facts).filter((a) => (isGeneral(a.profile)
    || (note.profile ? note.profile === a.profile || note.alsoIn?.includes(a.profile) : facts.sharing.has(a.profile) && !note.unshared))
    && (!keeperOf(facts.config, a.profile) || inMind(note)));
}
/** True when each agent reads the notes of General. */
export const allReadGeneral = (facts) => readers(facts).every((a) => isGeneral(a.profile) || facts.sharing.has(a.profile));
const generalNames = (facts) => names(['General', ...profilesOf(facts.overview).filter((p) => facts.sharing.has(p.id)).map((p) => p.name)], 3);
/** "All agents", "Agents in General", "Sales" */
export function whoReads(note, facts) {
  if (note.profile) return names([note.profile, ...(note.alsoIn || [])].map((p) => profileName(p, facts.overview)));
  const all = note.unshared ? readers(facts).every((a) => isGeneral(a.profile)) : allReadGeneral(facts);
  return all ? 'All agents' : `Agents in ${note.unshared ? 'General' : generalNames(facts)}`;
}
/** The names of the agents that read a note, those of its profile first. */
export function readerNames(note, facts) {
  const profile = note.profile || GENERAL;
  const own = (a) => Number(a.profile === profile);
  const agents = readersOf(note, facts).sort((a, b) => own(b) - own(a));
  return names(agents.map((a) => a.name), 3) || (keeperOf(facts.config, profile) ? 'Only when it is always in mind' : 'No agents yet');
}
/** Who reads a new note: "All your agents read it", "Your agents in General read it" */
export function newReads(profile, facts) {
  const app = keeperOf(facts.config, profile);
  if (app) return `Always in mind. ${keeperName(app, facts.overview)} keeps the other notes.`;
  if (!isGeneral(profile)) return readerNames({ profile }, facts);
  return allReadGeneral(facts) ? 'All your agents read it' : `Your agents in ${generalNames(facts)} read it`;
}
export const profileReads = (facts) => (readers(facts).some((a) => isGeneral(a.profile)) ? 'The agents in it read it, and the agents in General' : 'Only the agents in it read it');

/* ---------- saving ---------- */

/** A text that looks like a key: the note of it belongs in the Vault. */
export const isSecret = (err) => err?.data?.code === 'SECRET_IN_MEMORY';
/** What the server says about a save, in the words of a person. */
export function noteProblem(err) {
  const code = err?.data?.code;
  if (code === 'MEMORY_FULL') return 'Loop holds 1,000 notes, and you have 1,000. Delete one that you do not need.';
  if (code === 'PIN_LIMIT') return 'Twelve notes are always in mind already. Take one out first.';
  if (isSecret(err)) return 'This looks like a secret. Keep it in the Vault.';
  if (err?.status === 404) return 'This note is gone.';
  return err?.message || 'Loop could not save it. Try again.';
}
