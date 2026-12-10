// What the pages of the skills and of the notes share: names and dates in words, who used a skill and when, what
// a skill needs, which skills of agents the person did not look at yet, and what the server says about a save.
import { LOOP_SKILLS, accountState, appName, isGeneral, needsFix } from './facts.js';
import { day, names, plural } from './kit.js';
import { frame } from './shell.js';

export const SKILLS = '/api/skills';
export const OVERVIEW = '/api/overview';

/* ---------- names and addresses ---------- */

const CORE_ORDER = Object.keys(LOOP_SKILLS);
const place = (skill) => { const at = CORE_ORDER.indexOf(skill.systemId); return at < 0 ? CORE_ORDER.length : at; };

export const isCore = (skill) => skill?.namespace === 'system';
export const coreFirst = (a, b) => place(a) - place(b) || titleOf(a).localeCompare(titleOf(b));
/** The id of a skill in an address. A skill of Loop and one of the person can have the same short id. */
const keyOf = (skill) => skill.systemId || skill.id;
export const apiOf = (skill) => `${SKILLS}/${encodeURIComponent(keyOf(skill))}`;
export const hrefOf = (skill) => `#skills/${encodeURIComponent(keyOf(skill))}`;

const LETTERS = new Set(['ai', 'api', 'cli', 'crm', 'css', 'csv', 'html', 'mcp', 'pdf', 'pr', 'seo', 'sms', 'sql', 'ui', 'url', 'ux']);
/** "lead-follow-up" → "Lead follow up". A name that a person wrote stays as it is. */
export function niceName(name) {
  const text = String(name || '').trim();
  if (!/^[a-z0-9]+(?:[-_.][a-z0-9]+)*$/.test(text)) return text;
  const words = text.split(/[-_.]+/).map((w) => (LETTERS.has(w) ? w.toUpperCase() : w)).join(' ');
  return words[0].toUpperCase() + words.slice(1);
}
export const titleOf = (skill) => (isCore(skill) && LOOP_SKILLS[skill.systemId]) || niceName(skill.name || skill.id) || 'Skill';

export const capital = (text) => `${String(text)[0]?.toUpperCase() || ''}${String(text).slice(1)}`;
/** "two" for 2, "14" for 14. */
export const inWords = (n) => ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'][n] || Number(n).toLocaleString('en-US');

/* ---------- days ---------- */

const DAY = 86400000;
const ms = (at) => (typeof at === 'number' ? at : Date.parse(at || '') || 0);
/** "Today", "Yesterday", "December 6". */
export function dayOf(at) {
  if (!ms(at)) return '';
  const today = new Date().setHours(0, 0, 0, 0);
  return ms(at) >= today ? 'Today' : ms(at) >= today - DAY ? 'Yesterday' : day(ms(at));
}
/** The same inside a sentence: "today", "yesterday", "on December 6". */
export function dayIn(at) {
  const text = dayOf(at);
  return text === 'Today' || text === 'Yesterday' ? text.toLowerCase() : text ? `on ${text}` : '';
}

/* ---------- who used a skill (the activity log: the last 30 days) ---------- */

export const USES = [`/api/activity?limit=500&q=${encodeURIComponent('skill://')}`, `/api/activity?limit=500&q=${encodeURIComponent('prompts/get')}`];

function usedSkill(entry) {
  const target = String(entry.target || '');
  if (entry.method === 'prompts/get') return target.replace(/^skill__/, '');
  const got = /^skill:\/\/([^/]+)\/SKILL\.md$/.exec(target);
  if (!got) return ''; // another file of a skill
  let id = got[1];
  try { id = decodeURIComponent(id); } catch { /* as it is */ }
  return id.replace(/^loop-system--/, 'system:');
}

/** The uses of all skills from the answers for USES: a Map of id → { count, at (ms), agents: [ids, the newest first] }. */
export function usesFrom(answers) {
  const uses = new Map();
  const entries = answers.flatMap((a) => a?.entries || []).filter((e) => e.ok !== false && e.agentId);
  for (const e of entries.sort((a, b) => ms(b.at) - ms(a.at))) {
    const id = usedSkill(e);
    if (!id) continue;
    const use = uses.get(id) || { count: 0, at: ms(e.at), agents: [], names: {} };
    use.count += 1;
    if (!use.agents.includes(e.agentId)) use.agents.push(e.agentId);
    use.names[e.agentId] ||= e.agentName || 'An agent';
    uses.set(id, use);
  }
  return uses;
}
/** The use of one skill, with its agents as rows that face() can draw; null = not used. */
export function useOfSkill(skill, uses, overview) {
  const use = uses.get(keyOf(skill)) || uses.get(skill.id);
  if (!use) return null;
  const agents = use.agents.map((id) => (overview?.agentKeys || []).find((a) => a.id === id) || { id, name: use.names[id] });
  return { ...use, agents };
}
/** "MausBot used it 14 times, the last time today" */
export function useWords(use) {
  const who = names(use.agents.map((a) => a.name));
  return use.count === 1 ? `${who} used it ${dayIn(use.at)}` : `${who} used it ${plural(use.count, 'time')}, the last time ${dayIn(use.at)}`;
}

/* ---------- who can use a skill ---------- */

/** The agents of one profile that can use this skill. (An agent in General can use the skills of each profile, too.) */
export const agentsFor = (agents, skill, profile) => (agents || []).filter((a) => a.enabled !== false && a.modules?.skills !== false
  && (isGeneral(profile) ? isGeneral(a.profile) : a.profile === profile)
  && (!Array.isArray(a.allowedSkills) || a.allowedSkills.includes(skill.id) || a.allowedSkills.includes(skill.systemId)));

/* ---------- what a skill needs ---------- */

/** The apps that a skill names: [{ ref, name, account, state, text, do }]. state "missing" = it is not in this Loop. */
export function appsNeeded(skill, overview) {
  const accounts = overview?.mcps || [];
  return (skill.needs || []).map((ref) => {
    const low = ref.toLowerCase();
    const one = accounts.find((a) => a.id === ref);
    const found = one ? [one] : accounts.filter((a) => [a.id, a.name, appName(a)].some((v) => String(v || '').toLowerCase() === low));
    const states = found.map((account) => ({ account, ...accountState(account) }));
    const best = states.find((s) => s.state === 'works') || states.find((s) => needsFix(s.state)) || states[0];
    return best ? { ref, name: appName(best.account), ...best } : { ref, name: niceName(ref), account: null, state: 'missing', text: 'Not in Loop yet', do: 'Add' };
  });
}

/* ---------- skills of agents that the person did not look at ---------- */

const NEW_FOR = 14 * DAY;
const looked = new Set(); // the saves that the person looked at just now, until the list of the server says so
const saveOf = (skill) => `${skill.id} ${skill.importedAt}`;

/** An agent saved this skill in the last two weeks, and the person did not look at it yet. */
export const isNews = (skill) => skill.unseen === true && Date.now() - ms(skill.importedAt) < NEW_FOR && !looked.has(saveOf(skill));
export const newsOf = (skills) => skills.filter(isNews).sort((a, b) => ms(b.importedAt) - ms(a.importedAt));
/**
 * The version that the person had before an agent changed the skill: what they saw last, else the last one that is not
 * of this agent. null = there is none: the agent made the skill.
 */
export function textBefore(versions, skill, seen = skill.seenAt) {
  const older = versions.filter((v) => !v.current);
  return (seen && older.find((v) => ms(v.at) <= ms(seen) + 1000)) || older.find((v) => v.by !== skill.addedBy?.name) || null;
}
export function markSeen(ui, skill) {
  if (!skill.unseen) return;
  looked.add(saveOf(skill));
  ui.send('PATCH', apiOf(skill), { seen: true }).catch(() => {}); // it stays new in Loop until the next look
}

/* ---------- a message for the next page ---------- */

// The app takes a message away when the person goes to another page. A message about a thing that is gone must show there.
let held = null;
export const sayNext = (fn) => { held = fn; };
/** For shown() of the page that comes next. */
export const sayNow = () => { const fn = held; held = null; fn?.(); };
/** ui for remove() of ui/undo.js: the message of the remove waits for the next page. */
export function quietly(ui) {
  let first = true;
  return { ...ui, toast: (...args) => { if (first) { first = false; sayNext(() => ui.toast(...args)); } else ui.toast(...args); } };
}

/* ---------- saving ---------- */

/** What the server says about a save, in the words of a person. */
export function saveProblem(err) {
  const text = String(err?.message || '');
  if (/already exists|case/i.test(text) && err.status === 409) return 'You have a skill with this name. Give it another name.';
  if (/skill limit/i.test(text)) return 'Loop holds 200 skills, and you have 200. Delete one that you do not use.';
  if (/reserved/i.test(text)) return 'Loop has a skill with this name. Give it another name.';
  if (/must contain letters|Invalid skill slug|id is required/i.test(text)) return 'Give it a name with letters.';
  if (err?.status === 413 && err.data?.code !== 'SKILL_FILE') return 'This text is too long for one skill.';
  if (/markdown content is required/i.test(text)) return 'Say what the agent should do.';
  return text || 'Loop could not save it. Try again.';
}
/** The id of a new skill, for a name that has no letter from a to z. */
export const idFor = (name) => (/[a-z0-9]/i.test(name) ? {} : { id: `skill-${Date.now().toString(36)}` });

/* ---------- the menu ---------- */

/** For shown() of a page that adds something: the + of the menu is an X, and the X goes to `href`. */
export const likeAdd = (ui, href) => frame({ nav: 'add', back: ui.backLink, close: href });
