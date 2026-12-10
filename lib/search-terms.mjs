// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The words of a search, in one place: how Loop normalizes a word (stemToken) and which other words it also
// accepts for it (aliasesOf). Every lexical ranker of Loop uses these two, so that "incidents" finds
// "Incident response" and "file a bug ticket" finds a create_issue tool in tools, skills, memory, connections and
// profiles alike. Deterministic and local: no network, no model.

/**
 * The stem of one lowercase word. Conservative: a word and its plural, -ing, -ed, -ment, -able and final-e forms
 * get one stem ("messages", "messaging" -> "messag"; "deployment", "deploys" -> "deploy"; "reimbursable",
 * "reimbursement" -> "reimburs"). Short words (<= 3 chars) and numbers stay as they are.
 */
export function stemToken(raw) {
  let t = String(raw || '').toLowerCase();
  if (t.length <= 3 || /^\d+$/.test(t)) return t;
  if (t.endsWith('ies') && t.length > 4) t = `${t.slice(0, -3)}y`;
  else if (t.endsWith('ied') && t.length > 4) t = `${t.slice(0, -3)}y`;
  else if (/(?:sses|xes|ches|shes)$/.test(t) && t.length > 4) t = t.slice(0, -2);
  else if (t.endsWith('s') && !/(?:ss|us|is)$/.test(t) && t.length > 3) t = t.slice(0, -1);
  else if (t.endsWith('ing') && t.length >= 7) {
    // Never collapse short doubled stems like "planning" -> "plan".
    const rawStem = t.slice(0, -3);
    const hasDoubled = /(.)\1$/.test(rawStem) && !/[lsz]$/.test(rawStem);
    const base = hasDoubled ? rawStem.slice(0, -1) : rawStem;
    if (base.length >= 5 || (!hasDoubled && base.length >= 4)) t = base;
  } else if (t.endsWith('ed') && t.length >= 6) {
    let base = t.slice(0, -2);
    if (/(.)\1$/.test(base) && !/[lsz]$/.test(base)) base = base.slice(0, -1);
    t = base;
  }
  // Derivational endings, only on long words: "deployment" -> "deploy", "availability" -> "avail".
  if (t.length >= 9 && t.endsWith('ment')) t = t.slice(0, -4);
  else if (t.length >= 10 && t.endsWith('ability')) t = t.slice(0, -7);
  else if (t.length >= 8 && /[^aeiou]able$/.test(t)) t = t.slice(0, -4);
  // A final "e" is dropped, so "message"/"messaging" and "schedule"/"scheduled" meet.
  if (t.length > 4 && t.endsWith('e') && !t.endsWith('ee')) t = t.slice(0, -1);
  return t;
}

/** Possessives go before a text is split into words: "customer's" is "customer", not "customer" + "s". */
export function withoutPossessives(raw) {
  return String(raw || '').replace(/(\p{L})['’]s\b/gu, '$1');
}

// Words that name one thing: each word of a group also finds the others.
const SAME_THING = [
  ['issue', 'ticket', 'bug', 'defect'],
  ['meeting', 'event', 'appointment'],
  ['document', 'doc', 'page', 'wiki'],
  ['email', 'mail', 'inbox'],
  ['message', 'dm', 'chat', 'messaging'],
  ['person', 'people', 'contact', 'coworker', 'colleague', 'teammate', 'user', 'member'],
  ['customer', 'client'],
  ['deal', 'opportunity', 'opp'],
  ['company', 'organization', 'org'],
  ['incident', 'outage', 'downtime'],
  ['postmortem', 'retrospective', 'retro'],
  ['deploy', 'release', 'ship', 'rollout'],
  ['repo', 'repository'],
  ['pr', 'pull', 'pullrequest'],
  ['file', 'attachment'],
  ['folder', 'directory'],
  ['spreadsheet', 'sheet'],
  ['allergy', 'allergic', 'dietary', 'diet'],
  ['expense', 'reimbursement', 'reimbursable'],
  ['flight', 'airline'],
  ['invoice', 'bill', 'billing'],
  ['payment', 'charge', 'money'],
  ['billing', 'payment'],
  ['storage', 'drive', 'store'],
  ['availability', 'available', 'free', 'busy'],
  ['reminder', 'remind', 'nudge'],
  ['changelog', 'release'],
  ['task', 'todo'],
];

// What a user says -> the words that tools use for that action. One way only: "file" finds "create", but
// "create" does not find every tool that says "file".
const SAYS_TO_DOES = [
  [['file', 'open', 'raise', 'submit', 'log', 'report', 'add', 'new', 'compose', 'book', 'schedule', 'arrange', 'put'], ['create']],
  [['email', 'mail', 'message', 'text', 'ping', 'notify', 'announce', 'broadcast', 'shoot', 'dm'], ['send', 'post']],
  [['lookup', 'look', 'locate'], ['search', 'get']],
  [['fetch', 'retrieve', 'view', 'see', 'read', 'open'], ['get', 'read']],
  [['change', 'edit', 'modify'], ['update']],
  [['remove', 'cancel', 'drop', 'trash', 'erase', 'delete'], ['delete', 'remove', 'cancel', 'archive']],
  [['close', 'finish', 'complete', 'resolve'], ['done', 'transition', 'status']],
  [['refund', 'reverse', 'chargeback'], ['refund']],
  [['bill', 'charge'], ['invoice']],
  [['save', 'store', 'put', 'attach'], ['upload']],
  [['rsvp', 'accept', 'decline'], ['respond', 'invite', 'invitation']],
  [['remind', 'chase', 'nudge'], ['follow', 'overdue', 'reminder']],
  [['ship', 'shipped', 'launch'], ['release', 'deploy']],
  [['email', 'mail', 'inbox'], ['gmail', 'message']],
  [['meeting', 'event', 'appointment'], ['calendar']],
  [['schedule'], ['book', 'event']],
  [['book'], ['schedule']],
  [['ticket', 'issue'], ['task']],
  [['tweet'], ['post']],
  [['chat'], ['channel']],
  [['delete', 'remove'], ['close']],
  [['knowledge'], ['wiki', 'document']],
];

function buildAliases() {
  const map = new Map();
  const add = (from, to) => {
    const a = stemToken(from);
    const b = stemToken(to);
    if (!a || !b || a === b) return;
    if (!map.has(a)) map.set(a, new Set());
    map.get(a).add(b);
  };
  for (const group of SAME_THING) for (const a of group) for (const b of group) add(a, b);
  for (const [says, does] of SAYS_TO_DOES) for (const a of says) for (const b of does) add(a, b);
  return new Map([...map].map(([k, v]) => [k, Object.freeze([...v])]));
}

const ALIASES = buildAliases();
const NONE = Object.freeze([]);

/** The other stems that a search for `stem` also accepts (never `stem` itself); empty when it has none. */
export function aliasesOf(stem) {
  return ALIASES.get(stem) || NONE;
}

/** A query stem that can carry a match on its own: 3+ characters, or a short word Loop knows ("dm", "pr"). */
export function isSignificantStem(stem) {
  return stem.length >= 3 || ALIASES.has(stem);
}

// A word in a profile search that only says what is searched ("the profile for ..."), not which one.
const PROFILE_FILLER = new Set(['profile', 'profil', 'project', 'workspac', 'workspace', 'space']);

/**
 * Profiles that match a query, best first. Each query word counts when it, or one of its aliases, is in the id,
 * the name or the description (name and id weigh more than the description). A profile needs one matching word;
 * filler such as "profile" or "workspace" is ignored. `queryWords` drops stop words (lib/search-index.mjs
 * tokenizeQuery); `splitWords` splits a field into words.
 */
export function rankProfiles(profiles, query, { queryWords, splitWords, repoTextOf = null }) {
  const list = Array.isArray(profiles) ? profiles : [];
  const stems = [...new Set(queryWords(query).map(stemToken))]
    .filter((s) => isSignificantStem(s) && !PROFILE_FILLER.has(s));
  if (stems.length === 0) return [];
  const literal = String(query || '').trim().toLowerCase();
  const scored = [];
  list.forEach((p, idx) => {
    const repoText = typeof repoTextOf === 'function'
      ? String(repoTextOf(p) || '')
      : `${p.repositoryUrl || ''} ${Array.isArray(p.repositoryUrls) ? p.repositoryUrls.join(' ') : ''}`;
    // The whole query as written (an id, a repository URL) comes first.
    const exact = literal.length >= 3 && `${p.id || ''} ${p.name || ''} ${p.description || ''} ${repoText}`.toLowerCase().includes(literal) ? 10 : 0;
    const head = new Set(splitWords(`${p.id || ''} ${p.name || ''}`).map(stemToken));
    const body = new Set(splitWords(`${p.description || ''} ${repoText}`).map(stemToken));
    let score = 0;
    let hits = 0;
    for (const s of stems) {
      const direct = head.has(s) ? 3 : body.has(s) ? 2 : 0;
      const alias = direct ? 0 : Math.max(0, ...aliasesOf(s).map((a) => (head.has(a) ? 1.8 : body.has(a) ? 1.2 : 0)));
      if (direct || alias) hits += 1;
      score += direct || alias;
    }
    if (hits > 0) scored.push({ p, idx, score: exact + score * (0.5 + 0.5 * (hits / stems.length)) });
  });
  scored.sort((a, b) => b.score - a.score || a.idx - b.idx);
  return scored.map((row) => row.p);
}
