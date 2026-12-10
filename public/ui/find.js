// Find anything with one text: what is in this Loop (an app, an agent, a skill, a note, the name of a secret, a profile,
// a person, a computer, a setting), and the apps that are not in it yet. Nothing here draws or asks the server.
//
//   const things = inLoop({ overview, skills, notes, secrets, people, waits });
//   const apps = notInLoop({ overview, catalog, hubApps });
//   find(things, 'sales') → the things that fit, the best one first
//
// A thing: { key, kind, name, sub, href, lead, act } · lead is [the kind of picture, what it shows] · act is the word of its button
// · keys = its other names, words and where (its profiles) = more that people look for · weight, boost = how good a match is.
import { agentsOf, appsOf, computersOf, isGeneral, pictureOf, profileName, profilesOf } from './facts.js';
import { names, plural } from './kit.js';

const arr = (v) => (Array.isArray(v) ? v : []);
/** "Google Calendar" → "googlecalendar": the same app has the same id in the catalog, in Composio and in this Loop. */
export const idOf = (name) => String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '');

/* ---------- the apps that people add most ---------- */

// [its id, its name, the name on a small tile, what it does, more words that people type]
const POPULAR = [
  ['gmail', 'Gmail', '', 'Read and send email', 'email mail inbox google'],
  ['googlecalendar', 'Google Calendar', 'Calendar', 'Events and free time', 'calendar meeting event appointment schedule'],
  ['googledrive', 'Google Drive', 'Drive', 'Files and folders', 'drive file document'],
  ['slack', 'Slack', '', 'Messages and channels', 'chat message team'],
  ['notion', 'Notion', '', 'Pages and databases', 'doc wiki page'],
  ['github', 'GitHub', '', 'Code and pull requests', 'repo repository git issue'],
  ['linear', 'Linear', '', 'Issues and projects', 'ticket bug task'],
  ['hubspot', 'HubSpot', '', 'Contacts and deals', 'crm sales lead customer marketing'],
  ['outlook', 'Outlook', '', 'Read and send email', 'email mail inbox microsoft calendar'],
  ['googlesheets', 'Google Sheets', 'Sheets', 'Rows and tables', 'sheet spreadsheet excel table'],
  ['stripe', 'Stripe', '', 'Customers and payments', 'payment money invoice billing'],
  ['airtable', 'Airtable', '', 'Tables and records', 'database spreadsheet'],
  ['figma', 'Figma', '', 'Design files', 'design drawing'],
  ['calendly', 'Calendly', '', 'Bookings', 'calendar meeting booking'],
  ['zoom', 'Zoom', '', 'Meetings', 'call video meeting'],
  ['shopify', 'Shopify', '', 'Products and orders', 'shop store sales order'],
  ['jira', 'Jira', '', 'Tickets and sprints', 'issue bug task'],
  ['asana', 'Asana', '', 'Tasks and projects', 'todo task'],
  ['discord', 'Discord', '', 'Messages and channels', 'chat message'],
  ['salesforce', 'Salesforce', '', 'Accounts and deals', 'crm sales lead customer'],
  ['supabase', 'Supabase', '', 'Databases and logs', 'postgres sql'],
  ['vercel', 'Vercel', '', 'Deployments and domains', 'deploy hosting website'],
  ['sentry', 'Sentry', '', 'Errors and releases', 'bug crash'],
  ['cloudflare', 'Cloudflare', '', 'Workers and DNS', 'domain website'],
];
const KNOWN = new Map(POPULAR.map(([id, name, tile, line, words], at) => [id, { id, name, tile: tile || name, line, words, at }]));
// Apps that are not popular and whose own description is not for people.
const LINES = { composio: 'One sign-in for 1,500 more apps', treg: '4,100 live web tools', hindsight: 'A memory for your agents', mem0: 'A memory for your agents', supermemory: 'A memory for your agents', google: 'Gmail, Calendar and Drive' };
// Another name of the same app.
const SAME = { microsoftoutlook: 'outlook', gcal: 'googlecalendar' };

/** "Query and update Airtable bases and records." → "Query and update Airtable bases and records" */
function shortLine(text) {
  const first = String(text || '').trim().split(/(?<=[.!?])\s/)[0].replace(/[.!?]+$/, '');
  return first.length <= 72 ? first : `${first.slice(0, 70).replace(/\s+\S*$/, '')}…`;
}

/** What an app does, in a few words. */
export const lineOf = (id, description = '') => KNOWN.get(id)?.line || LINES[id] || shortLine(description);

/**
 * The apps that this Loop does not have, as things of the kind 'add'. `from` says how Loop adds one:
 * { catalog: <id> } · { hub: <account id of the hub>, app } · { app } (Composio has it, and Composio is not in this Loop).
 */
export function notInLoop({ overview, catalog, hubApps = [] }) {
  const have = new Set();
  for (const app of appsOf(overview)) have.add(idOf(app.name));
  for (const m of arr(overview?.mcps)) if (m.hubApp) have.add(idOf(m.hubApp));
  const out = new Map();
  const put = (id, name, description, words, from, inCatalog) => {
    const known = KNOWN.get(id);
    if (!id || have.has(id) || out.has(id)) return;
    out.set(id, {
      key: `add:${id}`,
      kind: 'add',
      id,
      name: known?.name || name,
      tile: known?.tile || name,
      sub: lineOf(id, description),
      words: `${lineOf(id, description)} ${known?.words || ''} ${words || ''}`,
      logo: pictureOf(id, inCatalog),
      from,
      at: known ? known.at : 99,
      boost: known ? 20 - known.at / 3 : 0,
    });
  };
  const items = arr(catalog?.items);
  for (const item of items) if (item.available !== false) put(SAME[item.id] || item.id, item.name, item.description, arr(item.keywords).join(' '), { catalog: item.id, key: item.auth === 'key' }, item.id);
  for (const a of hubApps) put(SAME[idOf(a.app)] || idOf(a.app), a.name, a.description, a.category, { hub: a.hub, app: a.app, ready: a.connected === true }, `${a.provider}/${a.app}`);
  // The apps that a hub gives. The list is on the server: agents read the same one (lib/app-catalog.mjs).
  const there = (id) => items.some((i) => i.id === id && i.available !== false);
  for (const a of arr(catalog?.apps)) {
    const words = arr(a.keywords).join(' ');
    if (a.hub === 'composio' && (there('composio') || hubApps.length)) put(a.id, a.name, a.description, words, { app: a.hubApp || a.id }, `${a.hub}/${a.hubApp || a.id}`);
    else if (a.hub === 'treg' && there('treg') && !a.connected) put(a.id, a.name, 'With treg. You pay for each call', words, { catalog: 'treg' }, `${a.hub}/${a.hubApp || a.id}`);
  }
  return [...out.values()].sort((a, b) => a.at - b.at || a.name.localeCompare(b.name));
}

/* ---------- what is in this Loop ---------- */

const SETTINGS = [
  ['you', 'You', 'name email account photo', 'your name and your email'], ['look', 'Look', 'theme color dark light midnight ivory'], ['text', 'Text your agents', 'phone sms number message'],
  ['people', 'People', 'invite friend share lend'], ['pin', 'Vault PIN', 'password lock code'], ['rules', 'Before an agent acts', 'approval ask allow guard money permission'],
  ['places', 'Where you are signed in', 'session device sign out log out'], ['stop', 'Stop all agents', 'pause off'], ['plan', 'Plan', 'billing price upgrade pay subscription'],
  ['invite', 'Invite friends', 'gift'], ['data', 'Your data', 'export download delete backup'], ['developers', 'For developers', 'api token address'], ['help', 'Help', 'support contact'],
];
const PAGES = [
  ['#home', 'Home', 'house', 'start'], ['#agents', 'Agents', 'bot', 'computers profiles'], ['#skills', 'Skills', 'file', 'instructions'], ['#vault', 'Vault', 'lock', 'secrets keys passwords cards logins'],
  ['#memory', 'Notes', 'note', 'memory'], ['#activity', 'Activity', 'pulse', 'history log'], ['#apps', 'All apps', 'grid', 'catalog connections'], ['#settings', 'Settings', 'gear', 'preferences'],
];
const NEW = [
  ['#agents/add', 'Add an agent', 'bot', 'new claude codex cursor bot'], ['#agents/add-computer', 'Add a computer', 'mac', 'new mac pc pair device'], ['#profiles/new', 'New profile', 'layers', 'add team'],
  ['#skills/add', 'New skill', 'file', 'add'], ['#memory/add', 'New note', 'note', 'add memory'], ['#vault/add', 'New secret', 'key', 'add password card login'], ['#settings/people', 'Invite a person', 'user', 'add friend share'],
  ['#add/own', 'Add your own app', 'link', 'mcp server api openapi command custom'],
];
const TYPE = { api_key: 'Key', login: 'Login', payment: 'Card', note: 'Secret note' };

const BAD = { signin: 'Signed out', key: 'The key does not work', broken: 'Does not answer' };

/** Everything that is in this Loop, as things. Each part can be missing: the rest is found all the same. */
export function inLoop({ overview, skills, notes, secrets, people, waits = [] }) {
  const out = [];
  const inProfiles = (ids) => names(arr(ids).filter((id) => !isGeneral(id)).map((id) => profileName(id, overview)), 2);
  const of = (kind, profiles) => (inProfiles(profiles) ? `${kind}, in ${inProfiles(profiles)}` : kind);
  const apps = appsOf(overview, { waits });
  const agents = agentsOf(overview);

  for (const app of apps) {
    const bad = app.works ? null : app.fix[0];
    const account = app.accounts.length > 1 ? plural(app.accounts.length, 'account') : app.main.accountLabel || '';
    const wait = app.state === 'waits' ? waits.find((w) => app.accounts.some((a) => a.id === w.connectionId)) : null;
    out.push({
      key: `app:${app.id}`,
      kind: 'app',
      name: app.name,
      sub: bad ? BAD[bad.state] || bad.text : wait ? `Waits for ${wait.accountLabel || 'a sign-in'}` : app.state === 'off' ? 'Off' : app.state === 'asleep' ? `${app.main.placeName || 'Its computer'} is off` : account ? `App, ${account}` : 'App',
      href: `#home?app=${encodeURIComponent(app.id)}`,
      lead: ['logo', app],
      act: bad?.state === 'signin' ? 'Sign in' : 'Open',
      account: bad?.state === 'signin' ? bad.account : null,
      app,
      words: `${KNOWN.get(idOf(app.name))?.line || ''} ${KNOWN.get(idOf(app.name))?.words || ''} ${app.main.description || ''} ${app.accounts.map((a) => a.accountLabel || '').join(' ')}`,
      boost: 6,
    });
  }
  for (const agent of agents) out.push({ key: `agent:${agent.id}`, kind: 'agent', name: agent.name, sub: of('Agent', [agent.profile]), href: `#agents/${encodeURIComponent(agent.id)}`, lead: ['face', agent], where: inProfiles([agent.profile]), boost: 6 });
  const profiles = profilesOf(overview);
  for (const p of overview ? [{ id: 'all', name: 'General' }, ...profiles] : []) {
    const inIt = agents.filter((a) => (isGeneral(p.id) ? isGeneral(a.profile) : a.profile === p.id)).length;
    const uses = isGeneral(p.id) ? apps.length : apps.filter((app) => app.accounts.some((a) => arr(a.profiles).includes(p.id))).length;
    out.push({ key: `profile:${p.id}`, kind: 'profile', name: p.name, sub: `Profile, ${plural(inIt, 'agent')} and ${plural(uses, 'app')}`, href: `#profiles/${encodeURIComponent(p.id)}`, lead: ['tile', 'layers'], words: p.description || '', boost: 5 });
  }
  for (const s of arr(skills?.skills).filter((one) => one.namespace !== 'system')) out.push({ key: `skill:${s.id}`, kind: 'skill', name: s.name || s.id, sub: of('Skill', s.profiles), href: `#skills/${encodeURIComponent(s.id)}`, lead: ['tile', 'file'], words: s.description, where: inProfiles(s.profiles), boost: 3 });
  for (const n of arr(notes?.notes)) {
    const by = n.writtenBy || '';
    out.push({ key: `note:${n.id}`, kind: 'note', name: String(n.content || n.title || '').replace(/\s+/g, ' ').slice(0, 200), sub: by && !/^(owner|user|dashboard)$/i.test(by) ? `Note by ${by}` : 'Note', href: `#memory/${encodeURIComponent(n.id)}`, lead: ['tile', 'note'], words: n.title, where: inProfiles([n.profile]), weight: 0.55 });
  }
  for (const s of arr(secrets?.secrets).filter((one) => one.effectiveKind !== 'connection_auth')) out.push({ key: `secret:${s.key}`, kind: 'secret', name: s.description || s.key, sub: `${TYPE[s.type] || 'Secret'} in your Vault`, href: `#vault/${encodeURIComponent(s.key)}`, lead: ['tile', { login: 'user', payment: 'card', note: 'lock' }[s.type] || 'key'], words: `${s.key} ${s.username || ''} secret`, boost: 2 });
  for (const p of arr(people?.people)) out.push({ key: `person:${p.id}`, kind: 'person', name: p.name || 'A person', sub: 'Person', href: `#settings/people/${encodeURIComponent(p.id)}`, lead: ['person', p], words: 'people', boost: 4 });
  for (const p of arr(people?.invites)) out.push({ key: `invite:${p.id}`, kind: 'person', name: p.name || 'An invite', sub: 'Person, not here yet', href: '#settings/people', lead: ['person', p], words: 'people invite', boost: 3 });
  for (const c of computersOf(overview)) out.push({ key: `computer:${c.id}`, kind: 'computer', name: c.name, sub: c.online ? 'Computer, on' : 'Computer, off', href: `#agents/computer/${encodeURIComponent(c.id)}`, lead: ['tile', 'mac'], words: 'computer', boost: 3 });
  for (const [href, name, pic, words] of PAGES) out.push({ key: `page:${href}`, kind: 'page', name, sub: 'Page', href, lead: ['tile', pic], keys: words, boost: -4 });
  for (const [id, name, words, more] of SETTINGS) out.push({ key: `set:${id}`, kind: 'setting', name, sub: more ? `Setting, ${more}` : 'Setting', href: `#settings/${id}`, lead: ['tile', 'gear'], keys: words, words: 'settings', weight: 0.9 });
  for (const [href, name, pic, words] of NEW) out.push({ key: `new:${href}`, kind: 'new', name, sub: 'Add it', href, lead: ['tile', pic], keys: words, weight: 0.8 });
  return out;
}

/* ---------- which ones fit ---------- */

const plain = (s) => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/['’]/g, '').replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const parts = (s) => String(s || '').replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2'); // "AgentMail" → "Agent Mail"
// Words of a sentence that do not say what it is about: "connect my gmail" looks for "gmail".
const SMALL = new Set('a an the my our your to for of in on at by with and or i me we us it is do this that what which who where when how need want have make please can could you add connect get use open find show go set up into from new all some any about'.split(' '));

/** The words that a person looks for: "connect my gmail" → { said: 'connectmygmail', all: 'gmail', words: ['gmail'] }. */
function asked(text) {
  const said = plain(text).split(' ').filter(Boolean);
  const big = said.join(' ').replace(/\b(sign|log) (me )?(in|into)\b/, '').split(' ').filter((w) => w && !SMALL.has(w));
  const words = big.length ? big : said;
  return { said: said.join(''), all: words.join(''), words };
}

/** One letter too many, too few, wrong, or two letters in the wrong order. */
function near(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return a === b;
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i += 1;
  const [x, y] = [a.slice(i), b.slice(i)];
  return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
}

const ENDING = /^(s|es|d|ed|r|er|ers|ing)$/; // "emails" finds "email"
const read = new WeakMap(); // thing → its words, made once
function wordsOf(thing) {
  let w = read.get(thing);
  if (!w) {
    const name = plain(thing.name);
    w = { tight: name.replace(/ /g, ''), name: name.split(' '), parts: plain(parts(thing.name)).split(' '), keys: plain(thing.keys).split(' ').filter(Boolean), where: plain(thing.where).split(' ').filter(Boolean), more: [...new Set(plain(thing.words).split(' '))].filter(Boolean) };
    read.set(thing, w);
  }
  return w;
}

function scoreOf(thing, q, typos) {
  const w = wordsOf(thing);
  if (w.tight === q.said) return 110;
  if (w.tight === q.all) return 100;
  if (w.tight.startsWith(q.all)) return 92 - Math.min(10, (w.tight.length - q.all.length) / 2);
  let sum = 0;
  let missed = 0;
  for (const word of q.words) {
    let best = 0;
    for (const n of w.name) best = Math.max(best, n === word ? 84 : n.startsWith(word) ? 78 : typos && word.length > 3 && near(n, word) ? 58 : 0);
    for (const n of w.parts) best = Math.max(best, n === word ? 72 : n.startsWith(word) ? 68 : 0);
    if (word.length > 2 && w.tight.includes(word)) best = Math.max(best, 62);
    if (word.length > 2 && word.startsWith(w.tight) && w.tight.length > 3) best = Math.max(best, 56);
    for (const k of w.keys) best = Math.max(best, k === word ? 70 : word.length > 2 && k.startsWith(word) ? 60 : 0);
    for (const p of w.where) best = Math.max(best, p === word ? 54 : word.length > 2 && p.startsWith(word) ? 48 : 0); // what is in the profile Sales
    for (const m of w.more) best = Math.max(best, m === word ? 46 : word.length > 2 && m.startsWith(word) ? 40 : m.length > 3 && word.startsWith(m) && ENDING.test(word.slice(m.length)) ? 38 : word.length > 3 && m.includes(word) ? 26 : 0);
    if (!best) missed += 1;
    sum += best;
  }
  if (missed && missed * 2 >= q.words.length) return 0;
  return Math.max(0, sum / q.words.length - missed * 6);
}

const KINDS = ['app', 'add', 'agent', 'profile', 'skill', 'note', 'secret', 'person', 'computer', 'setting', 'page', 'new'];
/** The things that fit a text, the best first. Each gets `score`: 100 = its name is this text. */
export function find(things, text, max = 8) {
  const q = asked(text);
  if (!q.all) return [];
  const look = (typos) => {
    const out = [];
    for (const thing of things) {
      const fits = scoreOf(thing, q, typos);
      const score = fits > 100 ? fits : fits * (thing.weight || 1);
      if (score > 12) out.push({ ...thing, score: score + (thing.boost || 0) });
    }
    return out;
  };
  let hits = look(false);
  if (!hits.some((hit) => hit.score > 55)) hits = look(true); // nothing has this name: a letter can be wrong
  hits.sort((a, b) => b.score - a.score || KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.name.localeCompare(b.name));
  const good = Math.min(44, (hits[0]?.score || 0) * 0.45);
  return hits.filter((hit) => hit.score >= good).slice(0, max);
}
