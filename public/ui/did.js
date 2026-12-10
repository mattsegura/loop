// What agents did, in plain words. Entries are rows of GET /api/activity: the log has the name of the tool
// ("create_frame"), and a person reads "Made a frame".
import { LOOP_SKILLS, appName } from './facts.js';
import { names, plural } from './kit.js';

/* ---------- the name of a tool, in words ---------- */

// A word in a tool's name → what the agent did, and what it could not do. `thing` is what it did that to, always.
const VERBS = {};
const verb = (past, base, words, thing = '') => { for (const w of words.split(' ')) VERBS[w] = { past, base, thing }; };
verb('Made', 'make', 'create make new generate render compose build init');
verb('Added', 'add', 'add insert append attach put register import');
verb('Changed', 'change', 'update edit modify patch set change upsert replace configure assign resize crop convert transform upscale');
verb('Saved', 'save', 'save store retain remember record commit');
verb('Wrote', 'write', 'write draft');
verb('Removed', 'remove', 'delete remove trash clear unset drop unassign erase');
verb('Removed', 'remove', 'unlabel untag', 'label');
verb('Read', 'read', 'get read fetch list view show describe retrieve load extract inspect explain display preview explore recall');
verb('Read', 'read', 'scrape crawl browse', 'web page');
verb('Took', 'take', 'take capture');
verb('Took', 'take', 'screenshot snapshot', 'picture');
verb('Searched', 'search', 'search find query lookup');
verb('Sent', 'send', 'send forward submit');
verb('Texted', 'text', 'text');
verb('Emailed', 'email', 'email');
verb('Answered', 'answer', 'reply respond answer');
verb('Asked', 'ask', 'ask');
verb('Asked for', 'ask for', 'request');
verb('Posted', 'post', 'post publish tweet');
verb('Ran', 'run', 'run execute exec invoke launch trigger');
verb('Ran', 'run', 'bash shell', 'command');
verb('Ran', 'run', 'evaluate eval', 'code');
verb('Used', 'use', 'use');
verb('Called', 'call', 'call dial');
verb('Played', 'play', 'play');
verb('Uploaded', 'upload', 'upload');
verb('Downloaded', 'download', 'download export');
verb('Opened', 'open', 'open');
verb('Opened', 'open', 'navigate visit goto', 'web page');
verb('Clicked', 'click', 'click tap');
verb('Pressed', 'press', 'press');
verb('Typed', 'type', 'type');
verb('Filled in', 'fill in', 'fill');
verb('Moved', 'move', 'move drag transition reschedule');
verb('Copied', 'copy', 'copy duplicate clone fork');
verb('Renamed', 'rename', 'rename');
verb('Checked', 'check', 'check verify validate test lint analyze audit review');
verb('Chose', 'choose', 'select choose pick switch');
verb('Started', 'start', 'start begin resume');
verb('Stopped', 'stop', 'stop kill');
verb('Canceled', 'cancel', 'cancel');
verb('Paused', 'pause', 'pause');
verb('Turned on', 'turn on', 'enable activate');
verb('Turned off', 'turn off', 'disable deactivate');
verb('Merged', 'merge', 'merge');
verb('Closed', 'close', 'close resolve');
verb('Finished', 'finish', 'finish complete finalize fulfill');
verb('Applied', 'apply', 'apply');
verb('Deployed', 'deploy', 'deploy');
verb('Pushed', 'push', 'push');
verb('Planned', 'plan', 'schedule book plan');
verb('Suggested', 'suggest', 'suggest');
verb('Managed', 'manage', 'manage');
verb('Invited', 'invite', 'invite');
verb('Shared', 'share', 'share retweet repost');
verb('Commented', 'comment', 'comment');
verb('Labeled', 'label', 'label tag');
verb('Archived', 'archive', 'archive');
verb('Paid', 'pay', 'pay charge');
verb('Refunded', 'refund', 'refund');
verb('Bought', 'buy', 'buy purchase');
verb('Waited', 'wait', 'wait');
verb('Scrolled', 'scroll', 'scroll');

const set = (words) => new Set(words.split(' '));
// Words that can be a thing too, at the start of a name: run_get, post_create, email_send.
const THINGS = set('run call text email post comment label draft review test store chat plan book query tag share record commit');
const STRONG = set('get list create make update edit delete remove read write send search add start stop cancel upload download describe run');
const SKIP = set('a an the id ids v1 v2 v3 on at of all my new current public batch bulk multi multiple quick api markdown');
const TURN = set('by for with from to in as via using and or'); // what comes after it is not the thing: "analyze_issue_with_seer"
const TAIL = set('content contents detail details data info information metadata');
const NO_COUNT = set('sql text data html info information code content mail metadata access help usage storage memory history context markdown music audio speech status search web traffic css json feedback advice documentation docs sheets availability media');
const SPECIAL = { web: 'the web', engine: 'the web', catalog: 'the catalog', balance: 'the balance', cost: 'the cost', price: 'the price', time: 'the time', freebusy: 'the free time', google: 'Google', googlesheets: 'Google Sheets', html: 'HTML', sql: 'SQL', css: 'CSS', json: 'JSON', crm: 'CRM', ai: 'AI', whatsapp: 'WhatsApp', url: 'address', db: 'database', pr: 'pull request', prs: 'pull requests', 'pull-request': 'pull request', 'pull-requests': 'pull requests', svg: 'SVG', pdf: 'PDF', dom: 'page', screenshot: 'picture', screenshots: 'pictures', img: 'image', msg: 'message', sms: 'text', repo: 'repository', repos: 'repositories', config: 'settings', directory: 'folder' };
const ALONE = set('Clicked Typed Waited Scrolled Searched Answered Commented Paid'); // they say enough with no thing after them
// The word before the name of the app: "Sent an email with Gmail", "Downloaded a file from Drive". All else is in the app.
const BY = { Sent: 'with', Texted: 'with', Emailed: 'with', Called: 'with', Paid: 'with', Bought: 'with', Downloaded: 'from', Uploaded: 'to' };
const WITH = /^(the web|web pages?)$|\b(image|video|picture|audio|speech|music|voice|song|call)s?$/;

const isMany = (w) => /(s|people|children)$/.test(w) && !/(ss|us|is|news|access|canvas|sms)$/.test(w);
const manyOf = (w) => (/[^aeiou]y$/.test(w) ? `${w.slice(0, -1)}ies` : /(s|x|ch|sh)$/.test(w) ? `${w}es` : `${w}s`);
const oneOf = (w) => w.replace(/ies$/, 'y').replace(/(s|x|ch|sh)es$/, '$1').replace(/([^s])s$/, '$1');
const a = (w) => (/^(a|the) /.test(w) ? w : /^(active|default|last|latest|next) /.test(w) ? `the ${w}` : `${/^[aeiou](?!ni|se[rs]?\b)/i.test(w) ? 'an' : 'a'} ${w}`);
const wordsOf = (name) => String(name || '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[^A-Za-z0-9]+/g, ' ').trim().toLowerCase()
  .replace(/\bpull request/g, 'pull-request').split(' ').filter(Boolean);

/** toolWords() without the facts, and with the parts of it: verb 'Made', does 'make', thing 'frame'. */
function nameWords(tool, { count = 1, app = '', kind = '' }) {
  const times = count > 1 ? ` ${count} times` : '';
  const own = [...wordsOf(app), app.toLowerCase().replace(/[^a-z0-9]/g, '')];
  let words = wordsOf(String(tool || '').split('__').pop()).filter((w) => w !== 'tool');
  while (words.length > 1 && own.includes(words[0])) words = words.slice(1);
  while (words.length > 2 && own.includes(words.at(-1)) && !isMany(words.at(-1))) words = words.slice(0, -1);
  if (words.length > 2 && words.at(-1) === 'all') words = words.slice(0, -1); // "insights_get_all"
  const all = words.join(' ');

  if (/\b(web|google|bing|internet)\b.*\bsearch\b|\bsearch\b.*\b(web|engine|internet)\b/.test(all)) return { past: `Searched the web${times}`, base: 'search the web', by: 'with', verb: 'Searched' };
  if (/^(whoami|me|get me|get (authenticated|current) user)$/.test(all)) return { past: `Read the account${times}`, base: 'read the account', by: 'in' };
  if (/\b(navigate|go) back$/.test(all)) return { past: `Went back${times}`, base: 'go back', by: 'in' };
  const made = /^(?:text|speech|image|audio|video) to (speech|text|image|video|audio|music)\b/.exec(all);
  if (made) words = ['make', made[1]]; // "text_to_speech"
  if (words[0] === 'resolve' && words.at(-1) === 'id') words = ['find', ...words.slice(1)];
  if (words[0] === 'call' && /^(api|endpoint|function|method|)$/.test(words[1] || '')) words = ['run', ...words.slice(1)];
  if (/\bscreenshot$/.test(all) && VERBS[words[0]]?.past === 'Read') words = ['screenshot'];
  if (words[1] === 'or' && VERBS[words[2]]) words.splice(1, 2); // "create_or_update_file"
  if (words.length > 1 && words[0] === 'browser') words = words.slice(1); // "browser_click"
  if (words.length > 2 && !VERBS[words[0]] && VERBS[words[1]]) words = words.slice(1); // "ads_create_campaign"
  const end = words.at(-1);
  if (words.length > 1 && VERBS[end] && (!VERBS[words[0]] || (THINGS.has(words[0]) && STRONG.has(end)))) words = [end, ...words.slice(0, -1)]; // "frames_create"

  const hit = VERBS[words[0]];
  if (!hit) {
    const said = (words.filter((w) => !own.includes(w)).join(' ') || all).replace(/-/g, ' ') || 'a tool';
    if (kind !== 'read' || !words.length) return { past: `Used “${said}”${times}`, base: `use “${said}”`, by: 'in' };
    const it = isMany(said) || NO_COUNT.has(end) ? said : `the ${said}`;
    return { past: `Read ${it}${times}`, base: `read ${it}`, by: 'in' };
  }

  let rest = words.slice(1);
  const turn = rest.findIndex((w, i) => i > 0 && TURN.has(w));
  if (turn > 0) rest = rest.slice(0, turn);
  rest = rest.filter((w) => !SKIP.has(w) && !TURN.has(w));
  rest = rest.some((w) => !own.includes(w)) ? rest.filter((w) => !own.includes(w)) : rest.filter(isMany); // "list_notes" in Apple Notes
  if (rest.length > 1 && TAIL.has(rest.at(-1))) rest.pop(); // "get_file_contents"
  rest = hit.thing ? [hit.thing] : rest.length === 1 && rest[0] === 'url' ? ['web page'] : rest.map((w) => ((rest.length > 1 || hit.past === 'Made') && /^the /.test(SPECIAL[w]) ? w : SPECIAL[w] || w));
  if (words[0] === 'list' && rest.length && !isMany(rest.at(-1)) && !NO_COUNT.has(rest.at(-1))) rest.push(manyOf(rest.pop()));

  const { past, base } = hit;
  const thing = past === 'Waited' ? '' : rest.join(' ');
  const by = BY[past] || (WITH.test(thing) && (past === 'Made' || past === 'Started' || /web/.test(thing)) ? 'with' : 'in');
  const out = (did, could) => ({ past: `${past}${did}`, base: `${base}${could}`, by, verb: past, does: base, thing });
  if (!thing) return ALONE.has(past) ? out(times, '') : out(` something${times}`, ' something');
  if (past === 'Added' && words[1] === 'to') return out(` to the ${thing}${times}`, ` to the ${thing}`);
  const last = rest.at(-1);
  if ((NO_COUNT.has(last.toLowerCase()) && !(past === 'Sent' && thing === 'text')) || isMany(last) || /^the /.test(last)) return out(` ${thing}${times}`, ` ${thing}`);
  if (past === 'Searched') return out(` ${manyOf(thing)}${times}`, ` ${manyOf(thing)}`);
  return out(count > 1 ? ` ${count} ${manyOf(thing)}` : ` ${a(thing)}`, ` ${a(thing)}`);
}

/** "Sam Lee <sam@example.com>" → "Sam Lee" */
const nameIn = (who) => /^"?([^"<]+?)"?\s*<.+>$/.exec(who)?.[1] || who;

/** The words of a call with its facts, when Loop keeps them (lib/activity-facts.mjs): "Sent an email to Sam". */
function factWords(words, facts, count) {
  const { verb, does, thing = '' } = words;
  const add = (text) => ({ ...words, past: `${words.past} ${text}`, base: `${words.base} ${text}` });
  const only = (text) => ({ ...words, past: `${verb} ${text}`, base: `${does} ${text}` }); // no thing
  const how = ['to', 'with', 'in'].find((key) => facts[key]);
  const people = how && (facts.people || facts[how].length);
  const who = how && (people > 2 ? plural(people, how === 'in' ? 'place' : 'person', how === 'in' ? 'places' : 'people') : names(facts[how].map(nameIn)));
  if (facts.amount) {
    const amount = facts.amount.replace(/\.00$/, '');
    if (verb !== 'Paid' && verb !== 'Refunded') return add(`for ${amount}`);
    return only(how === 'to' ? `${who} ${amount}` : amount);
  }
  if (who) {
    if (/^(Texted|Emailed|Called|Invited)$/.test(verb)) return only(who);
    const by = how === 'in' && /^(Sent|Posted|Answered)$/.test(verb) ? 'to' : how === 'to' && /^(Made|Wrote)$/.test(verb) ? 'for' : how;
    return add(`${by} ${who}`);
  }
  if (count > 1) return words;
  if (facts.search && /^(Searched|Read)$/.test(verb)) return add(`${verb === 'Read' ? 'about' : 'for'} “${facts.search}”`);
  if (facts.title) return add(`“${facts.title}”`);
  if (facts.found && isMany(thing)) return { ...words, past: `${verb === 'Searched' ? 'Found' : verb} ${facts.found > 1 ? `${facts.found.toLocaleString('en-US')} ${thing}` : a(oneOf(thing))}` };
  return words;
}

/**
 * "create_frame" ×4 → { past: 'Made 4 frames', base: 'make a frame', by: 'in' }. by: the word before the name of the app.
 * `app` is the name of the app (its own name in the tool's name goes away). kind 'read': the tool changes nothing.
 */
export function toolWords(tool, { count = 1, app = '', kind = '', facts = null } = {}) {
  const words = nameWords(tool, { count, app, kind });
  return facts ? factWords(words, facts, count) : words;
}

/* ---------- one line of the log ---------- */

const SPELL = { api: 'API', url: 'URL', id: 'ID', aws: 'AWS', openai: 'OpenAI', github: 'GitHub' };
/** "STRIPE_KEY" → "Stripe key" */
export function nice(key) {
  const t = String(key || '').replace(/[_-]+/g, ' ').trim().toLowerCase();
  return (t && t[0].toUpperCase() + t.slice(1)).replace(/\b(api|url|id|aws|openai|github)\b/gi, (w) => SPELL[w.toLowerCase()]);
}

// Keys that Loop makes up tell a person nothing: "capture_8f2k1", "CARD_0000000000000000000042".
const MADE_UP = /^(capture_|conn_|card_[0-9a-f]{20})/i;
/** The secrets that a line is about ("STRIPE_KEY → api.stripe.com"), in words: "Stripe key". */
export const secretsOf = (e) => names(String(e.vaultKey || e.target || '').split('→')[0].split(',').map((key) => key.trim())
  .filter((key) => key && !key.includes('__') && !MADE_UP.test(key)).map(nice));
function aSecret(e) {
  const all = secretsOf(e);
  return all ? `the secret${/ and /.test(all) ? 's' : ''} ${all}` : 'a secret';
}

/** "launch-day" → "the note Launch day"; "a note" for a name that is no words. */
const aNote = (key) => (/^[a-z][a-z0-9]*(-[a-z0-9]+)*$/i.test(String(key || '')) && !/[0-9a-f]{8}/.test(key) ? `the note ${nice(key)}` : 'a note');
/** "email-style" → "the skill Email style"; one that comes with Loop: "how to add an app" */
function aSkill(id = '') {
  const own = LOOP_SKILLS[id.replace(/^loop-system--/, 'system:')];
  if (own) return own.replace(/^(?:How to )?(.)/, (all, c) => `how to ${c.toLowerCase()}`);
  return id ? `the skill ${nice(id)}` : 'a skill';
}
const skillIn = (target) => /^skill:\/\/([^/]+)/.exec(target)?.[1]; // "skill://email-style/SKILL.md"
const readIt = (e, what) => [`${e.ok === false ? 'Could not read' : 'Read'} ${what}`, 'file'];

// What the other lines of the log say: [words, icon, the word before the name of the app, how it ended].
const SAYS = {
  'secret/use': (e) => (e.ok === false
    ? [`Wanted to use ${aSecret(e)}`, 'key', 'in', { 'form waiting': 'Not in the Vault yet', missing: 'Not in the Vault' }[e.error] || 'Not allowed']
    : [`Used ${aSecret(e)}`, 'key']),
  'secret/save': (e) => [`Saved ${aSecret(e)}`, 'key'],
  'secret/reveal': (e) => (e.ok === false ? [e.error === 'wrong PIN' ? 'Typed a wrong PIN' : 'Could not see a secret', 'lock', '', ''] : [`Saw ${aSecret(e)}`, 'eye']),
  'memory/save': (e) => [`Saved ${aNote(e.target)}`, 'note'],
  'memory/delete': (e) => [`Removed ${aNote(e.target)}`, 'note'],
  'memory/provider': (e) => [e.ok === false ? 'Could not move your notes' : 'Moved your notes', 'note', 'to'],
  'memory/write-denied': () => ['Wanted to save a note', 'note', '', 'Not allowed'],
  'memory/read-denied': () => ['Wanted to read your notes', 'note', '', 'Not allowed'],
  'memory/secret-blocked': () => ['Wanted to save a secret in a note', 'shield', '', 'Loop stopped it'],
  'skills/get': (e) => readIt(e, aSkill(skillIn(e.target))),
  'resources/read': (e) => readIt(e, /^skill:/.test(e.target) ? aSkill(skillIn(e.target)) : 'a file'),
  'prompts/get': (e) => readIt(e, aSkill(/^(?:skill__)?([a-z0-9-]+)$/i.exec(e.target)?.[1])),
  'approval/elicit-untrusted': () => ['Said yes in your name', 'shield', '', 'Loop stopped it'],
  'approval/elicit-too-fast': () => ['Said yes in your name', 'shield', '', 'Loop stopped it'],
  'agent/create': () => ['Added an agent', 'plus'],
  'agent/install': (e) => [`Added ${e.agentName || 'an agent'}`, 'plus'],
  'agent/invite': (e) => [`Made a link for ${String(e.target || '').replace(/ \([^()]*\)$/, '') || 'an agent'}`, 'link'],
  'agent/handoff_claim': (e) => [`${e.agentName || 'An agent'} joined your Loop`, 'plug'],
  'agent/delete': () => ['Removed an agent', 'trash'],
  'agent/key-remove': (e) => [`Signed ${e.target || 'an agent'} out`, 'out'],
  'agent/memory': (e) => [`Turned its notes ${/on$/.test(e.target) ? 'on' : 'off'}`, 'note'],
  'agent/go-on': (e, account, { agentKeys = [] }) => [`Let ${agentKeys.find((a) => a.id === e.target)?.name || 'an agent'} go on`, 'check'],
  'agent/account-choice': (e, account) => [`Chose ${account?.accountLabel ? `the ${account.accountLabel}` : 'an'} account`, 'user'],
  'connection/enable-for-agent': (e, account, { agentKeys = [] }) => [`Let ${agentKeys.find((a) => a.id === String(e.target).split(' → ')[1])?.name || 'an agent'} use ${account ? appName(account) : 'an app'}`, 'check', ''],
  'connection/disconnect': (e, account) => [`Signed out of ${account ? appName(account) : e.target || 'an app'}`, 'out', '', ''],
  'connection/delete': (e, account) => [`Removed ${account ? appName(account) : e.target || 'an app'}`, 'trash', '', ''],
  'connections/app-sign-in': () => ['Asked you to sign in', 'login', 'to'],
  'connect_link/create': () => ['Made a sign-in link', 'link', 'for'],
  'connect_link/complete': (e) => [`${e.account || 'A person'} signed in with your link`, 'login', 'to'],
  'invite/link': () => ['Made an invite link', 'link'],
  'profile/save': () => ['Changed a profile', 'layers'],
  'profile/delete': () => ['Removed a profile', 'layers'],
  'profile/invite': () => ['Shared a profile', 'share'],
  'people/start': (e) => [`Added the apps from ${!e.target || e.target === 'A link' ? 'a link' : e.target}`, 'grid'],
  'people/invite': (e) => [`Invited ${e.target || 'a person'}`, 'users'],
  'people/no': (e) => [/: /.test(e.target) ? e.target.replace(/^(.*): (.*)$/, '$2 said no to $1') : 'A person said no', 'users'],
  'people/offer': (e) => [`Changed what ${e.target || 'a person'} can use`, 'users'],
  'people/stop': (e) => [/: /.test(e.target) ? e.target.replace(/^(.*): (.*)$/, 'Stopped $1 for $2') : 'Stopped sharing', 'users'],
  'people/remove': (e) => [`Removed ${e.target || 'a person'}`, 'users'],
  'people/join': (e) => [`${e.target || 'A person'} is in your Loop`, 'users'],
  'people/leave': (e) => [`${e.target || 'A person'} left your Loop`, 'users'],
  'oauth/revoke': () => ['Signed out of Loop', 'out'],
  'oauth/replay-revoke': () => ['Loop signed it out', 'shield'],
  'vault/pin-reset': (e) => [e.ok === false ? 'Typed a wrong password' : 'Reset the PIN', 'lock', '', ''],
  'vault/pin-off': (e) => [e.ok === false ? 'Typed a wrong PIN' : 'Turned the PIN off', 'lock', '', ''],
  'vault/request-dismiss': () => ['Did not add a secret', 'key'],
};
/** Lines that tell a person nothing: pages leave them out. */
export const isQuiet = (e) => /^(notifications\/|server\/|approval\/(consume|owner-session)$|tools\/list$|skills\/list$|oauth\/(refresh|token)$|initialize$)/.test(String(e?.method || ''));

// Why it did not work: the first that fits.
const WHY = [
  [/could not reach|timeout|timed out|offline|unreachable|ECONN|ENOTFOUND|EAI_AGAIN|fetch failed|network|\b50[0234]\b/i, 'Did not answer'],
  [/\bsign(ed)?[- ]?(in|out)\b|log ?in|unauthori[sz]ed|\b401\b|token|expired/i, 'Signed out'],
  [/rate.?limit|\b429\b|too many/i, 'Too many calls'],
  [/\b402\b|insufficient|credits?\b|quota/i, 'Out of credits'],
  [/\b403\b|forbidden|permission|not allowed/i, 'Not allowed'],
  [/\b404\b|not.found/i, 'Not found'],
];
const STOPPED = [
  [/denied|said no/i, 'You said no'],
  [/account_choice/i, 'Asked which account'],
  [/rate.?limit/i, 'Too many calls'],
  [/max_cost/i, 'Costs too much'],
  [/local_only|unsupported_workspace/i, 'Needs a computer'],
  [/outside_grant|not shared|row_rule|access_set|not_yours|policy/i, 'Not allowed'],
];
const first = (list, text, other) => list.find(([re]) => re.test(String(text || '')))?.[1] || other;
const whyOf = (e) => (e.outcome === 'blocked' ? first(STOPPED, e.error, 'Loop stopped it') : first(WHY, e.error, 'Did not work'));

// A question that is not about the tool of an app: "vault:save:KEY", "agent:invite:codex", "skill:add".
const KINDS = { vault: 'a secret', connection: 'an app', skill: 'a skill', memory: 'a note', agent: 'an agent', project: 'a profile' };
const DOES = { save: 'save', capture: 'save', add: 'add', invite: 'add', delete: 'remove' };
function changeWords(target) {
  const [, kind = '', does = ''] = /^([a-z]+):([a-z]+)/.exec(String(target || '')) || [];
  return `${DOES[does] || 'change'} ${KINDS[kind] || 'your Loop'}`;
}

/** Did the person do this, and not an agent? (A tool that the person tries by hand: the log names nobody.) */
export const isYou = (e) => !e.agentId && (/^(Owner\b|Unauthenticated client$)/.test(e.agentName || '') || e.method === 'agent/install');

/** The app that a line is about: the id of its account. */
function accountIdOf(e) {
  const target = String(e.target || '');
  if (e.method === 'agent/account-choice') return target.split(' ').pop();
  if (e.method === 'connection/enable-for-agent') return target.split(' → ')[0];
  if (e.method === 'resources/read') return target.split(': ')[0];
  if (e.method === 'secret/use') return /(\S+?)__/.exec(target.split('→').pop())?.[1] || ''; // "STRIPE_KEY → stripe__create_charge"
  return e.connectionId || '';
}

/**
 * One line of the log (or several of the same kind, from group()) in plain words:
 *   { text, where, icon, app (a row of overview.mcps, or null), end, tone }
 *   text "Made 4 frames"   where "in Doop Design"   end "Signed out", "You allowed it", "You said no", …   tone '' | 'w'
 * A line of the person starts with "You".
 */
export function say(entry, overview, { count = 1 } = {}) {
  const method = String(entry.method || '');
  const bad = entry.ok === false;
  const times = count > 1 ? ` ${count} times` : '';
  const id = accountIdOf(entry);
  const account = (overview?.mcps || []).find((m) => m.id === id) || null;
  const start = (text) => (isYou(entry) ? `You ${text[0].toLowerCase()}${text.slice(1)}`.replace(/^You wants /, 'You want ') : text);
  const line = (text, where, end = '', tone = '', icon = '') => ({ text: start(text), where, icon, app: account, end, tone });

  const isQuestion = /^approval\//.test(method);
  const isCall = method === 'tools/call' || Boolean(entry.tool);
  const told = SAYS[method] || (isQuestion || isCall ? null : () => [nice(method.split('/').pop()) || 'Did something', 'pulse']);
  if (told) {
    const [text, icon, by = 'in', end = bad ? whyOf(entry) : ''] = told(entry, account, overview || {});
    return line(`${text}${times}`, account && by ? `${by} ${appName(account)}` : '', end, end && 'w', icon);
  }

  const app = account ? appName(account) : /^[\w-]+$/.test(id) ? nice(id) : '';
  if (isQuestion) {
    if (method === 'approval/approve' && bad) return line('Typed a wrong PIN', '', '', '', 'lock');
    const { base, by } = entry.tool ? toolWords(entry.tool, { app, facts: entry.facts }) : { base: changeWords(entry.target), by: '' };
    const where = app && by ? `${by} ${app}` : '';
    if (entry.asked === 'no') return line(`Wanted to ${base}`, where, 'You said no');
    if (entry.asked === 'open') return line(`Wants to ${base}`, where, 'Waits for you', 'w');
    if (entry.asked === 'late') return line(`Wanted to ${base}`, where, 'You did not answer');
    if (entry.asked === 'yes') return line(`Asked to ${base}`, where, 'You allowed it');
    if (method === 'approval/deny') return line(`Did not let it ${base}`, where, 'You said no');
    if (/approve$|allow$/.test(method)) return line(`Let it ${base}`, where, 'You allowed it');
    if (method === 'approval/request' && bad) return line(`Wanted to ${base}`, where, 'Could not ask you', 'w');
    return line(`Asked to ${base}`, where);
  }

  if (!entry.connectionId && /^loop__/.test(entry.tool || '')) return bad ? line('Wanted to change your Loop', '', 'Not allowed', 'w', 'plug') : line('Used Loop', '', '', '', 'plug');
  const words = toolWords(entry.tool || String(entry.target || '').split('__').pop(), { count, app, kind: entry.toolKind, facts: entry.facts });
  let where = app ? `${words.by} ${app}` : '';
  if (/^(Ran|Used) something/.test(words.past) && app) { // a hub: the log has no more than its name
    words.past = `Used ${app}${times}`;
    words.base = `use ${app}`;
    where = '';
  }
  const why = whyOf(entry);
  if (entry.outcome === 'waiting') return line(`Wants to ${words.base}`, where, 'Waits for you', 'w');
  if (entry.outcome === 'blocked') return line(`Wanted to ${words.base}`, where, why, why === 'You said no' ? '' : 'w');
  if (entry.outcome === 'error' || bad) return line(`Could not ${words.base}`, where, why, 'w');
  return line(words.past, where, entry.asked === 'yes' ? 'You allowed it' : '');
}

/* ---------- many lines ---------- */

const HOUR = 3600000;
const TEN_MINUTES = 600000; // a question ends after ten minutes
const QUESTION = /^approval\/(request|wait|text-code|approve|always-allow|deny|consume)$/;

/**
 * An agent asked, the person answered, the agent went on: the log has up to five lines for that, and a person reads one.
 * Gives Map(line of the log → its question): { rows (the newest first), by (the line of the agent), end, call }.
 */
function questionsIn(entries) {
  const open = new Map(); // the id of a question → the question
  const of = new Map();
  for (const e of [...entries].reverse()) { // the oldest first
    if (QUESTION.test(e.method) && !(e.ok === false && /(approve|request)$/.test(e.method))) { // not a wrong PIN, and not a question that Loop could not ask
      const id = /\((apr_\w+)\)\s*$/.exec(e.target || '')?.[1] || `${e.connectionId}|${e.tool}`;
      let q = open.get(id);
      if (!q || (e.method === 'approval/request' && q.by)) open.set(id, q = { id, rows: [], by: null, end: '', call: null });
      q.rows.unshift(e);
      if (e.agentId || /(request|wait)$/.test(e.method)) q.by ||= e; // no agent: the person tries a tool by hand
      if (e.method === 'approval/deny' || e.error === 'denied') q.end = 'no';
      else if (e.method === 'approval/consume' ? e.ok !== false : /approve$|allow$/.test(e.method)) q.end = 'yes';
      of.set(e, q);
    } else if (e.method === 'tools/call') { // the call that the yes was for
      const q = [...open.values()].findLast((o) => o.end === 'yes' && !o.call && o.by?.agentId === e.agentId
        && o.by.connectionId === e.connectionId && o.by.tool === e.tool && Date.parse(e.at) - Date.parse(o.rows[0].at) < HOUR);
      if (q) { q.call = e; of.set(e, q); }
    }
  }
  return of;
}

/** Who all the calls of one line went to, when Loop keeps that. */
function whoOf(entries) {
  const facts = {};
  const more = {}; // Loop keeps 3 of them: how many more there are, for each list
  for (const e of entries) {
    for (const key of ['to', 'with', 'in']) if (e.facts?.[key]) facts[key] = [...new Set([...(facts[key] || []), ...e.facts[key]])];
    if (e.facts?.people) more[e.facts.to || e.facts.with || e.facts.in] = e.facts.people - 3;
  }
  const first = facts.to || facts.with || facts.in;
  const others = Object.values(more).reduce((sum, n) => sum + n, 0);
  return first ? { ...facts, ...(others ? { people: first.length + others } : {}) } : null;
}

/**
 * Puts the same things together: 9 calls of one tool by one agent within an hour are one line. A question and its
 * answer are one line too. Quiet lines are left out.
 * → [{ entry (the newest; `asked` says how its question ended: yes, no, open, late), entries, count }]
 */
export function group(entries, { within = HOUR } = {}) {
  const out = [];
  const questions = questionsIn(entries || []);
  const told = new Set();
  for (const e of entries || []) {
    const at = Date.parse(e.at) || 0;
    const q = questions.get(e);
    let entry = e;
    let rows = [e];
    if (q && q.call !== e) {
      if (q.call || told.has(q)) continue; // the line of the call, or a newer one, says it
      told.add(q);
      if (q.by) entry = { ...q.by, at: e.at, asked: q.end || (Date.now() - Date.parse(q.rows.at(-1).at) < TEN_MINUTES ? 'open' : 'late') };
      rows = q.rows;
    } else if (q) entry = { ...e, asked: 'yes' };
    else if (isQuiet(e)) continue;
    const key = [entry.agentId, entry.method, entry.connectionId, entry.tool, entry.vaultKey, entry.method === 'tools/call' ? '' : entry.target, entry.outcome, entry.asked].join('|');
    const day = new Date(at).toDateString();
    // Two agents can work at the same time, so it looks back over a few lines.
    const same = entry.outcome === 'waiting' || entry.asked === 'open' ? null : out.slice(-8).find((g) => g.key === key && g.day === day && g.oldest - at < within);
    if (same) { same.entries.push(...rows); same.count += 1; same.oldest = at; } else out.push({ key, day, oldest: at, entry, entries: [...rows], count: 1 });
  }
  return out.map((g) => (g.count > 1 ? { ...g, entry: { ...g.entry, facts: whoOf(g.entries) } } : g));
}

/** How many things the agents did today: calls of tools, secrets they used, notes they saved. */
export function todayOf(overview) {
  const { toolCalls = 0, secretUses = 0, memorySaves = 0 } = overview?.home?.today || {};
  return toolCalls + secretUses + memorySaves;
}
/** "41 things today" */
export const thingsToday = (n) => `${plural(n, 'thing')} today`;
