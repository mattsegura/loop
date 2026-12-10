// The apps that a person adds now. They live here and not in the page: the person can look at another page while a
// sign-in waits, and #add/<account id> finds it again.
//
// A work is one app on its way in: { id, app: { id, name, logo }, state, made, from, … }
//   id      its account in Loop ('' while Loop makes it: its address is #add/new)
//   made    this work made the account, so Cancel takes it away again
//   from    the address where it began                          typed   with a link that the person gave
//   state   opening, waiting  the sign-in window is open (C3)       adding    Loop adds it, with no sign-in
//           checking  Loop asks if it works now                     done      it works (C4)
//           problem   (C5: code, problem)                           key       it wants a key (C7)
//           client    it wants the ID of an OAuth app               tools     signed in, but it can do nothing yet
//           idle      it waits for a click                          link      another person signs in (C11: link)
//           have      it is in this Loop already                    first     Composio must come first
//           unsure    Loop cannot see if the sign-in is done        off, asleep, broken   as the account is
//           elsewhere its key goes to another website (site) than its description is at
import { accountState, agentsOf, appName, appsOf, canUse, isGeneral, profileName } from './facts.js';
import { idOf } from './find.js';
import { names, plural } from './kit.js';
import { withPin } from './pin.js';
import { signIn } from './signin.js';

export const OVERVIEW = '/api/overview';
export const CATALOG = '/api/catalog';
export const pathOf = (id, more = '') => `/api/mcps/${encodeURIComponent(id)}${more}`;

const works = new Map(); // account id → work
let starting = null; // the newest one that began with no account: #add/new, also when its page opens later than its account is made
const hearers = new Set();

export const workOf = (id) => (id === 'new' ? starting : works.get(id)) || null;
export const onWork = (fn) => { hearers.add(fn); return () => hearers.delete(fn); };
export const addressOf = (work) => `#add/${work.id ? encodeURIComponent(work.id) : 'new'}`;
const isHere = (work) => location.hash.split('?')[0] === addressOf(work);

// A phone signs in in this same tab. Its Back button can show the page as it was, with a sign-in that does not run any more.
window.addEventListener('pageshow', (e) => {
  if (e.persisted) for (const work of works.values()) if (work.state === 'opening') change(work, 'idle');
});

export function change(work, state, more = {}) {
  Object.assign(work, { code: '', problem: '', said: '' }, more, { state });
  for (const fn of [...hearers]) fn(work);
}
function keep(work) {
  if (work.id) works.set(work.id, work);
  else starting = work;
  return work;
}
function forget(work) {
  if (starting === work) starting = null;
  if (works.get(work.id) === work) works.delete(work.id);
}
function show(ui, work) {
  if (location.hash === addressOf(work)) change(work, work.state, { code: work.code, problem: work.problem, said: work.said });
  else ui.go(addressOf(work));
}

/** An account of overview.mcps as the app that a work is about. */
const appFor = (account) => ({ id: idOf(appName(account)), name: appName(account), logo: account.logo || '' });
export const accountOf = (ui, id) => ui.peek(OVERVIEW)?.mcps?.find((m) => m.id === id) || null;
/** "General, all 5 agents": who can use an account. */
export function whoCan(account, overview, none = '') {
  const where = names(['General', ...(account.profiles || []).filter((p) => !isGeneral(p)).map((p) => profileName(p, overview))], 3);
  const agents = agentsOf(overview).filter((a) => a.enabled !== false);
  const users = agents.filter((a) => canUse(a, account));
  if (!users.length) return none || where;
  return `${where}, ${users.length > 1 && users.length === agents.length ? `all ${users.length} agents` : plural(users.length, 'agent')}`;
}
/** The hub account that this account comes with ('' = none). Only Composio has a sign-in for each of its apps. */
const hubOf = (account) => (account?.hubProvider === 'composio' && account.parentConnectionId ? account.parentConnectionId : '');

const workFor = (app, more = {}) => ({
  id: '', app: { id: app.id || idOf(app.name), name: app.name, logo: app.logo || '' }, state: 'opening', code: '', problem: '', said: '', hint: '', host: '',
  job: null, made: false, hub: '', profile: '', save: null, make: null, gone: false,
  from: location.hash.startsWith('#add/') || !location.hash ? '#add' : location.hash,
  ...more,
});

// The accounts that this tab made, kept while the tab is at the page of the app (a phone signs in in the same tab).
const MADE = 'loop_add_made';
const madeHere = () => { try { return JSON.parse(sessionStorage.getItem(MADE) || '[]'); } catch { return []; } };
function keepMade(id, on) {
  try { sessionStorage.setItem(MADE, JSON.stringify([...madeHere().filter((one) => one !== id), ...(on ? [id] : [])].slice(-20))); } catch { /* none */ }
}
async function takeAway(ui, id) {
  keepMade(id, false);
  try { await ui.send('DELETE', pathOf(id, '?forget=1')); } catch { /* Home shows it, and it can be removed there */ }
}

/** The account is made now. */
function gotId(ui, work, id) {
  if (work.gone) { // the person left while Loop made it
    if (work.made) takeAway(ui, id);
    throw new Error('gone');
  }
  if (work.id === id) return;
  const was = addressOf(work);
  if (work.made) keepMade(id, true);
  work.id = id;
  keep(work);
  if (location.hash === was) history.replaceState(null, '', addressOf(work));
}

/* ---------- the sign-in ---------- */

/** What add() finds when the sign-in window is open already: no sign-in is needed, or another thing comes first. */
class Instead extends Error {
  constructor(state, more = {}) { super(state); this.state = state; this.more = more; }
}

/** One more account of an app of Composio, and only Composio with a key knows the accounts one by one: Loop cannot see if it is signed in. */
const isUnseen = (ui, account) => Boolean(hubOf(account)) && !(account.hubAccountId && accountOf(ui, hubOf(account))?.hubMode === 'api_key')
  && ui.peek(OVERVIEW).mcps.some((m) => m.id !== account.id && m.hubApp === account.hubApp && hubOf(m) === hubOf(account));

/** The app (an account of Composio) is signed in now: Loop must ask Composio, a saved answer says nothing. null = nobody knows. */
async function askHub(ui, work) {
  const { mcp } = await ui.send('POST', pathOf(work.id, '/sync'));
  if (!mcp || mcp.authRequired || mcp.lastError) return false;
  return isUnseen(ui, mcp) ? null : true;
}

/** ui for signIn(): its question "does it work now?" goes to Composio for an app of Composio. */
function talkFor(ui, work) {
  let at = 0;
  return {
    api: async (url, opts) => {
      if (!work.hub || !url.endsWith('/read-status')) return ui.api(url, opts);
      if (Date.now() - at < 4500) return null;
      at = Date.now();
      return { readiness: { ready: await askHub(ui, work) === true } };
    },
  };
}

/** Starts a sign-in. Only in a click, before any await: a browser stops a window that opens later. unsure: make() finds out if it needs one. */
function open(ui, work, make = null, unsure = false) {
  if (make) work.make = make;
  work.gone = false;
  work.job = null;
  change(work, 'opening', { hint: '' });
  keep(work);
  work.job = signIn(talkFor(ui, work), {
    id: make ? '' : work.id,
    name: work.app.name,
    unsure,
    add: make && (async () => { const got = await make(); gotId(ui, work, got.id); return got; }),
    onState: (job) => { hear(ui, work, job); },
  });
  show(ui, work);
}

/** Adds it with no sign-in window. */
async function quietly(ui, work, make) {
  work.make = make;
  work.quiet = true;
  work.gone = false;
  change(work, 'adding');
  keep(work);
  show(ui, work);
  try {
    gotId(ui, work, (await make()).id);
    await end(ui, work);
  } catch (err) { instead(ui, work, err); }
}

function hear(ui, work, job) {
  if (work.gone || (work.job && work.job !== job)) return;
  if (job.state === 'opening' || job.state === 'waiting') change(work, job.state, { host: job.host });
  else if (job.state === 'done') end(ui, work, job);
  else if (job.state === 'key' || job.state === 'client') turn(ui, work, job.state, { hint: job.hint || '' }, `${work.app.name} wants a key`);
  else if (job.error) instead(ui, work, job.error);
  else if (job.code === 'closed' && work.hub) hubClosed(ui, work);
  else if (job.code !== 'cancel') fail(ui, work, job.code, job.code === 'closed' ? `The ${windowOf(work)} window closed before the sign-in was complete.` : job.problem);
}

function instead(ui, work, err) {
  if (work.gone) return;
  if (err.data?.apiOrigin) { turn(ui, work, 'elsewhere', { site: new URL(err.data.apiOrigin).host }, `${work.app.name} needs you`); return; }
  if (!(err instanceof Instead)) { fail(ui, work, 'start', err.message); return; }
  try { if (err.more.id) gotId(ui, work, err.more.id); } catch { return; }
  if (err.state === 'done') end(ui, work);
  else turn(ui, work, err.state, err.more, `${work.app.name} needs you`);
}

/** Composio's own page does not come back to Loop: a window that closed can be a sign-in that is done. */
async function hubClosed(ui, work) {
  change(work, 'checking');
  const good = await askHub(ui, work).catch(() => false);
  if (work.gone) return;
  if (good) end(ui, work, { asked: true });
  else if (good === null) unsure(ui, work);
  else fail(ui, work, 'closed', `The ${windowOf(work)} window closed before the sign-in was complete.`);
}
const unsure = (ui, work) => turn(ui, work, 'unsure', {}, `Did you sign in to ${work.app.name}?`);

/** The state changes to one that needs the person. On another page they see a message. */
function turn(ui, work, state, more, text) {
  change(work, state, more);
  if (!isHere(work)) ui.toast(text, { kind: 'err', again: () => ui.go(addressOf(work)) });
}
const fail = (ui, work, code, problem) => turn(ui, work, 'problem', { code, problem: inWords(problem, work), said: SPOKE.test(problem) ? problem.replace(/^.*?stderr:\s*|\)$/gs, '') : '' }, `${work.app.name} is not connected`);

const SPOKE = /stderr|Connection closed/i; // a program that stopped: what it said can help
/** What the server says about an app that does not work, in the words of a person. */
export function inWords(text, { typed = false } = {}) {
  const said = String(text || '').trim();
  if (/\bspawn \S+ ENOENT|not installed on this computer|not a file that this computer can run/i.test(said)) return 'The program is not on this computer. Install it first.';
  if (SPOKE.test(said)) return 'It did not start. Look at the command again.';
  if (/fetch failed|could not reach|MCP server answers|E(CONN|NOTFOUND|AI_AGAIN|TIMEDOUT)|timed? ?out|no answer|unreachable/i.test(said)) return `It does not answer. ${typed ? 'Look at the link again.' : 'Try again later.'}`;
  const error = 'It answers with an error. Try again later.';
  if (/\b(HTTP|status|code)\D{0,4}[45]\d\d\b/i.test(said)) return error;
  if (/"code": ?"invalid_|Unexpected (token|content type)|is not valid JSON/i.test(said)) return `It is not an app for agents.${typed ? ' Look at the link again.' : ''}`;
  return /POSTing to endpoint/.test(said) ? error : said;
}

/** The sign-in (or the new key) is in. Does the app work now? */
async function end(ui, work, { ready = true, asked = false } = {}) {
  if (work.hub && !asked) {
    change(work, 'checking');
    const good = await askHub(ui, work).catch(() => true);
    if (work.gone) return;
    if (good === false) { fail(ui, work, 'closed', 'The sign-in was not complete. Try again.'); return; }
    if (good === null) { unsure(ui, work); return; }
  }
  const overview = await ui.fresh(OVERVIEW).catch(() => null);
  if (work.gone) return;
  const account = overview?.mcps?.find((m) => m.id === work.id);
  const at = account ? accountState(account) : { state: ready ? 'works' : 'tools' };
  if (account?.logo) work.app.logo = account.logo;
  if (at.state === 'works') {
    keepMade(work.id, false);
    change(work, 'done');
    if (!isHere(work)) ui.toast(`${work.app.name} is ready`, { app: work.app });
  } else if (at.state === 'signin' && work.quiet) { // it is in Loop, and it stays there
    Object.assign(work, { quiet: false, made: false });
    keepMade(work.id, false);
    turn(ui, work, 'idle', {}, `${work.app.name} wants your sign-in`);
  } else if (at.state === 'signin') fail(ui, work, 'start', 'The sign-in was not complete. Try again.');
  else if (at.state === 'key') turn(ui, work, 'key', { hint: account?.tokenRejected ? 'refused' : '' }, `${work.app.name} wants a key`);
  else if (work.quiet && account?.readiness?.state !== 'no_tools') fail(ui, work, 'broken', account?.lastError || 'no answer');
  else if (account?.lastError) turn(ui, work, 'broken', { problem: inWords(account.lastError) }, `${work.app.name} does not answer`);
  else turn(ui, work, 'tools', {}, `${work.app.name} has no tools yet`);
}

const WINDOWS = [[/(^|\.)google\.com$/, 'Google'], [/(^|\.)(microsoftonline|live|microsoft)\.com$/, 'Microsoft'], [/(^|\.)atlassian\.com$/, 'Atlassian'], [/(^|\.)apple\.com$/, 'Apple'], [/(^|\.)salesforce\.com$/, 'Salesforce'], [/(^|\.)intuit\.com$/, 'Intuit'], [/(^|\.)adobe(login)?\.com$/, 'Adobe']];
/** Whose sign-in window it is: "Google" for Gmail. */
export const windowOf = (work) => WINDOWS.find(([test]) => test.test(work.host))?.[1] || work.app.name;

/* ---------- how Loop adds an app ---------- */

const composioOf = (overview) => overview?.mcps?.find((m) => m.isHubParent && m.hubProvider === 'composio' && m.enabled !== false) || null;

/** { catalog: id, key } · { hub: account id, app, ready } · { app } (Composio has it, and it is not in this Loop) · null = not known yet. */
function sourceOf(ui, app) {
  if (app.from?.catalog || app.from?.hub) return app.from; // { app } alone can be from before the answer of Composio
  const catalog = ui.peek(CATALOG);
  const overview = ui.peek(OVERVIEW);
  if (app.hub || app.hubId) return { hub: app.hub || app.hubId, app: app.app || app.id, ready: app.ready === true || app.connected === true };
  const item = catalog?.items?.find((i) => i.available !== false && (i.id === app.id || idOf(i.name) === idOf(app.name)));
  if (item) return { catalog: item.id, key: item.auth === 'key' };
  if (!catalog || !overview) return null;
  const hub = composioOf(overview);
  const slug = String(app.app || app.id || idOf(app.name));
  return hub ? { hub: hub.id, app: slug } : { app: slug };
}
async function lookUp(ui, app) {
  await Promise.all([ui.fresh(CATALOG), ui.fresh(OVERVIEW)]);
  return sourceOf(ui, app);
}
const tagsOf = (profile) => (isGeneral(profile) ? {} : { profiles: ['all', profile] });

async function make(ui, work, known) {
  const from = known || await lookUp(ui, work.app);
  if (from.key) throw new Instead('key', { save: hubKey(ui, work) });
  if (from.catalog) {
    const { connection, signIn: at } = await ui.send('POST', `/api/catalog/${encodeURIComponent(from.catalog)}/add`, tagsOf(work.profile));
    return { id: connection.id, url: at?.url };
  }
  if (!from.hub) throw new Instead('first');
  const got = await ui.send('POST', pathOf(from.hub, '/hub/extract'), { app: from.app, name: work.app.name, ...tagsOf(work.profile) });
  if (hubOf(got.mcp) || got.mcp?.hubProvider === 'composio') work.hub = from.hub;
  if (got.alreadyExists) work.made = false;
  if (got.mcp.authRequired === false) throw new Instead('done', { id: got.mcp.id });
  return got.mcp;
}
/** The key of a hub (treg, Composio): Loop makes the account when it has the key. */
const hubKey = (ui, work) => async ({ token }) => (await ui.send('POST', '/api/mcps/hub-key', { provider: work.app.id, apiKey: token })).mcp;

/**
 * Adds an app with one click. Call it in the click: it opens the sign-in window at once, and the page that waits.
 * app: { id, name, logo } of the catalog or of a hub (more: hub, app, from), or { account } for another account of that app.
 * With `hub` (the account id of Composio) it comes through there, also when the app is in this Loop already.
 */
export function addApp(ui, app, { profile = '' } = {}) {
  if (app.account) { anotherAccount(ui, app.account, { profile }); return; }
  const id = idOf(app.name);
  const have = !app.hub && appsOf(ui.peek(OVERVIEW)).find((a) => idOf(a.name) === id || a.accounts.some((m) => m.hubApp && m.hubApp === (app.app || app.id)));
  if (have) {
    if (!have.works && have.fix.length) signInAgain(ui, have.fix[0].account);
    else { const work = keep(workFor(have, { id: have.id, state: 'have' })); show(ui, work); }
    return;
  }
  const work = workFor(app, { profile, made: true });
  const from = sourceOf(ui, app);
  if (from?.key) { Object.assign(keep(work), { state: 'key', save: hubKey(ui, work) }); show(ui, work); } else if (from && !from.catalog && !from.hub) { keep(work).state = 'first'; show(ui, work); } else if (from?.ready) quietly(ui, work, () => make(ui, work, from));
  else open(ui, work, () => make(ui, work, from), !from);
}

/** Can this app have one more account? */
export const canHaveMore = (account) => Boolean(account) && !account.lent && !account.isHubParent && account.place !== 'computer' && account.transport !== 'stdio' && account.hubProvider !== 'treg';

/** The name of a new account: "Account 2". The person changes it when it works. */
function newLabel(ui, account) {
  const app = appsOf(ui.peek(OVERVIEW)).find((a) => a.accounts.some((m) => m.id === account.id));
  const taken = new Set((app?.accounts || [account]).map((m) => String(m.accountLabel || '').toLowerCase()));
  let n = (app?.count || 1) + 1;
  while (taken.has(`account ${n}`)) n += 1;
  return `Account ${n}`;
}
const makeAccount = async (ui, account, profile, more) => (await ui.send('POST', pathOf(account.id, '/accounts'), { accountLabel: newLabel(ui, account), ...tagsOf(profile), ...more })).mcp;

/** The header of its own that has the key of an account ('' = the usual one), and the key as the server takes it. */
const keyHeader = ({ headerKeys = [] } = {}) => (headerKeys.some((k) => /^authorization$/i.test(k)) ? '' : headerKeys.find((k) => /key|token|secret|auth/i.test(k)) || '');
const keyBody = (account, token) => (keyHeader(account) ? { headersPatch: { [keyHeader(account)]: token } } : { token });

/** One more account of an app that is in this Loop. In the click. */
export function anotherAccount(ui, account, { profile = '' } = {}) {
  const work = workFor(appFor(account), { profile, made: true, hub: hubOf(account) });
  if (!account.hasAuth || account.hasOAuth) { open(ui, work, () => makeAccount(ui, account, profile)); return; }
  // Its accounts have a key: Loop makes this one when it has its key, in the same header.
  const header = keyHeader(account);
  work.save = ({ token, headersPatch }) => makeAccount(ui, account, profile, token && !header ? { token } : { headers: headersPatch || { [header]: token } });
  keep(work).state = 'key';
  show(ui, work);
}

/** Signs in again to an account. In the click. */
export function signInAgain(ui, account) {
  if (!account?.id) return;
  const full = accountOf(ui, account.id) || account;
  const running = works.get(full.id);
  if (running?.job && running.state === 'waiting') { running.job.again(); show(ui, running); return; }
  const { state } = full.readiness ? accountState(full) : { state: 'signin' };
  if (state === 'key' || state === 'asleep') { ui.go(`#add/${encodeURIComponent(full.id)}`); return; }
  open(ui, workFor(appFor(full), { id: full.id, hub: hubOf(full) }));
}

/** Composio, for an app that comes with it. In the click. */
export function addComposio(ui, work) {
  forget(work);
  const hub = workFor({ id: 'composio', name: 'Composio', logo: '/catalog-logos/composio.svg' }, { made: true, next: work.app, from: work.from });
  open(ui, hub, () => make(ui, hub, { catalog: 'composio' }));
}

/** A link to an app. `probe` is what Loop found at the link, or a promise of it. after(account id) runs when the account is there. In the click. */
export function addLink(ui, { name, logo = '', url, headers = null, profile = '', more = {}, after = null }, probe) {
  const work = workFor({ name, logo }, { made: true, typed: true, profile });
  const save = async (found, body) => {
    const { mcp } = await ui.send('POST', '/api/mcps', { name: work.app.name, url: found.url || url, transport: found.transport || 'http', ...(headers ? { headers } : {}), ...tagsOf(profile), ...more, ...body });
    await after?.(mcp.id);
    return mcp;
  };
  const asKey = (found) => async ({ token, headersPatch, ...more }) => save(found, { ...(token ? { token } : {}), ...(headersPatch ? { headers: { ...headers, ...headersPatch } } : {}), ...more });
  const known = probe && typeof probe.then !== 'function' ? probe : null;
  const go = async () => {
    const found = known || await probe;
    if (found.status === 'api_key' && !headers) throw new Instead('key', { save: asKey(found) });
    if (found.status === 'oauth' && !headers) return save(found, { skipSync: true });
    if (found.status === 'ready' || headers) throw new Instead('done', { id: (await save(found, {})).id });
    throw new Error(found.error || 'Loop found no app at this link.');
  };
  if (known?.status === 'api_key' && !headers) { Object.assign(keep(work), { state: 'key', save: asKey(known) }); show(ui, work); } else if (headers || known?.status === 'ready') quietly(ui, work, go);
  else open(ui, work, go, !known);
}

/** A new key for an account whose key does not work. In the click. */
export function newKey(ui, account, token) {
  quietly(ui, workFor(appFor(account), { id: account.id }), async () => {
    await ui.send('PATCH', pathOf(account.id), keyBody(account, token));
    return (await ui.send('POST', pathOf(account.id, '/sync'))).mcp;
  });
}

/** Adds something that needs no sign-in: send(work) gives the answer of the server ({ mcp } or { connection }). */
export function addQuietly(ui, app, send, { typed = false } = {}) {
  const work = workFor(app, { made: true, typed });
  quietly(ui, work, async () => { const got = await send(work); return got.mcp || got.connection || got; });
}

/* ---------- what the pages do with a work ---------- */

/** The page of an account opens. Gives its work, or null when no account has this id. */
export function arrive(ui, id, { offer = false } = {}) {
  const back = ui.lastSignIn();
  const account = accountOf(ui, id);
  const was = works.get(id);
  const at = account ? accountState(account) : null;
  const mine = back?.id === id ? back : null;
  if (was && !mine && (was.job?.state === 'waiting' || ['opening', 'adding', 'checking'].includes(was.state) || !account)) return was;
  if (was && !mine && was.state !== 'done' && was.state !== 'idle' && (at.state !== 'works' || was.state === 'have' || was.state === 'unsure' || was.state === 'link')) return was;
  if (!account) return null;
  const work = keep(workFor(appFor(account), { id, hub: hubOf(account), made: madeHere().includes(id), state: 'checking' }));
  if (mine?.ok) end(ui, work, mine);
  else if (mine) Object.assign(work, { state: 'problem', code: mine.code, problem: mine.problem });
  else if (at.state === 'signin' || (at.state === 'works' && offer && account.authRequired)) {
    work.state = 'idle';
    // A phone signs in in the same tab, and Composio does not come back to Loop: the sign-in can be done.
    if (work.hub && madeHere().includes(id)) { work.state = 'checking'; askHub(ui, work).then((good) => { if (good) end(ui, work, { asked: true }); else change(work, good === null ? 'unsure' : 'idle'); }, () => change(work, 'idle')); }
  } else work.state = account.readiness?.state === 'no_tools' ? 'tools' : { works: 'done', key: 'key', tools: 'done', waits: 'link', off: 'off', asleep: 'asleep', broken: 'broken' }[at.state] || 'done';
  return work;
}

/** A live change: an account that works now is done. */
export function settle(ui, work) {
  const account = accountOf(ui, work.id);
  if (!account || isUnseen(ui, account)) return;
  const { state } = accountState(account);
  if (state === 'works' && ['idle', 'problem', 'broken', 'tools', 'asleep', 'off', 'link'].includes(work.state) && !(work.state === 'link' && work.hub)) {
    keepMade(work.id, false);
    change(work, 'done');
  }
}

/** Try again, or Sign in. In the click. Gives a promise when there is something to wait for on this page. */
export function again(ui, work) {
  if (work.id && work.quiet) return lookAgain(ui, work);
  if (work.job?.state === 'waiting') work.job.again();
  else if (work.quiet) quietly(ui, work, work.make);
  else open(ui, work, work.id ? null : work.make);
  return null;
}

/** Asks the app again what it can do. */
export async function lookAgain(ui, work) {
  const was = work.state;
  const { mcp } = await ui.send('POST', pathOf(work.id, '/sync'));
  await ui.fresh(OVERVIEW).catch(() => null);
  if (mcp && accountState(mcp).state === 'works') { keepMade(work.id, false); change(work, 'done'); return true; }
  change(work, was, { code: work.code, problem: mcp?.lastError ? inWords(mcp.lastError, work) : work.problem, said: work.said });
  return false;
}

/** Cancel, or "Use a different app". An account that this work made goes away again. */
export function cancel(ui, work, { to = '' } = {}) {
  work.gone = true;
  work.job?.cancel();
  forget(work);
  if (work.made && work.id) takeAway(ui, work.id);
  ui.go(to || work.from);
}

/** Removes the app that this work added. */
export async function removeIt(ui, work) {
  await ui.send('DELETE', pathOf(work.id));
  keepMade(work.id, false);
  forget(work);
  ui.go('#add');
}

/**
 * body: { token } or { headersPatch: { name: value } }. rebind: the person said yes to a new site for the key, and Loop
 * can want the PIN for that (its boxes open in `host`). Gives 'ok', 'refused', or 'closed' (no PIN); throws what the server says.
 */
export async function saveKey(ui, work, { token, headersPatch }, { rebind = false, host = null } = {}) {
  const { save } = work;
  const write = (more) => (save ? save({ ...(token ? { token } : { headersPatch }), ...more })
    : ui.send('PATCH', pathOf(work.id), { ...(token ? keyBody(accountOf(ui, work.id), token) : { headersPatch }), ...more }));
  const done = rebind ? await withPin(host, ui, (pin) => write({ rebindSecrets: true, ...(pin ? { password: pin } : {}) })) : { value: await write({}) };
  if (!done) return 'closed';
  let mcp = done.value;
  if (save) {
    work.save = null;
    gotId(ui, work, mcp.id);
  } else mcp = (await ui.send('POST', pathOf(work.id, '/sync'))).mcp;
  const { state } = accountState(mcp || {});
  if (state === 'key' || state === 'signin') return 'refused';
  work.quiet = true;
  await end(ui, work);
  return 'ok';
}

/** The ID and the secret of the person's own OAuth app. In the click. */
export function saveClient(ui, work, body) {
  const { id } = work;
  open(ui, work, async () => ({ id, url: (await ui.send('POST', pathOf(id, '/oauth/start'), body)).authorizeUrl }));
}

/* ---------- another person signs in (C11) ---------- */

/** Makes the link. `work` is an app that waits for its sign-in, or `app` is one that is not added yet ({ account } = one more account). */
export async function sendLink(ui, { work = null, app = null, who = '' }) {
  const label = who.trim().slice(0, 60);
  let got = null;
  let one = work;
  if (work?.id) {
    work.job?.cancel();
    if (label) await ui.send('PATCH', pathOf(work.id), { accountLabel: label }).catch(() => {});
    got = await ui.send('POST', pathOf(work.id, '/connect-links'), work.state === 'key' ? { mode: 'apikey' } : {});
  } else if (app.account) {
    const { id } = await makeAccount(ui, app.account, '', label ? { accountLabel: label } : {});
    one = workFor(appFor(app.account), { id, made: true, hub: hubOf(app.account) });
    got = await ui.send('POST', pathOf(id, '/connect-links'), {});
  } else {
    const from = sourceOf(ui, app) || await lookUp(ui, app);
    one = workFor(app, { made: true });
    if (from.catalog) {
      got = await ui.send('POST', `/api/catalog/${encodeURIComponent(from.catalog)}/connect-link`, { accountLabel: label });
      one.id = got.connectionId;
    } else if (from.hub) {
      const { mcp } = await ui.send('POST', pathOf(from.hub, '/hub/extract'), { app: from.app, name: app.name, ...(label ? { accountLabel: label } : {}) });
      Object.assign(one, { id: mcp.id, hub: hubOf(mcp) });
      got = await ui.send('POST', pathOf(mcp.id, '/connect-links'), {});
    } else throw new Error(`${app.name} comes with Composio. Sign in to Composio first.`);
  }
  one.link = linkFrom({ ...got.link, connectUrl: got.connectUrl, expiresAt: got.expiresAt || got.link?.expiresAt, accountLabel: label });
  if (one.made) keepMade(one.id, false); // the person can close this page, and the account must stay
  keep(one);
  await ui.fresh(OVERVIEW).catch(() => null);
  change(one, 'link');
  show(ui, one);
}
const linkFrom = (link) => ({ id: link.id || link.linkId || '', url: link.connectUrl || '', until: Date.parse(link.expiresAt || '') || 0, who: link.accountLabel || '' });

/** The link of an account that waits for another person, when this page was not the one that made it. */
export async function findLink(ui, work) {
  try {
    const { links = [] } = await ui.api(pathOf(work.id, '/connect-links'));
    const link = links.find((l) => l.connectionId === work.id && l.active);
    const used = links.find((l) => l.connectionId === work.id && l.used);
    if (link) work.link = linkFrom(link);
    return link ? 'waits' : used ? 'used' : '';
  } catch { return ''; } // this Loop has no such links
}

export async function dropLink(ui, work) {
  if (work.link?.id) await ui.send('DELETE', `/api/connect-links/${encodeURIComponent(work.link.id)}`);
  work.link = null;
  const account = accountOf(ui, work.id);
  if (!work.made && account) { change(work, accountState(account).state === 'key' ? 'key' : 'idle'); return; }
  await takeAway(ui, work.id);
  forget(work);
  ui.go(work.from.startsWith('#add') ? work.from : '#add');
}
