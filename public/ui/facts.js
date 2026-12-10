// Facts about the apps, the agents, the profiles and the computers that more than one page shows.
// Everything here reads an answer of the API (mostly GET /api/overview) and gives lists and plain words. It draws nothing.
import { knownLogo, when } from './kit.js';
import { proper } from './names.js';

export { knownLogo };
/** The picture of an app that is not in this Loop. `id` is its id in the Catalog, or "composio/<app>": the server finds it. */
export const pictureOf = (name, id) => knownLogo(name) || `/api/catalog/${encodeURIComponent(id)}/picture`;

const arr = (v) => (Array.isArray(v) ? v : []);
const text = (v) => String(v ?? '').trim();
const same = (a, b) => text(a).toLowerCase() === text(b).toLowerCase();

/* ---------- profiles ---------- */

/** The profile that sees everything. Its id in the API is 'all'; people read "General". */
/** The skills that come with Loop, in the order of their page. */
export const LOOP_SKILLS = {
  'system:loop': 'How to use Loop',
  'system:connect-tool': 'Add an app',
  'system:vault-and-approvals': 'Use the Vault',
  'system:profiles-and-skills': 'Make a profile',
  'system:connect-computer': 'Add a computer',
};

export const GENERAL = 'all';
export const isGeneral = (id) => !id || id === GENERAL;
/** A deleted profile: only its name is left, on its notes and on the agents that Loop turned off with it. */
export const isDeleted = (profile, agents) => profile.persisted === false && !['connections', 'skills', 'secrets'].some((what) => profile.counts?.[what])
  && !(agents ? agents.some((a) => a.profile === profile.id && a.enabled !== false) : profile.counts?.agents);
/** The profiles that the person made (General is not one of them). */
export const profilesOf = (overview) => arr(overview?.profileRecords).filter((p) => p?.id && p.id !== GENERAL && !same(p.name, 'general') && !isDeleted(p, overview.agentKeys));
export const profileName = (id, overview) => (isGeneral(id) ? 'General' : profilesOf(overview).find((p) => p.id === id)?.name || id);

/* ---------- accounts (one row of overview.mcps) ---------- */

/** "Gmail": no account, no computer and no "MCP" in the name. */
export function appName(account) {
  let name = text(account?.name || account?.id);
  for (const tail of [account?.accountLabel, account?.placeName]) {
    if (tail && name.toLowerCase().endsWith(` (${String(tail).toLowerCase()})`)) name = name.slice(0, -(String(tail).length + 3)).trim();
  }
  return proper(name.replace(/[\s_-]+(mcp[\s_-]server|mcp|server)$/i, '').trim() || text(account?.id));
}

/** "Work", or "Main" for an account that has no name. */
export const accountName = (account) => text(account?.accountLabel) || 'Main';
/** "Google Calendar" → "Calendar": a tile is small, and the logo says the rest. */
export const shortName = (name) => name.replace(/^Google (Calendar|Drive|Sheets|Docs|Slides|Meet|Contacts|Tasks)$/, '$1');

/** Where it runs: "On Loop", "On This Mac", "From Sam", "With Composio". */
export function placeOf(account, overview) {
  if (account?.lent) {
    const giver = ownerOf(account, overview);
    return giver ? `From ${giver}` : 'From another person';
  }
  if (account?.parentConnectionId) {
    const hub = arr(overview?.mcps).find((m) => m.id === account.parentConnectionId);
    return `With ${hub ? appName(hub) : account.hubProvider === 'treg' ? 'treg' : 'Composio'}`;
  }
  return account?.place === 'computer' ? `On ${account.placeName || 'this computer'}` : 'On Loop';
}

/** The name of the person who lends you this account, or ''. */
export function ownerOf(account, overview) {
  for (const f of arr(overview?.from)) {
    if (arr(f.items).some((i) => i.connId === account?.id)) return text(typeof f.owner === 'object' ? f.owner?.name || f.owner?.email : f.owner);
  }
  return '';
}

const SIGN_IN = new Set(['sign_in']);
const NEW_KEY = new Set(['credentials']);
/**
 * The state of one account, in words that a person knows:
 *   works · signin (signed out) · key (its key does not work) · broken (does not answer) · tools (all its tools are off)
 *   · off (turned off) · asleep (its computer is off) · waits (another person must sign in; give `waits`, the pending links)
 * → { state, text, do } `text` is for the end of a row, `do` is the label of the button that repairs it ('' = none).
 */
export function accountState(account, { waits = [] } = {}) {
  const link = arr(waits).find((l) => l.connectionId === account?.id);
  if (account?.enabled === false) return { state: 'off', text: 'Off', do: '' };
  if (link) return { state: 'waits', text: `Waits for ${text(link.accountLabel) || 'a sign-in'}`, do: '' };
  if (account?.place === 'computer' && account.placeOnline === false) return { state: 'asleep', text: `${account.placeName || 'Its computer'} is off`, do: '' };
  const r = account?.readiness || {};
  if (r.ready) return { state: 'works', text: 'Works', do: '' };
  if (NEW_KEY.has(r.action) || account?.tokenRejected || (account?.signInBroken && !account?.hasOAuth)) return { state: 'key', text: 'The key does not work', do: 'Fix' };
  if (SIGN_IN.has(r.action)) return { state: 'signin', text: 'Signed out', do: 'Sign in' };
  if (r.state === 'tools_disabled') return { state: 'tools', text: 'Can do nothing', do: '' };
  if (r.state === 'lent_off') return { state: 'asleep', text: 'Not lent now', do: '' };
  if (r.state === 'unsupported_workspace') return { state: 'asleep', text: 'Needs a computer', do: '' };
  if (r.state === 'not_synced' && !account?.lastError) return { state: 'works', text: 'New', do: '' };
  return { state: 'broken', text: r.state === 'no_tools' ? 'No tools yet' : 'Does not answer', do: 'Fix' };
}
/** The person must do something so that this account works again. */
export const needsFix = (state) => state === 'signin' || state === 'key' || state === 'broken';

/* ---------- apps: the accounts of one service are one app ---------- */

/**
 * The apps of this Loop, by name. Each one:
 *   { key, id, name, logo, accounts, main, on, works, state, fix, count }
 *   id      the id of its main account (use it in links: #home?app=<id>)
 *   main    the account that agents use first        on     one account is on
 *   fix     the accounts that need the person ({ account, state, text, do })
 *   state   'works' | 'fix' (works in part or not at all: one account needs the person) | 'asleep' | 'waits' | 'off'
 *   hub     'composio' or 'treg' when the app is a hub itself
 */
export function appsOf(overview, { waits = [] } = {}) {
  const groups = new Map();
  const byName = new Map();
  for (const account of arr(overview?.mcps)) {
    const name = appName(account);
    const key = account.lent ? `lent:${account.id}` : text(account.serviceKey) || `id:${account.id}`;
    // The same app on two computers, or on Loop and on a computer, has two keys and one name.
    const at = groups.get(key) || byName.get(name.toLowerCase());
    if (at) { at.accounts.push(account); groups.set(key, at); continue; }
    const app = { key, name, accounts: [account] };
    groups.set(key, app);
    byName.set(name.toLowerCase(), app);
  }
  return [...new Set(groups.values())].map((app) => {
    const states = app.accounts.map((account) => ({ account, ...accountState(account, { waits }) }));
    const on = states.filter((s) => s.state !== 'off');
    const main = app.accounts.find((a) => a.defaultAccount) || on.find((s) => s.state === 'works')?.account || on[0]?.account || app.accounts[0];
    const fix = on.filter((s) => needsFix(s.state));
    return {
      ...app,
      id: main.id,
      main,
      logo: main.logo || app.accounts.find((a) => a.logo)?.logo || knownLogo(app.name),
      count: app.accounts.length,
      on: on.length > 0,
      works: on.some((s) => s.state === 'works'),
      fix,
      state: !on.length ? 'off' : fix.length ? 'fix' : on.some((s) => s.state === 'works') ? 'works' : on.every((s) => s.state === 'waits') ? 'waits' : on.some((s) => s.state === 'asleep') ? 'asleep' : 'works',
    };
  }).sort((a, b) => (a.state === 'off') - (b.state === 'off') || a.name.localeCompare(b.name, 'en', { sensitivity: 'base' }));
}
/** The app that holds this account (a connection id). */
export const appOf = (apps, connectionId) => apps.find((app) => app.accounts.some((a) => a.id === connectionId)) || null;

/* ---------- who used what (overview.home.uses: the last 30 days) ---------- */

const usesOf = (overview) => arr(overview?.home?.uses);
/** The use of an app: { at (ms, 0 = none), agents: [agent rows, the newest first], now, count }. */
export function useOf(app, overview) {
  const ids = new Set(app.accounts.map((a) => a.id));
  const rows = usesOf(overview).filter((u) => ids.has(u.connectionId));
  const keys = arr(overview?.agentKeys);
  const agents = [];
  for (const u of rows) {
    const agent = keys.find((k) => k.id === u.agentId);
    if (agent && !agents.includes(agent)) agents.push(agent);
  }
  const at = Math.max(0, ...rows.map((u) => Date.parse(u.at) || 0));
  return { at, agents, now: at > 0 && Date.now() - at < 180000, count: rows.reduce((n, u) => n + (u.count || 0), 0) };
}
/** The last use of one account: { at, agentId, agentName } or null. */
export const lastUseOf = (connectionId, overview) => usesOf(overview).filter((u) => u.connectionId === connectionId).sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0] || null;

/** Accounts that an agent (one that is still here) used in the last 30 days and that do not work now: Home asks the person for these. */
export function blockedAccounts(overview, { waits = [] } = {}) {
  const here = new Set(arr(overview?.agentKeys).map((agent) => agent.id));
  const uses = { home: { uses: usesOf(overview).filter((u) => here.has(u.agentId)) } };
  return arr(overview?.mcps).map((account) => ({ account, ...accountState(account, { waits }), use: lastUseOf(account.id, uses) }))
    .filter((b) => b.use && (b.state === 'signin' || b.state === 'key'));
}

/* ---------- agents (overview.agentKeys) ---------- */

/** An agent that used Loop in the last 3 minutes is at work. */
export const isAtWork = (agent) => agent?.enabled !== false && Date.now() - (Date.parse(agent?.lastSeenAt || '') || 0) < 180000;

/** What an agent does: "Uses Doop Design now", "Yesterday", "Off", "Not used yet". */
export function doingOf(agent, overview, apps = null) {
  if (agent.enabled === false) return 'Off';
  if (isAtWork(agent)) {
    const last = usesOf(overview).filter((u) => u.agentId === agent.id).sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0];
    if (last && Date.now() - Date.parse(last.at) < 180000) {
      const account = arr(overview?.mcps).find((m) => m.id === last.connectionId);
      const app = apps ? appOf(apps, last.connectionId) : null;
      if (app || account) return `Uses ${app?.name || appName(account)} now`;
    }
    return 'At work now';
  }
  return when(agent.lastSeenAt) || 'Not used yet';
}

/** An agent that did not say its name. (The server writes "MCP Client".) */
const agentName = (a) => text(a.name).replace(/^MCP Client(?= \(\d+\)$|$)/i, 'An agent');

/** The agents: the ones at work first, then the one that worked last. Each is an agentKeys row with `now` and `doing`. */
export function agentsOf(overview) {
  return arr(overview?.agentKeys).map((a) => ({ ...a, name: agentName(a), now: isAtWork(a), doing: doingOf(a, overview) }))
    .sort((a, b) => (b.enabled !== false) - (a.enabled !== false) || b.now - a.now || (Date.parse(b.lastSeenAt || '') || 0) - (Date.parse(a.lastSeenAt || '') || 0) || text(a.name).localeCompare(text(b.name)));
}

/** Programs that opened Loop in the last days and have no agent yet (their sign-in did not finish). */
const LATELY = 3 * 86400000;
export const loosePrograms = (overview) => arr(overview?.agents).filter((p) => !p.agentId && (!p.lastSeenAt || Date.now() - Date.parse(p.lastSeenAt) < LATELY)).map((p) => ({ ...p, name: agentName(p) }));

/**
 * Can this agent use this account? The same rule as the server: its profile, its list of apps, the account that it must
 * use, and who may use the key. (Not what each tool asks; an account that is off is off for all agents.)
 * `sets` = the answer of GET /api/access-sets, for an agent that has a set of its own.
 */
export function canUse(agent, account, sets = null) {
  if (!agent || !account || agent.enabled === false || agent.modules?.connections === false) return false;
  if (!isGeneral(agent.profile) && !arr(account.profiles).includes(agent.profile)) return false;
  if (Array.isArray(agent.allowedConnections) && !agent.allowedConnections.includes(account.id)) return false;
  const choice = text(agent.accountChoice?.[account.serviceKey]);
  if (account.explicitAgentsOnly ? choice !== account.id : choice && choice !== '*' && choice !== account.id) return false;
  const who = account.credential;
  if (who?.mode === 'unknown') return false; // a rule that this Loop cannot read lets nobody use it
  if (who?.mode === 'bot_dedicated' && who.holder !== `agent:${agent.id}`) return false;
  if (who?.mode === 'person_own' && agent.noPersonalCredentials === true) return false;
  const set = agent.accessSet ? arr(sets).find((s) => s.id === agent.accessSet) : null;
  return set?.kind !== 'custom' || arr(set.connections?.[account.id]).length > 0 || arr(set.services?.[account.serviceKey]).length > 0;
}
/** The agents that can use one account of this app. */
export const usersOf = (app, overview, sets = null) => agentsOf(overview).filter((agent) => app.accounts.some((account) => canUse(agent, account, sets)));

/** The Memory switch of an agent. */
export const memoryOn = (agent) => Boolean(agent) && agent.memoryOff !== true && agent.memoryAccess !== 'none' && agent.modules?.memory !== false;

/* ---------- computers (overview.connectDevices) ---------- */

export const computersOf = (overview) => arr(overview?.connectDevices);
/** The id of the computer that this agent signed in on, or ''. */
export const computerOf = (agent) => /^paired:(dev_[a-f0-9]{16}):/.exec(text(agent?.oauthClientId))?.[1] || '';
/** The apps that run on this computer. */
export const appsOn = (computerId, apps) => apps.filter((app) => app.accounts.some((a) => a.computerAccount?.deviceId === computerId));
