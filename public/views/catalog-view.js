// The Catalog (#catalog): a full page of services that the owner can add, and the steps to add one.
// Doop page yV8KnCGTrS frames B2 to B4: app tiles that open in place, the hubs, and "Add your own".
//   #catalog                     the list: the apps, the two hubs, "Add your own"
//   #catalog/<id>                install one service (a key for composio and treg, a sign-in for the others)
//   #catalog/apps/<hub>          the apps in a Composio account
//   #catalog/apps/<hub>/<app>    add one of those apps as its own connection
//   #catalog?show=memory         the list with one group: All, Apps, Hubs or Memory (flow M)
// The server routes are the same as for the Add connection panel (connection-popup.js).
// Memory (Doop flow M, frames M1 to M4): Loop Memory, the memory apps (category "memory") and any other connection
// with a search and a save tool. An app opens in place with "Use it as memory for" General or one profile.

import { esc } from '../core/utils.js';
import { loaderHtml, startLoaders } from '../catalog-loader.js';
import { bankOf, choicesHtml, notesLine, notesOf, scopeConnId, scopeName, scopesOf, scopesText, scopesUsing, sharedMemoryNote, testScope, useForScope } from './memory-scopes.js';

const LOGOS = new Set(['cloudflare', 'composio', 'github', 'gmail', 'google', 'googlecalendar', 'googledrive', 'hubspot', 'linear', 'linkedin', 'notion', 'postiz', 'sentry', 'slack', 'stripe', 'supabase', 'tiktok', 'treg', 'vercel', 'x', 'youtube']);
const logoUrl = (key) => (LOGOS.has(key) ? `/catalog-logos/${key}.svg` : '');

const HUBS = {
  composio: {
    name: 'Composio', line: '1,500+ apps for work', lead: 'One key gives your agents 1,500+ apps.', more: '+1,500',
    chips: ['gmail', 'googlecalendar', 'slack', 'notion'], allChips: ['gmail', 'googlecalendar', 'slack', 'notion', 'github', 'hubspot'],
    keyLabel: 'Project API key', placeholder: 'ak_…', keyPage: 'https://platform.composio.dev',
    safe: 'Encrypted in your Vault. Agents never see it.', hint: 'Use a project key. It starts with ak_.',
  },
  treg: {
    name: 'treg', line: '4,100+ live APIs: social, SEO, media', lead: 'One key gives your agents 4,100+ live APIs.', more: '+4,100',
    chips: ['x', 'tiktok', 'youtube', 'linkedin'], allChips: ['x', 'tiktok', 'youtube', 'linkedin'],
    keyLabel: 'API key', placeholder: 'treg_…', keyPage: 'https://treg.to',
    safe: 'Encrypted in your Vault. Calls can cost money.', hint: 'Copy the key from your treg account.',
  },
};

// The short line of an app (its tile and its open panel).
const APPS = {
  linear: ['Issues and projects', 'Your agents find and update issues', 'They read projects and cycles'],
  notion: ['Pages and databases', 'Your agents read and write pages', 'They search your databases'],
  github: ['Code and pull requests', 'Your agents read your code', 'They work with pull requests and issues'],
  stripe: ['Customers and payments', 'Your agents find customers and payments', 'They read invoices and subscriptions'],
  supabase: ['Databases and logs', 'Your agents query your databases', 'They read your logs'],
  vercel: ['Deployments and domains', 'Your agents see your deployments', 'They read your domains'],
  sentry: ['Errors and releases', 'Your agents read your errors', 'They see your releases'],
  cloudflare: ['Workers and DNS', 'Your agents work with your Workers', 'They read your DNS records'],
  google: ['Gmail, Calendar, Drive', 'Your agents read Gmail and Calendar', 'They find files in Drive'],
};

const POPULAR = [
  { app: 'gmail', name: 'Gmail', detail: 'Read and send email', verb: 'read and send email' },
  { app: 'googlecalendar', name: 'Google Calendar', detail: 'Events and free time', verb: 'read events and find free time' },
  { app: 'slack', name: 'Slack', detail: 'Messages and channels', verb: 'read and send messages' },
  { app: 'notion', name: 'Notion', detail: 'Pages and databases', verb: 'read and write pages' },
  { app: 'hubspot', name: 'HubSpot', detail: 'Contacts and deals', verb: 'work with contacts and deals' },
  { app: 'googledrive', name: 'Google Drive', detail: 'Files and folders', verb: 'find and read files' },
];

const ICON = {
  search: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  key: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="15.5" cy="8.5" r="5"/><path d="m12 12-8 8v1h4v-3h3v-3h2"/></svg>',
  lock: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/></svg>',
  dot: '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 4.5 4.5L19 7"/></svg>',
  shield: '<svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 5 6v5c0 4.5 3 7.8 7 10 4-2.2 7-5.5 7-10V6z"/><path d="m9 12 2 2 4-4"/></svg>',
  grid: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="4" y="4" width="6" height="6" rx="1.2"/><rect x="14" y="4" width="6" height="6" rx="1.2"/><rect x="4" y="14" width="6" height="6" rx="1.2"/><path d="M17 14v6M14 17h6"/></svg>',
  brain: '<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4.3a2.6 2.6 0 0 0-4.7 1.2A2.8 2.8 0 0 0 3.8 10a2.8 2.8 0 0 0 1.5 4.5 2.6 2.6 0 0 0 4.7 1.2z"/><path d="M10 4.3a2.6 2.6 0 0 1 4.7 1.2 2.8 2.8 0 0 1 1.5 4.5 2.8 2.8 0 0 1-1.5 4.5 2.6 2.6 0 0 1-4.7 1.2z"/><path d="M10 4.3v11.4"/></svg>',
};

export const catalogPillHtml = (extra = '') => `<a class="cat-pill ${extra}" href="#catalog">${ICON.grid}<span>Catalog</span></a>`;

// The styles of these pages and of the Catalog pill on Home. A <link> keeps the strict style-src 'self' policy.
if (typeof document !== 'undefined' && !document.getElementById('catalog-css')) {
  const link = document.createElement('link');
  link.id = 'catalog-css';
  link.rel = 'stylesheet';
  link.href = '/catalog.css';
  document.head.appendChild(link);
}

let deps = null;
let view = null; // { root, parts, path, data, error }
// A step that must stay when the page is drawn again: checking, wrong, done, waiting.
const jobs = new Map();
// A step that ended does not come back. A check or a sign-in that still runs does.
function dropEndedSteps(keep = null) {
  for (const [key, job] of jobs) {
    if (key !== keep && job.step !== 'waiting' && job.step !== 'checking') jobs.delete(key);
  }
}
let pollTimer = null;
let search = { text: '', apps: [], hubId: '' };
let searchTimer = null;
let listening = false;
let signingIn = false;
// The app tile that is open under the tiles (frame B3), and "See all" of the app tiles.
let picked = '';
let allApps = false;
// Who signs in to the open app tile (frame B3): "me" here, or "link" for someone else (a Connect Link).
let appWho = 'me';
// The group that the list shows (pills under the search), and the open memory row (frames M2 to M4).
const SHOWS = ['all', 'apps', 'hubs', 'memory'];
let show = 'all';
const OTHER = 'memory-other';
// The scope that a link names (#catalog?show=memory&scope=<profile>): the first choice of "Use it as memory for".
let memScopeHint = '';
const freshMemPick = () => ({
  scope: memScopeHint && scopesOf(view?.data?.memory?.profileRecords).includes(memScopeHint) ? memScopeHint : 'all',
  who: 'me', fresh: false, account: '', status: null, busy: false,
});
let memPick = { scope: 'all', who: 'me', fresh: false, account: '', status: null, busy: false };
// The tiles that show before "See all".
const TILES_SHOWN = 8;
const CHEV = '<svg class="cat-line-c" width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 5l5 5-5 5"/></svg>';
// "Ask an agent": one prompt that the owner pastes into an agent that has Loop.
const ASK_PROMPT = 'Add a new connection to my Loop. Ask me which service I want, then set it up with Loop and tell me when it works.';

const hashParts = () => String(location.hash || '').replace(/^#\/?/, '').split('?')[0].split('/').slice(1).filter(Boolean)
  .map((s) => { try { return decodeURIComponent(s); } catch { return s; } });
const onCatalog = () => /^#\/?catalog(?=$|[/?])/i.test(location.hash);
const enc = encodeURIComponent;
const connHref = (id) => (id ? `#connections?conn=${enc(id)}` : '#home');
const appsHref = (hubId, app = '') => `#catalog/apps/${enc(hubId)}${app ? `/${enc(app)}` : ''}`;

function safeSignInUrl(raw) {
  try {
    const u = new URL(String(raw || ''));
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    return u.protocol === 'https:' || (u.protocol === 'http:' && local) ? u.href : '';
  } catch {
    return '';
  }
}

// A browser blocks a new tab that opens after a wait, so the tab opens at the click and gets its address later.
function openTab() {
  const tab = window.open('', '_blank');
  if (tab) tab.opener = null;
  return {
    go(url) { if (tab && !tab.closed) tab.location.replace(url); },
    close() { if (tab && !tab.closed) tab.close(); },
  };
}

function tile(key, name, cls = '') {
  const url = logoUrl(key);
  return `<span class="cat-tile ${cls}">${url ? `<img src="${url}" alt="">` : `<span>${esc(String(name || '?').slice(0, 1).toUpperCase())}</span>`}</span>`;
}
const chips = (keys) => keys.map((k) => tile(k, k, 'is-chip')).join('');

/* ---------- data ---------- */

const hubOf = (mcps, provider) => (mcps || []).find((m) => m.isHubParent && m.hubProvider === provider && m.enabled !== false) || null;
const needsSignIn = (m) => Boolean(m?.authRequired || m?.readiness?.action === 'sign_in');

async function loadData() {
  const { api } = deps;
  // Memory with pinned=true: the config, the profiles and the connections with memory tools, without every note.
  const [catalog, list, memory] = await Promise.all([api('/api/catalog'), api('/api/mcps'), api('/api/memory?pinned=true').catch(() => null)]);
  return { items: catalog?.items || [], mcps: list?.mcps || [], memory };
}

async function loadHubApps(hubId, query = '', limit = 100) {
  const qs = new URLSearchParams({ limit: String(limit), ...(query ? { q: query } : {}) });
  return deps.api(`/api/mcps/${enc(hubId)}/hub/apps?${qs}`);
}

/* ---------- screens ---------- */

function listHtml() {
  return `<section class="cat cat-list cat-v2">
    <nav class="cat-crumb" aria-label="Back"><a href="#home">Home</a><span aria-hidden="true">›</span></nav>
    <h1 class="cat-page-t">Catalog</h1>
    <p class="cat-intro">Add an app, an API or a server. Loop picks the best way to connect it.</p>
    <label class="cat-find">${ICON.search}<input type="search" id="cat-q" placeholder="Search apps and APIs" aria-label="Search apps and APIs" autocomplete="off" value="${esc(search.text)}"><span class="cat-find-n" id="cat-count"></span></label>
    <div id="cat-results">${resultsHtml()}</div>
  </section>`;
}

function rowHtml({ href, key, name, detail, act = '', inLoop = false, button = '' }) {
  const tail = inLoop ? '<span class="cat-in">In Loop</span>' : act ? `<span class="cat-act">${esc(act)}</span>` : '<span class="cat-chev" aria-hidden="true">›</span>';
  const inner = `${key === '+' ? '<span class="cat-tile"><span>+</span></span>' : tile(key, name)}<span class="cat-name"><b>${esc(name)}</b><span>${esc(detail)}</span></span>${tail}`;
  return button
    ? `<button type="button" class="cat-row" ${button}>${inner}</button>`
    : `<a class="cat-row" href="${href}">${inner}</a>`;
}

function appRow(hubId, app, children) {
  const child = (children || []).find((c) => String(c.hubApp || '').toLowerCase() === app.app);
  const popular = POPULAR.find((p) => p.app === app.app);
  return rowHtml({
    href: child ? connHref(child.id) : appsHref(hubId, app.app),
    key: app.app,
    name: popular?.name || app.name || app.app,
    detail: app.signedIn ? 'Signed in · not on Home' : popular?.detail || String(app.description || '').slice(0, 80),
    act: 'Add',
    inLoop: Boolean(child),
  });
}

// The kind and the way in, as a tile says it: "MCP · sign in", "Added".
const signsIn = (item) => item.auth === 'oauth' || item.auth === 'google';
const connOf = (item, mcps) => (item.connected ? (mcps || []).find((m) => m.url === item.url) || null : null);

// One app (frame B2): a click opens it in place under the tiles, or opens it on Home when it is in Loop.
function appTile(item, mcps) {
  const conn = connOf(item, mcps);
  const sub = item.connected ? 'Added' : item.available === false ? 'Not on this Loop' : signsIn(item) ? 'MCP · sign in' : 'MCP · key';
  const inner = `${tile(item.id, item.name)}<span class="cat-tl-t"><b>${esc(item.name)}</b><span class="${item.connected ? 'is-ok' : ''}">${esc(sub)}</span></span>`;
  if (item.connected) return `<a class="cat-tl" href="${connHref(conn?.id)}">${inner}</a>`;
  return `<button type="button" class="cat-tl${picked === item.id ? ' is-on' : ''}" data-cat-pick="${esc(item.id)}" aria-expanded="${picked === item.id}">${inner}</button>`;
}

// A Composio app that matches the search: it opens the Composio page of that app.
function hubAppTile(hubId, app, children) {
  const child = (children || []).find((c) => String(c.hubApp || '').toLowerCase() === app.app);
  const name = POPULAR.find((p) => p.app === app.app)?.name || app.name || app.app;
  return `<a class="cat-tl" href="${child ? connHref(child.id) : appsHref(hubId, app.app)}">${tile(app.app, name)}<span class="cat-tl-t"><b>${esc(name)}</b><span class="${child ? 'is-ok' : ''}">${child ? 'Added' : 'Composio · sign in'}</span></span></a>`;
}

// The open tile (frame B3): the account name, where it runs, and the sign-in.
function pickHtml(item) {
  if (!item) return '';
  const what = APPS[item.id]?.[0] || item.description || '';
  if (item.available === false) {
    return `<div class="cat-open" id="cat-pick">
      <div class="cat-open-h">${tile(item.id, item.name, 'is-big')}<span><b>${esc(item.name)}</b><span>${esc(what)}</span></span></div>
      <p class="cat-open-note">${esc(item.reason || `${item.name} is not available on this Loop.`)}</p>
      <div class="cat-open-acts"><button type="button" class="btn sm ghost" data-cat-pick-x>Close</button></div>
    </div>`;
  }
  const link = appWho === 'link';
  return `<form class="cat-open" id="cat-pick" data-cat-pick-form="${esc(item.id)}" novalidate>
    <div class="cat-open-h">${tile(item.id, item.name, 'is-big')}<span><b>${esc(item.name)}</b><span>MCP server · ${signsIn(item) ? `sign in with ${esc(item.name)}` : 'a key'}${what ? ` · ${esc(what)}` : ''}</span></span></div>
    <div class="cat-open-row"><span>Who signs in?</span><span class="rv-seg" role="radiogroup" aria-label="Who signs in?">${WHO.map(([v, t]) => `<button type="button" role="radio" class="rv-seg-b" data-cat-app-who="${v}" aria-checked="${appWho === v}">${t}</button>`).join('')}</span></div>
    <label class="cat-open-row"><span>${link ? 'Whose account?' : 'Name the account'}</span><input type="text" id="cat-acct" maxlength="60" placeholder="${link ? 'Alex' : 'Work'}" autocomplete="off" aria-label="${link ? 'Whose account (you can leave it empty)' : 'Name the account (you can leave it empty)'}"></label>
    <div class="cat-open-row"><span>Where it runs</span><b>Loop</b></div>
    <p class="cat-open-note">${link
      ? `Loop makes a Connect Link. The person who has the account ${signsIn(item) ? 'signs in with it' : 'pastes their key with it'}; you never see their password${signsIn(item) ? '' : ' or key'}.`
      : 'On Loop, it works when your computers are off.'}</p>
    <div class="cat-open-acts">
      <button type="submit" class="btn fill">${link ? 'Make the link' : signsIn(item) ? `Sign in with ${esc(item.name)}` : `Add ${esc(item.name)}`}</button>
      <button type="button" class="btn ghost" data-cat-pick-x>Cancel</button>
    </div>
  </form>`;
}

// A hub (frame B2): one row with its reach, its place and its state.
function hubLineHtml(id, mcps) {
  const h = HUBS[id];
  const hub = hubOf(mcps, id);
  const [cls, state] = !hub ? ['', 'Install'] : needsSignIn(hub) ? ['warn', 'Sign in'] : ['ok', 'Added'];
  const href = !hub ? `#catalog/${id}` : needsSignIn(hub) ? connHref(hub.id) : id === 'composio' ? appsHref(hub.id) : connHref(hub.id);
  return `<a class="cat-line" href="${href}">${tile(id, h.name)}<span class="cat-line-n">${esc(h.name)}</span><span class="cat-line-m">${esc(h.line)}</span>
    <span class="cat-line-w">${hub ? 'Loop' : ''}</span><span class="cat-line-s${cls ? ` is-${cls}` : ''}">${cls ? `<span class="rv-dot is-${cls}" aria-hidden="true"></span>` : ''}${esc(state)}</span>${CHEV}</a>`;
}

// Memory (frame M1): one row for Loop Memory, one for each memory app, and one for any other connection. Each row
// says how the app keeps notes and where it is in use.
const memItems = () => (view.data.items || []).filter((i) => i.category === 'memory');
const memRecords = () => view.data.memory?.profileRecords || [];
const memConfig = () => view.data.memory?.config || { mode: 'local' };
const baseUrl = (u) => String(u || '').replace(/\/+$/, '');
// The same rule as the server (lib/catalog-routes.mjs connectionOfCatalogItem): the address of the item, or a path under it.
function matchesItem(item, conn) {
  try {
    const a = new URL(item.url);
    const b = new URL(conn.url);
    const base = a.pathname.replace(/\/+$/, '');
    return a.origin === b.origin && (b.pathname.replace(/\/+$/, '') === base || b.pathname.startsWith(`${base}/`));
  } catch {
    return false;
  }
}
const connsOfItem = (item) => (view.data.mcps || []).filter((m) => typeof m.url === 'string' && matchesItem(item, m));
// Hindsight keeps a bank for each scope in its address (/mcp/loop-<profile>/).
const bankConnOf = (item, scope) => connsOfItem(item).find((m) => baseUrl(m.url) === `${baseUrl(item.url)}/${bankOf(scope)}`) || null;
const hasBanks = (item) => item?.memory?.banks === 'path';
const memWhat = (item) => (hasBanks(item) ? 'A memory bank for each profile' : 'One memory for your account');
const lineState = (cls, text) => `<span class="cat-line-s${cls ? ` is-${cls}` : ''}">${cls ? `<span class="rv-dot is-${cls}" aria-hidden="true"></span>` : ''}${esc(text)}</span>`;

function loopMemLineHtml() {
  const cfg = memConfig();
  const loopIn = cfg.mode === 'off' ? [] : scopesUsing(cfg, memRecords(), '');
  const state = cfg.mode === 'off' ? lineState('warn', 'Memory is off') : loopIn.length ? lineState('ok', `In use · ${scopesText(loopIn, memRecords())}`) : lineState('', '');
  return `<a class="cat-line" href="#memory"><span class="cat-tile is-icon">${ICON.brain}</span><span class="cat-line-n">Loop Memory</span><span class="cat-line-m">Built in · notes with kinds and tags</span>
    <span class="cat-line-w"></span>${state}${CHEV}</a>`;
}

function memLineHtml(item) {
  const used = Array.isArray(item.memoryInUse) ? item.memoryInUse : [];
  const state = used.length ? lineState('ok', `In use · ${scopesText(used, memRecords())}`) : item.connected ? lineState('ok', 'Connected') : lineState('', '');
  const on = picked === item.id;
  return `<button type="button" class="cat-line${on ? ' is-on' : ''}" data-cat-pick="${esc(item.id)}" aria-expanded="${on}">${tile(item.id, item.name)}<span class="cat-line-n">${esc(item.name)}</span><span class="cat-line-m">${esc(memWhat(item))}</span>
    <span class="cat-line-w"></span>${state}${CHEV}</button>`;
}

function otherLineHtml() {
  const on = picked === OTHER;
  return `<button type="button" class="cat-line${on ? ' is-on' : ''}" data-cat-pick="${OTHER}" aria-expanded="${on}"><span class="cat-tile"><span>+</span></span><span class="cat-line-n">Other memory app</span><span class="cat-line-m">Any connection with search and save tools</span>
    <span class="cat-line-w"></span>${lineState('', '')}${CHEV}</button>`;
}

// "Use it as memory for": General and each profile; a select when there are many.
function memScopeHtml() {
  const records = memRecords();
  const scopes = scopesOf(records);
  if (scopes.length <= 5) {
    return `<span class="rv-seg" role="radiogroup" aria-label="Use it as memory for">${scopes.map((s) => `<button type="button" role="radio" class="rv-seg-b" data-cat-mem-scope="${esc(s)}" aria-checked="${memPick.scope === s}">${esc(scopeName(s, records))}</button>`).join('')}</span>`;
  }
  return `<select class="cat-sel" data-cat-mem-scope-sel aria-label="Use it as memory for">${scopes.map((s) => `<option value="${esc(s)}" ${memPick.scope === s ? 'selected' : ''}>${esc(scopeName(s, records))}</option>`).join('')}</select>`;
}

// The name of what a scope uses now: an app, or Loop Memory.
function usesNow(scope) {
  const cur = scopeConnId(memConfig(), scope);
  return cur ? (view.data.mcps || []).find((m) => m.id === cur)?.name || 'another app' : 'Loop Memory';
}

// What the scope uses now, and what happens to its notes (HTML).
function memNowHtml(scope, have, appName) {
  const cfg = memConfig();
  if (cfg.mode === 'off') return 'Memory is off for all agents. <a href="#memory">Turn it on in Memory</a> first.';
  const cur = scopeConnId(cfg, scope);
  const now = usesNow(scope);
  if (cur && have && cur === have.id) return `<b>Now:</b> ${esc(now)}. Loop checks it again and runs one search.`;
  if (cur) return `<b>Now:</b> ${esc(now)}. ${esc(appName)} takes its place; ${esc(now)} stays a connection.`;
  const n = notesOf(memRecords(), scope);
  return n
    ? `<b>Now:</b> Loop Memory, ${n} note${n === 1 ? '' : 's'}. They stay in Loop, and its agents still get the pinned ones.`
    : '<b>Now:</b> Loop Memory. Pinned Loop notes still reach its agents.';
}

// The connection that a memory app already has for the chosen scope: its bank, or an account.
function memExisting(item) {
  if (hasBanks(item)) return bankConnOf(item, memPick.scope);
  if (memPick.fresh) return null;
  const accounts = connsOfItem(item);
  return accounts.find((m) => m.id === memPick.account) || accounts[0] || null;
}

const WHO = [['me', 'Me'], ['link', 'Someone else']];
const whoHtml = () => `<div class="cat-open-row"><span>Who signs in?</span><span class="rv-seg" role="radiogroup" aria-label="Who signs in?">${WHO.map(([v, t]) => `<button type="button" role="radio" class="rv-seg-b" data-cat-mem-who="${v}" aria-checked="${memPick.who === v}">${t}</button>`).join('')}</span></div>
  ${memPick.who === 'link' ? '<p class="cat-open-note">Loop makes a Connect Link. The person who has the account signs in with it; you never see their password.</p>' : ''}`;

// A memory app, open in place (frame M2): the scope, who signs in, the bank or the account, and what changes.
function memPickHtml(item) {
  const records = memRecords();
  const scope = memPick.scope;
  const sname = scopeName(scope, records);
  const off = memConfig().mode === 'off';
  const have = memExisting(item);
  const accounts = hasBanks(item) ? [] : connsOfItem(item);
  const signedOut = Boolean(have && needsSignIn(have));
  const inUse = Boolean(have && scopeConnId(memConfig(), scope) === have.id);
  const what = hasBanks(item)
    ? `${sname} gets its own bank, ${bankOf(scope)}. Its agents save and find notes there.`
    : `${sharedMemoryNote(item.name)} Agents in ${sname} save and find notes there.`;
  const account = have
    ? (hasBanks(item)
      ? `<div class="cat-open-row"><span>Bank</span><b>${esc(have.name)}${signedOut ? ' · signed out' : ''}</b></div>`
      : `<div class="cat-open-row"><span>Account</span>${accounts.length > 1
        ? `<select class="cat-sel" data-cat-mem-acct aria-label="Account">${accounts.map((m) => `<option value="${esc(m.id)}" ${m.id === have.id ? 'selected' : ''}>${esc(m.name)}${needsSignIn(m) ? ' (signed out)' : ''}</option>`).join('')}</select>`
        : `<b>${esc(have.name)}${signedOut ? ' · signed out' : ''}</b>`}</div>`)
    : `${whoHtml()}${hasBanks(item) ? '' : `<label class="cat-open-row"><span>Name the account</span><input type="text" id="cat-acct" maxlength="60" placeholder="Work" autocomplete="off" value="${esc(memPick.label || '')}" aria-label="Name the account (you can leave it empty)"></label>`}`;
  const label = inUse && !signedOut ? 'Check and test' : have ? (signedOut ? 'Sign in and use' : 'Use as memory') : memPick.who === 'link' ? 'Make the link' : 'Sign in and use';
  return `<form class="cat-open" id="cat-pick" data-cat-mem-form="${esc(item.id)}" novalidate>
    <div class="cat-open-h">${tile(item.id, item.name, 'is-big')}<span><b>${esc(item.name)}</b><span>${esc(memWhat(item))}</span></span></div>
    <div class="cat-open-row"><span>Use it as memory for</span>${memScopeHtml()}</div>
    ${account}
    <p class="cat-open-note">${esc(what)}</p>
    <p class="cat-open-note">${memNowHtml(scope, have, item.name)}</p>
    <div class="cat-open-acts">
      <button type="submit" class="btn fill" ${off || memPick.busy ? 'disabled' : ''}>${label}</button>
      ${!hasBanks(item) && have ? '<button type="button" class="btn ghost" data-cat-mem-new>Another account</button>' : ''}
      <button type="button" class="btn ghost" data-cat-pick-x>Cancel</button>
    </div>
  </form>`;
}

// "Other memory app": the connections with a search and a save tool, the same choices as on the Memory page.
function otherPickHtml() {
  const conns = view.data.memory?.selectableConnections || [];
  return `<div class="cat-open" id="cat-pick">
    <div class="cat-open-h"><span class="cat-tile is-big"><span>+</span></span><span><b>Other memory app</b><span>A connection of yours with a search tool and a save tool</span></span></div>
    <div class="cat-open-row"><span>Use it as memory for</span>${memScopeHtml()}</div>
    ${choicesHtml({ scope: memPick.scope, config: memConfig(), conns, records: memRecords(), status: memPick.status, busy: memPick.busy, inCatalog: true })}
    <div class="cat-open-acts"><button type="button" class="btn ghost" data-cat-own="add">Add an MCP server</button><button type="button" class="btn ghost" data-cat-pick-x>Close</button></div>
  </div>`;
}

function memoryGroupHtml(q, hit) {
  const items = memItems();
  const general = !q || hit('memory remember notes loop memory');
  const list = general ? items : items.filter((i) => hit(i.id, i.name, i.description || '', (i.keywords || []).join(' ')));
  if (!general && !list.length) return { html: '', n: 0 };
  const rows = [
    general ? loopMemLineHtml() : '',
    ...list.map((i) => memLineHtml(i) + (picked === i.id ? memPickHtml(i) : '')),
    general ? otherLineHtml() + (picked === OTHER ? otherPickHtml() : '') : '',
  ].join('');
  const n = list.length + (general ? 2 : 0);
  const hint = memScopeHint && memScopeHint !== 'all' && scopesOf(memRecords()).includes(memScopeHint) ? `Choose one for ${scopeName(memScopeHint, memRecords())}.` : '';
  return { html: `${groupHead('Memory', n, hint || 'Where agents keep notes. Each profile uses one.')}<div class="cat-lines">${rows}</div>`, n };
}

// "Add your own" (frame B2): each row opens the add form on its own tab, or copies a prompt for an agent.
function ownRowsHtml() {
  const rows = [
    ['add', 'MCP server', 'Paste its address'],
    ['api', 'API with a key', 'Paste a base address and a key'],
    deps.canAddLocal?.() ? ['local', 'Command on a computer', 'A local server that runs on one computer'] : null,
    deps.canImportFromMac?.() ? ['agents', 'From your agents', 'Read the servers in the setups of the agents on this computer'] : null,
    ['ask', 'Ask an agent', 'Copy one prompt; your agent sets it up'],
  ].filter(Boolean);
  return `<div class="cat-own">${rows.map(([key, name, detail]) => `<button type="button" class="cat-line is-own" ${key === 'ask' ? 'data-cat-ask' : `data-cat-own="${key}"`}>
    <span class="cat-own-i" aria-hidden="true">${key === 'ask' ? '✦' : key === 'local' ? '›_' : key === 'api' ? ICON.key : key === 'agents' ? '⇣' : '≡'}</span>
    <span class="cat-line-n">${esc(name)}</span><span class="cat-line-m">${esc(detail)}</span>${CHEV}</button>`).join('')}</div>`;
}

const groupHead = (title, n, note, right = '') => `<div class="cat-gh"><h2>${esc(title)}</h2>${n === '' ? '' : `<span class="cat-gh-n">${esc(n)}</span>`}${note ? `<span class="cat-gh-note">${esc(note)}</span>` : ''}${right ? `<span class="cat-gh-r">${right}</span>` : ''}</div>`;

// The pills under the search (frame M1): All, Apps, Hubs, Memory, each with its count for the search.
const SHOW_LABEL = { all: 'All', apps: 'Apps', hubs: 'Hubs', memory: 'Memory' };
const showPillsHtml = (counts) => `<div class="rv-pills cat-show" role="group" aria-label="Show">${SHOWS.map((s) => `<button type="button" class="rv-pill" data-cat-show="${s}" aria-pressed="${show === s}">${SHOW_LABEL[s]}${s === 'all' ? '' : ` <span class="rv-pill-n">${counts[s]}</span>`}</button>`).join('')}</div>`;

function resultsHtml() {
  const { items, mcps } = view.data;
  const q = search.text.trim().toLowerCase();
  const hit = (...words) => !q || words.join(' ').toLowerCase().includes(q);
  const want = (group) => show === 'all' || show === group;
  const hubIds = Object.keys(HUBS).filter((id) => hit(id, HUBS[id].name, HUBS[id].line, HUBS[id].allChips.join(' ')));
  // The memory apps are rows in the Memory group, not app tiles.
  const apps = items.filter((i) => !i.hubProvider && i.category !== 'memory' && hit(i.id, i.name, i.description || '', APPS[i.id]?.[0] || '', (i.keywords || []).join(' ')));
  const composio = hubOf(mcps, 'composio');
  const inHub = q && composio && search.hubId === composio.id ? search.apps : [];
  const memory = memoryGroupHtml(q, hit);
  const counts = { apps: apps.length + inHub.length, hubs: hubIds.length, memory: memory.n };
  const cut = !q && !allApps && show === 'all' && apps.length > TILES_SHOWN + 1;
  const shown = cut ? apps.slice(0, TILES_SHOWN) : apps;
  const pickedItem = apps.find((i) => i.id === picked) || null;
  const tiles = [...shown.map((i) => appTile(i, mcps)), ...inHub.map((a) => hubAppTile(composio.id, a, search.children))];
  const appsHtml = want('apps') && tiles.length ? `
    ${groupHead('Apps', q || show === 'apps' ? counts.apps : '', 'Sign in once; your agents use it', cut ? '<button type="button" class="cat-gh-a" data-cat-all-apps>See all</button>' : '')}
    <div class="cat-tiles">${tiles.join('')}</div>
    ${pickHtml(pickedItem)}` : '';
  const hubsHtml = want('hubs') && hubIds.length ? `
    ${groupHead('Hubs', hubIds.length, 'Many apps through one connection')}
    <div class="cat-lines">${hubIds.map((id) => hubLineHtml(id, mcps)).join('')}</div>` : '';
  const count = (want('apps') ? counts.apps : 0) + (want('hubs') ? counts.hubs : 0) + (want('memory') ? counts.memory : 0);
  const own = want('apps');
  return `${showPillsHtml(counts)}<span hidden data-cat-n="${count}"></span>
    ${appsHtml}${hubsHtml}${want('memory') ? memory.html : ''}
    ${q && !count ? `<p class="cat-none">Nothing matches “${esc(search.text.trim())}”.${composio || !want('apps') ? '' : ' Install Composio to search 1,500+ apps.'}</p>` : ''}
    ${own ? `${groupHead('Add your own', '', q && count ? 'Not in the list?' : '')}${ownRowsHtml()}` : ''}`;
}

const head = (title, lead) => `<h1 class="cat-h">${esc(title)}</h1><p class="cat-lead">${lead}</p>`;

function keyFormHtml(id, job) {
  const h = HUBS[id];
  const wrong = job?.step === 'wrong';
  return `<form class="cat-panel ph-no-record ph-no-capture" id="cat-key-form" novalidate>
    <div class="cat-lbl"><label for="cat-key">${esc(h.keyLabel)}</label><a href="${h.keyPage}" target="_blank" rel="noopener noreferrer">Get a key ↗</a></div>
    <div class="cat-input${wrong ? ' is-wrong' : ''}">${ICON.key}<input type="password" id="cat-key" placeholder="${esc(h.placeholder)}" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" data-protonpass-ignore="true" spellcheck="false"${wrong ? ' aria-invalid="true"' : ''}></div>
    ${wrong ? `<p class="cat-hint is-wrong">${esc(h.hint)}</p>` : ''}
    ${id === 'treg' ? `<details class="cat-more"><summary><span>Spend limit for each call</span><span class="cat-val">Not set</span></summary>
      <div class="cat-input"><span>USD</span><input type="number" id="cat-cost" step="0.01" min="0.01" max="100" placeholder="0.05" aria-label="Spend limit for each call in USD"></div></details>` : ''}
    <button type="submit" class="cat-cta">${wrong ? 'Try again' : 'Install'}</button>
    ${wrong ? '' : `<p class="cat-safe">${ICON.lock}<span>${esc(h.safe)}</span></p>`}
  </form>`;
}

const signInLine = (wrong) => `<p class="cat-alt">${wrong ? 'No project key?' : 'No key?'} <button type="button" data-cat-composio-signin>Sign in with Composio</button></p>`;

function hubInstallHtml(id) {
  const h = HUBS[id];
  const job = jobs.get(view.path);
  const mark = { logo: logoUrl(id), letter: h.name };
  if (job?.step === 'checking') {
    return `<section class="cat cat-flow">${loaderHtml({ ...mark, state: 'loading', size: 'lg' })}
      ${head('Checking your key', `Loop asks ${esc(h.name)} if the key works.`)}
      <p class="cat-note">Nothing is saved until ${esc(h.name)} says yes.</p></section>`;
  }
  if (job?.step === 'wrong') {
    return `<section class="cat cat-flow">${loaderHtml({ ...mark, state: 'error' })}
      ${head('That key did not work', esc(job.message))}
      ${keyFormHtml(id, job)}
      ${id === 'composio' ? signInLine(true) : ''}</section>`;
  }
  const hub = hubOf(view.data.mcps, id);
  return `<section class="cat cat-flow">${loaderHtml(mark)}
    ${head(`Install ${h.name}`, esc(h.lead))}
    <div class="cat-chips is-center">${chips(h.allChips)}<span class="cat-count">${esc(h.more)}</span></div>
    ${hub ? `<p class="cat-note">${esc(h.name)} is in your Loop already. A new key adds one more account.</p>` : ''}
    ${keyFormHtml(id)}
    ${id === 'composio' ? signInLine(false) : ''}</section>`;
}

// Frame B4: the app, where it runs, and one line that says what Loop waits for. The page updates by itself.
const stepHead = (job, place) => `
  <nav class="cat-crumb" aria-label="Back"><a href="#home">Home</a><span aria-hidden="true">›</span><a href="#catalog">Catalog</a><span aria-hidden="true">›</span></nav>
  <div class="cat-stage-h">${tile(job.key, job.name, 'is-big')}<span><h1 class="cat-page-t">${esc(job.name)}</h1><span class="cat-intro">${job.account ? `${esc(job.account)} · ` : ''}${esc(place)}</span></span></div>`;

const placeOf = (job) => (job.memory ? `memory for ${job.memory.scopeName}` : job.parent ? 'through Composio' : 'on Loop');

function waitingHtml(job) {
  if (job.link) return linkWaitingHtml(job);
  const url = safeSignInUrl(job.url);
  return `<section class="cat cat-list cat-v2 cat-stage">
    ${stepHead(job, placeOf(job))}
    <div class="cat-wait" role="status">
      <span class="cat-spin" aria-hidden="true"></span>
      <span><b>Waiting for you to sign in to ${esc(job.name)}…</b><span>${url ? 'The sign-in is in a new tab. This page updates by itself.' : 'Loop got no sign-in link. Open the connection to finish it.'}</span></span>
    </div>
    <div class="cat-open-acts">
      ${url
        ? `<a class="btn fill" href="${esc(url)}" target="_blank" rel="noopener noreferrer">Open the sign-in</a><button type="button" class="btn" data-cat-copy-signin>Copy the link</button>`
        : `<a class="btn fill" href="${connHref(job.id)}">Open ${esc(job.name)}</a>`}
      ${job.created ? '<button type="button" class="btn ghost" data-cat-cancel>Cancel</button>' : '<a class="btn ghost" href="#home">Finish later</a>'}
    </div>
    ${url ? '<p class="cat-open-note">You can open the link in any browser. You can also close this page: the sign-in finishes the same way.</p>' : ''}
  </section>`;
}

function doneHtml(job) {
  const fresh = !job.shown;
  job.shown = true;
  if (job.hub === 'composio') {
    const loader = loaderHtml({ logo: logoUrl(job.key), letter: job.name, state: 'done', size: 'lg', fresh });
    const five = [['gmail', 'Gmail'], ['googlecalendar', 'Calendar'], ['slack', 'Slack'], ['notion', 'Notion'], ['github', 'GitHub']];
    return `<section class="cat cat-flow">${loader}
      <p class="cat-ok">✓ Installed</p>
      ${head(`${job.name} is in your Loop`, 'Your agents can use it now. Add the apps that you use most.')}
      <div class="cat-five">${five.map(([k, n]) => `<a href="${appsHref(job.id, k)}">${tile(k, n, 'is-big')}<span>${n}</span></a>`).join('')}</div>
      <a class="cat-cta is-narrow" href="${appsHref(job.id)}">Choose apps</a>
      <p class="cat-links"><a href="${connHref(job.id)}">Settings and approval</a><a href="#home">Done</a></p></section>`;
  }
  // The end of frame B4: one done line, then the way to the new row on Home.
  return `<section class="cat cat-list cat-v2 cat-stage">
    ${stepHead(job, job.parent ? 'through Composio' : 'on Loop')}
    <div class="cat-wait is-done" role="status">
      <span class="cat-done-i" aria-hidden="true">${ICON.dot}</span>
      <span><b>${esc(job.name)} is in your Loop.</b><span>Your agents can use it now. Its row on Home shows its accounts and tools.</span></span>
    </div>
    <div class="cat-open-acts">
      <a class="btn fill" href="${connHref(job.id)}">Open it on Home</a>
      ${job.parent ? `<a class="btn" href="${appsHref(job.parent)}">Add another app</a>` : '<button type="button" class="btn" data-cat-again>Add another</button>'}
    </div>
  </section>`;
}

// A Connect Link for someone else (frame M2, "Someone else"): the link, and the wait for their sign-in.
function linkWaitingHtml(job) {
  const until = job.expiresAt ? new Date(job.expiresAt) : null;
  const when = until && !Number.isNaN(until.getTime()) ? until.toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' }) : '';
  return `<section class="cat cat-list cat-v2 cat-stage">
    ${stepHead(job, placeOf(job))}
    <div class="cat-wait" role="status">
      <span class="cat-spin" aria-hidden="true"></span>
      <span><b>Waiting for ${esc(job.account || 'someone')} to sign in to ${esc(job.name)}…</b><span>Send them this link${when ? `. It works until ${esc(when)}` : ''}. This page updates by itself.</span></span>
    </div>
    <div class="cat-linkbox"><input type="text" readonly value="${esc(job.link)}" aria-label="Connect Link"><button type="button" class="btn sm" data-cat-copy-link>Copy</button></div>
    <div class="cat-open-acts">
      <button type="button" class="btn ghost" data-cat-cancel>Cancel the link</button>
      <a class="btn ghost" href="#home">Finish later</a>
    </div>
    ${job.memory
      ? `<p class="cat-open-note">You can close this page. When they sign in, Loop makes ${esc(job.name)} the memory of ${esc(job.memory.scopeName)}. Home shows the link until then.</p>`
      : '<p class="cat-open-note">You can close this page. Home shows the link until they sign in.</p>'}
  </section>`;
}

// Frame M3: signed in, and Loop checks the search and save tools of the app.
function memCheckHtml(job) {
  const m = job.memory;
  return `<section class="cat cat-list cat-v2 cat-stage">
    ${stepHead(job, placeOf(job))}
    <div class="cat-wait" role="status">
      <span class="cat-spin" aria-hidden="true"></span>
      <span><b>${job.signedIn ? `Signed in to ${esc(job.name)}.` : `Loop checks ${esc(job.name)}.`}</b><span>${m.bank ? `Bank ${esc(m.bank)}. ` : ''}Loop looks for a search tool and a save tool.</span></span>
    </div>
  </section>`;
}

const checkLine = (tone, text) => `<li class="is-${tone}"><span class="rv-dot is-${tone === 'no' ? 'warn' : tone}" aria-hidden="true"></span><span>${text}</span></li>`;

// Frame M4: the receipt. The tools that Loop found, one test search, and the way back to Loop Memory.
function memDoneHtml(job) {
  const m = job.memory;
  const p = m.provider || {};
  const t = m.test;
  const waiting = m.waiting;
  return `<section class="cat cat-list cat-v2 cat-stage">
    ${stepHead(job, placeOf(job))}
    <div class="cat-wait is-done" role="status">
      <span class="cat-done-i" aria-hidden="true">${ICON.dot}</span>
      <span><b>${esc(m.scopeName)} now remembers with ${esc(job.name)}.</b><span>${m.bank ? `Bank ${esc(m.bank)}` : 'One memory for the account'} · ${esc(m.scopeName)}</span></span>
    </div>
    <ul class="cat-checks">
      ${p.searchTool ? checkLine('ok', `Finds notes with <code>${esc(p.searchTool)}</code>`) : ''}
      ${p.saveTool ? checkLine('ok', `Saves notes with <code>${esc(p.saveTool)}</code>`) : ''}
      ${t ? checkLine(t.ok ? 'ok' : 'no', esc(t.text)) : checkLine('off', m.testing ? 'Test: one search…' : 'Test: one search. Nothing is saved.')}
      ${waiting?.count ? checkLine('warn', `${waiting.count} note${waiting.count === 1 ? '' : 's'} wait in Loop Memory for ${esc(job.name)}.${m.moved ? ` ${esc(m.moved)}` : ''}`) : m.moved ? checkLine('ok', esc(m.moved)) : ''}
    </ul>
    <p class="cat-open-note">${esc(notesLine(memRecords(), m.scope, job.name))}${p.joinedProfile ? ` Loop added ${esc(job.name)} to the connections of ${esc(m.scopeName)}, so that its agents find it.` : ''}</p>
    <div class="cat-open-acts">
      ${waiting?.count ? `<button type="button" class="btn fill" data-cat-mem-move ${m.moving ? 'disabled' : ''}>Move ${waiting.count} note${waiting.count === 1 ? '' : 's'}</button><a class="btn" href="#memory">Open Memory</a>` : '<a class="btn fill" href="#memory">Open Memory</a>'}
      <button type="button" class="btn" data-cat-mem-retest ${m.testing ? 'disabled' : ''}>Test again</button>
      <button type="button" class="btn ghost" data-cat-mem-undo>Use Loop Memory</button>
      <button type="button" class="btn ghost" data-cat-mem-close>Close</button>
    </div>
  </section>`;
}

// The app cannot be the memory (no search or save tool, not signed in, or another error). It stays a connection.
function memFailHtml(job) {
  const m = job.memory;
  return `<section class="cat cat-list cat-v2 cat-stage">
    ${stepHead(job, placeOf(job))}
    <div class="cat-wait is-no" role="alert">
      <span class="cat-no-i" aria-hidden="true">!</span>
      <span><b>${esc(m.error)}</b><span>${esc(m.scopeName)} still uses ${esc(m.wasName || 'Loop Memory')}.</span></span>
    </div>
    <div class="cat-open-acts">
      ${m.code === 'NO_MEMORY_TOOLS' ? '<button type="button" class="btn fill" data-cat-mem-other>Choose another app</button>' : '<button type="button" class="btn fill" data-cat-mem-retry>Try again</button>'}
      <a class="btn" href="${connHref(job.id)}">Open ${esc(job.name)}</a>
      <button type="button" class="btn ghost" data-cat-mem-close>Close</button>
    </div>
  </section>`;
}

function appsHtml() {
  const { hub, apps, children, query, all, mode } = view.data;
  const q = query.trim();
  const signedIn = apps.filter((a) => a.connected && !children.some((c) => String(c.hubApp).toLowerCase() === a.app)).map((a) => ({ ...a, signedIn: true }));
  const popular = POPULAR.map((p) => ({ ...p, ...(apps.find((a) => a.app === p.app) || {}), app: p.app, connected: false })).filter((p) => !signedIn.some((s) => s.app === p.app));
  const rest = apps.filter((a) => !POPULAR.some((p) => p.app === a.app) && !signedIn.some((s) => s.app === a.app));
  const group = (title, list) => (list.length ? `<h3 class="cat-k">${title}</h3><div class="cat-grid">${list.map((a) => appRow(hub.id, a, children)).join('')}</div>` : '');
  const body = q
    ? (view.data.searching ? '<p class="cat-none">Searching…</p>' : group('Results', apps) || '<p class="cat-none">No app matches.</p>')
    : `${group('Signed in at Composio', signedIn)}${group('Popular', popular)}${all ? group('More', rest) : ''}
       ${!all && rest.length && mode === 'api_key' ? '<button type="button" class="cat-showmore" data-cat-all>Show more</button>' : ''}`;
  return body;
}

function appsPageHtml() {
  return `<section class="cat cat-list cat-apps">
    ${catalogPillHtml('cat-corner')}
    ${tile('composio', 'Composio', 'is-huge')}
    ${head('Composio apps', 'Each app gets its own row on Home and its own approval rules.')}
    <label class="cat-search">${ICON.search}<input type="search" id="cat-aq" placeholder="Search apps" aria-label="Search apps" autocomplete="off" value="${esc(view.data.query)}"></label>
    ${view.data.error ? `<p class="cat-hint is-wrong" role="alert">${esc(view.data.error)}</p>` : ''}
    <div id="cat-app-results">${appsHtml()}</div>
  </section>`;
}

function addAppHtml() {
  const { app, connected, children } = view.data;
  const popular = POPULAR.find((p) => p.app === app.app);
  const name = popular?.name || app.name || app.app;
  const have = children.filter((c) => String(c.hubApp || '').toLowerCase() === app.app);
  const form = jobs.get(view.path) || {};
  return `<section class="cat cat-flow">${loaderHtml({ logo: logoUrl(app.app), letter: name })}
    ${head(`Add ${name}`, esc(popular ? `Your agents ${popular.verb} through your Composio.` : `Your agents use ${name} through your Composio.`))}
    ${have.length ? `<p class="cat-note">${esc(name)} is in your Loop already. Give this account its own name.</p>` : ''}
    <form class="cat-panel" id="cat-app-form">
      <div class="cat-lbl"><label for="cat-account">Account name (optional)</label></div>
      <div class="cat-input"><input type="text" id="cat-account" maxlength="60" placeholder="Work" autocomplete="off" value="${esc(form.account || '')}"></div>
      <details class="cat-more" data-cat-tools><summary><span>Tools</span><span class="cat-val" id="cat-tool-count">All on</span></summary><div id="cat-tool-list" class="cat-tool-list"><p class="cat-hint">Loading…</p></div></details>
      <div class="cat-fixed" title="Change it on the app's page after you add it."><span>Approval</span><span class="cat-val">Your default</span></div>
      ${form.error ? `<p class="cat-hint is-wrong" role="alert">${esc(form.error)}</p>` : ''}
      <button type="submit" class="cat-cta" ${form.busy ? 'disabled' : ''}>${form.busy ? 'Adding…' : connected ? `Add ${esc(name)}` : 'Sign in and add'}</button>
    </form>
    <p class="cat-foot">${connected ? 'You are signed in at Composio already.' : 'The sign-in opens in a new tab. Composio holds it.'}</p></section>`;
}

function screenHtml() {
  const job = jobs.get(view.path);
  if (view.error) {
    return `<section class="cat cat-flow"><div class="empty err"><p class="et">Could not load data</p><p class="ed">${esc(view.error)}</p><div class="acts center"><button type="button" class="btn sm" data-cat-retry>Try again</button></div></div></section>`;
  }
  if (job?.step === 'waiting') return waitingHtml(job);
  if (job?.step === 'mem-check') return memCheckHtml(job);
  if (job?.step === 'mem-fail') return memFailHtml(job);
  if (job?.step === 'done') return job.memory ? memDoneHtml(job) : doneHtml(job);
  const [first, second, third] = view.parts;
  if (!first) return listHtml();
  if (first === 'apps' && second) return third ? addAppHtml() : appsPageHtml();
  if (HUBS[first]) return hubInstallHtml(first);
  // A link to one app (#catalog/<id>) shows the list with that app open (frame B3).
  const item = view.data.items.find((i) => i.id === first);
  if (item?.category === 'memory' && picked !== item.id) {
    picked = item.id;
    memPick = freshMemPick();
  } else if (item && !item.connected) picked = item.id;
  return listHtml();
}

/* ---------- actions ---------- */

function draw() {
  if (!view || !deps) return;
  const { root } = view;
  root.innerHTML = screenHtml();
  bind(root);
  startLoaders(root);
}

const drawIf = (path) => { if (view?.path === path && onCatalog()) draw(); };

function stopPoll() {
  clearTimeout(pollTimer);
  pollTimer = null;
}

// Loop learns that a sign-in ended by a look at the connection. An app in a hub needs a sync for that.
function poll(path) {
  stopPoll();
  const job = jobs.get(path);
  if (job?.step !== 'waiting') return;
  if (!job.since) job.since = Date.now();
  if (Date.now() - job.since > 10 * 60 * 1000) return;
  pollTimer = setTimeout(async () => {
    if (view?.path !== path || !onCatalog()) return;
    try {
      let ready = false;
      if (job.parent) {
        const res = await deps.api(`/api/mcps/${enc(job.id)}/sync`, { method: 'POST' });
        ready = Boolean(res?.mcp && !res.mcp.authRequired && !res.mcp.lastError);
      } else {
        const res = await deps.api(`/api/mcps/${enc(job.id)}/read-status`);
        ready = Boolean(res?.readiness?.ready);
      }
      if (jobs.get(path) !== job) return;
      if (ready && job.memory) {
        finishMemory(path, job, true);
        return;
      }
      if (ready) {
        jobs.set(path, { ...job, step: 'done', shown: false });
        drawIf(path);
        return;
      }
    } catch (err) {
      if (err?.status === 404) {
        jobs.delete(path);
        drawIf(path);
        return;
      }
    }
    poll(path);
  }, job.parent ? 5000 : 3000);
}

function wait(path, job) {
  jobs.set(path, { ...job, step: job.url || job.pending ? 'waiting' : 'done' });
  drawIf(path);
  poll(path);
}

async function installKey(id, apiKey, maxCostUsd) {
  const path = view.path;
  const job = { step: 'checking' };
  jobs.set(path, job);
  draw();
  try {
    const res = await deps.api('/api/mcps/hub-key', {
      method: 'POST',
      body: JSON.stringify({ provider: id, apiKey, ...(maxCostUsd > 0 ? { maxCostUsd } : {}) }),
    });
    if (!res?.mcp?.id) throw new Error('Loop did not add the hub.');
    jobs.set(path, { step: 'done', id: res.mcp.id, name: HUBS[id].name, key: id, hub: id === 'composio' ? 'composio' : '' });
  } catch (err) {
    const refused = err?.status === 401;
    jobs.set(path, {
      step: 'wrong',
      message: refused ? `${HUBS[id].name} did not accept it. Nothing was saved.` : `${err?.message || 'Loop could not check the key.'} Nothing was saved.`,
    });
  }
  drawIf(path);
}

// A sign-in with no key: the catalog route saves the connection and gives the sign-in address.
async function signIn(itemId, name, { accountLabel = '' } = {}) {
  if (signingIn) return;
  signingIn = true;
  const path = view.path;
  const tab = openTab();
  try {
    const res = await deps.api(`/api/catalog/${enc(itemId)}/add`, { method: 'POST', body: JSON.stringify(accountLabel ? { accountLabel } : {}) });
    const id = res?.connection?.id;
    if (!id) throw new Error(`Loop did not add ${name}.`);
    let url = safeSignInUrl(res.signIn?.url);
    if (!url) {
      const started = await deps.api(`/api/mcps/${enc(id)}/oauth/start`, { method: 'POST' }).catch(() => null);
      url = safeSignInUrl(started?.authorizeUrl);
    }
    if (url) tab.go(url);
    else tab.close();
    picked = '';
    wait(path, { id, name, key: itemId, url, account: accountLabel, created: true, pending: true });
  } catch (err) {
    tab.close();
    deps.toast(err?.message || `Could not add ${name}.`, 'err');
    drawIf(path);
  } finally {
    signingIn = false;
  }
}

// "Someone else" (frame B3): Loop makes the account and a one-use Connect Link; the page waits for their sign-in.
async function linkFor(item, accountLabel) {
  if (signingIn) return;
  signingIn = true;
  const path = view.path;
  try {
    const res = await deps.api(`/api/catalog/${enc(item.id)}/connect-link`, { method: 'POST', body: JSON.stringify(accountLabel ? { accountLabel } : {}) });
    if (!res?.connectionId || !res?.connectUrl) throw new Error(`Loop could not make a link for ${item.name}.`);
    picked = '';
    appWho = 'me';
    wait(path, { id: res.connectionId, name: item.name, key: item.id, account: accountLabel, link: res.connectUrl, linkId: res.link?.id || '', expiresAt: res.expiresAt, created: true, pending: true });
  } catch (err) {
    deps.toast(err?.message || `Could not make a link for ${item.name}.`, 'err');
    drawIf(path);
  } finally {
    signingIn = false;
  }
}

async function addApp(form) {
  const path = view.path;
  const { app, connected, hub } = view.data;
  const name = POPULAR.find((p) => p.app === app.app)?.name || app.name || app.app;
  const account = form.querySelector('#cat-account').value.trim();
  const boxes = [...form.querySelectorAll('[data-cat-tool]')];
  const picked = boxes.filter((b) => b.checked).map((b) => b.value);
  if (boxes.length && !picked.length) {
    deps.toast('Turn on one tool or more.', 'err');
    return;
  }
  jobs.set(path, { account, busy: true });
  const tab = connected ? null : openTab();
  draw();
  try {
    const res = await deps.api(`/api/mcps/${enc(hub.id)}/hub/extract`, {
      method: 'POST',
      body: JSON.stringify({
        app: app.app,
        name,
        authorize: true,
        ...(account ? { accountLabel: account } : {}),
        ...(picked.length && picked.length < boxes.length ? { toolNames: picked } : {}),
      }),
    });
    const id = res?.mcp?.id;
    if (!id) throw new Error(`Loop did not add ${name}.`);
    const url = safeSignInUrl(res.signInUrl);
    if (url) tab?.go(url);
    else tab?.close();
    wait(path, { id, name, key: app.app, url, account, parent: hub.id, created: !res.alreadyExists, pending: Boolean(res.mcp.authRequired) });
  } catch (err) {
    tab?.close();
    jobs.set(path, { account, error: err?.message || `Could not add ${name}.` });
    drawIf(path);
  }
}

// A link to the page that shows now changes no hash, so the page draws again.
function goTo(hash) {
  if (location.hash === hash) draw();
  else location.hash = hash;
}

async function cancelWaiting() {
  const path = view.path;
  const job = jobs.get(path);
  if (!job?.created) return;
  stopPoll();
  try {
    if (job.linkId) await deps.api(`/api/connect-links/${enc(job.linkId)}`, { method: 'DELETE' }).catch(() => {});
    await deps.api(`/api/mcps/${enc(job.id)}`, { method: 'DELETE' }).catch((err) => { if (err?.status !== 404) throw err; });
    jobs.delete(path);
    deps.toast(job.link ? `Cancelled the link. Removed ${job.name}.` : `Removed ${job.name}.`, 'ok');
    if (job.memory) closeMemoryJob(path);
    else goTo(job.parent ? appsHref(job.parent) : '#catalog');
  } catch (err) {
    deps.toast(err?.message || `Could not remove ${job.name}.`, 'err');
    poll(path);
  }
}

/* ---------- memory (flow M) ---------- */

const setShowHash = () => {
  if (view?.parts?.length) return;
  try { history.replaceState(history.state, '', show === 'all' ? '#catalog' : `#catalog?show=${show}`); } catch { /* old browser */ }
};

async function refreshData(path) {
  const data = await loadData().catch(() => null);
  if (data && view?.path === path && view.parts[0] !== 'apps') view.data = data;
}

// After the sign-in (or at once for a connection that works): the scope uses the app, then one test search.
async function finishMemory(path, job, signedIn) {
  const m = job.memory;
  const checking = { ...job, step: 'mem-check', signedIn };
  jobs.set(path, checking);
  drawIf(path);
  const res = await useForScope(deps.api, m.scope, job.id, job.name);
  if (jobs.get(path) !== checking) return;
  if (!res.ok && res.code === 'NOT_READY' && signedIn && (job.tries || 0) < 3) {
    // Loop does not see the sign-in yet: wait some more.
    jobs.set(path, { ...job, step: 'waiting', tries: (job.tries || 0) + 1 });
    drawIf(path);
    poll(path);
    return;
  }
  if (!res.ok) {
    jobs.set(path, { ...job, step: 'mem-fail', memory: { ...m, error: res.text, code: res.code } });
    drawIf(path);
    return;
  }
  jobs.set(path, { ...job, step: 'done', shown: false, memory: { ...m, provider: res.provider, test: null, testing: false } });
  drawIf(path);
  runMemTest(path);
  loadWaiting(path);
  refreshData(path).then(() => drawIf(path));
}

async function runMemTest(path) {
  const job = jobs.get(path);
  if (!job?.memory || job.memory.testing) return;
  job.memory = { ...job.memory, testing: true, test: null };
  drawIf(path);
  const test = await testScope(deps.api, job.memory.scope);
  if (jobs.get(path) !== job) return;
  job.memory = { ...job.memory, testing: false, test };
  drawIf(path);
}

// New notes that Loop kept while the app was signed out (GET /api/memory/config waiting).
async function loadWaiting(path) {
  const job = jobs.get(path);
  if (!job?.memory) return;
  const cfg = await deps.api('/api/memory/config').catch(() => null);
  const w = (Array.isArray(cfg?.waiting) ? cfg.waiting : []).find((x) => x && x.connectionId === job.id);
  if (!w?.count || jobs.get(path) !== job) return;
  job.memory = { ...job.memory, waiting: { count: w.count } };
  drawIf(path);
}

async function moveWaiting(path) {
  const job = jobs.get(path);
  if (!job?.memory?.waiting?.count || job.memory.moving) return;
  job.memory = { ...job.memory, moving: true };
  drawIf(path);
  try {
    const res = await deps.api('/api/memory/move-waiting', { method: 'POST', body: JSON.stringify({ connectionId: job.id }) });
    const moved = Number(res?.moved) || 0;
    const failed = Array.isArray(res?.failed) ? res.failed.length : 0;
    const left = Number(res?.left) || 0;
    job.memory = {
      ...job.memory, moving: false, waiting: left ? { count: left } : null,
      moved: `${moved} note${moved === 1 ? '' : 's'} moved to ${job.name}.${failed ? ` ${failed} did not move and stay in Loop Memory.` : ''}`,
    };
  } catch (err) {
    job.memory = { ...job.memory, moving: false };
    deps.toast(err?.data?.code === 'SAVE_TOOL_NEEDS_MORE'
      ? `The save tool of ${job.name} needs more than the text of a note. The notes stay in Loop Memory.`
      : err?.message || 'Loop could not move the notes.', 'err');
  }
  if (jobs.get(path) === job) drawIf(path);
}

async function undoMemory(path) {
  const job = jobs.get(path);
  const m = job?.memory;
  if (!m) return;
  const res = await useForScope(deps.api, m.scope, '', 'Loop Memory');
  if (!res.ok) {
    deps.toast(res.text, 'err');
    drawIf(path);
    return;
  }
  deps.toast(`${m.scopeName} uses Loop Memory again. ${job.name} stays a connection.`, 'ok');
  closeMemoryJob(path);
}

// Back to the Memory group of the list; next opens a row (OTHER: "Other memory app").
async function closeMemoryJob(path, next = '') {
  jobs.delete(path);
  show = 'memory';
  if (view?.parts?.length) {
    location.hash = `#catalog?show=memory${next === OTHER ? '&open=other' : ''}`;
    return;
  }
  picked = next;
  memPick = freshMemPick();
  setShowHash();
  await refreshData(path);
  drawIf(path);
}

// "Sign in and use", "Make the link", "Use as memory" (frame M2).
async function startMemory(item, form) {
  if (signingIn) return;
  const path = view.path;
  const scope = memPick.scope;
  const m = { scope, scopeName: scopeName(scope, memRecords()), bank: hasBanks(item) ? bankOf(scope) : '', wasName: usesNow(scope) };
  const have = memExisting(item);
  if (have && !needsSignIn(have)) {
    picked = '';
    finishMemory(path, { id: have.id, name: item.name, key: item.id, created: false, memory: m }, false);
    return;
  }
  const link = !have && memPick.who === 'link';
  signingIn = true;
  memPick.busy = true;
  const tab = link ? null : openTab();
  try {
    if (have) {
      // The bank or the account is signed out: sign in again, then use it.
      const started = await deps.api(`/api/mcps/${enc(have.id)}/oauth/start`, { method: 'POST' }).catch(() => null);
      const url = safeSignInUrl(started?.authorizeUrl);
      if (url) tab.go(url);
      else tab.close();
      picked = '';
      wait(path, { id: have.id, name: item.name, key: item.id, url, created: false, pending: true, memory: m });
      return;
    }
    const accountLabel = form.querySelector('#cat-acct')?.value.trim() || '';
    const body = { useAsMemory: scope, ...(scope !== 'all' ? { profiles: [scope] } : {}), ...(accountLabel ? { accountLabel } : {}) };
    if (link) {
      const res = await deps.api(`/api/catalog/${enc(item.id)}/connect-link`, { method: 'POST', body: JSON.stringify(body) });
      if (!res?.connectionId || !res?.connectUrl) throw new Error(`Loop could not make a link for ${item.name}.`);
      picked = '';
      wait(path, { id: res.connectionId, name: item.name, key: item.id, link: res.connectUrl, linkId: res.link?.id || '', expiresAt: res.expiresAt, created: true, pending: true, memory: m });
      return;
    }
    const res = await deps.api(`/api/catalog/${enc(item.id)}/add`, { method: 'POST', body: JSON.stringify(body) });
    const id = res?.connection?.id;
    if (!id) throw new Error(`Loop did not add ${item.name}.`);
    let url = safeSignInUrl(res.signIn?.url);
    if (!url) {
      const started = await deps.api(`/api/mcps/${enc(id)}/oauth/start`, { method: 'POST' }).catch(() => null);
      url = safeSignInUrl(started?.authorizeUrl);
    }
    if (url) tab.go(url);
    else tab.close();
    picked = '';
    wait(path, { id, name: item.name, key: item.id, url, account: accountLabel, created: true, pending: true, memory: { ...m, bank: res.memory?.bank || m.bank } });
  } catch (err) {
    tab?.close();
    signingIn = false;
    memPick.busy = false;
    deps.toast(err?.message || `Could not add ${item.name}.`, 'err');
    drawIf(path);
  } finally {
    signingIn = false;
    memPick.busy = false;
  }
}

async function loadTools(box) {
  if (box.dataset.loaded) return;
  box.dataset.loaded = '1';
  const list = box.querySelector('#cat-tool-list');
  const count = box.querySelector('#cat-tool-count');
  try {
    const { hub, app } = view.data;
    const res = await deps.api(`/api/mcps/${enc(hub.id)}/hub/apps/${enc(app.app)}/tools`);
    const tools = Array.isArray(res?.tools) ? res.tools : [];
    if (!tools.length) {
      list.innerHTML = '<p class="cat-hint">Loop adds all the tools of this app.</p>';
      return;
    }
    list.innerHTML = tools.map((t) => `<label><input type="checkbox" data-cat-tool value="${esc(t.name)}" checked><span>${esc(t.name)}</span></label>`).join('');
    list.addEventListener('change', () => {
      const all = [...list.querySelectorAll('[data-cat-tool]')];
      const on = all.filter((b) => b.checked).length;
      count.textContent = on === all.length ? 'All on' : `${on} of ${all.length}`;
    });
  } catch (err) {
    delete box.dataset.loaded;
    list.innerHTML = `<p class="cat-hint is-wrong">${esc(err?.message || 'Could not load the tools.')}</p>`;
  }
}

// The results box of the page that shows now (the page can draw again while a call runs).
function repaintResults(focus = '') {
  const root = view?.root;
  const box = root?.querySelector('#cat-results');
  if (!box || !onCatalog()) return;
  box.innerHTML = resultsHtml();
  bindResults(root);
  if (focus) root.querySelector(focus)?.focus();
}

function bindResults(root) {
  const box = root.querySelector('#cat-results');
  const repaint = (focus) => repaintResults(focus);
  const count = root.querySelector('#cat-count');
  if (count) {
    const n = Number(box?.querySelector('[data-cat-n]')?.dataset.catN || 0);
    count.textContent = search.text.trim() ? `${n} result${n === 1 ? '' : 's'}` : '';
  }
  root.querySelectorAll('[data-cat-own]').forEach((btn) => btn.addEventListener('click', () => {
    const key = btn.dataset.catOwn;
    deps.openAddOwn(key === 'local' ? { tab: 'add', transportMode: 'stdio' } : { tab: key });
  }));
  root.querySelector('[data-cat-ask]')?.addEventListener('click', () => {
    deps.copyText?.(ASK_PROMPT, 'Prompt copied. Paste it into an agent that has Loop.');
  });
  root.querySelector('[data-cat-all-apps]')?.addEventListener('click', () => {
    allApps = true;
    repaint();
  });
  root.querySelectorAll('[data-cat-show]').forEach((btn) => btn.addEventListener('click', () => {
    show = btn.dataset.catShow;
    setShowHash();
    repaint(`[data-cat-show="${show}"]`);
  }));
  root.querySelectorAll('[data-cat-pick]').forEach((btn) => btn.addEventListener('click', () => {
    const next = picked === btn.dataset.catPick ? '' : btn.dataset.catPick;
    if (next !== picked) {
      memPick = freshMemPick();
      appWho = 'me';
    }
    picked = next;
    repaint();
    const panel = picked ? root.querySelector('#cat-pick') : null;
    panel?.scrollIntoView?.({ block: 'nearest' });
    panel?.querySelector('#cat-acct')?.focus();
  }));
  root.querySelector('[data-cat-pick-x]')?.addEventListener('click', () => {
    const was = picked;
    picked = '';
    if (view.parts[0]) location.hash = was === OTHER || memItems().some((i) => i.id === was) ? '#catalog?show=memory' : '#catalog';
    else repaint(was ? `[data-cat-pick="${window.CSS?.escape ? CSS.escape(was) : was}"]` : '');
  });
  root.querySelector('[data-cat-pick-form]')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    const item = view.data.items.find((i) => i.id === form.dataset.catPickForm);
    if (!item) return;
    form.querySelector('button[type="submit"]').disabled = true;
    const accountLabel = form.querySelector('#cat-acct')?.value.trim() || '';
    if (appWho === 'link') linkFor(item, accountLabel);
    else signIn(item.id, item.name, { accountLabel });
  });
  root.querySelectorAll('[data-cat-app-who]').forEach((btn) => btn.addEventListener('click', () => {
    appWho = btn.dataset.catAppWho;
    const label = root.querySelector('#cat-acct')?.value || '';
    repaint(`[data-cat-app-who="${appWho}"]`);
    const input = root.querySelector('#cat-acct');
    if (input) input.value = label;
  }));
  bindMemory(root, repaint);
}

// The open memory rows (frames M2 and "Other memory app").
function bindMemory(root, repaint) {
  const esc1 = (v) => (window.CSS?.escape ? CSS.escape(v) : v);
  root.querySelectorAll('[data-cat-mem-scope]').forEach((btn) => btn.addEventListener('click', () => {
    memPick = { ...memPick, scope: btn.dataset.catMemScope, status: null };
    repaint(`[data-cat-mem-scope="${esc1(memPick.scope)}"]`);
  }));
  root.querySelector('[data-cat-mem-scope-sel]')?.addEventListener('change', (e) => {
    memPick = { ...memPick, scope: e.target.value, status: null };
    repaint('[data-cat-mem-scope-sel]');
  });
  root.querySelectorAll('[data-cat-mem-who]').forEach((btn) => btn.addEventListener('click', () => {
    memPick = { ...memPick, who: btn.dataset.catMemWho };
    repaint(`[data-cat-mem-who="${esc1(memPick.who)}"]`);
  }));
  root.querySelector('[data-cat-mem-form] #cat-acct')?.addEventListener('input', (e) => { memPick.label = e.target.value; });
  root.querySelector('[data-cat-mem-acct]')?.addEventListener('change', (e) => {
    memPick = { ...memPick, account: e.target.value };
    repaint('[data-cat-mem-acct]');
  });
  root.querySelector('[data-cat-mem-new]')?.addEventListener('click', () => {
    memPick = { ...memPick, fresh: true };
    repaint('[data-cat-mem-who][aria-checked="true"]');
  });
  const memForm = root.querySelector('[data-cat-mem-form]');
  memForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const item = view.data.items.find((i) => i.id === memForm.dataset.catMemForm);
    if (!item || memPick.busy) return;
    memForm.querySelector('button[type="submit"]').disabled = true;
    startMemory(item, memForm);
  });
  // "Other memory app": a choice sets the scope at once; Test runs one search.
  root.querySelectorAll('#cat-pick [data-ms-use]').forEach((btn) => btn.addEventListener('click', async () => {
    if (memPick.busy || btn.getAttribute('aria-checked') === 'true') return;
    const id = btn.dataset.msUse;
    const name = btn.dataset.msName || 'This app';
    const scope = memPick.scope;
    memPick = { ...memPick, busy: true, status: null };
    repaint();
    const res = await useForScope(deps.api, scope, id, name);
    const sname = scopeName(scope, memRecords());
    memPick = {
      ...memPick, busy: false,
      status: res.ok ? { ok: true, text: id ? `${sname} now remembers with ${name}.` : `${sname} uses Loop Memory again.` } : { ok: false, text: res.text },
    };
    if (res.ok) await refreshData(view.path);
    repaintResults(`#cat-pick [data-ms-use="${esc1(id)}"]`);
  }));
  root.querySelector('#cat-pick [data-ms-test]')?.addEventListener('click', async () => {
    if (memPick.busy) return;
    memPick = { ...memPick, busy: true, status: { ok: true, text: 'One search…' } };
    repaint();
    const status = await testScope(deps.api, memPick.scope);
    memPick = { ...memPick, busy: false, status };
    repaintResults('#cat-pick [data-ms-test]');
  });
}

function bind(root) {
  root.querySelector('[data-cat-retry]')?.addEventListener('click', () => deps.onRetry());
  bindResults(root);
  // Home's "+ Add connection" opens the Catalog with the search ready (Doop frames B1 → B2).
  try {
    if (sessionStorage.getItem('loop.catalogFocus') === '1') {
      sessionStorage.removeItem('loop.catalogFocus');
      root.querySelector('#cat-q')?.focus();
    }
  } catch { /* storage off */ }

  root.querySelector('#cat-q')?.addEventListener('input', (e) => {
    search.text = e.target.value;
    const box = root.querySelector('#cat-results');
    const paint = () => { box.innerHTML = resultsHtml(); bindResults(root); };
    paint();
    clearTimeout(searchTimer);
    const composio = hubOf(view.data.mcps, 'composio');
    const text = search.text.trim();
    if (!composio || needsSignIn(composio) || text.length < 2) {
      search.apps = [];
      return;
    }
    searchTimer = setTimeout(async () => {
      const res = await loadHubApps(composio.id, text, 8).catch(() => null);
      if (search.text.trim() !== text || !box.isConnected) return;
      search = { ...search, apps: res?.apps || [], children: res?.extractedChildren || [], hubId: composio.id };
      paint();
    }, 300);
  });

  root.querySelector('#cat-aq')?.addEventListener('input', (e) => {
    const data = view.data;
    data.query = e.target.value;
    const box = root.querySelector('#cat-app-results');
    const paint = () => { box.innerHTML = appsHtml(); bindApps(box); };
    const text = data.query.trim();
    clearTimeout(searchTimer);
    data.searching = Boolean(text);
    if (!text) data.apps = data.first;
    paint();
    if (!text) return;
    searchTimer = setTimeout(async () => {
      const res = await loadHubApps(data.hub.id, text, 40).catch((err) => ({ error: err?.message }));
      if (data.query.trim() !== text || !box.isConnected) return;
      data.apps = res?.apps || [];
      data.searching = false;
      paint();
    }, 300);
  });
  const bindApps = (box) => box.querySelector('[data-cat-all]')?.addEventListener('click', () => {
    view.data.all = true;
    box.innerHTML = appsHtml();
  });
  const appBox = root.querySelector('#cat-app-results');
  if (appBox) bindApps(appBox);

  root.querySelector('#cat-key-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const input = root.querySelector('#cat-key');
    const apiKey = input.value.trim();
    if (!apiKey) {
      input.focus();
      return;
    }
    installKey(view.parts[0], apiKey, Number(root.querySelector('#cat-cost')?.value || 0));
  });
  root.querySelector('#cat-cost')?.addEventListener('input', (e) => {
    e.target.closest('details').querySelector('.cat-val').textContent = e.target.value ? `$${e.target.value}` : 'Not set';
  });
  root.querySelector('[data-cat-composio-signin]')?.addEventListener('click', () => signIn('composio', 'Composio'));
  root.querySelector('[data-cat-signin]')?.addEventListener('click', (e) => {
    const item = view.data.items.find((i) => i.id === e.currentTarget.dataset.catSignin);
    if (!item) return;
    e.currentTarget.disabled = true;
    signIn(item.id, item.name);
  });
  const tools = root.querySelector('[data-cat-tools]');
  tools?.addEventListener('toggle', () => { if (tools.open) loadTools(tools); });
  root.querySelector('#cat-app-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    addApp(e.currentTarget);
  });
  root.querySelector('[data-cat-copy-signin]')?.addEventListener('click', () => {
    const url = safeSignInUrl(jobs.get(view.path)?.url);
    if (url) deps.copyText?.(url, 'Sign-in link copied.');
  });
  root.querySelector('[data-cat-cancel]')?.addEventListener('click', (e) => {
    e.currentTarget.disabled = true;
    cancelWaiting();
  });
  root.querySelector('[data-cat-again]')?.addEventListener('click', () => {
    jobs.delete(view.path);
    picked = '';
    goTo('#catalog');
  });
  root.querySelector('[data-cat-copy-link]')?.addEventListener('click', () => {
    const job = jobs.get(view.path);
    if (job?.link) deps.copyText?.(job.link, 'Link copied. Send it to the person who signs in.');
  });
  root.querySelector('[data-cat-mem-retest]')?.addEventListener('click', () => runMemTest(view.path));
  root.querySelector('[data-cat-mem-move]')?.addEventListener('click', () => moveWaiting(view.path));
  root.querySelector('[data-cat-mem-undo]')?.addEventListener('click', (e) => {
    e.currentTarget.disabled = true;
    undoMemory(view.path);
  });
  root.querySelector('[data-cat-mem-close]')?.addEventListener('click', () => closeMemoryJob(view.path));
  root.querySelector('[data-cat-mem-other]')?.addEventListener('click', () => closeMemoryJob(view.path, OTHER));
  root.querySelector('[data-cat-mem-retry]')?.addEventListener('click', () => {
    const job = jobs.get(view.path);
    if (job?.memory) finishMemory(view.path, { ...job, step: 'mem-check' }, false);
  });
}

/* ---------- the page ---------- */

// The top bar stays the same on every Catalog page; the page names its way back (frame B2: "Home ›").
function setChrome() {
  document.body.classList.add('cat-on');
}

export async function renderCatalog(root, nextDeps) {
  deps = nextDeps;
  const parts = hashParts();
  const path = parts.join('/');
  if (!listening) {
    listening = true;
    window.addEventListener('hashchange', () => {
      if (onCatalog()) return;
      document.body.classList.remove('cat-on');
      stopPoll();
      dropEndedSteps();
    });
  }
  stopPoll();
  dropEndedSteps(path);
  const same = view?.path === path;
  const params = new URLSearchParams(String(location.hash || '').split('?')[1] || '');
  if (!same) {
    search = { text: '', apps: [], hubId: '' };
    picked = '';
  }
  show = SHOWS.includes(params.get('show')) ? params.get('show') : same ? show : 'all';
  memScopeHint = params.get('scope') || '';
  setChrome();
  const next = { root, parts, path, data: null, error: '' };
  const keep = same && !view.error ? view.data : null;
  view = next;
  // The page draws again after a change (an SSE reload): it shows the data that it has, then the new data.
  if (keep && parts[0] !== 'apps') {
    next.data = keep;
    draw();
  } else deps.renderLoading?.(root);
  try {
    const [first, second, third] = parts;
    if (first === 'apps' && second) {
      const [base, res] = await Promise.all([loadData(), loadHubApps(second, third || '', third ? 20 : 100)]);
      const hub = base.mcps.find((m) => m.id === second);
      if (!hub) throw new Error('Loop does not have this Composio connection.');
      const apps = res?.apps || [];
      const children = res?.extractedChildren || [];
      if (third) {
        const app = apps.find((a) => a.app === third) || { app: third, name: POPULAR.find((p) => p.app === third)?.name || third };
        next.data = { hub, app, children, connected: Boolean(app.connected) };
      } else {
        next.data = { hub, apps, first: apps, children, mode: res?.mode, error: res?.error || '', query: '', all: Boolean(keep?.all) };
      }
    } else {
      next.data = await loadData();
      if (!same && params.get('open') === 'other') {
        picked = OTHER;
        memPick = freshMemPick();
      }
    }
  } catch (err) {
    next.error = err?.message || 'Unexpected error.';
  }
  if (view !== next || !deps.isCurrent()) return;
  draw();
  poll(path);
}
