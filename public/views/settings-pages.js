// Settings › Computers and agents, and the pages under it (Doop page yV8KnCGTrS, frames D1 to D6).
//   #settings/computers          D1: each computer, with its agents under it
//   #settings/computers/add      D6: add a computer with one command and a one-time code
//   #settings/computers/<id>     D5: one computer ('host', 'other' or a paired device id)
//   #settings/agents/<id>        D2: one agent: profile, Memory, sign-in, child agents, last calls
//   #settings/activity           D3: every call, newest first; a click shows the call in place
//   #settings/map                D4: the computers and the profiles on one page
// An agent has no limits of its own: it gets the limits of its profile (Doop decisions in Z).
// The computers come from buildAgentMap (agent-hosts.js), as on the Profiles page.

import { openAddAgent } from '../add-agent.js';
import { agentMark } from '../agent-mark.js';
import { openAgentPopup } from '../agent-popup.js';
import { confirmHere } from '../components/confirm-here.js';
import { renderConnLogo } from './connection-helpers.js';
import { buildAgentMap, hostComputerName, hostIsHere, hostPlatform, limitOf, memoryOn } from './agent-hosts.js';

const PARTS = new Set(['computers', 'agents', 'activity', 'map']);
// The Loop that this page is on: its install script pairs the computer with it.
const ORIGIN = typeof location === 'object' && /^https?:$/.test(location.protocol) ? location.origin : 'https://useloop.sh';
// One command: it installs Loop on the computer, starts it and adds the computer (scripts/install.sh).
const oneCommand = (code) => `curl -fsSL ${ORIGIN}/install.sh | sh -s -- pair ${code || '…'}`;
// For a computer that has Loop.
const pairCommand = (code) => `loop add --pair ${code || '…'}${ORIGIN === 'https://useloop.sh' ? '' : ` --cloud ${ORIGIN}`}`;
const CODE_MS = 10 * 60 * 1000; // lib/loop-connect.mjs: PAIR_CODE_TTL_MS
const POLL_MS = 3000; // how often "Waiting for the computer…" asks Loop
const NAME_MAX = 40; // lib/loop-connect.mjs: DEVICE_NAME_MAX
const AGENT_NAME_MAX = 80;
const CALLS_SHOWN = 6; // the last calls on the page of an agent
const ACT_PAGE = 50; // the calls of one page of Activity
const FOUND_FIRST = 3; // the accounts that Loop found on a computer before "Show all N"
const LEVEL = { local_only: 'Off', ask_approval: 'Ask', remote_auto: 'Allow' };
const KIND = { program: 'Program', mcp: 'MCP', api: 'API', app: 'App' };
const OUTCOMES = [['', 'All outcomes'], ['ok', 'Done'], ['error', 'Failed'], ['blocked', 'Blocked'], ['waiting', 'Waits for you']];
// Where the owner answered an approval (lib/approvals: via).
const VIA = { dashboard: 'on the Loop page', text: 'by text message', app: 'in the Loop app' };

const svg = (size, body, w = 1.6) => `<svg width="${size}" height="${size}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
const ICON = {
  laptop: svg(18, '<path d="M4.6 5h10.8a1 1 0 0 1 1 1v7.4H3.6V6a1 1 0 0 1 1-1z"/><path d="M2.2 13.4h15.6l-.8 1.8H3z"/>'),
  server: svg(18, '<rect x="3.5" y="3.5" width="13" height="5.4" rx="1.3"/><rect x="3.5" y="11.1" width="13" height="5.4" rx="1.3"/><path d="M6.4 6.2h.01M6.4 13.8h.01"/>'),
  globe: svg(18, '<circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2.2 2.1 2.2 11.9 0 14M10 3c-2.2 2.1-2.2 11.9 0 14"/>'),
  pulse: svg(18, '<path d="M2.5 10h3l2-5 3.5 10 2-5h4.5"/>'),
  map: svg(18, '<path d="M3 5.5l4.5-2 5 2 4.5-2v11l-4.5 2-5-2-4.5 2z"/><path d="M7.5 3.5v11M12.5 5.5v11"/>'),
  trash: svg(16, '<path d="M4 6h12M8 6V4h4v2M5.5 6l.8 10h7.4l.8-10"/>'),
  plus: svg(14, '<path d="M10 4.5v11M4.5 10h11"/>', 1.8),
  check: svg(14, '<path d="M4.5 10.5l3.5 3.5 7.5-8"/>', 2),
  chev: '<svg class="sp-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>',
  caret: '<svg class="sp-caret" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 4.5l3 3 3-3"/></svg>',
};
const DOT = '<span class="sp-dot" aria-hidden="true"></span>';

// The page on screen: { el, deps, route, data, token, renaming, calls, callsError, found }.
let view = null;
let pairTimer = null;
let pair = null; // "Add a computer": { code, expiresAt, known, error, expired, busy, found }
let act = null; // Activity: { agent, outcome, q, items, total, hasMore, loading, more, error, open, asks }
const openGroups = new Map(); // the computers of D1 that the owner opened or closed
const openLoose = new Set(); // the computers whose apps with no sign-in show

/** The page under Settings that the address names: { part, id, params }, or null for Settings itself. */
export function settingsPageOf(hash = globalThis.location?.hash || '') {
  const raw = String(hash || '').replace(/^#\/?/, '');
  const q = raw.indexOf('?');
  const parts = (q >= 0 ? raw.slice(0, q) : raw).split('/').map((s) => {
    try { return decodeURIComponent(s); } catch { return s; }
  });
  if ((parts[0] || '').toLowerCase() !== 'settings' || !PARTS.has(parts[1])) return null;
  return { part: parts[1], id: parts[2] || '', params: new URLSearchParams(q >= 0 ? raw.slice(q + 1) : '') };
}

/** Leaving the page: the wait for a new computer stops. */
export function resetSettingsPages() {
  clearTimeout(pairTimer);
  pairTimer = null;
  pair = null;
  act = null;
  view = null;
}

/** deps: { api, esc, toast, copyText, agentPopupCtx }. */
export function renderSettingsPage(root, route, deps) {
  resetSettingsPages();
  const el = document.createElement('div');
  el.className = 'sp-root';
  root.replaceChildren(el);
  const v = { el, deps, route, data: null, token: 0, renaming: false, calls: undefined, callsError: '', found: null };
  view = v;
  el.addEventListener('click', (e) => { if (view === v) onClick(v, e); });
  el.addEventListener('submit', (e) => { if (view === v) onSubmit(v, e); });
  el.addEventListener('change', (e) => { if (view === v) onChange(v, e); });
  el.addEventListener('input', (e) => { if (view === v) onInput(v, e); });
  el.addEventListener('keydown', (e) => {
    if (view !== v || e.key !== 'Escape' || !v.renaming) return;
    e.preventDefault();
    v.renaming = false;
    draw(v, '[data-sp-rename]');
  });
  el.innerHTML = `<section class="sp">${waitHtml()}</section>`;
  if (route.part === 'activity') {
    act = {
      agent: route.params.get('agent') || '',
      outcome: route.params.get('outcome') || '',
      connection: route.params.get('connection') || '',
      device: route.params.get('device') || '',
      q: route.params.get('q') || '', items: [], total: 0, hasMore: false, loading: true, more: false, error: '', open: '', asks: new Map(),
    };
  }
  return load(v);
}

/**
 * The rows of "Computers and agents" on the Settings page (frame I1): each computer, the Map and Activity.
 * `stGo` is the row of settings-view.js; its title and value are trusted HTML.
 */
export function settingsComputersHtml({ agentsRes, devicesRes }, { esc, stGo }) {
  const map = buildAgentMap({
    agents: Array.isArray(agentsRes?.agents) ? agentsRes.agents : [],
    connected: Array.isArray(agentsRes?.connected) ? agentsRes.connected : [],
    devices: Array.isArray(devicesRes?.devices) ? devicesRes.devices : [],
    hostLocal: hostIsHere(),
    hostName: hostComputerName(),
    hostPlatform: hostPlatform(),
  });
  const rows = map.groups.map((g) => {
    const state = g.kind === 'other' ? '' : g.kind === 'paired' && g.online === false ? `Offline · seen ${ago(g.lastSeenAt) || 'a while ago'}` : 'Online';
    const value = [state, plural(g.keyed.length, 'agent'), g.kind === 'host' ? 'Loop runs here' : ''].filter(Boolean).join(' · ');
    return stGo({
      icon: g.kind === 'other' ? 'globe' : 'laptop',
      title: esc(g.kind === 'other' ? 'Other sign-ins' : g.name),
      value: esc(value),
      href: g.kind === 'other' ? '#settings/computers' : `#settings/computers/${encodeURIComponent(g.id)}`,
    });
  });
  rows.push(stGo({ icon: 'map', title: 'Map', value: 'Computers, agents and profiles on one page', href: '#settings/map' }));
  rows.push(stGo({ icon: 'pulse', title: 'Activity', value: 'Every call, newest first', href: '#settings/activity' }));
  rows.push(stGo({ icon: 'plus', title: 'Add a computer', href: '#settings/computers/add' }));
  rows.push(stGo({ icon: 'plus', title: 'Add an agent', attrs: 'data-st-add-agent' }));
  return rows.join('');
}

/* ---------- the data ---------- */

async function load(v) {
  const { api } = v.deps;
  const token = ++v.token;
  const [ov, agentsRes, devicesRes, approvalsRes] = await Promise.all([
    api('/api/overview').catch(() => null),
    api('/api/agents').catch(() => null),
    api('/api/connect/devices').catch(() => null),
    api('/api/approvals').catch(() => null),
  ]);
  if (view !== v || v.token !== token) return;
  if (!agentsRes) {
    v.el.innerHTML = `<section class="sp">${headHtml(v, { title: 'Settings' })}
      <p class="sp-none" role="alert">Loop could not load your agents. <button type="button" class="sp-link" data-sp-retry>Try again</button></p></section>`;
    return;
  }
  v.data = modelOf({ ov, agentsRes, devicesRes, approvalsRes });
  draw(v);
  const { part, id } = v.route;
  if (part === 'agents' && v.calls === undefined) void loadCalls(v, id);
  if (part === 'agents' && v.keys === undefined) void loadKeys(v, id);
  if (part === 'activity') void fetchCalls(v);
  if (part === 'computers' && id === 'add' && !pair) void startPair(v);
  if (part === 'computers' && id && id !== 'add') lookAt(v, id);
}

function modelOf({ ov, agentsRes, devicesRes, approvalsRes }) {
  const agents = Array.isArray(agentsRes?.agents) ? agentsRes.agents : [];
  const connected = Array.isArray(agentsRes?.connected) ? agentsRes.connected : [];
  const devices = Array.isArray(devicesRes?.devices) ? devicesRes.devices : [];
  const mcps = Array.isArray(ov?.mcps) ? ov.mcps : [];
  const map = buildAgentMap({ agents, connected, devices, hostLocal: hostIsHere(), hostName: hostComputerName(), hostPlatform: hostPlatform() });
  const waits = new Map();
  for (const a of Array.isArray(approvalsRes?.pending) ? approvalsRes.pending : []) {
    if (a?.agentId && (!a.status || a.status === 'pending')) waits.set(a.agentId, (waits.get(a.agentId) || 0) + 1);
  }
  for (const k of Array.isArray(approvalsRes?.keyRequests) ? approvalsRes.keyRequests : []) {
    if (k?.agentId) waits.set(k.agentId, (waits.get(k.agentId) || 0) + 1);
  }
  const groupOf = new Map();
  for (const g of map.groups) for (const r of g.rows) if (r.agent) groupOf.set(r.agent.id, g);
  // The server names the computer that runs Loop on its own accounts ("place": lib/connection-place.mjs).
  const hostAccount = mcps.find((m) => m.place === 'computer' && !m.computerAccount && !m.copyOf && m.placeName && !/^this computer$/i.test(m.placeName));
  return {
    groups: map.groups,
    rows: map.rows,
    agents,
    devices,
    devicesRes: devicesRes && typeof devicesRes === 'object' ? devicesRes : null,
    profiles: Array.isArray(agentsRes?.profileRecords) ? agentsRes.profileRecords : (Array.isArray(ov?.profileRecords) ? ov.profileRecords : []),
    waits,
    groupOf,
    mcps,
    stats: ov?.stats || {},
    toolSetups: Array.isArray(ov?.toolSetups) ? ov.toolSetups : [],
    hostName: hostAccount?.placeName || '',
  };
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function ago(iso) {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return '';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return 'now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 7 * 86400) return `${Math.floor(s / 86400)} d ago`;
  return `on ${new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}`;
}

const dayText = (iso) => {
  const t = Date.parse(iso || '');
  return Number.isFinite(t) ? new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : '';
};

// The time of a call: the clock today, the day this week, else the date.
function clock(iso) {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return '';
  const d = new Date(t);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
  if (now - d < 6 * 86400000) return d.toLocaleDateString(undefined, { weekday: 'short' });
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function dayHead(iso) {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return 'Earlier';
  const d = new Date(t);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) return 'Today';
  if (d.toDateString() === new Date(now.getTime() - 86400000).toDateString()) return 'Yesterday';
  return d.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' });
}

function endsIn(iso) {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return '';
  const min = Math.round((t - Date.now()) / 60000);
  if (min <= 0) return 'ended';
  return min < 60 ? `ends in ${min} min` : `ends in ${Math.round(min / 60)} h`;
}

const profileName = (d, id) => (!id || id === 'all' ? 'General' : d.profiles.find((p) => p.id === id)?.name || id);
const agentById = (d, id) => d.rows.find((r) => r.agent?.id === id) || null;
const groupById = (d, id) => d.groups.find((g) => g.id === id) || null;

function groupName(d, g) {
  if (g.kind === 'host') return d.hostName || g.name;
  if (g.kind === 'other') return 'Other sign-ins';
  return g.name;
}

// The accounts that run on a computer, and the copies on Loop of its accounts.
function accountsOn(d, g) {
  if (g.kind === 'host') return d.mcps.filter((m) => m.place === 'computer' && !m.computerAccount && !m.copyOf);
  if (g.kind === 'paired') return d.mcps.filter((m) => m.computerAccount?.deviceId === g.id);
  return [];
}
const copiesOf = (d, g) => d.mcps.filter((m) => m.copyOf?.deviceId === g.id);

function groupSub(d, g) {
  const n = g.keyed.length;
  const acc = accountsOn(d, g).length;
  const accText = acc ? ` · ${plural(acc, 'local account')}` : '';
  if (g.kind === 'host') return `${d.hostName ? `${g.name} · ` : ''}Loop runs here · ${plural(n, 'agent')}${accText}`;
  if (g.kind === 'other') return 'Loop knows them by their sign-in only';
  if (g.online === false) {
    const names = g.keyed.slice(0, 2).map((r) => r.name).join(', ');
    return `Seen ${ago(g.lastSeenAt) || 'a while ago'}${names ? ` · ${names}` : ''}${accText}`;
  }
  return `${plural(n, 'agent')}${accText}`;
}

function groupState(g) {
  if (g.kind === 'other') return { cls: '', dot: false, text: plural(g.keyed.length, 'agent') };
  if (g.kind === 'paired' && g.online === false) return { cls: 'warn', dot: true, text: 'Offline' };
  return { cls: 'ok', dot: true, text: 'Online' };
}

const groupIcon = (g) => (g.kind === 'other' ? ICON.globe : /linux/i.test(g.platform || '') ? ICON.server : ICON.laptop);
const groupOpen = (g) => (openGroups.has(g.id) ? openGroups.get(g.id) : !(g.kind === 'paired' && g.online === false));

function agentState(d, row, g) {
  const a = row.agent;
  if (a?.frozen) return { cls: 'no', text: 'Frozen' };
  if (a && a.enabled === false) return { cls: '', text: 'Off' };
  if (a && d.waits.get(a.id)) return { cls: 'warn', text: 'Waits for you' };
  if (row.active > 0) return { cls: 'ok', text: 'Now' };
  if (g?.kind === 'paired' && g.online === false) return { cls: 'warn', text: 'Offline' };
  if (!a) return { cls: '', text: row.signIn ? 'Sign-in not done' : 'No sign-in yet' };
  if (a.ephemeral && a.expiresAt && Date.parse(a.expiresAt) <= Date.now()) return { cls: '', text: 'Ended' };
  return { cls: '', text: 'Idle' };
}

function agentSub(d, row) {
  const a = row.agent;
  const parts = [];
  if (a?.parentAgentId) {
    const parent = agentById(d, a.parentAgentId);
    parts.push(`Made by ${parent?.name || 'another agent'}`);
    if (a.ephemeral && a.expiresAt) parts.push(endsIn(a.expiresAt));
  } else if (row.active > 0) {
    parts.push(row.active > 1 ? `At work now · ${row.active} sessions` : 'At work now');
  } else if (row.lastSeenAt) {
    parts.push(ago(row.lastSeenAt));
  } else {
    parts.push(a ? 'Not connected yet' : 'Loop is in its settings');
  }
  if (a && !memoryOn(a)) parts.push('Memory off');
  return parts.join(' · ');
}

// Each agent, and under it the child agents that it made.
function orderedRows(g) {
  const ids = new Set(g.rows.filter((r) => r.agent).map((r) => r.agent.id));
  const kids = new Map();
  const top = [];
  for (const r of g.rows) {
    const parent = r.agent?.parentAgentId;
    if (parent && ids.has(parent)) {
      if (!kids.has(parent)) kids.set(parent, []);
      kids.get(parent).push(r);
    } else {
      top.push(r);
    }
  }
  const out = [];
  for (const r of top.filter((x) => x.agent)) {
    out.push({ row: r, child: Boolean(r.agent?.parentAgentId) });
    for (const k of kids.get(r.agent?.id) || []) out.push({ row: k, child: true });
  }
  return out;
}

// The apps that used Loop with no sign-in of their own: one closed line at the end of a computer.
function looseHtml(v, g) {
  const { esc } = v.deps;
  const loose = g.rows.filter((r) => !r.agent);
  if (!loose.length) return '';
  const open = openLoose.has(g.id);
  return `<button type="button" class="sp-loose-t" data-sp-loose-toggle="${esc(g.id)}" aria-expanded="${open}">${esc(plural(loose.length, 'app'))} with no sign-in${ICON.caret}</button>
    ${open ? `${loose.map((r) => agentRowHtml(v, r, g)).join('')}<p class="sp-note">They used Loop, or have Loop in their settings, with no sign-in of their own. A click shows how to sign one in.</p>` : ''}`;
}

/* ---------- the parts of a page ---------- */

const waitHtml = () => '<div class="sp-wait" role="status"><div class="spin" aria-hidden="true"></div></div>';

function headHtml(v, { crumbs = [], title, lead = '', right = '', titleHtml = '' }) {
  const { esc } = v.deps;
  return `<nav class="sp-crumb" aria-label="Back">${[['#settings', 'Settings'], ...crumbs]
    .map(([href, text]) => `<a href="${href}">${esc(text)}</a><span aria-hidden="true">›</span>`).join('')}</nav>
    <div class="sp-head"><div class="sp-head-t">${titleHtml || `<h1 class="sp-title">${esc(title)}</h1>`}${lead ? `<p class="sp-lead">${lead}</p>` : ''}</div>${right ? `<div class="sp-head-r">${right}</div>` : ''}</div>`;
}

const secHead = (esc, title, n = '', note = '', right = '') => `<div class="sp-sh"><h2>${esc(title)}</h2>${n === '' ? '' : `<span class="sp-sh-n">${esc(String(n))}</span>`}${note ? `<span class="sp-sh-note">${esc(note)}</span>` : ''}${right ? `<span class="sp-sh-r">${right}</span>` : ''}</div>`;

const stateHtml = (esc, s) => `<span class="sp-st${s.cls ? ` is-${s.cls}` : ''}">${s.dot === false ? '' : DOT}${esc(s.text)}</span>`;

const switchHtml = (on) => `<nav class="sp-seg" aria-label="Activity or Map"><a href="#settings/activity"${on === 'activity' ? ' aria-current="page"' : ''}>Activity</a><a href="#settings/map"${on === 'map' ? ' aria-current="page"' : ''}>Map</a></nav>`;

function renameHtml(v, value, max, label) {
  const { esc } = v.deps;
  return `<form class="sp-rename" data-sp-rename-form>
    <input type="text" class="sp-input sp-rename-in" name="name" value="${esc(value)}" maxlength="${max}" required aria-label="${esc(label)}" autocomplete="off">
    <button type="submit" class="btn fill">Save</button>
    <button type="button" class="btn ghost" data-sp-rename-x>Cancel</button>
  </form>`;
}

function agentRowHtml(v, row, g, { child = false } = {}) {
  const { esc } = v.deps;
  const d = v.data;
  const a = row.agent;
  const s = agentState(d, row, g);
  const chip = a ? `<span class="sp-chip">${esc(profileName(d, limitOf(a) || 'all'))}</span>` : '';
  const inner = `${child ? '<span class="sp-tw" aria-hidden="true">↳</span>' : ''}${agentMark(row, esc, 'sp-mk')}<span class="sp-t"><b>${esc(row.name)}</b><span>${esc(agentSub(d, row))}</span></span>${chip}${stateHtml(esc, s)}${ICON.chev}`;
  return a
    ? `<a class="sp-ag${child ? ' is-child' : ''}" href="#settings/agents/${encodeURIComponent(a.id)}">${inner}</a>`
    : `<button type="button" class="sp-ag is-loose" data-sp-loose="${esc(row.id)}">${inner}</button>`;
}

/* ---------- D1: Computers and agents ---------- */

function computersHtml(v) {
  const { esc } = v.deps;
  const d = v.data;
  const agentsN = d.rows.filter((r) => r.agent).length;
  const max = d.devicesRes?.maxDevices;
  const used = d.devices.length;
  const sum = typeof max === 'number' && max > 0
    ? `<b>${used} of ${max}</b> ${max === 1 ? 'computer' : 'computers'} on Loop Connect · ${plural(agentsN, 'agent')}`
    : max === null
      ? `<b>${plural(used, 'computer')}</b> on Loop Connect · ${plural(agentsN, 'agent')}`
      : `<b>${plural(d.groups.filter((g) => g.kind !== 'other').length, 'computer')}</b> · ${plural(agentsN, 'agent')}`;
  const other = d.groups.some((g) => g.kind === 'other');
  return `<section class="sp">
    ${headHtml(v, {
      title: 'Computers and agents',
      lead: 'Each computer shows the agents on it. A click on an agent opens its page.',
      right: '<a class="btn fill" href="#settings/computers/add">+ Add a computer</a>',
    })}
    <div class="sp-sum"><span>${sum}</span>${other ? '<span>Agents with no known computer are in Other sign-ins</span>' : ''}</div>
    <div class="sp-cards">${d.groups.length ? d.groups.map((g) => groupCardHtml(v, g)).join('') : '<p class="sp-none">No agents yet. An agent shows here when it signs in to Loop.</p>'}</div>
    ${secHead(esc, 'See it another way')}
    <div class="sp-lines">
      <a class="sp-line" href="#settings/activity"><span class="sp-line-i">${ICON.pulse}</span><span class="sp-line-n">Activity</span><span class="sp-line-v">Every call, newest first</span>${ICON.chev}</a>
      <a class="sp-line" href="#settings/map"><span class="sp-line-i">${ICON.map}</span><span class="sp-line-n">Map</span><span class="sp-line-v">Computers and profiles on one page</span>${ICON.chev}</a>
    </div>
    <p class="sp-foot">An agent shows here by itself when it signs in. A child agent shows under the agent that made it.
      An agent with no sign-in of its own? <button type="button" class="sp-link" data-sp-add-agent>Add an agent</button></p>
  </section>`;
}

function groupCardHtml(v, g) {
  const { esc } = v.deps;
  const d = v.data;
  const open = groupOpen(g);
  const rows = orderedRows(g);
  const name = groupName(d, g);
  return `<div class="sp-card${open ? ' is-open' : ''}" data-sp-card="${esc(g.id)}">
    <button type="button" class="sp-card-h" data-sp-toggle="${esc(g.id)}" aria-expanded="${open}">
      <span class="sp-ic${g.kind === 'paired' && g.online === false ? ' is-warn' : ''}">${groupIcon(g)}</span>
      <span class="sp-t"><b>${esc(name)}</b><span>${esc(groupSub(d, g))}</span></span>
      ${stateHtml(esc, groupState(g))}${ICON.caret}
    </button>
    ${open ? `<div class="sp-card-b">
      ${rows.length ? rows.map(({ row, child }) => agentRowHtml(v, row, g, { child })).join('') : '<p class="sp-none">No agents on it yet. An agent shows here when it signs in.</p>'}
      ${looseHtml(v, g)}
      ${g.kind === 'other' ? '' : `<a class="sp-card-more" href="#settings/computers/${encodeURIComponent(g.id)}">Open ${esc(name)}${ICON.chev}</a>`}
    </div>` : ''}
  </div>`;
}

/* ---------- D5: one computer ---------- */

function computerHtml(v, g) {
  const { esc } = v.deps;
  const d = v.data;
  const name = groupName(d, g);
  const dev = d.devices.find((x) => x.id === g.id) || null;
  const paired = g.kind === 'paired';
  const offline = paired && g.online === false;
  const isDefault = paired && (dev?.isDefault || d.devicesRes?.defaultDeviceId === g.id);
  const accounts = accountsOn(d, g);
  const copies = copiesOf(d, g);
  const rows = orderedRows(g);
  const copyable = accounts.filter((m) => canCopy(m));
  const lead = g.kind === 'host'
    ? `Online · ${esc(d.hostName ? `${g.name}, where` : 'Where')} Loop runs. Its local accounts work while it is on.`
    : g.kind === 'other'
      ? 'Agents that signed in to Loop with no computer on Loop Connect. Loop does not know where they run.'
      : offline
        ? `Offline · seen ${esc(ago(g.lastSeenAt) || 'a while ago')}. Calls to it fail until it is back.`
        : `Online${dev?.createdAt ? ` · added ${esc(dayText(dev.createdAt))}` : ''}${isDefault ? ' · your default computer' : ''}.`;
  const removed = Array.isArray(dev?.removedAccounts) ? dev.removedAccounts.filter((a) => a?.id) : [];
  return `<section class="sp">
    ${headHtml(v, {
      crumbs: [['#settings/computers', 'Computers and agents']],
      title: name,
      titleHtml: v.renaming && paired ? renameHtml(v, name, NAME_MAX, 'Name of the computer') : '',
      lead,
      right: paired && !v.renaming ? '<button type="button" class="btn" data-sp-rename>Rename</button>' : '',
    })}
    ${offline ? `<div class="sp-alert is-warn" role="status"><span class="sp-alert-i" aria-hidden="true">!</span><span><b>${esc(name)} is offline</b>
      <span>${esc(`${plural(g.keyed.length, 'agent')} and ${plural(accounts.length, 'account')} on it cannot work now. Turn it on${copyable.length ? ', or copy an account to Loop' : ''}.`)}</span></span></div>` : ''}
    ${secHead(esc, 'Agents on it', g.keyed.length)}
    <div class="sp-list">${rows.length ? rows.map(({ row, child }) => agentRowHtml(v, row, g, { child })).join('') : '<p class="sp-none">No agents on it yet. An agent shows here when it signs in.</p>'}${looseHtml(v, g)}</div>
    ${g.kind === 'other' ? '' : `
      ${secHead(esc, 'Accounts on it', accounts.length, 'Local MCP servers and programs')}
      <div class="sp-list">
        ${accounts.length ? accounts.map((m) => accountRowHtml(v, m)).join('') : '<p class="sp-none">No accounts run on it.</p>'}
        ${copies.map((m) => accountRowHtml(v, m, { copy: true })).join('')}
        ${removed.length ? `<p class="sp-note">Taken out of Loop: ${removed.map((a) => `${esc(a.name || a.id)} <button type="button" class="sp-link" data-sp-putback="${esc(a.id)}">Put back</button>`).join(' · ')}</p>` : ''}
      </div>
      ${foundHtml(v, g)}
      ${secHead(esc, 'On this computer')}
      <div class="sp-list">
        ${paired ? `<div class="sp-set"><span class="sp-set-t">Other computers can use its accounts<span>When it is off, they cannot.</span></span>
          <button type="button" class="sw ${dev?.shareAccounts === false ? '' : 'on'}" role="switch" aria-checked="${dev?.shareAccounts !== false}" data-sp-share aria-label="Other computers can use the accounts of ${esc(name)}"><span class="sw-knob"></span></button></div>
          <div class="sp-set"><span class="sp-set-t">Default computer<span>Loop runs a new local program here first.</span></span>
          ${isDefault ? '<span class="sp-quiet">Yes</span>' : '<button type="button" class="btn sm" data-sp-default>Make default</button>'}</div>` : ''}
        ${g.kind === 'host' ? `<div class="sp-set"><span class="sp-set-t">Programs that Loop installed</span>
          <span class="sp-quiet">${d.toolSetups.length ? esc(d.toolSetups.map((s) => s.name || s.id).join(', ')) : 'None'}</span></div>` : ''}
      </div>
      ${paired ? `<div class="sp-danger" data-sp-remove-row><button type="button" class="sp-danger-b" data-sp-remove-computer>${ICON.trash}<span>Remove ${esc(name)}</span></button>
        <span>Its agents sign out. A copy on Loop stays. Nothing changes on the computer.</span></div>` : ''}
      <a class="sp-more" href="#settings/computers/add">Add another computer${ICON.chev}</a>`}
  </section>`;
}

// A local account can go on Loop as a copy: an MCP server or an API with a web address. A program cannot.
const canCopy = (m) => Boolean(m.computerAccount ? m.computerAccount.canCopy && !m.computerAccount.copyOnLoop : m.canCopyToLoop);

function accountRowHtml(v, m, { copy = false } = {}) {
  const { esc } = v.deps;
  const kind = KIND[m.kind] || (m.transport === 'stdio' ? 'Program' : 'MCP');
  // On the page of its computer, the place of an account is that computer: only a copy names its place.
  const place = copy ? `Loop · copy of ${m.copyOf?.computer || 'a computer'}` : '';
  const s = m.enabled === false
    ? { cls: '', text: 'Off' }
    : m.placeOnline === false && !copy
      ? { cls: 'warn', text: 'Offline' }
      : m.readiness && m.readiness.ready === false
        ? { cls: 'warn', text: m.readiness.label || 'Needs a look' }
        : { cls: 'ok', text: 'Works' };
  const tail = copy
    ? ''
    : canCopy(m)
      ? `<button type="button" class="btn sm" data-sp-copy-acc="${esc(m.id)}">Copy on Loop</button>`
      : m.computerAccount?.copyOnLoop
        ? '<span class="sp-quiet">Copy on Loop</span>'
        : kind === 'Program' ? '<span class="sp-quiet">Only on this computer</span>' : '';
  return `<div class="sp-acc${m.placeOnline === false && !copy ? ' is-dim' : ''}">
    <a class="sp-acc-m" href="#connections?conn=${encodeURIComponent(m.id)}">${renderConnLogo(m, { badge: false })}<span class="sp-t"><b>${esc(m.name || m.id)}</b><span>${esc([kind, place].filter(Boolean).join(' · '))}</span></span></a>
    ${stateHtml(esc, s)}${tail}
  </div>`;
}

// What Loop found on an online paired computer: AI apps that are not agents yet, and accounts in their settings.
function lookAt(v, id) {
  const g = groupById(v.data, id);
  if (!g || g.kind !== 'paired' || !g.online || v.found?.id === id) return;
  const found = { id, apps: null, accounts: null, all: false, busy: '' };
  v.found = found;
  const base = `/api/connect/devices/${encodeURIComponent(id)}`;
  const show = () => { if (view === v && v.found === found && !v.renaming) draw(v); };
  v.deps.api(`${base}/agents`).then((res) => { found.apps = Array.isArray(res?.agents) ? res.agents : []; }, () => { found.apps = []; }).then(show);
  v.deps.api(`${base}/import`).then((res) => { found.accounts = accountsFound(res); }, () => { found.accounts = []; }).then(show);
}

// The accounts in the settings of the agents that Loop does not have. The same entry in two agents is one account.
function accountsFound(res) {
  const all = (Array.isArray(res?.sources) ? res.sources : []).flatMap((s) => (Array.isArray(s?.servers) ? s.servers : []));
  return all.filter((srv) => srv?.status === 'new' && srv.key).map((srv) => ({
    key: String(srv.key),
    name: String(srv.name || ''),
    kind: KIND[srv.kind] || 'MCP',
    level: LEVEL[srv.remoteAccess] || '',
    from: [...new Set([srv.agent, ...all.filter((x) => x?.status === 'duplicate' && x.name === srv.name).map((x) => x.agent)].filter(Boolean))].join(', '),
  }));
}

function foundHtml(v, g) {
  const { esc } = v.deps;
  const f = v.found?.id === g.id ? v.found : null;
  if (!f) return '';
  const apps = (f.apps || []).filter((a) => a && !a.connected);
  const ready = apps.filter((a) => !a.elsewhere);
  const accounts = f.accounts || [];
  if (!apps.length && !accounts.length) return '';
  const shown = f.all ? accounts : accounts.slice(0, FOUND_FIRST);
  return `${secHead(esc, 'Found on it', apps.length + accounts.length, 'Loop read the settings of its AI apps')}
    <div class="sp-list">
      ${apps.map((a) => `<div class="sp-acc"><span class="sp-acc-m">${agentMark({ name: a.name || a.id, kind: a.id }, esc, 'sp-mk')}<span class="sp-t"><b>${esc(a.name || a.id)}</b><span>${esc(a.elsewhere ? 'Signed in to a different Loop' : 'AI app · not an agent yet')}</span></span></span></div>`).join('')}
      ${ready.length ? `<div class="sp-acts"><button type="button" class="btn sm fill" data-sp-add-apps ${f.busy ? 'disabled' : ''}>${f.busy === 'apps' ? 'Adding…' : `Add ${plural(ready.length, 'agent')}`}</button><span class="sp-quiet">${ready.length === 1 ? 'It signs' : 'Each one signs'} in as an agent on ${esc(g.name)}. No more sign-in steps.</span></div>` : ''}
      ${shown.map((a) => `<div class="sp-acc"><span class="sp-acc-m"><span class="sp-acc-l" aria-hidden="true">${esc((a.name || '?').slice(0, 1).toUpperCase())}</span><span class="sp-t"><b>${esc(a.name)}</b><span>${esc([a.kind, a.from ? `in ${a.from}` : '', a.level ? `other computers: ${a.level}` : ''].filter(Boolean).join(' · '))}</span></span></span></div>`).join('')}
      ${accounts.length > shown.length ? `<button type="button" class="sp-link" data-sp-found-all>Show all ${accounts.length}</button>` : ''}
      ${accounts.length ? `<div class="sp-acts"><button type="button" class="btn sm fill" data-sp-import ${f.busy ? 'disabled' : ''}>${f.busy === 'accounts' ? 'Adding…' : `Add ${plural(accounts.length, 'account')}`}</button><span class="sp-quiet">They stay in your agents. The keys stay on ${esc(g.name)}.</span></div>` : ''}
    </div>`;
}

/* ---------- D2: one agent ---------- */

const hasOwnLimits = (a) => Array.isArray(a.allowedConnections) || Array.isArray(a.allowedSkills)
  || (Array.isArray(a.secrets) && a.secrets.length > 0) || Boolean(a.accessSet) || (a.approvalMode && a.approvalMode !== 'default');

function agentHtml(v, row) {
  const { esc } = v.deps;
  const d = v.data;
  const a = row.agent;
  const g = d.groupOf.get(a.id) || null;
  const gName = g ? groupName(d, g) : '';
  const crumbs = [['#settings/computers', 'Computers and agents']];
  if (g && g.kind !== 'other') crumbs.push([`#settings/computers/${encodeURIComponent(g.id)}`, gName]);
  const where = !g || g.kind === 'other' ? 'Signed in' : `Signed in on ${gName}`;
  const since = a.createdAt ? ` since ${dayText(a.createdAt)}` : '';
  const now = a.enabled === false ? 'It is off.' : row.active > 0 ? 'At work now.' : row.lastSeenAt ? `Last seen ${ago(row.lastSeenAt)}.` : 'Not connected yet.';
  const parent = a.parentAgentId ? agentById(d, a.parentAgentId) : null;
  const kids = d.rows.filter((r) => r.agent?.parentAgentId === a.id);
  const memory = memoryOn(a);
  const profile = limitOf(a) || 'all';
  const signIn = String(a.oauthClientId || '').startsWith('paired:')
    ? `Signed in through ${gName || 'a paired computer'}`
    : a.oauthClientId ? 'Loop sign-in' : a.tokenHint ? `Key ${a.tokenHint}` : 'No sign-in yet';
  const signState = a.enabled === false ? { cls: '', text: 'Off' } : a.hasToken || a.oauthClientId ? { cls: 'ok', text: 'Live' } : { cls: '', text: 'Not set' };
  return `<section class="sp">
    ${headHtml(v, {
      crumbs,
      title: a.name,
      titleHtml: v.renaming ? renameHtml(v, a.name, AGENT_NAME_MAX, 'Name of the agent') : '',
      lead: `${esc(where)}${esc(since)}. ${esc(now)}`,
      right: v.renaming ? '' : '<button type="button" class="btn" data-sp-rename>Rename</button>',
    })}
    ${parent ? `<p class="sp-note">A child agent of <a href="#settings/agents/${encodeURIComponent(parent.agent.id)}">${esc(parent.name)}</a>${a.ephemeral && a.expiresAt ? ` · ${esc(endsIn(a.expiresAt))}` : ''}. It never gets more than its parent has.${a.ephemeral ? ' <button type="button" class="sp-link" data-sp-keep>Make permanent</button>' : ''}</p>` : ''}
    ${!parent && a.ephemeral ? `<p class="sp-note">An agent for one job${a.expiresAt ? ` · ${esc(endsIn(a.expiresAt))}` : ''}. <button type="button" class="sp-link" data-sp-keep>Make permanent</button></p>` : ''}
    ${a.enabled === false ? `<div class="sp-alert" role="status"><span class="sp-alert-i" aria-hidden="true">!</span><span><b>${esc(a.name)} is off</b><span>Its calls stop at once. Turn it on to let it work again.</span></span><button type="button" class="btn sm" data-sp-enable="1">Turn on</button></div>` : ''}
    ${secHead(esc, 'Setup')}
    <div class="sp-list">
      <label class="sp-set"><span class="sp-set-t">Profile</span>
        <select class="sp-select" data-sp-profile aria-label="Profile of ${esc(a.name)}">
          ${[['all', 'General'], ...d.profiles.map((p) => [p.id, p.name || p.id])].map(([id, text]) => `<option value="${esc(id)}" ${id === profile ? 'selected' : ''}>${esc(text)}</option>`).join('')}
        </select></label>
      <div class="sp-set"><span class="sp-set-t">Memory</span><span class="sp-set-v">${memory ? 'On' : 'Off'}</span>
        <button type="button" class="sw ${memory ? 'on' : ''}" role="switch" aria-checked="${memory}" data-sp-memory aria-label="Memory for ${esc(a.name)}"><span class="sw-knob"></span></button></div>
      <p class="sp-note">One profile at a time. General sees everything. To limit an agent, put it in a profile: there are no limits for each agent.</p>
      ${hasOwnLimits(a) ? `<p class="sp-note is-warn">${esc(a.name)} still has limits of its own from before. <button type="button" class="sp-link" data-sp-old-limits>See them</button></p>` : ''}
    </div>
    ${secHead(esc, 'Sign-in')}
    <div class="sp-list">
      <div class="sp-set"><span class="sp-set-t">${esc(signIn)}<span>${esc(a.createdAt ? `Since ${dayText(a.createdAt)}` : '')}</span></span>${stateHtml(esc, signState)}
        ${oneKey(v) ? `<button type="button" class="btn sm ghost" data-sp-revoke="${esc(oneKey(v).id)}">Sign out</button>` : ''}
        <button type="button" class="btn sm" data-sp-enable="${a.enabled === false ? '1' : '0'}">${a.enabled === false ? 'Turn on' : 'Turn off'}</button></div>
      <div data-sp-keys>${keysHtml(v)}</div>
      ${row.apps.map((app) => `<div class="sp-set is-sub"><span class="sp-set-t">${esc([app.name || app.clientName, app.clientVersion].filter(Boolean).join(' '))}<span>${esc([app.transport === 'stdio' ? 'On this computer' : app.transport ? 'Over the web' : '', app.lastSeenAt ? `used ${ago(app.lastSeenAt)}` : ''].filter(Boolean).join(' · '))}</span></span>${app.sessionsActive > 0 ? stateHtml(esc, { cls: 'ok', text: 'Now' }) : ''}</div>`).join('')}
      <p class="sp-note">Turn off stops its calls at once. After you turn it on, it can need to sign in again. Sign out ends its key: it must sign in again.</p>
    </div>
    ${secHead(esc, 'Child agents', kids.length)}
    <div class="sp-list">${kids.length
      ? kids.map((r) => agentRowHtml(v, r, d.groupOf.get(r.agent.id) || g, { child: true })).join('')
      : '<p class="sp-note">None. An agent can make a child agent for one job. A child agent never gets more than its parent has.</p>'}</div>
    ${secHead(esc, 'Last calls', '', '', `<a class="sp-link" href="#settings/activity?agent=${encodeURIComponent(a.id)}">All activity ›</a>`)}
    <div class="sp-list" data-sp-calls>${callsHtml(v)}</div>
    <div class="sp-danger" data-sp-remove-row><button type="button" class="sp-danger-b" data-sp-remove-agent>${ICON.trash}<span>Remove ${esc(a.name)}</span></button>
      <span>Its sign-in stops at once. Its notes stay in Memory.</span></div>
  </section>`;
}

// The keys and sign-ins of an agent (GET /api/agents/:id/keys). One live key: "Sign out" on the sign-in line.
// More: a line for each, with Revoke. Loop does not know when a key was used last, so the page does not say it.
const liveKeys = (v) => (Array.isArray(v.keys) ? v.keys.filter((k) => k.live) : []);
const oneKey = (v) => (Array.isArray(v.keys) && v.keys.length === 1 && v.keys[0].live ? v.keys[0] : null);

function keysHtml(v) {
  const { esc } = v.deps;
  if (v.keys === null) return `<p class="sp-note" role="alert">${esc(v.keysError)}</p>`;
  if (!Array.isArray(v.keys) || v.keys.length < 2) return '';
  return `<p class="sp-note">${esc(plural(liveKeys(v).length, 'live key'))}. Revoke a key that the agent does not use any more.</p>
    ${v.keys.map((k) => {
      const what = k.where === 'oauth' ? 'Loop sign-in' : `Key${k.hint ? ` ${k.hint}` : ''}`;
      const parts = [k.createdAt ? `Made ${dayText(k.createdAt)}` : '', k.expiresAt ? endsIn(k.expiresAt) : '', k.current ? 'the one in use now' : ''].filter(Boolean);
      return `<div class="sp-set is-sub"><span class="sp-set-t">${esc(what)}<span>${esc(parts.join(' · '))}</span></span>${stateHtml(esc, k.live ? { cls: 'ok', text: 'Live' } : { cls: '', text: 'Ended' })}
        ${k.live ? `<button type="button" class="btn sm ghost" data-sp-revoke="${esc(k.id)}">Revoke</button>` : ''}</div>`;
    }).join('')}`;
}

async function loadKeys(v, agentId) {
  try {
    const res = await v.deps.api(`/api/agents/${encodeURIComponent(agentId)}/keys`);
    if (view !== v) return;
    v.keys = Array.isArray(res?.keys) ? res.keys : [];
    v.keysError = '';
  } catch (err) {
    if (view !== v) return;
    // An older Loop has no keys route: the page shows no keys.
    v.keys = err?.status === 404 ? [] : null;
    v.keysError = err?.message || 'Loop could not load the keys.';
  }
  if (v.route?.part === 'agents') draw(v);
}

async function loadCalls(v, agentId) {
  try {
    const res = await v.deps.api(`/api/activity?agent=${encodeURIComponent(agentId)}&limit=${CALLS_SHOWN}`);
    if (view !== v) return;
    v.calls = Array.isArray(res?.entries) ? res.entries : [];
    v.callsError = '';
  } catch (err) {
    if (view !== v) return;
    v.calls = null;
    v.callsError = err?.message || 'Loop could not load the calls.';
  }
  const box = v.el.querySelector('[data-sp-calls]');
  if (box) box.innerHTML = callsHtml(v);
}

function callsHtml(v) {
  const { esc } = v.deps;
  if (v.calls === undefined) return waitHtml();
  if (v.calls === null) return `<p class="sp-note" role="alert">${esc(v.callsError)}</p>`;
  if (!v.calls.length) return '<p class="sp-note">No calls yet.</p>';
  return v.calls.map((e) => callRowHtml(v, e, { agent: false })).join('');
}

/* ---------- D3: Activity ---------- */

function outcomeOf(e) {
  const m = String(e.method || '');
  const err = String(e.error || '');
  if (m.startsWith('approval/')) {
    if (m === 'approval/wait') return { cls: 'warn', text: 'No answer yet' };
    if (m === 'approval/owner-session') return { cls: 'ok', text: 'Owner session' };
    return e.ok ? { cls: 'ok', text: 'Allowed' } : { cls: 'no', text: err === 'denied' ? 'Denied' : 'Not allowed' };
  }
  const oc = String(e.outcome || '').toLowerCase();
  if (oc === 'waiting') return { cls: 'warn', text: 'Waits for you' };
  if (oc === 'blocked') return { cls: 'warn', text: /denied/i.test(err) ? 'Denied' : 'Blocked' };
  if (oc === 'error' || e.ok === false) return { cls: 'no', text: 'Failed' };
  return { cls: 'ok', text: 'Done' };
}

const callKey = (e) => e.callId || `${e.at}|${e.target || e.method || ''}`;

function callParts(v, e) {
  const d = v.data;
  const conn = e.connectionId ? d.mcps.find((m) => m.id === e.connectionId) || null : null;
  const m = String(e.method || '');
  const app = conn?.name || (e.connectionId ? e.connectionId : '');
  let tool = e.tool || '';
  if (!tool) tool = m.startsWith('approval/') ? `Approval for ${String(e.target || '').replace(/\s*\([^)]*\)\s*$/, '')}` : e.target || m || 'call';
  const place = conn?.placeName || '';
  return { conn, app, tool, place };
}

function callRowHtml(v, e, { agent = true, open = false } = {}) {
  const { esc } = v.deps;
  const d = v.data;
  const { conn, app, tool, place } = callParts(v, e);
  const s = outcomeOf(e);
  const who = agent ? agentById(d, e.agentId) : null;
  const parent = e.parentAgentId ? agentById(d, e.parentAgentId) : null;
  const whoText = agent ? `${e.agentName || who?.name || 'Agent'}${parent ? ` · child of ${parent.name}` : ''}` : '';
  const mark = agent
    ? agentMark(who || { name: e.agentName || 'Agent', kind: '' }, esc, 'sp-mk')
    : conn ? renderConnLogo(conn, { badge: false }) : '<span class="sp-acc-l" aria-hidden="true">·</span>';
  const what = `${app ? `<b>${esc(app)}</b> · ` : ''}<b>${esc(tool)}</b>`;
  const meta = [e.account, place].filter(Boolean).join(' · ');
  const key = callKey(e);
  return `<div class="sp-call${open ? ' is-open' : ''}">
    <button type="button" class="sp-call-h" data-sp-call="${esc(key)}" aria-expanded="${open}">
      <span class="sp-call-at">${esc(clock(e.at))}</span>${mark}
      <span class="sp-call-w">${whoText ? `<b>${esc(whoText)}</b><span class="sp-arrow" aria-hidden="true">→</span>` : ''}${what}${meta ? `<span class="sp-call-m">${esc(meta)}</span>` : ''}</span>
      ${stateHtml(esc, s)}
    </button>
    ${open ? callDetailHtml(v, e) : ''}
  </div>`;
}

function callDetailHtml(v, e) {
  const { esc } = v.deps;
  const d = v.data;
  const { app, tool, place } = callParts(v, e);
  const s = outcomeOf(e);
  const asks = act?.asks.get(e.callId);
  const askText = !e.callId
    ? ''
    : asks === undefined
      ? 'Looking…'
      : asks.length
        ? asks.map((x) => `${outcomeOf(x).text}${x.answeredBy === 'owner' ? ' by you' : ''}${VIA[x.via] ? ` ${VIA[x.via]}` : ''}`).join(', then ')
        : 'Loop did not ask';
  const outcome = s.text === 'Done'
    ? `Done${Number.isFinite(Number(e.ms)) ? ` in ${Math.round(Number(e.ms))} ms` : ''}`
    : `${s.text}${e.error ? `: ${String(e.error).slice(0, 160)}` : ''}`;
  const rows = [
    ['Agent', [e.agentName || agentById(d, e.agentId)?.name || '', e.profile ? profileName(d, e.profile) : ''].filter(Boolean).join(' · ')],
    ['App and account', [app, e.account, place].filter(Boolean).join(' · ')],
    ['Tool', [tool, e.toolKind].filter(Boolean).join(' · ')],
    ['Outcome', outcome],
    ...(askText ? [['Approval', askText]] : []),
  ].filter(([, val]) => val);
  return `<div class="sp-call-d">
    ${rows.map(([k, val]) => `<div class="sp-kv"><span>${esc(k)}</span><span>${esc(val)}</span></div>`).join('')}
    ${e.callId ? `<div class="sp-kv"><span>Call id</span><span><code>${esc(e.callId)}</code> <button type="button" class="sp-link" data-sp-copy-call="${esc(e.callId)}">Copy</button></span></div>` : ''}
  </div>`;
}

function activityHtml(v) {
  const { esc } = v.deps;
  const d = v.data;
  const s = act;
  const agents = d.rows.filter((r) => r.agent);
  return `<section class="sp">
    ${headHtml(v, { title: 'Activity', lead: 'Every call that your agents made through Loop, newest first.', right: switchHtml('activity') })}
    <div class="sp-filters" role="group" aria-label="Filters">
      <select class="sp-select" data-sp-act-agent aria-label="Agent">
        <option value="">All agents</option>
        ${agents.map((r) => `<option value="${esc(r.agent.id)}" ${s.agent === r.agent.id ? 'selected' : ''}>${esc(r.name)}</option>`).join('')}
      </select>
      <select class="sp-select" data-sp-act-conn aria-label="App">
        <option value="">All apps</option>
        ${[...d.mcps].sort((x, y) => String(x.name || '').localeCompare(String(y.name || ''))).map((m) => `<option value="${esc(m.id)}" ${s.connection === m.id ? 'selected' : ''}>${esc(m.name || m.id)}</option>`).join('')}
      </select>
      ${d.devices.length ? `<select class="sp-select" data-sp-act-device aria-label="Computer">
        <option value="">All computers</option>
        ${d.devices.map((x) => `<option value="${esc(x.id)}" ${s.device === x.id ? 'selected' : ''}>${esc(x.name || x.id)}</option>`).join('')}
      </select>` : ''}
      <select class="sp-select" data-sp-act-outcome aria-label="Outcome">
        ${OUTCOMES.map(([val, text]) => `<option value="${esc(val)}" ${s.outcome === val ? 'selected' : ''}>${esc(text)}</option>`).join('')}
      </select>
      <input type="search" class="sp-input sp-act-q" data-sp-act-q value="${esc(s.q)}" placeholder="Search all calls" aria-label="Search all calls" autocomplete="off">
    </div>
    <div data-sp-act-list>${activityListHtml(v)}</div>
    <p class="sp-foot">Each row shows the agent, the app and the account, the tool and the outcome. A click shows the call.</p>
  </section>`;
}

// Loop searches all calls (GET /api/activity?q=): the page shows what it sends.
const shownCalls = () => act.items;
const actFiltered = () => Boolean(act.agent || act.outcome || act.connection || act.device || act.q.trim());

function activityListHtml(v) {
  const { esc } = v.deps;
  const s = act;
  if (s.loading) return waitHtml();
  if (s.error) return `<p class="sp-none" role="alert">${esc(s.error)} <button type="button" class="sp-link" data-sp-act-retry>Try again</button></p>`;
  const list = shownCalls();
  if (!list.length) return `<p class="sp-none">${actFiltered() ? 'No calls match these filters.' : 'No calls yet. A call shows here when an agent uses Loop.'}</p>`;
  const days = [];
  for (const e of list) {
    const head = dayHead(e.at);
    if (!days.length || days[days.length - 1].head !== head) days.push({ head, rows: [] });
    days[days.length - 1].rows.push(e);
  }
  return `${days.map((day, i) => `${secHead(esc, day.head, day.rows.length, '', i === 0 ? '<button type="button" class="sp-link" data-sp-export>Export</button>' : '')}
      <div class="sp-calls">${day.rows.map((e) => callRowHtml(v, e, { open: s.open === callKey(e) })).join('')}</div>`).join('')}
    <div class="sp-acts is-end"><span class="sp-quiet">${esc(`${s.items.length} of ${s.total} calls`)}</span>
      ${s.hasMore ? `<button type="button" class="btn sm" data-sp-act-more ${s.more ? 'disabled' : ''}>${s.more ? 'Loading…' : 'Load more'}</button>` : ''}</div>`;
}

function paintActivity(v) {
  const box = v.el.querySelector('[data-sp-act-list]');
  if (box) box.innerHTML = activityListHtml(v);
}

async function fetchCalls(v, append = false) {
  const s = act;
  if (!s) return;
  if (append) s.more = true;
  else s.loading = true;
  paintActivity(v);
  const qs = new URLSearchParams({ limit: String(ACT_PAGE), offset: String(append ? s.items.length : 0) });
  if (s.agent) qs.set('agent', s.agent);
  if (s.outcome) qs.set('outcome', s.outcome);
  if (s.connection) qs.set('connection', s.connection);
  if (s.device) qs.set('device', s.device);
  if (s.q.trim()) qs.set('q', s.q.trim());
  const asked = qs.toString();
  s.asked = asked;
  try {
    const res = await v.deps.api(`/api/activity?${qs.toString()}`);
    // A newer search went out while this one ran.
    if (s.asked !== asked) return;
    if (act !== s || view !== v) return;
    const rows = Array.isArray(res?.entries) ? res.entries : [];
    s.items = append ? [...s.items, ...rows] : rows;
    s.total = Number(res?.total ?? s.items.length);
    s.hasMore = Boolean(res?.hasMore);
    s.error = '';
  } catch (err) {
    if (act !== s || view !== v || s.asked !== asked) return;
    s.error = err?.message || 'Loop could not load the activity.';
  }
  s.loading = false;
  s.more = false;
  paintActivity(v);
}

async function loadAsks(v, callId) {
  if (!act || !callId || act.asks.has(callId)) return;
  const s = act;
  let asks = [];
  try {
    const res = await v.deps.api(`/api/activity?callId=${encodeURIComponent(callId)}&limit=20`);
    asks = (Array.isArray(res?.entries) ? res.entries : []).filter((x) => String(x.method || '').startsWith('approval/'));
  } catch { asks = []; }
  if (act !== s || view !== v) return;
  s.asks.set(callId, asks);
  paintActivity(v);
}

function exportCalls(v) {
  const cell = (x) => `"${String(x ?? '').replace(/"/g, '""')}"`;
  const lines = [['at', 'agent', 'app', 'tool', 'account', 'outcome', 'ms', 'callId'].join(',')];
  for (const e of shownCalls()) {
    const { app, tool } = callParts(v, e);
    lines.push([e.at, e.agentName, app, tool, e.account, outcomeOf(e).text, e.ms, e.callId].map(cell).join(','));
  }
  const url = URL.createObjectURL(new Blob([`${lines.join('\n')}\n`], { type: 'text/csv' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `loop-activity-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ---------- D4: the Map ---------- */

function mapHtml(v) {
  const { esc } = v.deps;
  const d = v.data;
  const st = d.stats;
  const n = (x, fallback = 0) => (Number.isFinite(Number(x)) ? Number(x) : fallback);
  const general = d.rows.filter((r) => r.agent && !limitOf(r.agent));
  const boxes = [
    { title: 'General', rows: general },
    ...d.profiles.map((p) => ({ title: p.name || p.id, rows: d.rows.filter((r) => r.agent && limitOf(r.agent) === p.id) })),
  ];
  const max = d.devicesRes?.maxDevices;
  const comps = d.groups.filter((g) => g.kind !== 'other' || g.keyed.length);
  const compCount = typeof max === 'number' && max > 0 ? `${d.devices.length} of ${max}` : String(comps.length);
  const agentCard = (r) => {
    const g = d.groupOf.get(r.agent.id);
    const s = agentState(d, r, g);
    const off = s.text === 'Offline' || s.text === 'Off' || s.text === 'Ended';
    const sub = r.agent.parentAgentId ? `Child${r.agent.ephemeral && r.agent.expiresAt ? ` · ${endsIn(r.agent.expiresAt)}` : ''}` : g ? groupName(d, g) : '';
    return `<a class="sp-mc${off ? ' is-dim' : ''}" href="#settings/agents/${encodeURIComponent(r.agent.id)}">${agentMark(r, esc, 'sp-mk')}
      <span class="sp-t"><b>${esc(r.name)}</b><span>${esc(sub)}</span></span>${stateHtml(esc, { cls: s.cls, text: s.text.toLowerCase() })}</a>`;
  };
  return `<section class="sp is-wide">
    ${headHtml(v, { title: 'Map', lead: 'Your Loop on one page: the computers, and the profiles that agents connect to.', right: switchHtml('map') })}
    <div class="sp-map">
      <div class="sp-map-loop"><span class="sp-map-logo">Loop</span>
        <span class="sp-map-n">${esc(`${plural(n(st.connectionsTotal, d.mcps.length), 'connection')} · ${plural(n(st.vaultSecrets), 'Vault key')}`)}<br>${esc(`${plural(n(st.skillsTotal), 'skill')} · ${plural(n(st.memoryTotal), 'note')}`)}</span></div>
      <div class="sp-map-row">
        <div class="sp-box"><span class="sp-box-k">Computers</span><div class="sp-box-h"><b>Computers</b><span>${esc(compCount)}</span></div>
          ${comps.map((g) => {
            const s = groupState(g);
            const marks = g.keyed.slice(0, 5).map((r) => agentMark(r, esc, 'sp-mk is-xs')).join('');
            return `<a class="sp-cc${g.kind === 'paired' && g.online === false ? ' is-off' : ''}" href="${g.kind === 'other' ? '#settings/computers' : `#settings/computers/${encodeURIComponent(g.id)}`}">
              <span class="sp-cc-top"><span class="sp-ic">${groupIcon(g)}</span>${stateHtml(esc, g.kind === 'other' ? { cls: 'ok', text: plural(g.keyed.length, 'agent') } : s)}</span>
              <b>${esc(groupName(d, g))}</b><span class="sp-cc-sub">${esc(g.kind === 'host' ? `${plural(g.keyed.length, 'agent')} · Loop runs here` : g.kind === 'other' ? 'Agents with no known computer' : g.online === false ? `${plural(g.keyed.length, 'agent')} · seen ${ago(g.lastSeenAt) || 'a while ago'}` : plural(g.keyed.length, 'agent'))}</span>
              ${marks ? `<span class="sp-cc-marks">${marks}</span>` : ''}</a>`;
          }).join('') || '<p class="sp-none">No computers yet.</p>'}
        </div>
        ${boxes.map((b) => `<div class="sp-box"><span class="sp-box-k">Profile</span><div class="sp-box-h"><b>${esc(b.title)}</b><span>${esc(plural(b.rows.length, 'agent'))}</span></div>
          ${b.rows.length ? b.rows.map(agentCard).join('') : '<p class="sp-none">No agents in it.</p>'}</div>`).join('')}
      </div>
    </div>
    <p class="sp-foot is-center">The Computers box shows the computers: a click shows their agents. Each profile box shows the agents that connect to it.</p>
  </section>`;
}

/* ---------- D6: Add a computer ---------- */

function cannotPair(d) {
  const r = d.devicesRes;
  if (!r) return 'Add computers in your Loop at useloop.sh. Add this computer there first.';
  if (r.loopConnectActive === false || r.upgradeRequired) return 'To add a computer, you need Loop Connect.';
  const max = r.maxDevices;
  const used = d.devices.length;
  if (max === 0) return 'Your plan has no room for computers.';
  if (typeof max === 'number' && used >= max) return `Your plan has room for ${plural(max, 'computer')}. ${used} ${used === 1 ? 'is' : 'are'} in use.`;
  return '';
}

function addHtml(v) {
  const { esc } = v.deps;
  const d = v.data;
  const why = cannotPair(d);
  const p = pair;
  const max = d.devicesRes?.maxDevices;
  const step = (n, title, sub, body, state = '') => `<li class="sp-step${state ? ` is-${state}` : ''}"><span class="sp-step-n" aria-hidden="true">${state === 'done' ? ICON.check : n}</span>
    <div class="sp-step-b"><b>${esc(title)}</b><span class="sp-step-s">${esc(sub)}</span>${body}</div></li>`;
  const head = headHtml(v, {
    crumbs: [['#settings/computers', 'Computers and agents']],
    title: 'Add a computer',
    lead: 'Run one command on the new computer. It installs Loop and adds the computer with a one-time code. Then the agents on it can sign in.',
  });
  if (why) {
    return `<section class="sp">${head}
      <div class="sp-alert" role="status"><span class="sp-alert-i" aria-hidden="true">!</span><span><b>You cannot add a computer now</b><span>${esc(why)}</span></span>
        ${/Loop Connect|plan/.test(why) ? '<a class="btn sm" href="#settings?tab=billing">See your plan</a>' : ''}</div>
      <a class="btn" href="#settings/computers">Back</a></section>`;
  }
  const left = p && p.code && !p.expired ? Math.max(0, Math.ceil((p.expiresAt - Date.now()) / 60000)) : 0;
  const cmd = p?.code ? oneCommand(p.code) : '';
  const box1 = !p || p.busy
    ? '<div class="sp-cmd is-wait">Loop makes a code…</div>'
    : p.error
      ? `<p class="sp-note is-warn" role="alert">${esc(p.error)} <button type="button" class="sp-link" data-sp-new-code>Try again</button></p>`
      : `<div class="sp-cmd"><span class="sp-cmd-p" aria-hidden="true">$</span><code>${esc(cmd)}</code><button type="button" class="sp-link" data-sp-copy-cmd>Copy</button></div>
        <p class="sp-note">Loop is on it already? Run <code>${esc(pairCommand(p.code))}</code> <button type="button" class="sp-link" data-sp-copy-pair>Copy</button></p>`;
  const found = p?.found || null;
  const box2 = found
    ? `<div class="sp-wait-box is-done" role="status">${ICON.check}<span>${esc(found.name)} is in your Loop.</span></div>`
    : p?.expired
      ? `<div class="sp-wait-box" role="status"><span>The code ended before the computer used it.</span><button type="button" class="btn sm" data-sp-new-code>Make a new code</button></div>`
      : p?.code
        ? `<div class="sp-wait-box" role="status"><span class="sp-spin" aria-hidden="true"></span><span>Waiting for the computer… <span class="sp-quiet" data-sp-pair-left>The code ends in ${esc(plural(left, 'minute'))}.</span></span></div>`
        : '';
  const box3 = found
    ? `<div class="sp-joined">${ICON.check}<span><b>${esc(found.name)} joined your Loop</b><span>Its page shows its agents and its accounts. There you can add the AI apps that Loop finds on it.</span></span>
        <a class="btn sm" href="#settings/computers/${encodeURIComponent(found.id)}">Open ${esc(found.name)}</a></div>`
    : '';
  return `<section class="sp">${head}
    <ol class="sp-steps">
      ${step(1, 'Run this on the computer', 'It installs Loop and adds the computer to your Loop.', box1, found ? 'done' : 'now')}
      ${step(2, 'Wait for the computer', 'This page finds it by itself. The code works one time, for 10 minutes.', box2, found ? 'done' : '')}
      ${step(3, 'Loop sets up the rest', 'The agents on it can sign in to Loop. On its page, you can add the servers that Loop finds in their settings.', box3, found ? 'done' : '')}
    </ol>
    ${typeof max === 'number' ? `<p class="sp-foot">${esc(`Your plan has room for ${plural(max, 'computer')}. ${d.devices.length} ${d.devices.length === 1 ? 'is' : 'are'} in use.`)}</p>` : ''}
    <a class="btn ${found ? 'fill' : ''}" href="#settings/computers">Done</a>
  </section>`;
}

async function startPair(v) {
  if (cannotPair(v.data)) return;
  clearTimeout(pairTimer);
  const p = { code: '', expiresAt: 0, known: v.data.devices.map((x) => x.id), error: '', expired: false, busy: true, found: null };
  pair = p;
  draw(v);
  try {
    const resume = v.route.params.get('resume_install') || '';
    const res = await v.deps.api('/api/connect/pair-code', { method: 'POST', body: JSON.stringify(resume ? { pendingSetupId: resume } : {}) });
    p.code = String(res?.code || '');
    p.expiresAt = Date.parse(res?.expiresAt) || Date.now() + CODE_MS;
    if (!p.code) p.error = 'Loop sent no code. Try again.';
  } catch (err) {
    p.error = err?.message || 'Loop could not make a code. Try again.';
  }
  p.busy = false;
  if (pair !== p || view !== v) return;
  draw(v);
  if (p.code) pairTimer = setTimeout(() => pollPair(v, p), POLL_MS);
}

async function pollPair(v, p) {
  pairTimer = null;
  if (pair !== p || view !== v || !v.el.isConnected || p.found) return;
  if (Date.now() >= p.expiresAt) {
    p.expired = true;
    draw(v);
    return;
  }
  const res = await v.deps.api('/api/connect/devices').catch(() => null);
  if (pair !== p || view !== v) return;
  const found = (Array.isArray(res?.devices) ? res.devices : []).find((x) => x?.id && !p.known.includes(x.id));
  if (!found) {
    const left = v.el.querySelector('[data-sp-pair-left]');
    if (left) left.textContent = `The code ends in ${plural(Math.max(1, Math.ceil((p.expiresAt - Date.now()) / 60000)), 'minute')}.`;
    pairTimer = setTimeout(() => pollPair(v, p), POLL_MS);
    return;
  }
  p.found = { id: found.id, name: found.name || 'The computer' };
  v.deps.toast?.(`${p.found.name} joined your Loop.`, 'ok');
  draw(v);
}

/* ---------- drawing and the actions ---------- */

function draw(v, focus = '') {
  if (!v.data || !v.el.isConnected) return;
  const { part, id } = v.route;
  const d = v.data;
  let html = '';
  let title = 'Settings';
  if (part === 'computers' && !id) {
    html = computersHtml(v);
    title = 'Computers and agents';
  } else if (part === 'computers' && id === 'add') {
    html = addHtml(v);
    title = 'Add a computer';
  } else if (part === 'computers') {
    const g = groupById(d, id);
    html = g ? computerHtml(v, g) : missingHtml(v, 'This computer is not in your Loop.');
    title = g ? groupName(d, g) : 'Computers and agents';
  } else if (part === 'agents') {
    const row = agentById(d, id);
    html = row ? agentHtml(v, row) : missingHtml(v, 'This agent is not in your Loop.');
    title = row ? row.name : 'Computers and agents';
  } else if (part === 'activity') {
    html = activityHtml(v);
    title = 'Activity';
  } else if (part === 'map') {
    html = mapHtml(v);
    title = 'Map';
  }
  v.el.innerHTML = html;
  document.title = `${title} · Loop`;
  const f = focus ? v.el.querySelector(focus) : v.renaming ? v.el.querySelector('.sp-rename-in') : null;
  if (f) {
    f.focus({ preventScroll: true });
    if (f.select && v.renaming) f.select();
  }
}

const missingHtml = (v, text) => `<section class="sp">${headHtml(v, { crumbs: [['#settings/computers', 'Computers and agents']], title: 'Not found' })}
  <p class="sp-none">${v.deps.esc(text)} <a class="sp-link" href="#settings/computers">See your computers and agents</a></p></section>`;

// A change saved on the server: the page draws again with the new data.
async function save(v, path, body, done, btn = null) {
  if (btn) btn.disabled = true;
  try {
    const res = await v.deps.api(path, { method: 'PATCH', body: JSON.stringify(body) });
    if (view !== v) return;
    if (done) v.deps.toast?.(done, 'ok');
    await load(v);
    return res;
  } catch (err) {
    if (view === v) {
      v.deps.toast?.(err?.message || 'Loop could not save it.', 'err');
      if (btn?.isConnected) btn.disabled = false;
    }
  }
  return null;
}

function onClick(v, e) {
  const t = e.target.closest('button, a');
  if (!t || !v.el.contains(t)) return;
  const d = v.data;
  const { part, id } = v.route;
  if (t.matches('[data-sp-retry]')) return void load(v);
  if (!d) return;
  if (t.matches('[data-sp-toggle]')) {
    const g = groupById(d, t.dataset.spToggle);
    if (!g) return;
    openGroups.set(g.id, !groupOpen(g));
    draw(v, `[data-sp-toggle="${CSS.escape(g.id)}"]`);
    return;
  }
  if (t.matches('[data-sp-loose-toggle]')) {
    const gid = t.dataset.spLooseToggle;
    if (openLoose.has(gid)) openLoose.delete(gid);
    else openLoose.add(gid);
    draw(v, `[data-sp-loose-toggle="${CSS.escape(gid)}"]`);
    return;
  }
  if (t.matches('[data-sp-loose]')) {
    const base = v.deps.agentPopupCtx?.();
    if (base) void openAgentPopup({ ...base, onClose: (changed) => { base.onClose?.(changed); if (changed && view === v) void load(v); } }, t.dataset.spLoose, 'activity');
    return;
  }
  if (t.matches('[data-sp-add-agent]')) {
    const base = v.deps.agentPopupCtx?.();
    if (base) void openAddAgent({ ...base, onClose: (changed) => { base.onClose?.(changed); if (view === v) void load(v); } }, {});
    return;
  }
  if (t.matches('[data-sp-rename]')) {
    v.renaming = true;
    draw(v);
    return;
  }
  if (t.matches('[data-sp-rename-x]')) {
    v.renaming = false;
    draw(v, '[data-sp-rename]');
    return;
  }
  if (part === 'agents') return onAgentClick(v, t, id);
  if (part === 'computers' && id === 'add') {
    if (t.matches('[data-sp-new-code]')) return void startPair(v);
    if (t.matches('[data-sp-copy-cmd]') && pair?.code) return void v.deps.copyText?.(oneCommand(pair.code), 'Command copied. Run it on the new computer.');
    if (t.matches('[data-sp-copy-pair]') && pair?.code) return void v.deps.copyText?.(pairCommand(pair.code), 'Command copied.');
    return;
  }
  if (part === 'computers' && id) return onComputerClick(v, t, id);
  if (part === 'activity') {
    if (t.matches('[data-sp-call]')) {
      const key = t.dataset.spCall;
      act.open = act.open === key ? '' : key;
      paintActivity(v);
      const e2 = act.items.find((x) => callKey(x) === key);
      if (act.open && e2?.callId) void loadAsks(v, e2.callId);
      v.el.querySelector(`[data-sp-call="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
      return;
    }
    if (t.matches('[data-sp-act-more]')) return void fetchCalls(v, true);
    if (t.matches('[data-sp-act-retry]')) return void fetchCalls(v);
    if (t.matches('[data-sp-export]')) return void exportCalls(v);
    if (t.matches('[data-sp-copy-call]')) return void v.deps.copyText?.(t.dataset.spCopyCall, 'Call id copied.');
  }
}

async function onAgentClick(v, t, id) {
  const row = agentById(v.data, id);
  const a = row?.agent;
  if (!a) return;
  const path = `/api/agents/${encodeURIComponent(a.id)}`;
  if (t.matches('[data-sp-memory]')) {
    const on = memoryOn(a);
    await save(v, path, on ? { memoryOff: true } : { memoryOff: false, ...(a.memoryAccess === 'none' ? { memoryAccess: 'read_write' } : {}) },
      on ? `Memory is off for ${a.name}.` : `Memory is on for ${a.name}.`, t);
    return;
  }
  if (t.matches('[data-sp-keep]')) {
    await save(v, path, { ephemeral: false }, `${a.name} stays. It does not end by itself.`, t);
    return;
  }
  if (t.matches('[data-sp-revoke]')) {
    const keyId = t.dataset.spRevoke;
    const only = liveKeys(v).length <= 1;
    const yes = await confirmHere(t.closest('.sp-set') || t.parentElement, {
      message: only ? `Sign out ${a.name}? Its key stops at once. It must sign in again.` : `Revoke this key? The app that uses it stops at once.`,
      yes: only ? 'Sign out' : 'Revoke', no: 'Cancel',
    });
    if (!yes || view !== v) return;
    try {
      const res = await v.deps.api(`${path}/keys/${encodeURIComponent(keyId)}`, { method: 'DELETE' });
      v.deps.toast?.(res?.signedOut ? `${a.name} is signed out. It must sign in again.` : 'The key is revoked.', 'ok');
    } catch (err) {
      v.deps.toast?.(err?.status === 404 ? 'That key is gone already.' : err?.message || 'Loop could not revoke the key.', err?.status === 404 ? 'ok' : 'err');
    }
    v.keys = undefined;
    await loadKeys(v, a.id);
    return;
  }
  if (t.matches('[data-sp-enable]')) {
    const on = t.dataset.spEnable === '1';
    await save(v, path, { enabled: on }, on ? `${a.name} is on.` : `${a.name} is off. Its calls stop at once.`, t);
    return;
  }
  if (t.matches('[data-sp-old-limits]')) {
    const base = v.deps.agentPopupCtx?.();
    if (base) void openAgentPopup({ ...base, onClose: (changed) => { base.onClose?.(changed); if (changed && view === v) void load(v); } }, a.id, 'access');
    return;
  }
  if (t.matches('[data-sp-remove-agent]')) {
    const host = t.closest('[data-sp-remove-row]');
    const yes = await confirmHere(host, { message: `Remove ${a.name}? Its sign-in stops at once. Its notes stay in Memory.`, yes: 'Remove agent', no: 'Cancel' });
    if (!yes || view !== v) return;
    try {
      await v.deps.api(path, { method: 'DELETE' });
      v.deps.toast?.(`${a.name} is removed.`, 'ok');
      location.hash = '#settings/computers';
    } catch (err) {
      v.deps.toast?.(err?.message || 'Loop could not remove it.', 'err');
    }
  }
}

async function onComputerClick(v, t, id) {
  const d = v.data;
  const g = groupById(d, id);
  if (!g) return;
  const base = `/api/connect/devices/${encodeURIComponent(id)}`;
  const name = groupName(d, g);
  if (t.matches('[data-sp-copy-acc]')) {
    const m = d.mcps.find((x) => x.id === t.dataset.spCopyAcc);
    if (!m) return;
    t.disabled = true;
    t.textContent = 'Copying…';
    try {
      const ca = m.computerAccount;
      const res = ca
        ? await v.deps.api(`/api/connect/devices/${encodeURIComponent(ca.deviceId)}/accounts/${encodeURIComponent(ca.connId)}/copy`, { method: 'POST', body: '{}' })
        : await v.deps.api(`/api/local/mcps/${encodeURIComponent(m.id)}/copy-to-cloud`, { method: 'POST', body: '{}' });
      if (res?.ok === false) throw new Error(res.error || 'Loop could not add the copy.');
      v.deps.toast?.(res?.signInNeeded ? `${m.name} is on Loop. Sign in to the copy one time.` : `${m.name} is on Loop. It works when ${name} is off.`, 'ok');
      await load(v);
    } catch (err) {
      v.deps.toast?.(err?.data?.error || err?.message || 'Loop could not add the copy.', 'err');
      if (t.isConnected) {
        t.disabled = false;
        t.textContent = 'Copy on Loop';
      }
    }
    return;
  }
  if (t.matches('[data-sp-share]')) {
    const dev = d.devices.find((x) => x.id === id);
    const next = dev?.shareAccounts === false;
    await save(v, base, { shareAccounts: next }, next ? `Other computers can use the accounts of ${name}.` : `The accounts of ${name} stay on it.`, t);
    return;
  }
  if (t.matches('[data-sp-default]')) {
    await save(v, '/api/connect/devices/default', { deviceId: id }, `${name} is your default computer.`, t);
    return;
  }
  if (t.matches('[data-sp-putback]')) {
    t.disabled = true;
    try {
      await v.deps.api(`${base}/accounts/${encodeURIComponent(t.dataset.spPutback)}`, { method: 'POST', body: '{}' });
      v.deps.toast?.(g.online ? 'It is in Loop again.' : `It comes back when ${name} is online.`, 'ok');
      await load(v);
    } catch (err) {
      v.deps.toast?.(err?.message || 'Loop could not put it back.', 'err');
      if (t.isConnected) t.disabled = false;
    }
    return;
  }
  if (t.matches('[data-sp-found-all]') && v.found) {
    v.found.all = true;
    draw(v);
    return;
  }
  if (t.matches('[data-sp-add-apps]') && v.found && !v.found.busy) {
    const f = v.found;
    const ids = (f.apps || []).filter((a) => a && !a.connected && !a.elsewhere).map((a) => a.id);
    if (!ids.length) return;
    f.busy = 'apps';
    draw(v);
    try {
      const res = await v.deps.api(`${base}/agents`, { method: 'POST', body: JSON.stringify({ agents: ids }) });
      const results = Array.isArray(res?.results) ? res.results : [];
      const good = results.filter((r) => r?.ok);
      const bad = results.find((r) => r && !r.ok);
      for (const app of f.apps) if (good.some((r) => r.id === app.id)) app.connected = true;
      if (good.length) v.deps.toast?.(`${plural(good.length, 'agent')} added on ${name}.`, 'ok');
      if (bad) v.deps.toast?.(bad.error || `${bad.name || 'One agent'} was not added.`, 'err');
    } catch (err) {
      v.deps.toast?.(err?.message || 'Loop could not add the agents.', 'err');
    }
    f.busy = '';
    if (view === v) await load(v);
    return;
  }
  if (t.matches('[data-sp-import]') && v.found && !v.found.busy) {
    const f = v.found;
    const keys = (f.accounts || []).map((a) => a.key);
    if (!keys.length) return;
    f.busy = 'accounts';
    draw(v);
    try {
      const res = await v.deps.api(`${base}/import`, { method: 'POST', body: JSON.stringify({ keys }) });
      const n = (Array.isArray(res?.added) ? res.added.length : 0) + (Array.isArray(res?.updated) ? res.updated.length : 0);
      const skipped = Array.isArray(res?.skipped) ? res.skipped : [];
      f.accounts = [];
      if (n) v.deps.toast?.(`${plural(n, 'account')} added. ${n === 1 ? 'It stays' : 'They stay'} on ${name}.`, 'ok');
      else v.deps.toast?.(skipped[0]?.reason || 'Nothing was added.', 'err');
    } catch (err) {
      v.deps.toast?.(err?.message || 'Loop could not add the accounts.', 'err');
    }
    f.busy = '';
    if (view === v) await load(v);
    return;
  }
  if (t.matches('[data-sp-remove-computer]')) {
    const host = t.closest('[data-sp-remove-row]');
    const n = g.keyed.length;
    const facts = accountsOn(d, g).length;
    const parts = [];
    if (facts) parts.push(`Its ${plural(facts, 'account')} ${facts === 1 ? 'goes' : 'go'} from Loop`);
    if (n) parts.push(`${parts.length ? 'and ' : ''}${n === 1 ? g.keyed[0].name : `its ${plural(n, 'agent')}`} ${n === 1 ? 'signs' : 'sign'} out`);
    const lead = parts.join(', ');
    const after = `${lead ? `${lead[0].toUpperCase()}${lead.slice(1)}. ` : ''}${copiesOf(d, g).length ? 'A copy on Loop stays. ' : ''}Nothing changes on the computer.`;
    const yes = await confirmHere(host, { message: `Remove ${name} from Loop? ${after}`, yes: 'Remove computer', no: 'Cancel' });
    if (!yes || view !== v) return;
    try {
      await v.deps.api(base, { method: 'DELETE' });
      v.deps.toast?.(`${name} is removed.`, 'ok');
      location.hash = '#settings/computers';
    } catch (err) {
      v.deps.toast?.(err?.message || 'Loop could not remove it.', 'err');
    }
  }
}

async function onSubmit(v, e) {
  const form = e.target.closest('[data-sp-rename-form]');
  if (!form) return;
  e.preventDefault();
  const name = String(new FormData(form).get('name') || '').trim();
  if (!name) return;
  const { part, id } = v.route;
  const btn = form.querySelector('button[type="submit"]');
  v.renaming = false;
  if (part === 'agents') {
    await save(v, `/api/agents/${encodeURIComponent(id)}`, { name: name.slice(0, AGENT_NAME_MAX) }, `The agent is ${name} now.`, btn);
  } else if (part === 'computers' && id) {
    await save(v, `/api/connect/devices/${encodeURIComponent(id)}`, { name: name.slice(0, NAME_MAX) }, `The computer is ${name} now.`, btn);
  }
}

async function onChange(v, e) {
  const t = e.target;
  const { part, id } = v.route;
  if (part === 'agents' && t.matches('[data-sp-profile]')) {
    const row = agentById(v.data, id);
    if (!row?.agent) return;
    const next = t.value || 'all';
    t.disabled = true;
    await save(v, `/api/agents/${encodeURIComponent(id)}`, { profile: next },
      next === 'all' ? `${row.name} is in General now. It sees everything.` : `${row.name} is in ${profileName(v.data, next)} now.`);
    return;
  }
  if (part === 'activity' && act && t.matches('[data-sp-act-agent], [data-sp-act-outcome], [data-sp-act-conn], [data-sp-act-device]')) {
    if (t.matches('[data-sp-act-agent]')) act.agent = t.value;
    else if (t.matches('[data-sp-act-outcome]')) act.outcome = t.value;
    else if (t.matches('[data-sp-act-conn]')) act.connection = t.value;
    else act.device = t.value;
    act.open = '';
    keepActivityHash();
    void fetchCalls(v);
  }
}

// The filters stay in the address, so that a reload or a shared link shows the same calls.
function keepActivityHash() {
  const q = new URLSearchParams();
  for (const k of ['agent', 'outcome', 'connection', 'device']) if (act[k]) q.set(k, act[k]);
  if (act.q.trim()) q.set('q', act.q.trim());
  history.replaceState(null, '', `#settings/activity${q.toString() ? `?${q.toString()}` : ''}`);
}

let searchTimer = null;
function onInput(v, e) {
  if (v.route.part !== 'activity' || !act || !e.target.matches('[data-sp-act-q]')) return;
  act.q = e.target.value;
  act.open = '';
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    if (view !== v || !act) return;
    keepActivityHash();
    void fetchCalls(v);
  }, 300);
}
