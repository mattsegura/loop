// Home (#home), Doop page yV8KnCGTrS frames B1, B5 and C2: the profile chips (General first: it sees
// everything; its API id stays 'all'), Catalog and + Add connection, "Needs you" as one short bar that
// opens into its rows, and one row for each connection with its accounts, its places and its state.
// A click on a row opens it in place with its Accounts (connection-popup.js). Nothing on Home moves or
// removes a local configuration.

import { esc } from '../core/utils.js';
import { agentMark, agentRows, guessKind } from '../agents-view.js';
import { keepInlineConnection, openConnectionInline } from '../connection-popup.js';
import { renderConnLogo } from './connection-helpers.js';
import { extractProfileRecords, itemInActiveProfile } from './profile-manager.js';
import { isHomeApprovalOpen, setHomeApprovalOpen } from './approval-rows.js';
import { approvalRowHtml } from './approval-row.js';
import { askPassword } from '../approval-modes.js';
import { scopeName, testScope, useForScope } from './memory-scopes.js';

const HOME_PROFILE_KEY = 'loop.homeProfile';
// A long list shows this many rows, then one line that names the rest (frame B1: "And 4 more").
const ROWS_SHOWN = 10;
// What a hub gives, in the words of the Catalog (views/catalog-view.js HUBS).
const HUB_REACH = { composio: '1,500+ apps', treg: '4,100+ APIs' };
const GRID_ICON = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>';
const DONE_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10.5l4 4 8-9"/></svg>';
// A done line stays this long after the answer (Doop frame C4), then goes.
const DONE_MS = 120000;
const PC_ICON = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>';
const MEM_ICON = '<svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4.3a2.6 2.6 0 0 0-4.7 1.2A2.8 2.8 0 0 0 3.8 10a2.8 2.8 0 0 0 1.5 4.5 2.6 2.6 0 0 0 4.7 1.2z"/><path d="M10 4.3a2.6 2.6 0 0 1 4.7 1.2 2.8 2.8 0 0 1 1.5 4.5 2.8 2.8 0 0 1-1.5 4.5 2.6 2.6 0 0 1-4.7 1.2z"/><path d="M10 4.3v11.4"/></svg>';
// What an agent asks for in a Vault form (GET /api/approvals keyRequests[].kind).
const KEY_WORD = { api_key: 'key', login: 'login', card: 'card', note: 'note' };
// A "Which account?" question with more accounts than this shows a list in place of a button for each.
const ACCOUNT_BUTTONS = 3;

// "Cursor", "Cursor and Codex", "Cursor, Codex and 2 more".
function namesText(names) {
  const list = names.filter(Boolean);
  if (list.length <= 2) return list.join(' and ');
  if (list.length === 3) return `${list[0]}, ${list[1]} and ${list[2]}`;
  return `${list[0]}, ${list[1]} and ${list.length - 2} more`;
}
const ROW_CHEVRON = '<svg class="hm-svc-chev" width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 5l5 5-5 5"/></svg>';
// Connection problems that only the owner can end: they go in "Needs you".
const NEEDS_OWNER = new Set(['sign_in', 'credentials']);

// The prompt that the OAuth and device pages offer to try after an agent connects.
export const GET_STARTED_PROMPT = 'What can you do with Loop? List my connections and skills.';

// "3 min", "2 h", "4 d": short ages for activity and requests.
export function shortAgo(iso) {
  const diff = Date.now() - Date.parse(iso);
  if (!Number.isFinite(diff)) return '';
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} h`;
  return `${Math.floor(hours / 24)} d`;
}

function readLocal(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw == null ? fallback : JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function writeLocal(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* storage off: Home forgets the filter */
  }
}

// The General profile: a record with that name or id, else the items that no named profile holds.
export const isGeneralRecord = (r) => Boolean(r) && (String(r.id).toLowerCase() === 'general' || String(r.name || '').trim().toLowerCase() === 'general');

// An item tagged 'all' (or with no tag) is in no named profile: Home's General filter shows it.
export function inProfileFilter(item, filter, generalId = '') {
  if (!filter || filter === 'all') return true;
  const list = (Array.isArray(item?.profiles) ? item.profiles : []).filter((p) => p && p !== 'all');
  if (filter === 'general') return list.length === 0 || (generalId && list.includes(generalId));
  return itemInActiveProfile(item, filter);
}

// One service, one row: the accounts of a service (Work, Personal) are in the row's panel.
function serviceGroupKey(m) {
  if (!m || typeof m !== 'object') return '';
  if (m.lent) return `lent:${m.id}`;
  if (typeof m.serviceKey === 'string' && m.serviceKey) return m.serviceKey;
  const t = String(m.transport || '').toLowerCase();
  if (t === 'stdio' || m.command) {
    const cmd = String(m.command || '').trim();
    if (!cmd) return `local:${m.id}`;
    const base = cmd.split('/').pop() || cmd;
    const args = Array.isArray(m.args) ? m.args.filter((a) => typeof a === 'string').map((a) => a.trim()).filter(Boolean) : [];
    return `local:${[base, ...args].join(' ').toLowerCase().slice(0, 180)}`;
  }
  if (typeof m.url === 'string' && m.url.trim()) {
    try {
      const u = new URL(m.url.trim());
      return `${u.host.toLowerCase()}${u.pathname.replace(/\/+$/, '')}`;
    } catch { /* fall through */ }
  }
  return `conn:${m.id}`;
}

/** A short name: no account label in brackets and no "MCP" word at the end. */
export function shortConnName(m) {
  let name = String(m?.name || m?.id || '').trim();
  const label = m?.accountLabel ? ` (${m.accountLabel})` : '';
  if (label && name.endsWith(label)) name = name.slice(0, -label.length);
  name = name.replace(/\s+(mcp|server|mcp server)$/i, '').trim();
  return name || String(m?.id || '');
}

/** Where a connection runs: a computer, a hub, another Loop, or Loop itself. */
export function connPlace(m, devices = []) {
  if (!m) return { kind: 'loop', label: 'Loop' };
  if (m.lent) return { kind: 'lent', label: 'Shared' };
  if (m.transport === 'hub' || m.hubProvider) {
    const hub = String(m.hubProvider || 'Hub');
    return { kind: 'hub', label: hub === 'composio' ? 'Composio' : hub === 'treg' ? 'treg' : hub.charAt(0).toUpperCase() + hub.slice(1) };
  }
  // The place from the server (lib/connection-place.mjs): the computer's name, "only" when other computers
  // cannot use the account, and "offline" when the Loop on that computer does not answer now.
  if (m.place === 'computer') {
    const name = m.placeName || 'This computer';
    if (m.placeOnline === false && m.enabled !== false) return { kind: 'local', label: `${name} · offline` };
    const only = m.remoteAccess === 'local_only' || m.computerAccount?.shared === false;
    return { kind: 'local', label: only ? `${name} only` : name };
  }
  const local = m.home === 'local' || m.transport === 'stdio' || Boolean(m.command);
  if (local) {
    const dev = devices.find((d) => d && d.id === m.originDeviceId);
    return { kind: 'local', label: m.originDeviceName || dev?.name || 'This computer' };
  }
  return { kind: 'loop', label: 'Loop' };
}

function groupServiceRows(list) {
  const byKey = new Map();
  const order = [];
  for (const m of list) {
    const key = serviceGroupKey(m);
    let bucket = byKey.get(key);
    if (!bucket) {
      bucket = [];
      byKey.set(key, bucket);
      order.push(bucket);
    }
    bucket.push(m);
  }
  return order.map((accounts) => {
    const primary = accounts.find((a) => a.enabled !== false && a.readiness?.ready)
      || accounts.find((a) => a.enabled !== false)
      || accounts[0];
    return { ...primary, _accounts: accounts };
  });
}

export async function renderHome(root, seq, deps) {
  const {
    api,
    toast,
    render,
    renderLoading,
    renderErrorState,
    getRenderSeq,
    uiState,
    syncTopChrome,
    getPendingApprovals,
    inFlightApprovals,
    getPendingApprovalsFocus,
    setPendingApprovalsFocus,
    setApprovalsOnHome,
    setConnectionsRefreshWaiting,
    isPanelOpenOnPage,
    holdApprovalDialog,
    renderApprovalBanner,
    handleApproveAllDecision,
    handleApprovalDecision,
    connectionPopupCtx,
    startInstantSignIn,
    setHomeNeedsCount,
    setLentBy,
    setPendingApprovals,
    getNeedsMore,
    setNeedsMore,
    refreshApprovals,
    auth,
  } = deps;
  const approvalHelpers = {
    isAddQuestion: deps.isAddQuestion,
    isDeleteApproval: deps.isDeleteApproval,
    isInternalApprovalTarget: deps.isInternalApprovalTarget,
    extractApprovalDestination: deps.extractApprovalDestination,
    cleanDisplayDestination: deps.cleanDisplayDestination,
    renderApprovalDetail: deps.renderApprovalDetail,
    humanApprovalReason: deps.humanApprovalReason,
    alwaysAllowActionName: deps.alwaysAllowActionName,
    alwaysAllowActionLabel: deps.alwaysAllowActionLabel,
    canAlwaysAllowConnection: deps.canAlwaysAllowConnection,
    canAlwaysAllowApproval: deps.canAlwaysAllowApproval,
    approvalConnectionName: deps.approvalConnectionName,
  };

  renderLoading(root, 'Loading Home…');
  let data;
  let linksRes = null;
  try {
    [data, linksRes] = await Promise.all([
      api('/api/overview'),
      // The Connect Links that wait for someone else; an older Loop has no such list.
      api('/api/connect-links/pending').catch(() => null),
    ]);
  } catch (err) {
    if (seq !== getRenderSeq()) return;
    renderErrorState(root, err, () => render());
    return;
  }
  if (seq !== getRenderSeq()) return;

  const profileRecords = extractProfileRecords(data);
  syncTopChrome(profileRecords, { loaded: true });
  const generalRec = profileRecords.find(isGeneralRecord) || null;
  const namedProfiles = profileRecords.filter((r) => !isGeneralRecord(r));
  const mcps = Array.isArray(data.mcps) ? data.mcps : [];
  // The accounts that a Connect Link made and that wait for the other person to sign in (frame B3). The owner
  // has nothing to do for them: they are not in "Needs you", and their row says what it waits for.
  const linkWaits = new Map((Array.isArray(linksRes?.pending) ? linksRes.pending : [])
    .filter((l) => l && l.connectionId && l.linkId).map((l) => [l.connectionId, l]));
  // The addresses of those links load after the first paint, so that "Copy link" copies inside the click:
  // Safari refuses a copy that starts after the page waited for Loop.
  const linkUrls = new Map();
  async function loadLinkUrls() {
    const conns = [...linkWaits.values()].filter((l) => !l.connectUrl).map((l) => l.connectionId);
    await Promise.all(conns.map(async (id) => {
      const res = await api(`/api/mcps/${encodeURIComponent(id)}/connect-links`).catch(() => null);
      for (const x of Array.isArray(res?.links) ? res.links : []) if (x?.id && x.connectUrl) linkUrls.set(x.id, x.connectUrl);
    }));
  }
  const devices = Array.isArray(data.connectDevices) ? data.connectDevices : [];
  const allAgentRows = agentRows(Array.isArray(data.agentKeys) ? data.agentKeys : [], Array.isArray(data.agents) ? data.agents : []);
  const given = (Array.isArray(data.from) ? data.from : []).flatMap((f) => (f.items || []).map((i) => ({ ...i, owner: f.owner })));
  setLentBy?.(new Map(given.filter((i) => i.connId && i.state === 'mine').map((i) => [i.connId, i.owner])));
  const ownerName = (o) => String((o && typeof o === 'object' ? o.name || o.email : o) || '').trim();
  const lentOwner = new Map(given.filter((i) => i.connId).map((i) => [i.connId, ownerName(i.owner)]));

  if (!uiState.homeProfile) uiState.homeProfile = readLocal(HOME_PROFILE_KEY, 'all') || 'all';
  const validFilter = (f) => f === 'all' || namedProfiles.some((r) => r.id === f);
  if (!validFilter(uiState.homeProfile)) uiState.homeProfile = 'all';

  // A sign-in for an app behind a connection that the owner can do now (lib/app-sign-ins.mjs).
  const appAsks = (m) => (m.enabled && m.readiness?.ready ? (m.appSignIns || []).filter((s) => s.state === 'open' && s.url && !s.opened) : []);
  const needsOwner = (m) => Boolean(m.enabled && !linkWaits.has(m.id) && (NEEDS_OWNER.has(m.readiness?.action) || appAsks(m).length));

  // Memory apps (Doop frame M7), from GET /api/memory/config through the approvals refresh: the scopes that use a
  // connection ("all" = General), the apps that do not answer, and the notes that wait for an app.
  const listIn = (v) => (Array.isArray(v) ? v : []);
  const memMore = () => getNeedsMore?.() || {};
  const memScopesOf = (connId) => {
    const cfg = memMore().memoryConfig;
    if (!cfg || cfg.mode !== 'external' || !connId) return [];
    return [
      ...(cfg.externalConnectionId === connId ? ['all'] : []),
      ...Object.entries(cfg.externalProfileConnections || {}).filter(([, c]) => c === connId).map(([p]) => p),
    ];
  };
  const scopesLabel = (scopes) => scopes.map((s) => scopeName(s, profileRecords)).join(', ');
  const waitingFor = (connId) => Number(listIn(memMore().memoryWaiting).find((w) => w.connectionId === connId)?.count) || 0;
  const plainNotes = (n) => `${n} note${n === 1 ? '' : 's'}`;

  const approvalMark = (item) => {
    const row = allAgentRows.find((r) => r.agent?.id === item.agentId) || null;
    const agent = row?.agent || null;
    const app = row?.apps?.[0] || null;
    const kind = agent?.kind && agent.kind !== 'other' ? agent.kind : app ? guessKind(app) : '';
    return agentMark({ ...(agent || {}), name: agent?.name || item.agentName || '', kind }, esc, 'hm-ap-mark');
  };

  // Tools that agents can use on one account.
  function toolsOn(a) {
    const all = Array.isArray(a.tools) ? a.tools.length : 0;
    const off = Array.isArray(a.disabledTools) ? a.disabledTools.length : 0;
    return Math.max(0, all - off);
  }

  const isHub = (a) => a.transport === 'hub' || Boolean(a.hubProvider) || a.isHubParent === true;

  // The place of one account, as a row shows it: Loop, a computer, a hub, or a friend's Loop.
  function placeLabel(a) {
    if (a.lent) {
      const owner = lentOwner.get(a.id);
      return owner ? `From ${owner}'s Loop` : 'From a friend';
    }
    // A hub runs on Loop: its apps are in the hub, not on a computer.
    if (a.place === 'loop' || (isHub(a) && a.place !== 'computer')) return 'Loop';
    return connPlace(a, devices).label.replace(/ · offline$/, '').replace(/ only$/, '');
  }

  // What one row holds: its accounts, or for one account what kind it is.
  function rowMeta(m, accounts) {
    if (accounts.length > 1) return `${accounts.length} accounts`;
    if (isHub(m)) return HUB_REACH[m.hubProvider] ? `Hub · ${HUB_REACH[m.hubProvider]}` : 'Hub';
    const keyOnly = m.transport === 'http' && !m.hasOAuth && Array.isArray(m.headerKeys) && m.headerKeys.length > 0;
    return keyOnly ? 'API · 1 key' : '1 account';
  }

  function placesText(accounts) {
    const labels = [];
    for (const a of accounts) {
      const label = placeLabel(a);
      if (label && !labels.includes(label)) labels.push(label);
    }
    return labels.length > 3 ? `${labels.slice(0, 2).join(' · ')} · +${labels.length - 2}` : labels.join(' · ');
  }

  // The state at the right end of a row (frame B1): tools when it works, else what it needs.
  const waitsText = (accounts) => {
    const names = [...new Set(accounts.map((a) => linkWaits.get(a.id)?.accountLabel || ''))];
    if (accounts.length > 1) return `Waits for ${accounts.length} sign-ins`;
    return names[0] ? `Waits for ${names[0]}` : 'Waits for a sign-in';
  };

  function rowState(accounts, missingDefault) {
    const on = accounts.filter((a) => a.enabled !== false);
    if (!on.length) return { cls: 'off', text: 'Off' };
    // An account that waits for someone else's sign-in does not set the state; with only such accounts, the row waits.
    const live = on.filter((a) => !linkWaits.has(a.id));
    if (!live.length) return { cls: 'wait', text: waitsText(on) };
    if (live.some((a) => appAsks(a).length || a.readiness?.action === 'sign_in')) return { cls: 'warn', text: 'Sign in' };
    if (live.some((a) => a.readiness?.action === 'credentials' || a.signInBroken)) return { cls: 'warn', text: 'Update key' };
    if (live.every((a) => a.place === 'computer' && a.placeOnline === false)) return { cls: 'off', text: 'Offline' };
    const notReady = live.find((a) => !a.readiness?.ready && a.readiness?.state !== 'disabled');
    if (notReady) return { cls: 'warn', text: notReady.readiness?.label || 'Needs a look' };
    if (missingDefault) return { cls: 'warn', text: 'No default account' };
    if (live.every(isHub)) return { cls: 'ok', text: 'On' };
    const tools = Math.max(0, ...live.map(toolsOn));
    return { cls: 'ok', text: tools ? `${tools} tool${tools === 1 ? '' : 's'}` : 'Ready' };
  }

  function rowStateOf(m) {
    const accounts = m._accounts || [m];
    const enabledAccounts = accounts.filter((a) => a.enabled !== false);
    const missingDefault = accounts.length > 1 && enabledAccounts.length > 1 && !enabledAccounts.some((a) => a.defaultAccount === true);
    return rowState(accounts, missingDefault);
  }

  // The places of the accounts of one row, for the place filter.
  const placesOfRow = (m) => [...new Set((m._accounts || [m]).map(placeLabel).filter(Boolean))];

  function connRow(m) {
    const accounts = m._accounts || [m];
    const many = accounts.length > 1;
    const enabledAccounts = accounts.filter((a) => a.enabled !== false);
    const st = rowStateOf(m);
    const on = enabledAccounts.length > 0;
    const name = shortConnName(m);
    const ids = accounts.map((a) => a.id).join(' ');
    const meta = rowMeta(m, accounts);
    const where = placesText(accounts);
    return `
      <li>
        <div class="row ctl-row hm-svc ${on ? '' : 'is-off'}" data-hm-row="${esc(m.id)}">
          <button type="button" class="hm-svc-main" data-open-conn="${esc(m.id)}" aria-label="${esc(name)}, ${esc(meta)}, ${esc(where)}, ${esc(st.text)}">
            ${renderConnLogo(m, { badge: false })}
            <span class="hm-svc-n">${esc(name)}</span>
            <span class="hm-svc-m"${many ? ` data-hm-members="${esc(ids)}"` : ''}>${esc(meta)}</span>
            <span class="hm-svc-w">${esc(where)}</span>
            <span class="hm-svc-s is-${esc(st.cls)}"><span class="rv-dot is-${esc(st.cls)}" aria-hidden="true"></span>${esc(st.text)}</span>
            ${ROW_CHEVRON}
          </button>
        </div>
      </li>`;
  }

  // A connection that waits for the owner (frame C2): its sign-in or its key, answered in the row.
  function needsConnRow(m) {
    const name = shortConnName(m);
    const action = m.readiness?.action;
    const keyed = action === 'credentials' || Boolean(m.signInBroken);
    const attr = keyed ? 'data-open-conn-creds' : action === 'sign_in' ? 'data-open-conn-signin' : 'data-open-conn';
    const apps = appAsks(m);
    const label = m.accountLabel && !name.toLowerCase().includes(String(m.accountLabel).toLowerCase()) ? ` ${m.accountLabel}` : '';
    const memScopes = memScopesOf(m.id);
    const waitN = waitingFor(m.id);
    const title = apps.length
      ? `${apps.map((x) => x.app || 'An app').join(', ')} needs sign-in`
      : keyed ? `The key for ${name}${label} needs an update` : `${name}${label} is signed out`;
    return `
      <li>
        <div class="row ctl-row hm-need-row" data-hm-row="${esc(m.id)}">
          <button type="button" class="hm-need-main" data-open-conn="${esc(m.id)}">
            ${renderConnLogo(m, { badge: false })}
            <span class="hm-need-tx">
              <span class="t">${esc(title)}</span>
              <span class="hm-need-d"><span class="hm-tag is-warn">${keyed ? 'Key' : 'Sign in'}</span>${esc(memScopes.length
                ? [`Memory of ${scopesLabel(memScopes)}`, 'its agents get only the pinned notes', waitN ? `${plainNotes(waitN)} wait` : ''].filter(Boolean).join(' · ')
                : placeLabel(m))}</span>
            </span>
          </button>
          ${memScopes.length ? `<button type="button" class="btn sm ghost" data-hm-mem-loop="${esc(m.id)}">Use Loop Memory</button>` : ''}
          <button type="button" class="btn sm fill" ${attr}="${esc(m.id)}">${keyed ? 'Update key' : 'Sign in'}</button>
        </div>
      </li>`;
  }

  // The other rows of "Needs you" (frame C2), from GET /api/approvals: an open Vault form, a "Which account?"
  // question, and a computer that an agent could not reach. Each one answers in its row.
  const agoText = (iso) => {
    const w = iso ? shortAgo(iso) : '';
    return w === 'just now' ? 'just now' : w ? `${w} ago` : '';
  };

  function moreRow({ mark, title, tag, sub, acts }) {
    return `
      <li>
        <div class="row ctl-row hm-need hm-ap-row hm-more-row">
          <span class="hm-lane hm-ap-lane">${mark}</span>
          <span class="hm-ap-tx">
            <span class="t">${esc(title)}</span>
            <span class="hm-need-d"><span class="hm-tag is-warn">${esc(tag)}</span>${esc(sub)}</span>
          </span>
          <div class="hm-acts">${acts}</div>
        </div>
      </li>`;
  }

  const keyAskText = (k) => `${k.agentName || 'An agent'} asks for a ${KEY_WORD[k.kind] || 'key'}`;

  function keyRequestRow(k) {
    const word = KEY_WORD[k.kind] || 'key';
    return moreRow({
      mark: approvalMark(k),
      title: `${keyAskText(k)}${k.destination ? ` for ${k.destination}` : ''}`,
      tag: word === 'key' ? 'Key' : word[0].toUpperCase() + word.slice(1),
      sub: [k.key, agoText(k.createdAt)].filter(Boolean).join(' · '),
      acts: `<button type="button" class="btn sm ghost" data-hm-key-x="${esc(k.id)}">Dismiss</button>
        <button type="button" class="btn sm fill" data-hm-key-add="${esc(k.id)}">Add ${esc(word)}</button>`,
    });
  }

  const accountAskText = (c) => `Which ${c.service || 'service'} account for ${c.agentName || 'the agent'}?`;

  function accountChoiceRow(c) {
    const id = esc(c.id);
    const opts = Array.isArray(c.options) ? c.options : [];
    const pick = opts.length <= ACCOUNT_BUTTONS
      ? opts.map((o) => `<button type="button" class="btn sm" data-hm-acct="${id}" data-conn="${esc(o.connId)}">${esc(o.label)}</button>`).join('')
      : `<select class="hm-acct-sel" data-hm-acct-sel="${id}" aria-label="Account">${opts.map((o) => `<option value="${esc(o.connId)}">${esc(o.label)}</option>`).join('')}</select>
        <button type="button" class="btn sm fill" data-hm-acct="${id}">Use it</button>`;
    return moreRow({
      mark: approvalMark(c),
      title: accountAskText(c),
      tag: 'Account',
      sub: ['The call stopped', agoText(c.updatedAt || c.createdAt)].filter(Boolean).join(' · '),
      acts: `<button type="button" class="btn sm ghost" data-hm-acct-x="${id}">Dismiss</button>${pick}`,
    });
  }

  function offlineRow(o) {
    const agents = Array.isArray(o.agents) ? o.agents : [];
    return moreRow({
      mark: `<span class="hm-pc">${PC_ICON}</span>`,
      title: `${o.name || 'A computer'} is offline`,
      tag: 'Offline',
      sub: [`${agents.length ? namesText(agents) : 'An agent'} could not reach it`, o.lastSeenAt ? `seen ${agoText(o.lastSeenAt)}` : ''].filter(Boolean).join(' · '),
      acts: `<button type="button" class="btn sm ghost" data-hm-off-x="${esc(o.deviceId)}">Dismiss</button>
        <a class="btn sm" href="#settings/computers/${esc(encodeURIComponent(o.deviceId))}">Open</a>`,
    });
  }

  // Frame M7: a memory app that does not answer. Its agents get only the pinned Loop notes until it works again.
  function memoryProblemRow(p) {
    const conn = mcps.find((m) => m.id === p.connectionId);
    const name = conn ? shortConnName(conn) : 'A memory app';
    const error = String(p.error || '').split('\n')[0].slice(0, 90);
    return moreRow({
      mark: `<span class="hm-pc">${MEM_ICON}</span>`,
      title: `${name} does not answer`,
      tag: 'Memory',
      sub: [`Agents of ${scopesLabel(listIn(p.scopes))} get only the pinned notes`, error, agoText(p.at)].filter(Boolean).join(' · '),
      acts: `<button type="button" class="btn sm ghost" data-hm-mem-loop="${esc(p.connectionId)}">Use Loop Memory</button>
        <button type="button" class="btn sm fill" data-hm-mem-test="${esc(p.connectionId)}">Test</button>`,
    });
  }

  // New notes that Loop kept while a memory app did not answer; the app works again, so they can go to it.
  function memoryWaitRow(w) {
    const conn = mcps.find((m) => m.id === w.connectionId);
    const name = conn ? shortConnName(conn) : 'the memory app';
    return moreRow({
      mark: `<span class="hm-pc">${MEM_ICON}</span>`,
      title: `${plainNotes(w.count)} wait for ${name}`,
      tag: 'Memory',
      sub: `Loop kept them in Loop Memory while ${name} did not answer`,
      acts: `<button type="button" class="btn sm fill" data-hm-mem-move="${esc(w.connectionId)}">Move ${plainNotes(w.count)}</button>`,
    });
  }

  function linkEnds(iso) {
    const t = Date.parse(iso || '');
    if (!Number.isFinite(t)) return 'The link works until they use it';
    const min = Math.round((t - Date.now()) / 60000);
    if (min < 60) return `The link ends in ${Math.max(1, min)} min`;
    if (min < 48 * 60) return `The link ends in ${Math.round(min / 60)} h`;
    return `The link works until ${new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}`;
  }

  // A Connect Link that waits for someone else (frame B3): copy it again, or cancel it.
  function linkWaitRow(l) {
    const conn = mcps.find((m) => m.id === l.connectionId);
    const service = l.serviceName || (conn ? shortConnName(conn) : 'the app');
    return `
      <li>
        <div class="row ctl-row hm-need hm-ap-row hm-more-row">
          <span class="hm-lane hm-ap-lane">${conn ? renderConnLogo(conn, { badge: false }) : '<span class="rv-dot is-wait" aria-hidden="true"></span>'}</span>
          <span class="hm-ap-tx">
            <span class="t">${esc(`Waiting for ${l.accountLabel || 'someone'} to sign in to ${service}`)}</span>
            <span class="hm-need-d"><span class="hm-tag">Link</span>${esc(linkEnds(l.expiresAt))}</span>
          </span>
          <div class="hm-acts">
            <button type="button" class="btn sm" data-hm-link-copy="${esc(l.linkId)}" data-hm-link-conn="${esc(l.connectionId)}">Copy link</button>
            <button type="button" class="btn sm ghost" data-hm-link-cancel="${esc(l.linkId)}">Cancel</button>
          </div>
        </div>
      </li>`;
  }

  const listOfMore = (name) => {
    const v = (getNeedsMore?.() || {})[name];
    return Array.isArray(v) ? v : [];
  };

  // One line for the closed "Needs you" bar: the newest ask, then how many more wait.
  function approvalSummary(item) {
    const what = String(item.title || item.target || 'An approval');
    const agent = String(item.agentName || '').trim();
    const who = agent && !what.toLowerCase().startsWith(agent.toLowerCase()) ? `${agent} · ` : '';
    return `${who}${what}${item.guard ? ' · Guard' : ''}`;
  }

  // The answers of this page, one line each, for DONE_MS (Doop frame C4: "Allowed once. … Just now · by you").
  function addDone(text) {
    if (!text) return;
    const list = Array.isArray(uiState.homeDone) ? uiState.homeDone : [];
    uiState.homeDone = [{ key: `${Date.now()}-${list.length}`, text, at: Date.now() }, ...list].slice(0, 3);
  }

  function doneHtml() {
    const now = Date.now();
    const list = (Array.isArray(uiState.homeDone) ? uiState.homeDone : []).filter((d) => now - d.at < DONE_MS);
    uiState.homeDone = list;
    if (!list.length) return '';
    return `
      <ul class="list hm-done-list" aria-live="polite">
        ${list.map((d) => {
          const when = shortAgo(new Date(d.at).toISOString());
          return `
          <li class="hm-done">
            <span class="hm-done-i">${DONE_ICON}</span>
            <span class="hm-done-t">${esc(d.text)}</span>
            <span class="hm-done-w">${esc(when === 'just now' ? 'Just now' : `${when} ago`)} · by you</span>
            <button type="button" class="hm-done-x" data-hm-done-x="${esc(d.key)}" aria-label="Hide this line">×</button>
          </li>`;
        }).join('')}
      </ul>`;
  }

  // A Guard request is allowed in its own row with the Vault PIN (Doop frame C4). The PIN goes to the same
  // POST /api/approvals/:id/approve as in the dialog (approval-dialog.js); the server checks it.
  function startGuardPin(host) {
    if (!host || !host.isConnected || host.firstElementChild) return;
    const id = host.dataset.hmGuardPin;
    const item = getPendingApprovals().find((p) => p.id === id);
    if (!item?.guard) return;
    if (auth && auth.vaultPinSet === false) {
      // No Vault PIN yet: the dialog makes one and allows the request with it.
      host.innerHTML = '<p class="hm-ap-note">Guard needs a Vault PIN of 6 digits. <button type="button" class="btn sm" data-hm-guard-setup>Create a PIN</button></p>';
      host.querySelector('[data-hm-guard-setup]').addEventListener('click', () => handleApprovalDecision(id, true));
      return;
    }
    askPassword(host, {
      passwordName: 'Vault PIN',
      message: 'Type your Vault PIN to allow it once.',
      submitLabel: 'Allow once',
      send: (password) => api(`/api/approvals/${encodeURIComponent(id)}/approve`, { method: 'POST', body: JSON.stringify({ password }) }),
    }).then((res) => {
      if (!res) return;
      setPendingApprovals?.(getPendingApprovals().filter((p) => p.id !== id));
      setHomeApprovalOpen(id, false);
      addDone(`Allowed once: "${String(item.title || item.target || 'request')}".`);
      renderApprovalBanner();
      refreshApprovals?.();
      paint();
    }, (err) => {
      if (err?.data?.code === 'guard_no_password') {
        if (auth) auth.vaultPinSet = false;
        handleApprovalDecision(id, true);
        return;
      }
      toast(err?.message || 'Could not allow it.', 'err');
      refreshApprovals?.();
      startGuardPin(host);
    });
  }

  function paint() {
    if (seq !== getRenderSeq()) return;
    const filter = uiState.homeProfile;
    const q = String(uiState.homeSearch || '').trim().toLowerCase();
    const scoped = mcps.filter((m) => inProfileFilter(m, filter, generalRec?.id || ''));
    const stamp = (a) => Date.parse(a?.createdAt || '') || 0;
    const approvals = getPendingApprovals();
    const signIns = scoped.filter(needsOwner);
    // All rows of Needs you that have a time, newest first; the connections that need a sign-in come last.
    const more = getNeedsMore?.() || {};
    const listOf = (v) => (Array.isArray(v) ? v : []);
    const when = (iso) => Date.parse(iso || '') || 0;
    const signInIds = new Set(mcps.filter(needsOwner).map((m) => m.id));
    const memProblems = listOf(more.memoryProblems).filter((p) => p && p.connectionId && !signInIds.has(p.connectionId) && listOf(p.scopes).length);
    const memWaiting = listOf(more.memoryWaiting).filter((w) => w && w.count > 0 && !signInIds.has(w.connectionId)
      && !memProblems.some((p) => p.connectionId === w.connectionId));
    const dated = [
      ...approvals.map((item) => ({
        at: stamp(item),
        line: () => approvalSummary(item),
        html: () => approvalRowHtml(item, {
          open: isHomeApprovalOpen(item.id),
          busy: inFlightApprovals.has(item.id),
          mark: approvalMark(item),
          when: item.createdAt ? shortAgo(item.createdAt) : '',
          helpers: approvalHelpers,
        }),
      })),
      ...listOf(more.keyRequests).map((k) => ({ at: when(k.createdAt), line: () => keyAskText(k), html: () => keyRequestRow(k) })),
      ...listOf(more.accountChoices).map((c) => ({ at: when(c.updatedAt || c.createdAt), line: () => accountAskText(c), html: () => accountChoiceRow(c) })),
      ...listOf(more.offlineComputers).map((o) => ({ at: when(o.lastRefusedAt), line: () => `${o.name || 'A computer'} is offline`, html: () => offlineRow(o) })),
      ...memProblems.map((p) => ({ at: when(p.at), line: () => `${shortConnName(mcps.find((m) => m.id === p.connectionId) || { name: 'A memory app' })} does not answer`, html: () => memoryProblemRow(p) })),
      ...memWaiting.map((w) => ({ at: 0, line: () => `${plainNotes(w.count)} wait for ${shortConnName(mcps.find((m) => m.id === w.connectionId) || { name: 'the memory app' })}`, html: () => memoryWaitRow(w) })),
    ].sort((a, b) => b.at - a.at);
    const needsTotal = dated.length + signIns.length;
    setHomeNeedsCount?.(needsTotal, signIns.length);
    // One item answers in place at once; more show as one bar until "Show all" (frame B1 → C2).
    const needsOpen = needsTotal === 1 || (needsTotal > 1 && uiState.homeNeedsOpen === true);
    const grouped = groupServiceRows(scoped.filter((m) => m.readiness?.state !== 'unsupported_workspace'))
      .sort((a, b) => shortConnName(a).localeCompare(shortConnName(b)));
    const searched = grouped.filter((m) => !q || `${m.name} ${m.id} ${m.description || ''}`.toLowerCase().includes(q));
    // The filters of the list: the place of an account, then the state of the row. A state with no rows is not a filter.
    const placeList = [...new Set(searched.flatMap(placesOfRow))].sort((a, b) => (a === 'Loop' ? -1 : b === 'Loop' ? 1 : a.localeCompare(b)));
    if (uiState.homePlace && !placeList.includes(uiState.homePlace)) uiState.homePlace = '';
    const placed = uiState.homePlace ? searched.filter((m) => placesOfRow(m).includes(uiState.homePlace)) : searched;
    const stateCount = { ok: 0, warn: 0, off: 0 };
    for (const m of placed) stateCount[rowStateOf(m).cls] = (stateCount[rowStateOf(m).cls] || 0) + 1;
    const stateFilter = stateCount[uiState.homeState] ? uiState.homeState : 'all';
    const allRows = stateFilter === 'all' ? placed : placed.filter((m) => rowStateOf(m).cls === stateFilter);
    const filtered = Boolean(q || uiState.homePlace || stateFilter !== 'all');
    const statePill = (key, label, n) => `<button type="button" class="rv-pill" data-hm-state="${key}" aria-pressed="${stateFilter === key}">${esc(label)}<span class="rv-pill-n">${esc(n)}</span></button>`;
    const filterBar = grouped.length > 6 ? `
          <div class="rv-filters" role="group" aria-label="Filter the connections">
            <div class="rv-pills">
              ${statePill('all', 'All', placed.length)}
              ${stateCount.ok ? statePill('ok', 'Works', stateCount.ok) : ''}
              ${stateCount.warn ? statePill('warn', 'Needs a look', stateCount.warn) : ''}
              ${stateCount.off ? statePill('off', 'Off', stateCount.off) : ''}
            </div>
            ${placeList.length > 1 ? `<select class="rv-fsel" data-hm-place aria-label="Place"><option value="">All places</option>${placeList.map((p) => `<option value="${esc(p)}" ${p === uiState.homePlace ? 'selected' : ''}>${esc(p)}</option>`).join('')}</select>` : ''}
          </div>` : '';
    const cut = !filtered && !uiState.homeAllRows && allRows.length > ROWS_SHOWN + 2;
    const rows = cut ? allRows.slice(0, ROWS_SHOWN) : allRows;
    const rest = cut ? allRows.slice(ROWS_SHOWN) : [];
    const chips = [['all', 'General'], ...namedProfiles.map((r) => [r.id, r.name])];
    const profileName = namedProfiles.find((r) => r.id === filter)?.name || '';
    const restNames = rest.slice(0, 4).map(shortConnName);
    const restText = `And ${rest.length} more: ${restNames.join(', ')}${rest.length > restNames.length ? ' and others' : ''}`;
    let needsHtml = '';
    if (needsTotal && !needsOpen) {
      const first = dated.length ? dated[0].line() : `${shortConnName(signIns[0])} needs sign-in`;
      needsHtml = `
        <button type="button" class="hm-nb" data-hm-needs-toggle data-hm-group="needs" aria-expanded="false">
          <span class="hm-nb-t"><span class="rv-dot is-warn" aria-hidden="true"></span>Needs you</span>
          <span class="hm-nb-n">${esc(needsTotal)}</span>
          <span class="hm-nb-i">${esc(first)} · and ${esc(needsTotal - 1)} more</span>
          <span class="hm-nb-l">Show all</span>
        </button>`;
    } else if (needsTotal) {
      const asks = approvals.filter((a) => !a.guard).length;
      needsHtml = `
        <section class="hm-sec hm-needs" aria-labelledby="hm-needs-t" data-hm-group="needs">
          <div class="hm-gh">
            <h2 id="hm-needs-t" class="is-warn">Needs you</h2>
            <span class="hm-gh-n">${esc(needsTotal)}</span>
            ${needsTotal > 1 ? '<span class="hm-gh-note">Newest first</span>' : ''}
            <span class="hm-gh-r">
              ${asks > 2 ? '<button type="button" class="btn sm ghost" data-hm-deny-all>Deny all</button>' : ''}
              ${needsTotal > 1 ? '<button type="button" class="btn sm ghost" data-hm-needs-toggle aria-expanded="true">Close</button>' : ''}
            </span>
          </div>
          <ul class="list hm-needs-list">
            ${dated.map((d) => d.html()).join('')}
            ${signIns.map(needsConnRow).join('')}
          </ul>
        </section>`;
    }
    const waitList = [...linkWaits.values()]
      .filter((l) => filter === 'all' || scoped.some((m) => m.id === l.connectionId))
      .sort((a, b) => (Date.parse(a.expiresAt || '') || 0) - (Date.parse(b.expiresAt || '') || 0));
    const waitsHtml = waitList.length ? `
        <section class="hm-sec hm-waits" aria-labelledby="hm-waits-t" data-hm-group="waits">
          <div class="hm-gh">
            <h2 id="hm-waits-t">Waiting for others</h2>
            <span class="hm-gh-n">${esc(waitList.length)}</span>
            <span class="hm-gh-note">They sign in with a link. You have nothing to do.</span>
          </div>
          <ul class="list hm-needs-list">${waitList.map(linkWaitRow).join('')}</ul>
        </section>` : '';
    const keepApproval = holdApprovalDialog(root);
    // A PIN form that is open keeps what was typed and its focus when Home draws again.
    const pinHosts = [...root.querySelectorAll('[data-hm-guard-pin]')].filter((h) => h.firstElementChild);
    const pinFocus = pinHosts.find((h) => h.contains(document.activeElement)) ? document.activeElement : null;
    root.innerHTML = `
      <section class="hm hm-home rv-page" aria-label="Home">
        <h1 class="sr-only">Home</h1>
        <div class="hm-top">
          <div class="hm-chips" role="group" aria-label="Profile">
            ${chips.map(([id, label]) => `<button type="button" class="hm-chip" data-hm-profile="${esc(id)}" aria-pressed="${filter === id}">${esc(label)}</button>`).join('')}
          </div>
          <div class="hm-top-r">
            <button type="button" class="btn sm hm-cat-btn" data-hm-catalog>${GRID_ICON}Catalog</button>
            <button type="button" class="btn sm fill" data-hm-add>+ Add connection</button>
          </div>
        </div>
        ${doneHtml()}
        ${needsHtml}
        ${waitsHtml}
        <section class="hm-sec" aria-labelledby="hm-conns-t" data-hm-group="connections">
          <div class="hm-gh">
            <h2 id="hm-conns-t">Connections</h2>
            <span class="hm-gh-n">${esc(allRows.length)}</span>
            <span class="hm-gh-note">${filter === 'all' ? 'General sees all of them' : `In ${esc(profileName)}`}</span>
            ${mcps.length > 6 ? `<span class="hm-gh-r"><input type="search" class="rv-search" id="home-search" value="${esc(uiState.homeSearch || '')}" placeholder="Find a connection" aria-label="Find a connection"></span>` : ''}
          </div>
          ${filterBar}
          ${rows.length ? `
            <ul class="list hm-svc-list">${rows.map(connRow).join('')}</ul>
            ${rest.length ? `<button type="button" class="hm-more" data-hm-all-rows>${esc(restText)}</button>` : ''}
            <p class="hm-foot">A connection holds accounts. A click on a row opens them.</p>` : `
            <div class="rv-empty">
              <p>${filtered ? 'No connection matches.' : filter === 'all' ? 'No connections yet. Add one from the Catalog, or ask your agent: “Connect my GitHub to Loop.”' : 'This profile has no connections yet.'}</p>
              <span class="rv-empty-acts">${filtered ? '<button type="button" class="btn sm" data-hm-clear>Show all</button>' : '<button type="button" class="btn sm fill" data-hm-catalog>Open Catalog</button>'}</span>
            </div>`}
        </section>
      </section>`;
    keepApproval();
    for (const old of pinHosts) {
      const slot = [...root.querySelectorAll('[data-hm-guard-pin]')].find((n) => n.dataset.hmGuardPin === old.dataset.hmGuardPin);
      if (slot) slot.replaceWith(old);
    }
    pinFocus?.focus?.();
    wire();
    keepInlineConnection(root);
    root.querySelectorAll('.hm-ap.is-open [data-hm-guard-pin]').forEach(startGuardPin);
  }

  function wire() {
    root.querySelectorAll('[data-hm-link-copy]').forEach((btn) => btn.addEventListener('click', async () => {
      const linkId = btn.dataset.hmLinkCopy;
      const copied = 'Link copied. Send it to the person who signs in.';
      const known = linkWaits.get(btn.dataset.hmLinkConn)?.connectUrl || linkUrls.get(linkId) || '';
      if (known) return void deps.copyText(known, copied);
      // The address did not load yet: ask Loop now.
      btn.disabled = true;
      try {
        const res = await api(`/api/mcps/${encodeURIComponent(btn.dataset.hmLinkConn)}/connect-links`);
        const url = (Array.isArray(res?.links) ? res.links : []).find((x) => x && x.id === linkId)?.connectUrl || '';
        if (!url) throw new Error('Loop has no copy of this link. Cancel it, then make a new one in the Catalog.');
        linkUrls.set(linkId, url);
        await deps.copyText(url, copied);
      } catch (err) {
        toast(err?.message || 'Loop could not copy the link.', 'err');
      }
      if (btn.isConnected) btn.disabled = false;
    }));
    root.querySelectorAll('[data-hm-link-cancel]').forEach((btn) => btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const res = await api(`/api/connect-links/${encodeURIComponent(btn.dataset.hmLinkCancel)}`, { method: 'DELETE' });
        toast(res?.removedAccount ? 'The link is cancelled. Loop removed the account that waited for it.' : 'The link is cancelled.', 'ok');
      } catch (err) {
        // A link that is gone already needs nothing more.
        if (err?.status !== 404) {
          toast(err?.message || 'Loop could not cancel the link.', 'err');
          if (btn.isConnected) btn.disabled = false;
          return;
        }
      }
      render();
    }));
    root.querySelectorAll('[data-hm-profile]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.homeProfile = btn.dataset.hmProfile;
      writeLocal(HOME_PROFILE_KEY, uiState.homeProfile);
      paint();
    }));
    // One door to add things: the Catalog (views/catalog-view.js). "+ Add connection" opens it with the
    // search ready (Doop frames B1 → B2).
    root.querySelectorAll('[data-hm-add]').forEach((btn) => btn.addEventListener('click', () => {
      try { sessionStorage.setItem('loop.catalogFocus', '1'); } catch { /* storage off */ }
      location.hash = 'catalog';
    }));
    root.querySelectorAll('[data-hm-catalog]').forEach((btn) => btn.addEventListener('click', () => {
      location.hash = 'catalog';
    }));
    root.querySelectorAll('[data-hm-needs-toggle]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.homeNeedsOpen = btn.getAttribute('aria-expanded') !== 'true';
      paint();
      root.querySelector('[data-hm-group="needs"]')?.scrollIntoView?.({ block: 'nearest' });
    }));
    root.querySelectorAll('[data-hm-state]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.homeState = btn.dataset.hmState;
      paint();
    }));
    root.querySelector('[data-hm-place]')?.addEventListener('change', (e) => {
      uiState.homePlace = e.currentTarget.value;
      paint();
    });
    root.querySelector('[data-hm-clear]')?.addEventListener('click', () => {
      uiState.homeState = 'all';
      uiState.homePlace = '';
      uiState.homeSearch = '';
      paint();
    });
    root.querySelector('[data-hm-all-rows]')?.addEventListener('click', () => {
      uiState.homeAllRows = true;
      paint();
    });
    const search = root.querySelector('#home-search');
    search?.addEventListener('input', () => {
      uiState.homeSearch = search.value;
      paint();
      const again = root.querySelector('#home-search');
      if (again) {
        again.focus();
        again.setSelectionRange(again.value.length, again.value.length);
      }
    });
    root.querySelectorAll('[data-open-conn]').forEach((btn) => btn.addEventListener('click', () => {
      const id = btn.dataset.openConn;
      if (!id) return;
      const members = btn.closest('li')?.querySelector('[data-hm-members]')?.dataset.hmMembers.split(' ') || [];
      openConnectionInline(connectionPopupCtx(), btn, id, { group: members.length > 1, members });
    }));
    root.querySelectorAll('[data-open-conn-signin]').forEach((btn) => btn.addEventListener('click', () => {
      const id = btn.dataset.openConnSignin;
      startInstantSignIn(id, {
        triggerBtn: btn,
        onFallback: (err) => openConnectionInline(connectionPopupCtx(), btn, id, {
          focusCredentials: true,
          authModeHint: err?.data?.authModeHint || null,
        }),
      });
    }));
    root.querySelectorAll('[data-open-conn-creds]').forEach((btn) => btn.addEventListener('click', () => {
      openConnectionInline(connectionPopupCtx(), btn, btn.dataset.openConnCreds, { focusCredentials: true });
    }));
    root.querySelectorAll('[data-hm-done-x]').forEach((btn) => btn.addEventListener('click', () => {
      uiState.homeDone = (uiState.homeDone || []).filter((d) => d.key !== btn.dataset.hmDoneX);
      paint();
    }));
    // Approvals: the row draws in approval-row.js; Review opens a request that sends a Vault secret first.
    // An answer on Home shows as a done line in place of a toast.
    const decide = async (id, approved, opts = {}) => {
      const res = await handleApprovalDecision(id, approved, { ...opts, quiet: true });
      if (!res?.ok) return;
      setHomeApprovalOpen(id, false);
      addDone(res.message);
      paint();
    };
    const visible = getPendingApprovals();
    root.querySelector('[data-hm-deny-all]')?.addEventListener('click', () => handleApproveAllDecision(false, visible));
    root.querySelectorAll('[data-hm-approve]').forEach((btn) => btn.addEventListener('click', () => {
      if (btn.hasAttribute('data-hm-review')) {
        setHomeApprovalOpen(btn.dataset.hmApprove, true)?.querySelector('.hm-ap-d')?.scrollIntoView?.({ block: 'nearest' });
        return;
      }
      decide(btn.dataset.hmApprove, true);
    }));
    root.querySelectorAll('[data-hm-approve-always-action]').forEach((btn) => btn.addEventListener('click', () => decide(btn.dataset.hmApproveAlwaysAction, true, { alwaysAllow: 'action' })));
    root.querySelectorAll('[data-hm-approve-always]').forEach((btn) => btn.addEventListener('click', () => decide(btn.dataset.hmApproveAlways, true, { alwaysAllow: true })));
    root.querySelectorAll('[data-hm-approve-always-conn]').forEach((btn) => btn.addEventListener('click', () => decide(btn.dataset.hmApproveAlwaysConn, true, { alwaysAllow: 'connection' })));
    root.querySelectorAll('[data-hm-deny]').forEach((btn) => btn.addEventListener('click', () => decide(btn.dataset.hmDeny, false)));
    // The other rows of Needs you. An answer shows as a done line; then the lists load again.
    const needsMoreList = (name) => listOfMore(name);
    const dropMore = (name, id, field = 'id') => {
      const cur = getNeedsMore?.() || {};
      setNeedsMore?.({ ...cur, [name]: needsMoreList(name).filter((x) => x[field] !== id) });
    };
    const moreAction = async (btn, run) => {
      const box = btn.closest('.hm-acts') || btn.parentElement;
      const parts = [...box.querySelectorAll('button, select')];
      parts.forEach((b) => { b.disabled = true; });
      try {
        await run();
      } catch (err) {
        parts.forEach((b) => { b.disabled = false; });
        toast(err?.message || 'That did not work. Try again.', 'err');
      }
      refreshApprovals?.();
    };
    root.querySelectorAll('[data-hm-key-add]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const id = btn.dataset.hmKeyAdd;
      try {
        // A new id for the same form: the agent's link keeps working (POST …/open).
        const res = await api(`/api/approvals/key-requests/${encodeURIComponent(id)}/open`, { method: 'POST' });
        if (res?.captureHash) location.hash = res.captureHash;
      } catch (err) {
        if (err?.status !== 404 && err?.status !== 410) throw err;
        dropMore('keyRequests', id);
        addDone('That form is closed. The agent can ask again.');
        paint();
      }
    })));
    root.querySelectorAll('[data-hm-key-x]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const id = btn.dataset.hmKeyX;
      const item = needsMoreList('keyRequests').find((k) => k.id === id);
      await api(`/api/approvals/key-requests/${encodeURIComponent(id)}`, { method: 'DELETE' }).catch((err) => {
        if (err?.status !== 404) throw err;
      });
      dropMore('keyRequests', id);
      addDone(`Dismissed. The ${KEY_WORD[item?.kind] || 'key'} form of ${item?.agentName || 'the agent'} is closed.`);
      paint();
    })));
    root.querySelectorAll('[data-hm-acct]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const id = btn.dataset.hmAcct;
      const connId = btn.dataset.conn || [...root.querySelectorAll('[data-hm-acct-sel]')].find((n) => n.dataset.hmAcctSel === id)?.value || '';
      if (!connId) return;
      const res = await api(`/api/approvals/account-choices/${encodeURIComponent(id)}`, { method: 'POST', body: JSON.stringify({ connId }) });
      dropMore('accountChoices', id);
      addDone(res?.message || 'Done. The agent can try again.');
      paint();
    })));
    root.querySelectorAll('[data-hm-acct-x]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const id = btn.dataset.hmAcctX;
      const item = needsMoreList('accountChoices').find((c) => c.id === id);
      await api(`/api/approvals/account-choices/${encodeURIComponent(id)}`, { method: 'DELETE' }).catch((err) => {
        if (err?.status !== 404) throw err;
      });
      dropMore('accountChoices', id);
      addDone(`Dismissed. The question comes back if ${item?.agentName || 'the agent'} uses ${item?.service || 'that service'} again.`);
      paint();
    })));
    root.querySelectorAll('[data-hm-off-x]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const id = btn.dataset.hmOffX;
      const item = needsMoreList('offlineComputers').find((o) => o.deviceId === id);
      await api(`/api/approvals/offline-computers/${encodeURIComponent(id)}`, { method: 'DELETE' });
      dropMore('offlineComputers', id, 'deviceId');
      addDone(`Dismissed. Loop shows it again if an agent cannot reach ${item?.name || 'the computer'}.`);
      paint();
    })));
    // Memory apps (frame M7): back to Loop Memory, one test search, or the waiting notes to the app.
    const memAppName = (connId) => {
      const conn = mcps.find((m) => m.id === connId);
      return conn ? shortConnName(conn) : 'The memory app';
    };
    root.querySelectorAll('[data-hm-mem-loop]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const connId = btn.dataset.hmMemLoop;
      const scopes = memScopesOf(connId);
      for (const scope of scopes) {
        const res = await useForScope(api, scope, '', 'Loop Memory');
        if (!res.ok) throw new Error(res.text);
      }
      addDone(`${scopesLabel(scopes) || 'The profile'} uses Loop Memory again. ${memAppName(connId)} stays a connection.`);
      paint();
    })));
    root.querySelectorAll('[data-hm-mem-test]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const scopes = memScopesOf(btn.dataset.hmMemTest);
      const res = await testScope(api, scopes[0] || 'all');
      if (!res.ok) throw new Error(res.text);
      addDone(res.text);
      paint();
    })));
    root.querySelectorAll('[data-hm-mem-move]').forEach((btn) => btn.addEventListener('click', () => moreAction(btn, async () => {
      const connId = btn.dataset.hmMemMove;
      let res;
      try {
        res = await api('/api/memory/move-waiting', { method: 'POST', body: JSON.stringify({ connectionId: connId }) });
      } catch (err) {
        if (err?.data?.code === 'SAVE_TOOL_NEEDS_MORE') throw new Error(`The save tool of ${memAppName(connId)} needs more than the text of a note. The notes stay in Loop Memory.`);
        throw err;
      }
      const moved = Number(res?.moved) || 0;
      const failed = Array.isArray(res?.failed) ? res.failed.length : 0;
      addDone(`${plainNotes(moved)} moved to ${memAppName(connId)}.${failed ? ` ${failed} did not move and stay in Loop Memory.` : ''}`);
      paint();
    })));
    root.querySelectorAll('[data-hm-ap-open]').forEach((btn) => btn.addEventListener('click', () => {
      // "Open" on a Guard row only opens it; the title line opens and closes the row.
      const open = btn.hasAttribute('data-hm-guard-open') || btn.getAttribute('aria-expanded') !== 'true';
      const li = setHomeApprovalOpen(btn.dataset.hmApOpen, open);
      if (open) startGuardPin(li?.querySelector('[data-hm-guard-pin]'));
    }));
  }

  setApprovalsOnHome(() => {
    if (seq !== getRenderSeq() || !root.isConnected) return;
    if (isPanelOpenOnPage()) {
      setConnectionsRefreshWaiting(true);
      return;
    }
    paint();
  });
  // Back from a link to an approval: the "Needs you" rows show open.
  if (getPendingApprovalsFocus() && getPendingApprovals().length > 0) uiState.homeNeedsOpen = true;
  paint();
  if (linkWaits.size) void loadLinkUrls();
  renderApprovalBanner();
  if (getPendingApprovalsFocus() && getPendingApprovals().length > 0) {
    root.querySelector('[data-hm-group="needs"]')?.scrollIntoView?.({ block: 'start' });
    setPendingApprovalsFocus(false);
  }
}
