// Settings view (#settings) shell and section renderer.

import { esc } from '../core/utils.js';
import { agentRows, mountSmsAgentCard } from '../agents-view.js';
import { openAddAgent } from '../add-agent.js';
import { mountPeople, resetPeople } from '../people.js';
import { confirmDialog } from '../components/confirm-dialog.js';
import { newPinInputAttrs, secretInputAttrs, wireRadioKeys } from '../approval-modes.js';
import { renderConnLogo } from './connection-helpers.js';
import { extractProfileRecords } from './profile-manager.js';
import { renderSettingsPage, resetSettingsPages, settingsComputersHtml, settingsPageOf } from './settings-pages.js';

// Settings is a page like Home, Memory and Vault: the shared header, then a row of sections.
// Every change saves on its own, as before.
// Computers come first: they are what a new user sets up first.

export const SETTINGS_TABS = [
  { id: 'agents', label: 'Computers' },
  { id: 'general', label: 'General', icon: '<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M4 6h12M4 14h12"/><circle cx="8" cy="6" r="2" fill="var(--st-dot)"/><circle cx="13" cy="14" r="2" fill="var(--st-dot)"/></svg>' },
  { id: 'people', label: 'People' },
  { id: 'text', label: 'Loop Agent', optional: true, icon: '<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 3.5c-4.1 0-7.2 2.6-7.2 5.9 0 1.8.9 3.4 2.4 4.5l-.9 2.6 2.9-1.2c.9.2 1.8.4 2.8.4 4.1 0 7.2-2.6 7.2-6.3S14.1 3.5 10 3.5z"/></svg>' },
  { id: 'vault', label: 'Security', icon: '<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="9" width="12" height="8" rx="2"/><path d="M7 9V6.5a3 3 0 0 1 6 0V9"/></svg>' },
  { id: 'billing', label: 'Plan', icon: '<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="14" height="10" rx="2"/><path d="M3 9h14"/></svg>' },
  { id: 'account', label: 'Account', icon: '<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><circle cx="10" cy="7.5" r="3"/><path d="M4.5 16a5.5 5.5 0 0 1 11 0"/></svg>' },
];

// Other names a link can use for a section: the name on screen (#settings?tab=security is Security).
const SETTINGS_TAB_ALIASES = {
  computers: 'agents',
  team: 'people',
  security: 'vault',
  plan: 'billing',
  enterprise: 'billing', // Enterprise is a row of Plan
};

/** The section that a ?tab= value names; General when it names none. */
export function settingsTabId(tab) {
  const id = Object.hasOwn(SETTINGS_TAB_ALIASES, tab) ? SETTINGS_TAB_ALIASES[tab] : tab;
  return SETTINGS_TABS.some((t) => t.id === id) ? id : 'general';
}

// Vault and Settings rows are one line each: an icon, what it is,
// and on the right one value, switch or chevron. What else there is to say opens under the row.
export const ST_ICON_PATHS = {
  auto: '<path d="M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8z"/><path d="M18 15l.8 2.2L21 18l-2.2.8L18 21l-.8-2.2L15 18l2.2-.8z"/>',
  progressive: '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
  direct: '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 12.5l9 5 9-5M3 16.5l9 5 9-5"/>',
  person: '<circle cx="12" cy="8.5" r="3.5"/><path d="M5 20a7 7 0 0 1 14 0"/>',
  look: '<circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 0 0 16z" fill="currentColor" stroke="none"/>',
  plug: '<path d="M9 7V3M15 7V3M7 7h10v4a5 5 0 0 1-10 0z"/><path d="M12 16v5"/>',
  key: '<circle cx="8.5" cy="15.5" r="4"/><path d="M11.5 12.5L20 4M17 7l2.5 2.5M15 9l2 2"/>',
  download: '<path d="M12 4v11M7.5 10.5L12 15l4.5-4.5M5 19.5h14"/>',
  shield: '<path d="M12 3l7 2.8v5.2c0 4.3-2.9 7.7-7 9.4-4.1-1.7-7-5.1-7-9.4V5.8z"/>',
  payment: '<rect x="3" y="5.5" width="18" height="13" rx="2.5"/><path d="M3 10h18M7 15h3"/>',
  login: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c4.5 4.6 4.5 12.4 0 17-4.5-4.6-4.5-12.4 0-17z"/>',
  api_key: '<circle cx="8.5" cy="15.5" r="4"/><path d="M11.5 12.5L20 4M17 7l2.5 2.5M15 9l2 2"/>',
  write: '<path d="M4.5 19.5l1-4L16 5l3 3L8.5 18.5z"/><path d="M14 7l3 3"/>',
  text: '<path d="M12 4c-4.8 0-8.5 3-8.5 7 0 2.2 1.1 4.1 2.9 5.4L5.5 20l3.7-1.6c.9.2 1.8.3 2.8.3 4.8 0 8.5-3.2 8.5-7.4S16.8 4 12 4z"/>',
  signout: '<path d="M14 4.5H6.5A1.5 1.5 0 0 0 5 6v12a1.5 1.5 0 0 0 1.5 1.5H14M10 12h10M16.5 8.5L20 12l-3.5 3.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  minus: '<path d="M5 12h14"/>',
  note: '<path d="M6 3.5h8.5L19 8v12.5H6z"/><path d="M14 3.5V8h5M9 12.5h6M9 16h4"/>',
  delete: '<path d="M4 7h16M9.5 7V4.5h5V7M6 7l1 13h10l1-13M10 11v5.5M14 11v5.5"/>',
  lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8.5 10.5V7.5a3.5 3.5 0 0 1 7 0v3"/>',
  cloud: '<path d="M7 18.5h10.5a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.4 9.1 4.7 4.7 0 0 0 7 18.5z"/>',
  storage: '<ellipse cx="12" cy="6.5" rx="7.5" ry="3"/><path d="M4.5 6.5v5c0 1.66 3.36 3 7.5 3s7.5-1.34 7.5-3v-5M4.5 11.5v5c0 1.66 3.36 3 7.5 3s7.5-1.34 7.5-3v-5"/>',
  team: '<circle cx="9" cy="9" r="3.2"/><path d="M3.5 19a5.5 5.5 0 0 1 11 0M16 6.3a3.2 3.2 0 0 1 0 5.4M17.5 14.2a5.5 5.5 0 0 1 3 4.8"/>',
  enterprise: '<path d="M4 20.5V6l8-3v17.5M12 9h8v11.5M3 20.5h18M7 8.5h2M7 12h2M7 15.5h2M15 12.5h2M15 16h2"/>',
  restore: '<path d="M4 12a8 8 0 1 0 2.4-5.7M4 4.5V9h4.5"/>',
  laptop: '<path d="M5.5 6h13a1 1 0 0 1 1 1v8.5h-15V7a1 1 0 0 1 1-1z"/><path d="M2.5 15.5h19l-1 2.5h-17z"/>',
  globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.5 2.6 14.5 0 17M12 3.5c-2.6 2.5-2.6 14.5 0 17"/>',
  map: '<path d="M3.5 6.5L9 4l6 2.5L20.5 4v13.5L15 20l-6-2.5-5.5 2.5z"/><path d="M9 4v13.5M15 6.5V20"/>',
  pulse: '<path d="M3 12h3.5l2.5-6 4 12 2.5-6H21"/>',
};

export const ST_LOOP_MARK = '<svg width="22" height="12" viewBox="0 0 26 14" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M13 7c-2.2-3.2-4-5-6.3-5A5 5 0 0 0 6.7 12c2.3 0 4.1-1.8 6.3-5zm0 0c2.2 3.2 4 5 6.3 5a5 5 0 0 0 0-10c-2.3 0-4.1 1.8-6.3 5z"/></svg>';
export const LN_CHEV = '<svg class="ln-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>';

export function lnIcon(name) {
  if (name === 'loop') return `<span class="ln-ic" aria-hidden="true">${ST_LOOP_MARK}</span>`;
  return `<span class="ln-ic" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${ST_ICON_PATHS[name] || ''}</svg></span>`;
}

// The seven Looks (tokens.css). theme-boot.js applies the choice before paint and keeps it on this
// device; the account keeps a copy too (PATCH /api/onboarding), so a second device gets it.
export const LOOKS = [['midnight', 'Midnight'], ['ivory', 'Ivory'], ['paper', 'Paper'], ['night', 'Night'], ['moss', 'Moss'], ['tide', 'Tide'], ['graphite', 'Graphite']];

export function lookSegment() {
  const now = window.loopTheme?.get?.() || {};
  const look = LOOKS.some(([id]) => id === now.look) ? now.look : 'midnight';
  return `<div class="st-looks">
    <div class="st-look st-look-lk" role="radiogroup" aria-label="Look">${LOOKS.map(([id, label]) => `<button type="button" role="radio" class="st-lk st-lk-${id}" aria-checked="${id === look}" data-look="${id}"><span class="st-lk-chip" aria-hidden="true"></span><span>${label}</span></button>`).join('')}</div>
    <label class="st-auto-night"><input type="checkbox" class="st-sw st-sw-input" role="switch" data-auto-night ${now.autoNight !== false ? 'checked' : ''}><span>Use Midnight when my computer is in dark mode</span></label>
  </div>`;
}

export function wireLook(root, api = null) {
  const seg = root.querySelector('.st-look');
  if (!seg) return;
  const keep = (patch) => api?.('/api/onboarding', { method: 'PATCH', body: JSON.stringify(patch) }).catch(() => {});
  wireRadioKeys(seg.parentElement);
  seg.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-look]');
    if (!btn) return;
    window.loopTheme?.set(btn.dataset.look);
    keep({ look: btn.dataset.look });
    seg.querySelectorAll('[data-look]').forEach((b) => {
      const on = b === btn;
      b.setAttribute('aria-checked', String(on));
      b.tabIndex = on ? 0 : -1;
    });
  });
  root.querySelector('[data-auto-night]')?.addEventListener('change', (e) => {
    window.loopTheme?.setAutoNight?.(e.target.checked);
    keep({ autoNight: e.target.checked });
  });
}

export function stHead(title, cap = '') {
  return `<div class="st-sh"><h3 class="st-h">${esc(title)}</h3>${cap ? `<span class="st-cap">${esc(cap)}</span>` : ''}</div>`;
}

// In all three rows below, title, sub and value are trusted HTML: callers escape what comes from data.
// A row with a control. Its text is a button that opens one quiet line of help under it.
export function stRow({ icon, title, sub = '', ctl = '', attrs = '', cls = '' }) {
  const text = `<span class="ln-t">${title}</span>${sub ? `<span class="ln-d">${sub}</span>` : ''}`;
  return `
    <div class="st-row ln${cls ? ` ${cls}` : ''}" ${attrs}>
      ${lnIcon(icon)}
      ${sub ? `<button type="button" class="ln-tx" data-st-help aria-expanded="false">${text}</button>` : `<span class="ln-tx">${text}</span>`}
      ${ctl}
    </div>`;
}

// A row that does something or opens a form: the whole line is the button.
export function stGo({ icon, title, sub = '', value = '', cls = '', attrs = '', href = '' }) {
  const inner = `${lnIcon(icon)}
      <span class="ln-tx"><span class="ln-t">${title}</span>${sub ? `<span class="ln-d">${sub}</span>` : ''}</span>
      ${value ? `<span class="ln-v">${value}</span>` : ''}${LN_CHEV}`;
  return href
    ? `<a class="st-row ln ln-go ${cls}" href="${href}" ${attrs}>${inner}</a>`
    : `<button type="button" class="st-row ln ln-go ${cls}" ${attrs}>${inner}</button>`;
}

// A row that folds open in place.
export function stFold({ key, icon, title, value = '', body = '', open = false }) {
  return `
    <details class="st-fold" data-fold="${esc(key)}" ${open ? 'open' : ''}>
      <summary class="st-row ln ln-go">${lnIcon(icon)}<span class="ln-tx"><span class="ln-t">${title}</span></span>${value ? `<span class="ln-v">${value}</span>` : ''}${LN_CHEV}</summary>
      <div class="st-fold-b">${body}</div>
    </details>`;
}

export function formatStorageBytes(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  if (n >= 1024 ** 3) {
    const gb = n / (1024 ** 3);
    return `${gb % 1 === 0 ? gb.toFixed(0) : gb.toFixed(1)} GB`;
  }
  if (n >= 1024 ** 2) {
    const mb = n / (1024 ** 2);
    return `${mb >= 100 || mb % 1 === 0 ? Math.round(mb) : mb.toFixed(1)} MB`;
  }
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

const IMPORT_BUCKETS = [
  ['connections', 'HTTP connections'],
  ['skills', 'Skills'],
  ['memory', 'Memory'],
  ['vault', 'Vault keys'],
  ['profiles', 'Profiles'],
  ['projects', 'Profiles'],
];

function countField(obj, keys) {
  if (!obj || typeof obj !== 'object') return null;
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (Array.isArray(v)) return v.length;
  }
  return null;
}

function summarizeImportResult(res) {
  if (!res || typeof res !== 'object') {
    return { rows: [], totalImport: null, warnings: [], message: '' };
  }
  const container = res.summary || res.preview || res.categories || res.plan || res.counts || null;
  const rows = [];
  const seenLabels = new Set();
  for (const [key, label] of IMPORT_BUCKETS) {
    const bucket = (container && typeof container === 'object' && !Array.isArray(container) ? container[key] : undefined)
      ?? (res[key] !== undefined ? res[key] : undefined);
    let toImport = null;
    let toSkip = null;
    let conflicts = null;
    if (typeof bucket === 'number' && Number.isFinite(bucket)) {
      toImport = bucket;
    } else if (Array.isArray(bucket)) {
      toImport = bucket.length;
    } else if (bucket && typeof bucket === 'object') {
      toImport = countField(bucket, ['import', 'toImport', 'willImport', 'imported', 'add', 'added', 'create', 'created', 'migrate', 'migrated', 'count']);
      toSkip = countField(bucket, ['skip', 'skipped', 'willSkip', 'existing', 'duplicate', 'duplicates', 'unchanged']);
      conflicts = countField(bucket, ['collide', 'collided', 'collisions', 'conflict', 'conflicts']);
    }
    const mapImport = countField(res.toImport || res.willImport || res.imported || res.added, [key]);
    const mapSkip = countField(res.skipped || res.willSkip || res.existing, [key]);
    const mapConflict = countField(res.conflicts || res.collisions || res.collided, [key]);
    if (toImport === null && mapImport !== null) toImport = mapImport;
    if (toSkip === null && mapSkip !== null) toSkip = mapSkip;
    if (conflicts === null && mapConflict !== null) conflicts = mapConflict;
    if (toImport !== null || toSkip !== null || conflicts !== null) {
      if (seenLabels.has(label)) continue;
      seenLabels.add(label);
      rows.push({
        label,
        toImport: toImport ?? 0,
        toSkip: toSkip ?? 0,
        conflicts: conflicts ?? 0,
      });
    }
  }
  if (rows.length === 0) {
    const fallbackImport = countField(res, ['toImport', 'willImport', 'imported', 'added', 'importCount']);
    const fallbackSkip = countField(res, ['skipped', 'willSkip', 'skipCount']);
    const fallbackConflict = countField(res, ['conflicts', 'collisions', 'conflictCount']);
    if (fallbackImport !== null || fallbackSkip !== null || fallbackConflict !== null) {
      rows.push({
        label: 'Items',
        toImport: fallbackImport ?? 0,
        toSkip: fallbackSkip ?? 0,
        conflicts: fallbackConflict ?? 0,
      });
    }
  }
  const totalImport = rows.length > 0 ? rows.reduce((sum, r) => sum + r.toImport, 0) : null;
  const warnings = [
    ...(Array.isArray(res.warnings) ? res.warnings : []),
    ...(Array.isArray(res.notes) ? res.notes : []),
  ].map((w) => (typeof w === 'string' ? w : w?.message || '')).filter(Boolean);
  const message = typeof res.message === 'string' ? res.message : '';
  return { rows, totalImport, warnings, message };
}

export function createSettingsController(deps) {
  const {
    api,
    auth,
    toast,
    copyText,
    renderErrorState,
    PAGES,
    uiState,
    canImportFromMac,
    canRestoreMac,
    getClerk,
    pageTop,
    railHtml,
    wireSideRail,
    whenShown,
    syncTopChrome,
    agentPopupCtx,
    lockDashboard,
    signOutOfLoop,
    exportSettingsSub,
  } = deps;

  let settingsPop = null; // the Settings page on screen: { el, tab, token }

  // The sections this workspace has: General holds only settings of a Loop on this computer.
  function settingsTabs(smsEnabled = false, people = true) {
    return SETTINGS_TABS.filter((t) => (t.id !== 'general' || auth.mode !== 'clerk')
      && (t.id !== 'people' || people) && (!t.optional || smsEnabled));
  }

  // Goes to the Settings page, on one of its sections.
  function openSettings(tab = 'general') {
    const want = settingsTabId(tab);
    location.hash = want === 'general' ? '#settings' : `#settings?tab=${want}`;
  }

  // Every section on one scrolling page, with a side menu like Home's that follows the scroll.
  function renderSettings(root, seq, params) {
    // Approval rules moved to Vault, and Prefer defaults moved to Profiles; old links redirect cleanly.
    const rawTab = params?.get('tab');
    if (rawTab === 'approvals') {
      location.replace('#vault');
      return;
    }
    if (rawTab === 'routing' || rawTab === 'defaults') {
      location.replace('#profiles/general');
      return;
    }
    // The pages under Settings (settings-pages.js): computers, agents, Activity and the Map.
    const page = settingsPageOf();
    if (page) {
      resetPeople();
      settingsPop = null;
      return renderSettingsPage(root, page, { api, esc, toast, copyText, agentPopupCtx });
    }
    resetSettingsPages();
    if (params?.get('tab') === 'activity') {
      location.replace('#settings/activity');
      return;
    }
    const checkoutState = String(params?.get('checkout') || '').trim().toLowerCase();
    const checkoutSessionId = String(params?.get('session_id') || '').trim();
    const resumeInstall = String(
      params?.get('resume_install')
      || new URLSearchParams(location.search).get('resume_install')
      || new URLSearchParams(location.hash.split('?')[1] || '').get('resume_install')
      || '',
    ).trim();
    // "Add a computer" (Home, old links) has its own page, also when an install waits for the computer.
    if (params?.get('add') === 'computer') {
      location.replace(`#settings/computers/add${resumeInstall ? `?resume_install=${encodeURIComponent(resumeInstall)}` : ''}`);
      return;
    }
    const requestedTab = params?.get('upgrade') === '1' || checkoutState || resumeInstall
      ? 'billing'
      : (params?.get('tab') || 'general');
    const want = settingsTabId(requestedTab);
    if (checkoutState === 'success' || checkoutState === 'cancel') {
      history.replaceState(
        null,
        '',
        resumeInstall ? `#settings?tab=billing&resume_install=${encodeURIComponent(resumeInstall)}` : '#settings?tab=billing',
      );
    }
    resetPeople();
    root.innerHTML = `
      <section class="rv-page st-page st-one" aria-label="Settings">
        <div class="rv-head"><div><h1 class="rv-t">Settings</h1><p class="rv-sub">Your computers, your people and your plan. Each row opens in place, and a change saves at once.</p></div></div>
        <div class="st-body" id="st-body"></div>
      </section>
    `;
    settingsPop = {
      el: root,
      tab: want,
      token: 0,
      seq,
      checkout: checkoutState ? { state: checkoutState, sessionId: checkoutSessionId } : null,
      resumeInstall,
      billingBanner: null,
      pinJustSaved: false,
    };
    return loadSettingsPopup();
  }

  // Settings is a page now; leaving it only forgets the page, the next page replaces it on screen.
  function closeSettings() {
    settingsPop = null;
    resetSettingsPages();
  }

  // Brings one section to the top of the list (a link like #settings?tab=vault).
  function showSettingsTab(tab) {
    if (!settingsPop) return;
    const want = settingsTabId(tab);
    settingsPop.tab = want;
    if (want !== 'vault') {
      window.__loopAnalytics?.pageview(`#settings?tab=${want}`, { section: 'settings', tab: want });
    }
    // One column with no side menu (Doop frame I1): the page itself scrolls to the section.
    const pane = settingsPop.el.querySelector(`[data-st-pane="${want}"]`);
    if (pane && want !== 'general') whenShown(pane, () => pane.scrollIntoView({ block: 'start' }));
  }

  async function loadSettingsPopup() {
    if (!settingsPop) return;
    const pop = settingsPop;
    const token = ++pop.token;
    const body = pop.el.querySelector('#st-body');
    const current = () => settingsPop === pop && pop.token === token;
    if (!body.firstElementChild) body.innerHTML = '<div class="st-wait" role="status"><div class="spin" aria-hidden="true"></div></div>';
    let data;
    let billingRes;
    let smsRes = { enabled: false };
    let connectRes = null;
    let people = null;
    let agentsRes = null;
    let inviteRes = null;
    const isHostedWorkspace = auth.mode === 'clerk' && !canImportFromMac();
    const checkoutReturn = pop.checkout;
    let syncedCheckout = null;
    if (checkoutReturn) {
      pop.checkout = null;
      if (checkoutReturn.state === 'success' && checkoutReturn.sessionId) {
        syncedCheckout = await api('/api/billing/checkout/sync', {
          method: 'POST',
          body: JSON.stringify({ sessionId: checkoutReturn.sessionId }),
        }).catch(() => null);
      } else if (checkoutReturn.state === 'cancel') {
        pop.billingBanner = {
          kind: 'info',
          title: 'Checkout canceled',
          text: 'No charge was made. Subscribe whenever you are ready.',
        };
      }
    }
    // The paired computers for Settings › Agents. On Loop Cloud they are the answer in connectRes.
    const devicesLoad = isHostedWorkspace ? null : api('/api/connect/devices').catch(() => null);
    try {
      [data, people, billingRes, smsRes, connectRes, agentsRes, inviteRes] = await Promise.all([
        api('/api/settings'),
        api('/api/people').catch(() => null),
        syncedCheckout ? Promise.resolve(syncedCheckout) : api('/api/billing').catch(() => null),
        api('/api/sms-agent').catch(() => ({ enabled: false })),
        api(isHostedWorkspace ? '/api/connect/devices' : '/api/local/connect').catch(() => null),
        api('/api/agents').catch(() => null),
        isHostedWorkspace ? api('/api/invites/mine').catch(() => null) : Promise.resolve(null),
      ]);
    } catch (err) {
      if (!current()) return;
      renderErrorState(body, err, () => loadSettingsPopup());
      return;
    }
    if (!current()) return;
    if (checkoutReturn?.state === 'success') {
      if (billingRes?.loopConnectActive) {
        const extras = [];
        if (billingRes.extraDevices > 0) {
          extras.push(`${billingRes.extraDevices} extra ${billingRes.extraDevices === 1 ? 'device' : 'devices'}`);
        }
        pop.checkoutRetries = 0;
        pop.billingBanner = {
          kind: 'ok',
          title: 'Loop Connect is active',
          text: extras.length
            ? `Your subscription is ready with ${extras.join(' and ')}.`
            : 'Your cloud workspace and 2 device slots are ready.',
        };
      } else if ((pop.checkoutRetries || 0) < 3) {
        pop.checkoutRetries = (pop.checkoutRetries || 0) + 1;
        pop.billingBanner = {
          kind: 'info',
          title: 'Confirming your subscription…',
          text: 'Stripe is finishing payment confirmation. Refreshing your plan in a moment.',
        };
        setTimeout(() => {
          if (settingsPop === pop) {
            pop.checkout = checkoutReturn;
            loadSettingsPopup();
          }
        }, 2500);
      } else {
        pop.billingBanner = {
          kind: 'info',
          title: 'Waiting for Stripe confirmation',
          text: 'If you finished checkout, reload in a few seconds for your active plan to appear.',
        };
      }
    }
    const sms = smsRes && smsRes.enabled ? smsRes : { enabled: false };
    const agentList = agentsRes ? agentRows(
      Array.isArray(agentsRes.agents) ? agentsRes.agents : [],
      Array.isArray(agentsRes.connected) ? agentsRes.connected : [],
    ) : null;
    const devicesRes = isHostedWorkspace ? connectRes : await devicesLoad;
    if (!current()) return;
    fillSettings(body, data, billingRes, sms, connectRes, people, agentList, { agentsRes }, inviteRes, devicesRes);
    showSettingsTab(pop.tab);
  }

  function fillSettings(root, data, billingRes, smsRes = { enabled: false }, connectRes = null, people = null, agentList = null, routingData = {}, inviteRes = null, devicesRes = null) {
    const settings = data.settings || data;
    const openFolds = new Set([...root.querySelectorAll('details[data-fold][open]')].map((d) => d.dataset.fold));
    const billing = billingRes && typeof billingRes === 'object' ? billingRes : null;
    const sms = smsRes && smsRes.enabled ? smsRes : { enabled: false };
    const appMode = auth.mode === 'clerk';
    const isHostedCloud = appMode && !canImportFromMac();
    const profileRecords = extractProfileRecords(data);
    syncTopChrome(profileRecords, { loaded: true });
    const selChev = LN_CHEV;
    const loopConnectActive = Boolean(billing?.loopConnectActive);
    const extraDevices = Number(billing?.extraDevices) || 0;
    const extraPriceUsd = Number(billing?.extraDevicePriceMonthly) || 5;
    const extraDeviceEnabled = Boolean(billing?.extraDeviceEnabled);
    const canManageExtraDevices = Boolean(billing?.canManageExtraDevices);
    const pastDue = Boolean(billing?.pastDue || billing?.status === 'past_due');
    const hostedDevices = isHostedCloud && Array.isArray(connectRes?.devices) ? connectRes.devices : [];
    const hostedMaxDevices = isHostedCloud ? (connectRes?.maxDevices ?? (2 + extraDevices)) : 2;
    const planName = billing?.selfHosted
      ? 'Loop (Local)'
      : pastDue
        ? 'Loop Connect (Past due)'
        : loopConnectActive
          ? (billing?.invited && billing?.plan === 'free'
              ? 'Loop Connect (Invited)'
              : (billing?.planName || 'Loop Connect'))
          : 'Loop Cloud (Locked)';
    const activeDeviceCount = hostedMaxDevices || (2 + extraDevices);
    const planLine = billing?.selfHosted
      ? 'Free forever on 1 local computer · Unlimited connections & agents · Local-only'
      : pastDue
        ? 'Your last payment failed · Update your payment method in Stripe to restore Loop Cloud'
        : loopConnectActive
          ? (billing?.cancelAtPeriodEnd && billing?.currentPeriodEnd
              ? `Cancels on ${new Date(billing.currentPeriodEnd).toLocaleDateString()} · Access continues until then`
              : `Active · Up to ${activeDeviceCount} paired computers · Unlimited connections & agents`)
          : 'Unlock Loop Connect ($12/mo) for Loop Cloud and 2 paired computers — or run Loop locally for free';
    const buyConnect = Boolean(billing?.billingEnabled && !loopConnectActive && !pastDue);
    const planGo = (plan, icon, title, price, sub) => stGo({ icon, title, sub, value: price, attrs: `data-st-waitlist="${plan}" aria-expanded="false" aria-controls="billing-waitlist-form"` });
    const teamPriceUsd = Number(billing?.plans?.find?.((p) => p.id === 'team')?.priceMonthly) || 24;
    const signedInEmail = String(auth.email || getClerk()?.user?.primaryEmailAddress?.emailAddress || '');
    const teamRowHtml = planGo('team', 'team', 'Loop Team', `$${esc(teamPriceUsd)}/seat`, 'Shared team Vaults, org policies, and audit logs. Waitlist open');
    const localLinkState = !isHostedCloud && connectRes && typeof connectRes === 'object' ? connectRes : { linked: false };
    const pairedCloudBase = /^https?:\/\//i.test(String(localLinkState.cloudUrl || ''))
      ? String(localLinkState.cloudUrl).replace(/\/+$/, '')
      : 'https://useloop.sh';
    const resumeInstallId = isHostedCloud ? String(settingsPop?.resumeInstall || '').trim() : '';
    const resumeBannerHtml = resumeInstallId
      ? stRow({
          icon: 'download',
          title: `Finish installing ${esc(resumeInstallId)}`,
          sub: `Pair a computer in Settings › Agents to finish installing <code>${esc(resumeInstallId)}</code>`,
          attrs: 'role="status"',
        })
      : '';
    const billingBanner = settingsPop?.billingBanner || null;
    const statusBannerHtml = billingBanner
      ? stRow({
          icon: billingBanner.kind === 'ok' ? 'loop' : 'note',
          title: esc(billingBanner.title),
          sub: esc(billingBanner.text),
          attrs: 'role="status" data-billing-banner',
          ctl: '<button type="button" class="vd-act" id="billing-banner-dismiss">Dismiss</button>',
        })
      : pastDue
        ? stRow({
            icon: 'payment',
            title: '<span class="is-warn">Payment past due</span>',
            sub: 'Update your card in Stripe to keep Loop Cloud and device relay active',
            attrs: 'role="alert"',
            ctl: billing?.canManageBilling ? '<button type="button" class="vd-act" id="billing-banner-portal">Update payment</button>' : '',
          })
        : (billing?.cancelAtPeriodEnd && billing?.currentPeriodEnd)
          ? stRow({
              icon: 'payment',
              title: `Subscription ending ${esc(new Date(billing.currentPeriodEnd).toLocaleDateString())}`,
              sub: 'Your Loop Connect access continues until the end of this billing period',
              attrs: 'role="status"',
              ctl: billing?.canManageBilling ? '<button type="button" class="vd-act" id="billing-banner-portal">Resume in Stripe</button>' : '',
            })
          : '';
    const checkoutCardHtml = buyConnect
      ? `
        <form id="billing-checkout-form" class="st-list" method="post" aria-label="Subscribe to Loop Connect">
          ${stRow({
            icon: 'cloud',
            title: 'Loop Connect',
            sub: 'Loop Cloud access, 2 paired computers, and unlimited connections &amp; agents',
            ctl: '<span class="ln-v">$12/mo</span>',
          })}
          ${extraDeviceEnabled ? stRow({
            icon: 'plus',
            title: 'Extra device slots',
            sub: `Beyond the 2 included computers (+$${esc(extraPriceUsd)}/mo each)`,
            ctl: `
              <div class="st-stepper" role="group" aria-label="Extra device slots">
                <button type="button" class="st-step-btn" id="billing-co-dev-minus" aria-label="Decrease extra devices" disabled>−</button>
                <span class="st-step-val" id="billing-co-dev-val">0</span>
                <button type="button" class="st-step-btn" id="billing-co-dev-plus" aria-label="Increase extra devices">+</button>
              </div>`,
          }) : ''}
          <div class="vd-row">
            <span class="vd-k" id="billing-co-summary">Total: <strong>$12/mo</strong> · Cancel anytime in Stripe</span>
            <span class="vd-v"></span>
            <button type="submit" class="btn sm fill" id="billing-upgrade-pro">Subscribe with Stripe</button>
          </div>
        </form>
      `
      : '';
    const transportLabelOf = (mode) => (
      mode === 'tailscale' ? 'Tailscale' : mode === 'cloudflare_tunnel' ? 'Cloudflare Tunnel' : 'Outbound TLS'
    );
    const loopConnectSectionHtml = isHostedCloud
      ? `
        <div class="st-grp">Computer slots <span>${esc(hostedDevices.length)}${hostedMaxDevices ? ` of ${esc(hostedMaxDevices)}` : ''}${extraDevices > 0 ? ` · ${esc(extraDevices)} extra` : ''}</span></div>
        <div class="st-list">
          ${stGo({ icon: 'plug', title: 'Manage paired computers', sub: 'Pair, rename, set default, or disconnect computers in Computers', value: `${esc(hostedDevices.length)} paired`, attrs: 'data-st-goto="agents"' })}
          ${canManageExtraDevices ? stGo({ icon: 'plus', title: 'Add a computer slot', value: `$${esc(extraPriceUsd)}/mo`, attrs: 'id="lc-add-device-slot"' }) : ''}
          ${canManageExtraDevices && extraDevices > 0 && (hostedMaxDevices === null || hostedDevices.length < hostedMaxDevices)
            ? stGo({ icon: 'minus', title: 'Remove room for a computer', value: `−$${esc(extraPriceUsd)}/mo`, attrs: 'id="lc-remove-device-slot"' }) : ''}
        </div>
        ${hostedDevices.length > 0 ? `
          <details class="st-fold" data-fold="network" ${openFolds.has('network') ? 'open' : ''}>
            <summary class="st-row ln ln-go">${lnIcon('direct')}<span class="ln-tx"><span class="ln-t">Network</span><span class="ln-d">Tailscale or Cloudflare Tunnel</span></span>${LN_CHEV}</summary>
            <div class="st-fold-b">
              <p class="st-rs">Built-in encrypted outbound TLS works out of the box with no open ports. Add Tailscale or Cloudflare Tunnel per computer for private-network routing.</p>
              ${hostedDevices.map((dev) => `
                <form class="st-form" data-lc-net-form="${esc(dev.id)}">
                  <div class="st-rt">${esc(dev.name)}</div>
                  <div class="st-form-row">
                    <label class="st-field">
                      <span class="st-lbl">Transport</span>
                      <span class="st-select st-select-field">
                        <select name="transportMode">
                          <option value="loop_relay" ${(dev.transportMode || 'loop_relay') === 'loop_relay' ? 'selected' : ''}>Built-in Outbound TLS (Default)</option>
                          <option value="tailscale" ${dev.transportMode === 'tailscale' ? 'selected' : ''}>Tailscale</option>
                          <option value="cloudflare_tunnel" ${dev.transportMode === 'cloudflare_tunnel' ? 'selected' : ''}>Cloudflare Tunnel</option>
                        </select>${selChev}
                      </span>
                    </label>
                    <label class="st-field">
                      <span class="st-lbl">Tunnel endpoint (optional)</span>
                      <input name="tunnelEndpoint" type="url" value="${esc(dev.tunnelEndpoint || '')}" placeholder="https://my-mac.tail123.ts.net">
                    </label>
                  </div>
                  <label class="st-net-check">
                    <input type="checkbox" name="requirePrivateTunnel" ${dev.requirePrivateTunnel ? 'checked' : ''}>
                    <span>Require private tunnel only (fail closed if tunnel is unreachable)</span>
                  </label>
                  <div class="st-acts"><button type="submit" class="btn st-btn">Save network</button></div>
                </form>
              `).join('')}
            </div>
          </details>
        ` : ''}
      `
      : `
        <div class="st-grp">This computer</div>
        <div class="st-list">
          ${localLinkState.linked
            ? stFold({
                key: 'this-device',
                icon: 'cloud',
                title: esc(localLinkState.deviceName || 'This computer'),
                value: localLinkState.lastError ? '<span class="is-warn">Needs a look</span>' : '<span class="is-ok">Connected</span>',
                open: openFolds.has('this-device'),
                body: `<p class="st-rs">${esc([
                  localLinkState.cloudUrl,
                  transportLabelOf(localLinkState.transportMode) + (localLinkState.requirePrivateTunnel ? ' (required)' : ''),
                  localLinkState.keyFingerprint ? `Key ${localLinkState.keyFingerprint}` : '',
                  localLinkState.lastSyncAt ? `Last synced ${new Date(localLinkState.lastSyncAt).toLocaleString()}` : '',
                  localLinkState.lastError || '',
                ].filter(Boolean).join(' · '))}</p><div class="st-acts"><button type="button" class="vd-act" id="lc-local-sync">Refresh tools</button><button type="button" class="vd-act is-no" id="lc-local-unlink">Remove from Loop</button></div>`,
              })
            : stGo({ icon: 'cloud', title: 'Add this computer to your Loop', sub: 'Your agents on other computers can then use its accounts (useloop.sh)', attrs: 'id="lc-local-toggle" aria-expanded="false" aria-controls="lc-local-link-form"' })}
          ${localLinkState.linked
            ? stGo({
                icon: 'cloud',
                title: 'Move local data to your Loop',
                sub: 'See first, then bring the web accounts, skills, memory and Vault keys of this computer into your Loop',
                attrs: 'id="lc-import-local-btn"',
              })
            : ''}
          ${localLinkState.linked
            ? stRow({
                icon: 'plug',
                title: 'Unify local agents with Loop Cloud',
                sub: 'Move any agents still pointing at this local Loop to Loop Cloud in Add Agent',
                attrs: 'role="status"',
                ctl: '<button type="button" class="vd-act" id="lc-unify-agents-btn">Add Agent</button>',
              })
            : ''}
        </div>
        ${localLinkState.linked ? `
          <div id="lc-import-preview" class="st-form st-inline-form" hidden></div>
          <details class="st-fold" data-fold="network" ${openFolds.has('network') ? 'open' : ''}>
            <summary class="st-row ln ln-go">${lnIcon('direct')}<span class="ln-tx"><span class="ln-t">Network</span><span class="ln-d">Tailscale or Cloudflare Tunnel</span></span>${LN_CHEV}</summary>
            <div class="st-fold-b">
              <p class="st-rs">Built-in encrypted outbound TLS works out of the box with no open ports. Optionally route remote calls over Tailscale or Cloudflare Tunnel.</p>
              <form id="lc-local-network-form" class="st-form">
                <div class="st-form-row">
                  <label class="st-field">
                    <span class="st-lbl">Transport</span>
                    <span class="st-select st-select-field">
                      <select name="transportMode">
                        <option value="loop_relay" ${(localLinkState.transportMode || 'loop_relay') === 'loop_relay' ? 'selected' : ''}>Built-in Outbound TLS (Default)</option>
                        <option value="tailscale" ${localLinkState.transportMode === 'tailscale' ? 'selected' : ''}>Tailscale</option>
                        <option value="cloudflare_tunnel" ${localLinkState.transportMode === 'cloudflare_tunnel' ? 'selected' : ''}>Cloudflare Tunnel</option>
                      </select>${selChev}
                    </span>
                  </label>
                  <label class="st-field">
                    <span class="st-lbl">Tunnel endpoint (optional)</span>
                    <input name="tunnelEndpoint" type="url" value="${esc(localLinkState.tunnelEndpoint || '')}" placeholder="https://my-mac.tail123.ts.net">
                  </label>
                </div>
                <label class="st-net-check">
                  <input type="checkbox" name="requirePrivateTunnel" ${localLinkState.requirePrivateTunnel ? 'checked' : ''}>
                  <span>Require private tunnel only (fail closed if tunnel is unreachable)</span>
                </label>
                <div class="st-acts"><button type="submit" class="btn st-btn">Save network</button></div>
              </form>
            </div>
          </details>
        ` : `
          <form id="lc-local-link-form" class="st-form st-inline-form ph-no-record ph-no-capture" method="post" aria-label="Add this computer to your Loop" hidden>
            <p class="st-rs">Your Loop gets the accounts of this computer, and the agents of this computer sign in to your Loop. The keys stay on this computer. Get the code in your Loop: Settings, Agents, Add a computer.</p>
            <div class="st-form-row">
              <label class="st-field"><span class="st-lbl">Address of your Loop</span><input name="cloudUrl" type="url" required value="https://useloop.sh"></label>
              <label class="st-field"><span class="st-lbl">Code</span><input name="code" type="text" required maxlength="20" placeholder="LP-ABCD-2345" autocomplete="off"></label>
              <label class="st-field"><span class="st-lbl">Name of this computer</span><input name="deviceName" type="text" maxlength="80" value="${esc(localLinkState.defaultDeviceName || '')}" placeholder="My MacBook"></label>
            </div>
            <div class="st-acts"><button type="submit" class="btn st-btn st-btn-dark">Add this computer</button></div>
          </form>
        `}
      `;
    const inviteData = inviteRes && typeof inviteRes === 'object' && typeof inviteRes.inviteUrl === 'string' ? inviteRes : null;
    const inviteQuota = inviteData && Number.isFinite(Number(inviteData.quota)) && Number(inviteData.quota) > 0
      ? Math.floor(Number(inviteData.quota))
      : 5;
    const inviteUsed = inviteData && Number.isFinite(Number(inviteData.used)) ? Math.max(0, Math.floor(Number(inviteData.used))) : 0;
    const inviteRemaining = inviteData && Number.isFinite(Number(inviteData.remaining))
      ? Math.max(0, Math.floor(Number(inviteData.remaining)))
      : Math.max(0, inviteQuota - inviteUsed);
    const inviteDisplayUrl = inviteData ? inviteData.inviteUrl.replace(/^https?:\/\//i, '') : '';
    const inviteShareMsg = inviteData ? (String(inviteData.shareMessage || '').trim() || inviteData.inviteUrl) : '';
    const inviterName = String(inviteData?.inviterName || settings?.ownerName || auth?.name || 'A friend').trim() || 'A friend';
    const isDefaultInviter = inviterName.toLowerCase() === 'a friend';
    const invitesSectionHtml = inviteData
      ? `
        <div class="st-grp">Invite friends <span>${esc(inviteRemaining)} of ${esc(inviteQuota)} left</span></div>
        <div class="st-list">
          ${stRow({
            icon: 'person',
            title: esc(inviteDisplayUrl),
            sub: 'Personal referral link — gives a friend their own separate Loop',
            cls: 'ph-no-record ph-no-capture',
            ctl: `<span class="st-invite-acts ph-no-record ph-no-capture"><button type="button" class="btn st-btn" data-st-copy-invite="${esc(inviteData.inviteUrl)}">Copy link</button><button type="button" class="btn st-btn" data-st-copy-invite-msg="${esc(inviteShareMsg)}">Copy message</button></span>`,
          })}
          ${stRow({
            icon: 'person',
            title: `Invite page name: ${esc(inviterName)}`,
            sub: isDefaultInviter
              ? 'Still set to “A friend”. Add your name so invited friends know who sent the link'
              : 'Shown on your personal referral and team invite pages',
            ctl: `<span class="st-invite-acts">${isDefaultInviter ? '<span class="ln-v is-warn">Default</span>' : ''}<button type="button" class="btn st-btn" id="st-inviter-name-toggle" aria-expanded="false" aria-controls="st-inviter-name-form">Edit name</button></span>`,
          })}
        </div>
        <form id="st-inviter-name-form" class="st-form st-inline-form" method="post" aria-label="Edit invite page name" hidden>
          <label class="st-field">
            <span class="st-lbl">Your name</span>
            <input name="inviterName" type="text" maxlength="80" required value="${esc(isDefaultInviter ? '' : inviterName)}" placeholder="Your name" autocomplete="name">
          </label>
          <div class="st-acts">
            <button type="submit" class="btn st-btn st-btn-dark">Save name</button>
            <button type="button" class="vd-act" id="st-inviter-name-cancel">Cancel</button>
          </div>
        </form>
      `
      : '';

    root.innerHTML = `
      <section class="st-pane" id="st-pane-agents" data-st-pane="agents" data-rail-group="agents">
        <div class="st-sh"><h3 class="st-h">Computers and agents</h3><a class="st-cap st-cap-a" href="#settings/computers">See all</a></div>
        ${!isHostedCloud && localLinkState.linked ? `
          <div class="st-list">
            ${stRow({
              icon: 'cloud',
              title: 'Your Loop manages the agents',
              sub: 'This computer is in your Loop. Change there what its agents can do',
              attrs: 'role="status"',
              ctl: `<a class="vd-act" href="${esc(`${pairedCloudBase}/#settings?tab=agents`)}" target="_blank" rel="noopener noreferrer">Open your Loop</a>`,
            })}
          </div>
        ` : ''}
        ${agentList === null ? '<p class="st-rs">Agents did not load. Reload the page to try again.</p>' : ''}
        <!-- One row for each computer, then the Map and Activity: each opens its page (settings-pages.js). -->
        <div class="st-list">${settingsComputersHtml({ agentsRes: routingData?.agentsRes || null, devicesRes }, { esc, stGo })}</div>
      </section>

      ${appMode ? '' : `
      <section class="st-pane" id="st-pane-general" data-st-pane="general" data-rail-group="general">
        ${stHead('General')}
        <div class="st-list">
          ${stGo({ icon: 'download', title: 'Export settings', sub: exportSettingsSub, href: '/api/export', attrs: 'download="loop-config.json"' })}
          ${stGo({ icon: 'restore', title: 'Restore backup', sub: 'From a loop-config.json file', attrs: 'id="settings-restore-btn"' })}
          ${stGo({ icon: 'direct', title: 'Test tools', sub: 'Try a connection’s tools and see their calls (MCP Inspector, opens in a new tab)', href: '/inspector', attrs: 'target="_blank" rel="noopener noreferrer"' })}
        </div>
        <input type="file" id="settings-restore-file" accept=".json,application/json" aria-label="Backup file" hidden>
      </section>
      `}

      ${people ? '<section class="st-pane" id="st-pane-people" data-st-pane="people" data-rail-group="people"></section>' : ''}


      ${sms.enabled ? `
      <section class="st-pane" id="st-pane-text" data-st-pane="text" data-rail-group="text">
        ${stHead('Loop Text')}
        <div class="st-list">
          ${stFold({
            key: 'text',
            icon: 'text',
            title: 'iMessage',
            value: sms.status?.linked ? (esc(sms.status.phoneMasked || '') || '<span class="is-ok">Linked</span>') : 'Not linked',
            open: openFolds.has('text') || settingsPop?.tab === 'text',
            body: '<div id="st-sms-agent"></div>',
          })}
        </div>
      </section>
      ` : ''}

      <section class="st-pane ph-no-record ph-no-capture" id="st-pane-vault" data-st-pane="vault" data-rail-group="vault">
        ${stHead('Security and PIN')}
        <div class="st-list">
          ${stRow({
            icon: 'lock',
            title: 'Vault encryption',
            sub: 'Secrets stay encrypted at rest with AES-256-GCM; agents receive {{vault:KEY}} placeholders only',
            ctl: '<span class="ln-v is-ok">Active</span>',
          })}
          ${stGo({
            icon: 'loop',
            title: 'Approval rules & Guard',
            sub: 'You confirm a Guard request on this Loop page with your Vault PIN, never by chat or text',
            value: 'Open Vault',
            href: '#vault',
          })}
          ${stGo({
            icon: 'lock',
            title: 'Vault PIN',
            sub: auth.vaultPinSet === true
              ? (auth.vaultPinDigits === 4 ? 'Shows secrets and confirms Guard. Change it to 6 digits.' : 'Shows secrets and confirms Guard. It never signs you in.')
              : 'Set one to show secrets and to use Guard',
            value: auth.vaultPinSet === true ? 'Change' : 'Set up',
            attrs: `id="st-pin-toggle" aria-expanded="${auth.vaultPinSet !== true}" aria-controls="pin-form"`,
          })}
          ${appMode ? '' : stGo({
            icon: 'lock',
            title: 'Loop password',
            sub: 'Signs you in to this dashboard',
            value: 'Change',
            attrs: 'id="st-pw-toggle" aria-expanded="false" aria-controls="password-form"',
          })}
        </div>
        ${appMode ? '' : `
        <form id="password-form" class="st-form st-inline-form ph-no-record ph-no-capture" method="post" hidden>
          <p class="st-rs">Signs you in to this dashboard. Agents never get it.</p>
          <label class="st-field"><span class="st-lbl">Current password</span><input name="current" type="password" required autocomplete="current-password"></label>
          <label class="st-field"><span class="st-lbl">New password</span><input name="next" type="password" required minlength="8" autocomplete="new-password" placeholder="At least 8 characters"></label>
          <div class="st-acts"><button type="submit" class="btn st-btn st-btn-dark">Change password</button></div>
        </form>`}
        <form id="pin-form" class="st-form st-inline-form ph-no-record ph-no-capture" method="post" ${auth.vaultPinSet === true ? 'hidden' : ''}>
          <p class="st-rs">6 digits to show a secret or confirm Guard. It never signs you in, and agents never get it.</p>
          ${auth.vaultPinSet === true ? `
            <label class="st-field" data-pin-current><span class="st-lbl">Current PIN</span><input name="current" ${secretInputAttrs('Vault PIN')} required placeholder="Current PIN"></label>
            <label class="st-field" data-pin-reset-password hidden><span class="st-lbl">Sign-in password</span><input name="password" type="password" autocomplete="current-password" disabled></label>
          ` : ''}
          <label class="st-field"><span class="st-lbl">New PIN</span><input name="next" ${newPinInputAttrs()} required placeholder="6 digits"></label>
          <label class="st-field"><span class="st-lbl">Type it again</span><input name="again" ${newPinInputAttrs()} required placeholder="Type the 6 digits again"></label>
          <p class="field-err" data-pin-err role="alert" hidden></p>
          <div class="st-acts">
            <button type="submit" class="btn st-btn st-btn-dark">${auth.vaultPinSet === true ? 'Change PIN' : 'Set Vault PIN'}</button>
            ${auth.vaultPinSet === true ? '<button type="button" class="vd-act" data-pin-forgot>Forgot PIN?</button>' : ''}
          </div>
        </form>
      </section>

      <section class="st-pane" id="st-pane-billing" data-st-pane="billing" data-rail-group="billing">
        ${stHead('Plan')}
        <div class="st-list">
          ${resumeBannerHtml}
          ${statusBannerHtml}
          ${stRow({ icon: 'loop', title: esc(planName), sub: esc(planLine), ctl: `<span class="ln-v${pastDue ? ' is-warn' : ''}">${pastDue ? 'Past due' : 'Current'}</span>` })}
          ${billing?.canManageBilling ? stGo({ icon: 'payment', title: 'Manage billing', sub: 'Invoices, payment method, and cancellation in Stripe', attrs: 'id="billing-manage"' }) : ''}
          ${(loopConnectActive || pastDue) && !billing?.selfHosted ? '' : buyConnect
            ? ''
            : !isHostedCloud
              ? stGo({
                  icon: 'cloud',
                  title: 'Loop Connect ($12/mo)',
                  sub: 'Subscribe on useloop.sh. Then add this computer there with one command',
                  value: 'Open useloop.sh',
                  href: 'https://useloop.sh/#settings?tab=billing',
                  attrs: 'target="_blank" rel="noopener"',
                })
              : planGo('pro', 'cloud', 'Loop Connect', '$12/mo', '2 paired computers, unlimited connections and agents')}
          ${teamRowHtml}
          ${planGo('enterprise', 'enterprise', 'Enterprise', 'Custom', 'For a company: SSO, SCIM, audit export and BYOK are coming')}
        </div>
        ${checkoutCardHtml}
        ${loopConnectSectionHtml}
        ${invitesSectionHtml}
        <form id="billing-waitlist-form" class="st-form st-inline-form" method="post" aria-label="Join the waitlist" hidden>
          <input type="hidden" name="plan" value="team">
          <p class="st-rs" data-wait-note></p>
          <div class="st-form-row">
            <label class="st-field"><span class="st-lbl">Work email</span><input name="email" type="email" required maxlength="254" autocomplete="email" placeholder="you@company.com" value="${esc(signedInEmail)}"></label>
            <label class="st-field" data-wait-for="team"><span class="st-lbl">Team size</span><input name="teamSize" type="text" maxlength="40" placeholder="Optional"></label>
            <label class="st-field" data-wait-for="enterprise"><span class="st-lbl">Company</span><input name="company" type="text" maxlength="120" autocomplete="organization" placeholder="Optional"></label>
          </div>
          <label class="st-field st-field-wide" data-wait-for="enterprise"><span class="st-lbl">Note</span><textarea name="note" rows="2" maxlength="400" placeholder="Optional: what you need, how many people"></textarea></label>
          <div class="st-acts"><button type="submit" class="btn st-btn st-btn-dark" data-wait-go>Join waitlist</button></div>
        </form>
      </section>

      <section class="st-pane" id="st-pane-account" data-st-pane="account" data-rail-group="account">
        ${stHead('Account')}
        <div class="st-list">
          ${stRow({ icon: 'person', title: 'Signed in', ctl: `<span class="ln-v">${appMode ? (canImportFromMac() ? 'Loop account' : 'Loop Cloud') : 'With your Loop password'}</span>` })}
          ${canRestoreMac() ? stGo({
            icon: 'restore',
            title: 'Restore this computer’s workspace',
            attrs: 'id="st-restore-toggle" aria-expanded="false" aria-controls="restore-local-form"',
          }) : ''}
          ${stRow({ icon: 'look', title: 'Look', ctl: lookSegment() })}
          ${stGo({ icon: 'signout', title: 'Sign out', cls: 'is-no', attrs: 'id="sign-out"' })}
        </div>
        ${canRestoreMac() ? `
          <form id="restore-local-form" class="st-form st-inline-form ph-no-record ph-no-capture" method="post" aria-label="Restore this computer’s workspace" hidden>
            <p class="st-rs">Links the workspace already on this computer to your Loop account. Use that workspace’s original Loop password, not your account password.</p>
            <label class="st-field"><span class="st-lbl">Original Loop password</span><input name="password" type="password" required autocomplete="current-password"></label>
            <div class="st-acts"><button type="submit" class="btn st-btn st-btn-dark">Restore workspace</button></div>
          </form>
        ` : ''}
      </section>

    `;

    const peopleRoot = root.querySelector('#st-pane-people');
    if (settingsPop) {
      settingsPop.people = people && peopleRoot
        ? mountPeople(peopleRoot, people, {
            esc, api, toast, copyText, renderConnLogo, chevron: LN_CHEV,
            projects: profileRecords.filter((r) => r && r.id && r.id !== 'all'),
            ownerName: () => {
              const clerk = getClerk();
              return String(settings?.ownerName || auth?.name || clerk?.user?.fullName || clerk?.user?.firstName || '').trim();
            },
            showPlan: () => showSettingsTab('billing'),
          })
        : null;
    }

    // Help for a row with a control: its text opens one quiet line under it.
    root.querySelectorAll('[data-st-help]').forEach((btn) => btn.addEventListener('click', () => {
      const open = btn.getAttribute('aria-expanded') !== 'true';
      btn.setAttribute('aria-expanded', String(open));
    }));

    // Rows that open a small form under them.
    const wireReveal = (btn, form, onOpen) => {
      if (!btn || !form) return;
      btn.addEventListener('click', () => {
        const open = form.hidden;
        form.hidden = !open;
        btn.setAttribute('aria-expanded', String(open));
        if (open) {
          onOpen?.();
          form.querySelector('input')?.focus();
        }
      });
    };
    wireReveal(root.querySelector('#st-pw-toggle'), root.querySelector('#password-form'));
    wireReveal(root.querySelector('#st-pin-toggle'), root.querySelector('#pin-form'));
    wireReveal(root.querySelector('#st-restore-toggle'), root.querySelector('#restore-local-form'));
    const inviterNameToggle = root.querySelector('#st-inviter-name-toggle');
    const inviterNameForm = root.querySelector('#st-inviter-name-form');
    wireReveal(inviterNameToggle, inviterNameForm);
    root.querySelector('#st-inviter-name-cancel')?.addEventListener('click', () => {
      if (inviterNameForm) inviterNameForm.hidden = true;
      inviterNameToggle?.setAttribute('aria-expanded', 'false');
    });
    inviterNameForm?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = inviterNameForm.querySelector('input[name="inviterName"]');
      const nextName = String(input?.value || '').trim();
      if (!nextName) {
        input?.focus();
        return;
      }
      const btn = inviterNameForm.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        await api('/api/invites/mine', { method: 'PATCH', body: JSON.stringify({ inviterName: nextName }) });
        await api('/api/settings', { method: 'PATCH', body: JSON.stringify({ ownerName: nextName }) }).catch(() => null);
        auth.name = nextName;
        toast('Invite name saved.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message || 'Could not update invite name.', 'err');
        if (btn && btn.isConnected) btn.disabled = false;
      }
    });
    root.querySelectorAll('[data-st-goto]').forEach((btn) => btn.addEventListener('click', () => showSettingsTab(btn.dataset.stGoto)));
    // One form for each waitlist row, opened under the row: Enterprise also asks for the company and a note.
    const waitForm = root.querySelector('#billing-waitlist-form');
    root.querySelectorAll('[data-st-waitlist]').forEach((btn) => btn.addEventListener('click', () => {
      if (!waitForm) return;
      const plan = btn.dataset.stWaitlist;
      const sameOpen = !waitForm.hidden && waitForm.plan.value === plan;
      waitForm.plan.value = plan;
      waitForm.hidden = sameOpen;
      btn.after(waitForm);
      waitForm.setAttribute('aria-label', plan === 'enterprise' ? 'Contact us about Enterprise' : 'Join the waitlist');
      waitForm.querySelectorAll('[data-wait-for]').forEach((field) => {
        const on = field.dataset.waitFor === plan;
        field.hidden = !on;
        field.querySelectorAll('input, textarea').forEach((input) => { input.disabled = !on; });
      });
      waitForm.querySelector('[data-wait-go]').textContent = plan === 'enterprise' ? 'Send' : 'Join waitlist';
      waitForm.querySelector('[data-wait-note]').textContent = {
        pro: `Join the waitlist. Loop Cloud and 2 connected devices, unlimited connections and agents. +$${extraPriceUsd}/mo for each extra device.`,
        team: 'Loop Team is not on sale yet. Leave your email and we write to you when it opens.',
        enterprise: 'Tell us about your company and we write back. SSO, SCIM, audit export and BYOK are coming: they are not in Loop yet.',
      }[plan] || '';
      root.querySelectorAll('[data-st-waitlist]').forEach((b) => b.setAttribute('aria-expanded', String(!sameOpen && b === btn)));
      if (!sameOpen) waitForm.querySelector('input[name="email"]')?.focus();
    }));

    root.querySelectorAll('[data-st-close-link]').forEach((a) => a.addEventListener('click', () => closeSettings({ immediate: true })));
    root.querySelectorAll('[data-st-copy-invite]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.stCopyInvite || '', 'Invite link copied.'));
    });
    root.querySelectorAll('[data-st-copy-invite-msg]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.stCopyInviteMsg || '', 'Invite message copied.'));
    });

    const smsHost = root.querySelector('#st-sms-agent');
    if (smsHost && sms.enabled) {
      mountSmsAgentCard(smsHost, sms, { esc, api, toast, copyText }, {
        onReload: () => loadSettingsPopup(),
      });
    }

    async function patchSetting(body, okMsg, revert) {
      try {
        await api('/api/settings', { method: 'PATCH', body: JSON.stringify(body) });
        toast(okMsg, 'ok');
        return true;
      } catch (err) {
        toast(err.message, 'err');
        revert();
        return false;
      }
    }

    const restoreBtn = root.querySelector('#settings-restore-btn');
    const restoreInput = root.querySelector('#settings-restore-file');
    restoreBtn?.addEventListener('click', () => restoreInput?.click());
    restoreInput?.addEventListener('change', async () => {
      const file = restoreInput.files?.[0];
      restoreInput.value = '';
      if (!file) return;
      restoreBtn.disabled = true;
      try {
        let backup;
        try {
          backup = JSON.parse(await file.text());
        } catch {
          throw new Error('Choose a valid loop-config.json backup file.');
        }
        const res = await api('/api/restore', {
          method: 'POST',
          body: JSON.stringify({ backup }),
        });
        const addedCount = Array.isArray(res?.added) ? res.added.length : 0;
        const skippedCount = Array.isArray(res?.skipped) ? res.skipped.length : 0;
        const parts = [];
        if (addedCount > 0) parts.push(`Restored ${addedCount} ${addedCount === 1 ? 'connection' : 'connections'}`);
        if (res?.settings) parts.push(addedCount > 0 ? 'settings updated' : 'Settings restored');
        if (skippedCount > 0) parts.push(`${skippedCount} skipped`);
        toast(parts.length ? `${parts.join(' · ')}.` : 'Backup restored.', 'ok');
        loadSettingsPopup();
      } catch (err) {
        toast(err?.message || 'Could not restore backup.', 'err');
      } finally {
        if (restoreBtn.isConnected) restoreBtn.disabled = false;
      }
    });

    root.querySelector('#password-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const fd = new FormData(form);
      const button = form.querySelector('button[type="submit"]');
      const current = fd.get('current');
      button.disabled = true;
      try {
        const result = await api('/api/auth/password', {
          method: 'POST', body: JSON.stringify({ ...(current !== null ? { current } : {}), next: fd.get('next') }),
        });
        if (result?.ok === false) throw new Error('Could not save password');
        if (!form.isConnected) return;
        form.reset();
        toast('Password changed.', 'ok');
        form.hidden = true;
        root.querySelector('#st-pw-toggle')?.setAttribute('aria-expanded', 'false');
      } catch (err) {
        if (form.isConnected) toast(err.message, 'err');
      } finally {
        button.disabled = false;
      }
    });

    // Vault PIN: set, change, or reset a forgotten one. A reset needs a fresh sign-in: the sign-in password
    // here, or a Loop account sign-in of the last 10 minutes. It cancels the Guard requests that wait.
    const pinForm = root.querySelector('#pin-form');
    if (pinForm) {
      const pinErr = pinForm.querySelector('[data-pin-err]');
      let resetting = false;
      pinForm.querySelector('[data-pin-forgot]')?.addEventListener('click', (e) => {
        resetting = true;
        e.currentTarget.hidden = true;
        const current = pinForm.querySelector('[data-pin-current]');
        if (current) {
          current.hidden = true;
          current.querySelector('input').disabled = true;
        }
        const pass = pinForm.querySelector('[data-pin-reset-password]');
        if (pass && !appMode) {
          pass.hidden = false;
          pass.querySelector('input').disabled = false;
          pass.querySelector('input').required = true;
        }
        pinForm.querySelector('.st-rs').textContent = appMode
          ? 'Reset the Vault PIN. You must have signed in to Loop in the last 10 minutes. Guard requests that wait are cancelled.'
          : 'Reset the Vault PIN with your sign-in password. Guard requests that wait are cancelled.';
        pinForm.querySelector('button[type="submit"]').textContent = 'Reset PIN';
      });
      pinForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(pinForm);
        const next = String(fd.get('next') || '');
        pinErr.hidden = true;
        if (next !== String(fd.get('again') || '')) {
          pinErr.textContent = 'The two PINs are not the same.';
          pinErr.hidden = false;
          return;
        }
        const button = pinForm.querySelector('button[type="submit"]');
        button.disabled = true;
        try {
          if (resetting) {
            const res = await api('/api/auth/vault-pin/reset', {
              method: 'POST', body: JSON.stringify({ next, ...(appMode ? {} : { password: String(fd.get('password') || '') }) }),
            });
            toast(res?.cancelledGuardRequests ? `Vault PIN reset. ${res.cancelledGuardRequests} Guard request(s) cancelled.` : 'Vault PIN reset.', 'ok');
          } else {
            await api('/api/auth/vault-pin', {
              method: 'POST', body: JSON.stringify({ current: String(fd.get('current') || ''), next }),
            });
            toast(auth.vaultPinSet === true ? 'Vault PIN changed.' : 'Vault PIN saved.', 'ok');
          }
          auth.vaultPinSet = true;
          auth.vaultPinDigits = 6;
          if (root.isConnected) renderSettings(root, seq, params);
        } catch (err) {
          if (!pinForm.isConnected) return;
          pinErr.textContent = err?.message || 'Could not save the Vault PIN.';
          pinErr.hidden = false;
        } finally {
          if (button.isConnected) button.disabled = false;
        }
      });
    }

    root.querySelector('#billing-banner-dismiss')?.addEventListener('click', (e) => {
      if (settingsPop) settingsPop.billingBanner = null;
      e.currentTarget.closest('[data-billing-banner], .st-row')?.remove();
    });

    const openBillingPortal = async (button) => {
      if (!button) return;
      button.disabled = true;
      try {
        const result = await api('/api/billing/portal', { method: 'POST', body: '{}' });
        if (result?.url) location.assign(result.url);
      } catch (err) {
        toast(err.message, 'err');
        button.disabled = false;
      }
    };
    root.querySelector('#billing-manage')?.addEventListener('click', (e) => openBillingPortal(e.currentTarget));
    root.querySelector('#billing-banner-portal')?.addEventListener('click', (e) => openBillingPortal(e.currentTarget));

    const checkoutForm = root.querySelector('#billing-checkout-form');
    if (checkoutForm) {
      let selectedExtraDevices = 0;
      const devMinus = checkoutForm.querySelector('#billing-co-dev-minus');
      const devPlus = checkoutForm.querySelector('#billing-co-dev-plus');
      const devVal = checkoutForm.querySelector('#billing-co-dev-val');
      const summaryEl = checkoutForm.querySelector('#billing-co-summary');
      const syncCheckoutTotal = () => {
        const total = 12 + (selectedExtraDevices * extraPriceUsd);
        if (devVal) devVal.textContent = String(selectedExtraDevices);
        if (devMinus) devMinus.disabled = selectedExtraDevices <= 0;
        if (devPlus) devPlus.disabled = selectedExtraDevices >= 50;
        if (summaryEl) {
          const parts = ['Loop Connect'];
          if (selectedExtraDevices > 0) parts.push(`+${selectedExtraDevices} ${selectedExtraDevices === 1 ? 'device' : 'devices'}`);
          summaryEl.innerHTML = `Total: <strong>$${esc(total)}/mo</strong> (${esc(parts.join(' · '))}) · Cancel anytime`;
        }
      };
      devMinus?.addEventListener('click', () => {
        selectedExtraDevices = Math.max(0, selectedExtraDevices - 1);
        syncCheckoutTotal();
      });
      devPlus?.addEventListener('click', () => {
        selectedExtraDevices = Math.min(50, selectedExtraDevices + 1);
        syncCheckoutTotal();
      });
      syncCheckoutTotal();
      checkoutForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const button = checkoutForm.querySelector('#billing-upgrade-pro');
        if (button) {
          button.disabled = true;
          button.textContent = 'Opening Stripe…';
        }
        try {
          const result = await api('/api/billing/checkout', {
            method: 'POST',
            body: JSON.stringify({
              plan: 'pro',
              extraDevices: selectedExtraDevices,
            }),
          });
          if (result?.url) location.assign(result.url);
        } catch (err) {
          toast(err.message, 'err');
          if (button) {
            button.disabled = false;
            button.textContent = 'Subscribe with Stripe';
          }
        }
      });
    }

    root.querySelector('#lc-local-toggle')?.addEventListener('click', (e) => {
      const form = root.querySelector('#lc-local-link-form');
      if (!form) return;
      const nextHidden = !form.hidden;
      form.hidden = nextHidden;
      e.currentTarget.setAttribute('aria-expanded', String(!nextHidden));
      if (!nextHidden) form.querySelector('input[name="code"]')?.focus();
    });

    root.querySelector('#lc-local-link-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const fd = new FormData(form);
      const btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        await api('/api/local/connect/link', {
          method: 'POST',
          body: JSON.stringify({
            cloudUrl: fd.get('cloudUrl'),
            code: fd.get('code'),
            deviceName: fd.get('deviceName'),
          }),
        });
        toast('This computer is in your Loop. Use Add agent to connect its agents.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
      }
    });

    root.querySelector('#lc-unify-agents-btn')?.addEventListener('click', () => {
      openAddAgent(agentPopupCtx(), { project: uiState.activeProfile });
    });

    root.querySelector('#lc-import-local-btn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const box = root.querySelector('#lc-import-preview');
      if (!box) return;
      btn.disabled = true;
      try {
        const preview = await api('/api/local/connect/import-to-cloud', {
          method: 'POST',
          body: JSON.stringify({ dryRun: true }),
        });
        if (!box.isConnected) return;
        const summary = summarizeImportResult(preview);
        const rowsHtml = summary.rows.length
          ? `<ul class="st-fb">${summary.rows.map((r) => {
              const parts = [`${r.toImport} to import`];
              if (r.toSkip > 0) parts.push(`${r.toSkip} skipped`);
              if (r.conflicts > 0) parts.push(`${r.conflicts} ${r.conflicts === 1 ? 'conflict' : 'conflicts'}`);
              return `<li><p class="st-fb-t"><strong>${esc(r.label)}:</strong> ${esc(parts.join(' · '))}</p></li>`;
            }).join('')}</ul>`
          : `<p class="st-rs">${esc(summary.message || 'Ready to merge local HTTP connections, skills, memory, and vault keys into Loop Cloud.')}</p>`;
        const warningsHtml = summary.warnings.length
          ? summary.warnings.map((w) => `<p class="st-rs">${esc(w)}</p>`).join('')
          : '';
        const nothingToImport = summary.totalImport === 0;
        box.hidden = false;
        box.innerHTML = `
          <p class="st-rs"><strong>Preview: merge local data to Loop Cloud</strong></p>
          ${rowsHtml}
          ${warningsHtml}
          ${nothingToImport ? '<p class="st-rs">Nothing new to import. Everything is already in Loop Cloud or skipped.</p>' : ''}
          <div class="st-acts">
            ${nothingToImport ? '' : '<button type="button" class="btn st-btn st-btn-dark" id="lc-import-confirm-btn">Confirm merge</button>'}
            <button type="button" class="vd-act" id="lc-import-cancel-btn">Cancel</button>
          </div>
        `;
        box.querySelector('#lc-import-cancel-btn')?.addEventListener('click', () => {
          box.hidden = true;
          box.replaceChildren();
        });
        box.querySelector('#lc-import-confirm-btn')?.addEventListener('click', async (ev) => {
          const confirmBtn = ev.currentTarget;
          confirmBtn.disabled = true;
          confirmBtn.textContent = 'Merging…';
          try {
            const done = await api('/api/local/connect/import-to-cloud', {
              method: 'POST',
              body: JSON.stringify({ dryRun: false }),
            });
            const resSummary = summarizeImportResult(done);
            const importedTotal = resSummary.totalImport;
            toast(
              importedTotal !== null
                ? `Merged ${importedTotal} ${importedTotal === 1 ? 'item' : 'items'} to Loop Cloud.`
                : 'Local data merged to Loop Cloud.',
              'ok',
            );
            box.hidden = true;
            box.replaceChildren();
            await loadSettingsPopup();
          } catch (err) {
            toast(err.message || 'Could not merge local data.', 'err');
            if (confirmBtn.isConnected) {
              confirmBtn.disabled = false;
              confirmBtn.textContent = 'Confirm merge';
            }
          }
        });
      } catch (err) {
        toast(err.message || 'Could not preview local data merge.', 'err');
      } finally {
        if (btn.isConnected) btn.disabled = false;
      }
    });

    root.querySelector('#lc-local-sync')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await api('/api/local/connect/sync', { method: 'POST', body: '{}' });
        toast('Device tools refreshed.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
      }
    });

    root.querySelector('#lc-local-unlink')?.addEventListener('click', async (e) => {
      const ok = await confirmDialog({
        title: 'Remove this computer from your Loop?',
        message: 'Its accounts and keys stay on this computer. Agents on your other computers cannot use them after this.',
        confirmLabel: 'Remove from Loop',
        danger: true,
      });
      if (!ok) return;
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await api('/api/local/connect', { method: 'DELETE' });
        toast('This computer is not in your Loop now.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
      }
    });

    root.querySelector('#lc-add-device-slot')?.addEventListener('click', async (e) => {
      const ok = await confirmDialog({
        title: 'Add room for 1 more computer?',
        message: `Your Loop Connect subscription gets room for 1 more computer (+$${extraPriceUsd}/mo, prorated).`,
        confirmLabel: 'Add room',
      });
      if (!ok) return;
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await api('/api/billing/devices', { method: 'POST', body: JSON.stringify({ delta: 1 }) });
        toast('Your plan has room for 1 more computer.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
      }
    });

    root.querySelector('#lc-remove-device-slot')?.addEventListener('click', async (e) => {
      const ok = await confirmDialog({
        title: 'Remove room for 1 computer?',
        message: 'Your Loop Connect subscription loses the room for 1 computer that is not in use.',
        confirmLabel: 'Remove room',
        danger: true,
      });
      if (!ok) return;
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await api('/api/billing/devices', { method: 'POST', body: JSON.stringify({ delta: -1 }) });
        toast('Your plan has room for 1 computer less.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
      }
    });

    root.querySelector('#lc-local-network-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const btn = form.querySelector('button[type="submit"]');
      const fd = new FormData(form);
      if (btn) btn.disabled = true;
      try {
        await api('/api/local/connect/network', {
          method: 'PATCH',
          body: JSON.stringify({
            transportMode: String(fd.get('transportMode') || 'loop_relay'),
            tunnelEndpoint: String(fd.get('tunnelEndpoint') || '').trim() || null,
            requirePrivateTunnel: Boolean(form.querySelector('input[name="requirePrivateTunnel"]')?.checked),
          }),
        });
        toast('Network settings saved.', 'ok');
        await loadSettingsPopup();
      } catch (err) {
        toast(err.message || 'Could not save network settings.', 'err');
        if (btn) btn.disabled = false;
      }
    });

    root.querySelector('#billing-waitlist-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const fd = new FormData(form);
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      try {
        const plan = String(fd.get('plan') || 'team');
        const res = await api('/api/billing/waitlist', {
          method: 'POST',
          body: JSON.stringify({
            email: fd.get('email'),
            plan,
            teamSize: fd.get('teamSize') || '',
            company: fd.get('company') || '',
            note: fd.get('note') || '',
          }),
        });
        if (!form.isConnected) return;
        const email = form.email.value;
        form.reset();
        form.email.value = email;
        form.querySelector('[data-wait-note]').textContent = plan === 'enterprise'
          ? `Thanks. We write to ${email}.`
          : res?.alreadyJoined ? `${email} was on the list already. We updated it.` : `You are on the list. We write to ${email}.`;
        toast(plan === 'enterprise' ? 'Sent.' : 'You are on the waitlist.', 'ok');
      } catch (err) {
        if (form.isConnected) toast(err.message, 'err');
      } finally {
        button.disabled = false;
      }
    });

    root.querySelector('#restore-local-form')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!canRestoreMac()) return;
      const form = e.currentTarget;
      const button = form.querySelector('button[type="submit"]');
      const ok = await confirmDialog({
        title: 'Restore this computer’s workspace?',
        message: 'Restore the workspace on this computer to your signed-in Loop account.',
        confirmLabel: 'Restore workspace',
      });
      if (!ok) return;
      const password = new FormData(form).get('password');
      button.disabled = true;
      try {
        const result = await api('/api/auth/claim-local', { method: 'POST', body: JSON.stringify({ password }) });
        if (result?.ok === false) throw new Error('Could not restore workspace');
        form.reset();
        lockDashboard(false);
        history.replaceState(null, '', '/#settings?tab=account');
        location.reload();
      } catch (err) {
        if (form.isConnected) toast(err.message, 'err');
      } finally {
        button.disabled = false;
      }
    });

    wireLook(root, api);
    root.querySelectorAll('[data-st-add-agent]').forEach((btn) => btn.addEventListener('click', () => {
      openAddAgent(agentPopupCtx(), { project: uiState.activeProfile });
    }));
    root.querySelector('#sign-out')?.addEventListener('click', (e) => signOutOfLoop(e.currentTarget));
  }

  return {
    settingsTabs,
    openSettings,
    renderSettings,
    closeSettings,
    showSettingsTab,
    loadSettingsPopup,
    fillSettings,
    getSettingsPop: () => settingsPop,
  };
}
