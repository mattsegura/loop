// Connection popups: a connection's details (Overview, Tools) and the "Add connection / Import JSON" flow.
// Both open inline under the row that was clicked (inline-expand.js), reusing the .st-* and .ap-* panel shell.

import { readOnlyPresetTargets, readOnlyPresetHtml } from './connection-preset.js';
import { TRANSPORT_DETAIL_LABELS, isApiTransport as isApiTransportName } from './transports.js';
import { placeInline } from './inline-expand.js';
import { confirmDialog, sendWithKeyMoveConfirm } from './components/confirm-dialog.js';
import { MODES, isMode, modeLabel, modeLine, saveRule, stricterMode } from './approval-modes.js';
import { credentialFromValue, credentialHint, credentialOptions, saveCredential } from './credential-modes.js';

const CLOSE_MS = 180;

export function connectionSaveToast(mcp, fallbackName = 'Connection') {
  const name = mcp?.name || fallbackName;
  const status = String(mcp?.status || '').toLowerCase();
  if (status === 'ready' || status === 'connected') {
    return { message: `${name} connected.`, tone: 'ok' };
  }
  if (mcp?.lastError) {
    return { message: `${name} saved, but connection check failed: ${mcp.lastError}`, tone: 'err' };
  }
  if (status === 'auth_required') {
    return { message: `${name} saved. Complete sign-in or update its key to connect.`, tone: 'err' };
  }
  return { message: `${name} saved (not verified yet).`, tone: 'ok' };
}

// Formats the real post-sign-in discovery check result. Never claims the connection is ready
// when discovery failed, and reserves "Read succeeded" strictly for an actual observed read.
export function postSignInSummary(result, fallbackName = 'Connection') {
  const name = result?.mcp?.name || result?.name || fallbackName;
  const readiness = result?.readiness || result?.mcp?.readiness || null;
  const ready = typeof result?.ready === 'boolean' ? result.ready : Boolean(readiness?.ready);
  const state = readiness?.state || (ready ? 'ready' : 'error');
  const readEvidence = result?.readEvidence || result?.mcp?.readEvidence || null;
  const detail = result?.discoveryError || result?.lastError || result?.mcp?.lastError || readiness?.nextStep || '';

  if (ready) {
    const enabledCount = Number.isFinite(readiness?.enabledTools)
      ? readiness.enabledTools
      : Number.isFinite(readiness?.discoveredTools)
        ? readiness.discoveredTools
        : null;
    const toolsText = enabledCount !== null
      ? ` ${enabledCount} ${enabledCount === 1 ? 'tool' : 'tools'} available.`
      : '';
    return {
      ready: true,
      state: 'ready',
      tone: 'ok',
      canRetry: false,
      readSucceeded: Boolean(readEvidence?.succeededAt),
      toast: `${name} signed in.${toolsText} You can return to your agent.`,
      bannerTitle: `${name} signed in`,
      bannerDetail: enabledCount !== null
        ? `Tools available (${enabledCount} ${enabledCount === 1 ? 'tool' : 'tools'}). You can return to your agent.`
        : 'Tools available. You can return to your agent.',
    };
  }

  if (state === 'needs_sign_in' || state === 'token_rejected') {
    return {
      ready: false,
      state,
      tone: 'err',
      canRetry: true,
      readSucceeded: false,
      toast: `${name} sign-in finished, but tool discovery failed: sign-in is still required.`,
      bannerTitle: 'Tool discovery failed after sign-in',
      bannerDetail: detail || 'The server rejected the new sign-in during tool discovery. Sign in again or retry discovery.',
    };
  }

  if (state === 'no_tools' || state === 'not_synced') {
    return {
      ready: false,
      state,
      tone: 'err',
      canRetry: true,
      readSucceeded: false,
      toast: `${name} signed in, but Loop found no tools yet. Retry tool discovery.`,
      bannerTitle: 'No tools discovered after sign-in',
      bannerDetail: detail || 'Sign-in finished, but Loop did not discover any tools. Retry discovery before using this connection.',
    };
  }

  if (state === 'tools_disabled') {
    return {
      ready: false,
      state,
      tone: 'err',
      canRetry: false,
      readSucceeded: false,
      toast: `${name} signed in, but all tools are turned off. Enable a tool before using it.`,
      bannerTitle: 'All tools are turned off',
      bannerDetail: detail || 'Turn on a tool before returning to your agent.',
    };
  }

  return {
    ready: false,
    state,
    tone: 'err',
    canRetry: true,
    readSucceeded: false,
    toast: `${name} signed in, but tool discovery failed. Retry discovery in Loop.`,
    bannerTitle: 'Tool discovery failed after sign-in',
    bannerDetail: detail || 'Sign-in finished, but Loop could not verify the server tools. Retry discovery.',
  };
}

const X_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M5 5l10 10M15 5L5 15"/></svg>';
const CHECK_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 10.5l3.5 3.5 7.5-8"/></svg>';
const PENCIL_ICON = '<svg width="11" height="11" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13.5 3.5l3 3L7 16H4v-3z"/></svg>';

const BUILTIN_CATEGORIES = [
  { id: 'design-media', label: 'Design & Media', description: '', custom: false },
  { id: 'cloud-dev', label: 'Cloud & Dev', description: '', custom: false },
  { id: 'browser-gui', label: 'Browser & GUI', description: '', custom: false },
  { id: 'growth-marketing', label: 'Growth & Marketing', description: '', custom: false },
  { id: 'commerce-finance', label: 'Commerce & Finance', description: '', custom: false },
  { id: 'data-research', label: 'Data & Research', description: '', custom: false },
  { id: 'agents-ops', label: 'Agents & Ops', description: '', custom: false },
  { id: 'general', label: 'General', description: '', custom: false },
];

// The third value is the choice's meaning, shown when the pointer rests on it.
const APPROVAL_OPTIONS = [
  ['inherit', 'Default', 'Use the Tools rules on the Vault page.'],
  ...MODES.map((m) => [m.id, m.label, m.line]),
];

// "Other computers" of an account on a computer: may agents on your other computers use this account?
const OTHER_COMPUTERS_OPTIONS = [
  ['local_only', 'Off', 'Only agents on its computer can use it.'],
  ['ask_approval', 'Ask', 'A call from a different computer waits for your approval.'],
  ['remote_auto', 'Allow', 'Agents on your other computers can use it while its computer is online.'],
];
const OTHER_COMPUTERS_LEVELS = OTHER_COMPUTERS_OPTIONS.map(([id]) => id);

// The line under "Other computers": what the level does, with the name of the computer. `shared` is the switch
// of the computer ("Other computers can use its accounts", Settings, Agents): off keeps each account there.
function otherComputersLine(level, computer, { shared = true } = {}) {
  const name = computer || 'this computer';
  if (!shared) return `Other computers cannot use the accounts of ${name} now. To change that, open ${name} in Settings, Agents.`;
  if (level === 'local_only') return `Only agents on ${name} can use it.`;
  if (level === 'ask_approval') return 'An agent on a different computer can ask. You approve each call under Needs you.';
  return `Agents on your other computers can use it while ${name} is online.`;
}

// The open account as an account of a computer, in the Loop that keeps the records of the computers
// (lib/connection-place.mjs computerAccountFields): { deviceId, connId, kind, shared, copyOnLoop, canCopy }, or null.
function computerAccountOf(p, acc = null) {
  if (p.mcp?.lent) return null;
  const found = acc?.computerAccount || p.mcp?.computerAccount
    || (Array.isArray(p.service?.accounts) ? p.service.accounts.find((a) => a.connectionId === p.connId)?.computerAccount : null);
  return found && typeof found === 'object' && found.deviceId && found.connId ? found : null;
}

const FOCUSABLE_SELECTOR = [
  '.st-sheet button:not([disabled]):not([tabindex="-1"])',
  '.st-sheet input:not([disabled]):not([type="hidden"])',
  '.st-sheet select:not([disabled])',
  '.st-sheet textarea:not([disabled])',
  '.st-sheet a[href]',
  '.st-sheet summary',
  '.st-sheet [tabindex]:not([tabindex="-1"])',
].join(', ');

let pop = null; // { el, ctx, returnFocus, changed, ... }

/* ---------- small pure helpers ---------- */

// Upstream sign-in pages may only be opened over https, or over http on this computer.
function safeAuthorizeUrl(raw) {
  let target;
  try {
    target = new URL(String(raw || ''));
  } catch {
    throw new Error('Invalid sign-in address.');
  }
  const host = target.hostname.toLowerCase();
  const loopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (target.protocol === 'https:' || (target.protocol === 'http:' && loopback)) return target;
  throw new Error('The sign-in page is not a secure (https) address.');
}

function suggestNameFromUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    const host = u.hostname.replace(/^www\./i, '').replace(/^(mcp|api)\./i, '');
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host === 'localhost' || host === '[::1]') {
      return u.port ? `Local MCP (${u.port})` : 'Local MCP';
    }
    const base = host.split('.')[0] || u.hostname || 'MCP Server';
    return base.replace(/[-_]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  } catch {
    return 'MCP Server';
  }
}

function getTransport(mcp) {
  if (mcp?.transport) return String(mcp.transport).toLowerCase();
  return mcp?.command ? 'stdio' : 'http';
}

function transportLabel(mcp) {
  return TRANSPORT_DETAIL_LABELS[getTransport(mcp)] || TRANSPORT_DETAIL_LABELS.http;
}

// The headers of a web API as "Name: value" lines; a masked value stays as •••• and is not sent back.
function apiHeaderLines(mcp) {
  return (Array.isArray(mcp.apiHeaders) ? mcp.apiHeaders : []).map((h) => `${h.name}: ${h.value}`).join('\n');
}

// What changed between the saved headers and the edited lines: { name: value } to set, { name: null } to remove.
// A line whose value is still •••• keeps the saved value. Returns { error } for a line that is not "Name: value".
export function apiHeadersPatch(before, text) {
  const saved = new Map((Array.isArray(before) ? before : []).map((h) => [String(h.name).toLowerCase(), h]));
  const seen = new Set();
  const patch = {};
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const at = line.indexOf(':');
    if (at <= 0) return { error: `"${line.slice(0, 40)}" is not "Name: value".` };
    const name = line.slice(0, at).trim();
    const value = line.slice(at + 1).trim();
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/.test(name)) return { error: `"${name.slice(0, 40)}" is not a header name.` };
    const lower = name.toLowerCase();
    seen.add(lower);
    const old = saved.get(lower);
    if (old && (value === '••••' || (value === old.value && name === old.name))) continue;
    if (value === '••••') return { error: `Enter a value for ${name}.` };
    patch[name] = value;
  }
  for (const [lower, h] of saved) if (!seen.has(lower)) patch[h.name] = null;
  return { patch };
}

function formatSyncTime(iso) {
  if (!iso) return 'Not synced yet';
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return 'Not synced yet';
  const diff = Date.now() - ts;
  if (diff < 60000) return 'Just now';
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.floor(hours / 24);
  if (days < 14) return `${days} d ago`;
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function isPersonal(ctx) {
  return typeof ctx?.isPersonalWorkspace === 'function'
    ? Boolean(ctx.isPersonalWorkspace())
    : Boolean(ctx?.isPersonalWorkspace);
}

// May this page add a connection that starts a program? Yes in a local workspace. In a hosted one, only
// for the owner of the computer that runs Loop, on a page that the computer itself opened.
function canRunLocalPrograms(ctx) {
  if (!isPersonal(ctx)) return true;
  return typeof ctx?.canRunLocalPrograms === 'function' && ctx.canRunLocalPrograms() === true;
}

// The Catalog shows "Command on a computer" only where Loop can run a local program (views/catalog-view.js).
export function canAddLocalProgram(ctx) {
  return canRunLocalPrograms(ctx);
}

function currentActiveProfile(ctx) {
  const raw = typeof ctx?.activeProfile === 'function' ? ctx.activeProfile() : 'all';
  const clean = String(raw || '').trim().toLowerCase();
  return clean || 'all';
}

function normApproval(ctx, val, fallback = 'inherit') {
  if (typeof ctx?.normalizeApprovalMode === 'function') {
    return ctx.normalizeApprovalMode(val, fallback);
  }
  const clean = String(val || '').trim().toLowerCase();
  if (clean === 'inherit' || isMode(clean)) return clean;
  return fallback;
}

function toolCountsOf(ctx, mcp) {
  const raw = typeof ctx?.getToolCounts === 'function' ? ctx.getToolCounts(mcp) : null;
  const tools = Array.isArray(mcp?.tools) ? mcp.tools : [];
  const disabledSet = raw?.disabledSet instanceof Set
    ? raw.disabledSet
    : new Set(Array.isArray(mcp?.disabledTools) ? mcp.disabledTools : []);
  if (raw && typeof raw.total === 'number' && typeof raw.enabled === 'number') {
    return { total: raw.total, enabled: raw.enabled, disabledSet };
  }
  let enabled = 0;
  for (const t of tools) {
    if (!disabledSet.has(t.name) && t.enabled !== false) enabled += 1;
  }
  return { total: tools.length, enabled, disabledSet };
}

function pinnedSetOf(ctx, mcp) {
  if (typeof ctx?.effectivePinnedTools === 'function') {
    const list = ctx.effectivePinnedTools(mcp);
    if (Array.isArray(list)) return new Set(list);
  }
  return new Set(Array.isArray(mcp?.pinnedTools) ? mcp.pinnedTools : []);
}

function formatTestOutput(ctx, payload) {
  const formatted = typeof ctx?.formatToolResult === 'function' ? ctx.formatToolResult(payload) : null;
  if (typeof formatted === 'string') {
    return {
      text: formatted,
      isError: Boolean(payload?.result?.isError || payload?.isError),
    };
  }
  if (formatted && typeof formatted === 'object') {
    return {
      text: String(formatted.text ?? ''),
      isError: Boolean(formatted.isError),
    };
  }
  const data = payload?.result !== undefined ? payload.result : payload;
  return {
    text: typeof data === 'string' ? data : JSON.stringify(data ?? {}, null, 2),
    isError: Boolean(data && typeof data === 'object' && data.isError),
  };
}

function extractProfiles(data) {
  const seen = new Map();
  const add = (rec) => {
    if (!rec) return;
    if (typeof rec === 'string') {
      const id = rec.trim().toLowerCase();
      if (id && id !== 'all' && !seen.has(id)) {
        seen.set(id, { id, name: id, description: '' });
      }
      return;
    }
    if (typeof rec === 'object' && typeof rec.id === 'string') {
      const id = rec.id.trim().toLowerCase();
      if (id && id !== 'all') {
        seen.set(id, {
          id,
          name: String(rec.name || id),
          description: String(rec.description || ''),
        });
      }
    }
  };
  if (Array.isArray(data?.profileRecords)) data.profileRecords.forEach(add);
  if (Array.isArray(data?.profiles)) data.profiles.forEach(add);
  return [...seen.values()];
}

function profileNameOf(id, profileRecords) {
  // The id 'all' is General: it sees everything (Doop page yV8KnCGTrS, decisions in Z).
  if (!id || id === 'all') return 'General';
  const rec = (Array.isArray(profileRecords) ? profileRecords : []).find((r) => r && r.id === id);
  return rec?.name || id;
}

function buildCategoriesList(mcpsData, policiesRes, mcp) {
  const byId = new Map();
  const add = (cat, isCustomFallback = false) => {
    if (!cat || typeof cat !== 'object' || typeof cat.id !== 'string') return;
    const id = cat.id.trim();
    if (!id) return;
    const prev = byId.get(id);
    byId.set(id, {
      id,
      label: String(cat.label || prev?.label || id),
      description: String(cat.description ?? prev?.description ?? ''),
      custom: Boolean(cat.custom ?? prev?.custom ?? isCustomFallback),
    });
  };
  if (Array.isArray(policiesRes?.categories)) {
    for (const c of policiesRes.categories) add(c);
  }
  if (Array.isArray(mcpsData?.categories)) {
    for (const c of mcpsData.categories) add(c);
  }
  for (const builtIn of BUILTIN_CATEGORIES) {
    if (!byId.has(builtIn.id)) add(builtIn, false);
  }
  if (mcp?.category && !byId.has(mcp.category)) {
    add({ id: mcp.category, label: mcp.categoryLabel || mcp.category, description: '', custom: false });
  }
  const builtInIds = new Set(BUILTIN_CATEGORIES.map((c) => c.id));
  const custom = [];
  const builtins = [];
  for (const c of byId.values()) {
    if (c.custom && !builtInIds.has(c.id)) custom.push(c);
    else if (c.id !== 'general') builtins.push(c);
  }
  const builtInRank = (id) => {
    const i = BUILTIN_CATEGORIES.findIndex((b) => b.id === id);
    return i >= 0 ? i : 500;
  };
  builtins.sort((a, b) => builtInRank(a.id) - builtInRank(b.id) || a.label.localeCompare(b.label));
  const general = byId.get('general') || BUILTIN_CATEGORIES[BUILTIN_CATEGORIES.length - 1];
  return [...custom, ...builtins, general];
}

function mergeMcp(prev, next) {
  if (!next || typeof next !== 'object') return prev;
  return {
    ...prev,
    ...next,
    ...(next.readiness ? { readEvidence: next.readEvidence ?? null } : {}),
    logo: next.logo !== undefined ? next.logo : prev.logo,
    category: next.category !== undefined ? next.category : prev.category,
    categoryLabel: next.categoryLabel !== undefined ? next.categoryLabel : prev.categoryLabel,
    approval: next.approval !== undefined ? next.approval : prev.approval,
  };
}

// Update only the status so an open tool or credential form retains its draft.
export async function refreshOpenConnectionStatus() {
  const p = pop;
  if (p?.kind !== 'connection' || !p.mcp || p.mcp.lent) return;
  const request = p.statusRequest = (p.statusRequest || 0) + 1;
  try {
    const data = await p.ctx.api(`/api/mcps/${encodeURIComponent(p.connId)}/read-status`);
    if (!alive(p) || request !== p.statusRequest) return;
    p.mcp.readEvidence = data.readEvidence;
    p.mcp.readiness = data.readiness;
    paintStatus(p);
  } catch {
    if (!alive(p) || request !== p.statusRequest) return;
    p.mcp.readEvidence = null;
    paintStatus(p);
  }
}

const KNOWN_LOGIN_ORIGINS = [
  [/gmail|googlemail/, 'https://mail.google.com'],
  [/google\s*calendar|gcal/, 'https://calendar.google.com'],
  [/google\s*drive|gdrive/, 'https://drive.google.com'],
  [/github/, 'https://github.com'],
  [/linear/, 'https://linear.app'],
  [/notion/, 'https://www.notion.so'],
  [/slack/, 'https://slack.com'],
  [/figma/, 'https://www.figma.com'],
  [/stripe/, 'https://dashboard.stripe.com'],
  [/composio/, 'https://app.composio.dev'],
  [/vercel/, 'https://vercel.com'],
  [/supabase/, 'https://supabase.com'],
  [/jira|atlassian/, 'https://id.atlassian.com'],
  [/hubspot/, 'https://app.hubspot.com'],
  [/airtable/, 'https://airtable.com'],
  [/discord/, 'https://discord.com'],
  [/spotify/, 'https://accounts.spotify.com'],
];

function suggestLoginOrigin(mcp) {
  if (mcp?.agentLogin?.origin) return mcp.agentLogin.origin;
  if (typeof mcp?.websiteUrl === 'string' && /^https:\/\//i.test(mcp.websiteUrl.trim())) {
    try { return new URL(mcp.websiteUrl.trim()).origin; } catch { /* ignore */ }
  }
  const hay = `${mcp?.name || ''} ${mcp?.url || ''}`.toLowerCase();
  for (const [re, origin] of KNOWN_LOGIN_ORIGINS) {
    if (re.test(hay)) return origin;
  }
  if (typeof mcp?.url === 'string' && /^https:\/\//i.test(mcp.url.trim())) {
    try {
      const u = new URL(mcp.url.trim());
      const stripped = u.hostname.replace(/^(mcp|api|connect)\./i, '');
      if (stripped && stripped.includes('.')) return `https://${stripped}`;
      return u.origin;
    } catch { /* ignore */ }
  }
  return '';
}

function defaultCredTab(mcp, hint = null) {
  if (mcp?.tokenRejected) return 'api_key';
  if (hint === 'api_key') return 'api_key';
  if (hint === 'oauth_client') return 'oauth_client';
  if (mcp?.agentLogin) return 'agent_login';
  if (mcp?.signInBroken) {
    if (/Could not discover OAuth/i.test(mcp.signInBroken)) return 'api_key';
    return 'agent_login';
  }
  return 'api_key';
}

function eligibleAgentsForConn(agents, mcp) {
  const connProfiles = Array.isArray(mcp?.profiles) && mcp.profiles.length > 0 ? mcp.profiles : ['all'];
  const allProfiles = connProfiles.includes('all');
  return (Array.isArray(agents) ? agents : []).filter((a) => {
    if (!a || a.enabled === false) return false;
    if (allProfiles) return true;
    const ap = String(a.profile || 'all').trim().toLowerCase() || 'all';
    return ap === 'all' || connProfiles.includes(ap);
  });
}

function getEffectiveConnApproval(ctx, mcp, policies) {
  if (typeof ctx?.effectiveConnectionApproval === 'function') {
    const val = ctx.effectiveConnectionApproval(mcp.id, policies);
    if (isMode(val)) return val;
  }
  const connMode = normApproval(ctx, mcp.approval ?? policies?.connections?.[mcp.id], 'inherit');
  if (isMode(connMode)) return connMode;
  const catMode = mcp.category ? policies?.categories?.[mcp.category] : null;
  if (isMode(catMode)) return catMode;
  return isMode(policies?.default) ? policies.default : 'auto';
}

// `tool` is the tool itself when the caller has it (so what it says about itself can count),
// or just its name.
function getEffectiveToolApproval(ctx, mcp, tool, policies) {
  if (typeof ctx?.effectiveToolApproval === 'function') {
    const val = ctx.effectiveToolApproval(tool && typeof tool === 'object' ? mcp : mcp.id, tool, policies);
    if (isMode(val)) return val;
  }
  const toolName = tool && typeof tool === 'object' ? tool.name : tool;
  const toolKey = `${mcp.id}__${toolName}`;
  const toolMode = normApproval(ctx, policies?.tools?.[toolKey], 'inherit');
  if (isMode(toolMode)) return toolMode;
  return getEffectiveConnApproval(ctx, mcp, policies);
}

// The rule of one tool. With no rule of its own it shows the mode that is in use.
function toolRuleHtml(p, tool, override) {
  const { esc } = p.ctx;
  const inUse = modeLabel(getEffectiveToolApproval(p.ctx, p.mcp, tool, p.policies));
  return `
    <select
      class="cp-tool-rule ${override === 'inherit' ? '' : `is-own is-${esc(override)}`}"
      data-cp-tool-approval="${esc(tool.name)}"
      aria-label="Approval rule for ${esc(tool.name)}"
    >
      <option value="inherit" ${override === 'inherit' ? 'selected' : ''}>Default: ${esc(inUse)}</option>
      ${MODES.map((m) => `<option value="${m.id}" ${override === m.id ? 'selected' : ''}>${m.label}</option>`).join('')}
    </select>`;
}

function seedArgsFromSchema(inputSchema) {
  const props = inputSchema?.properties;
  const required = Array.isArray(inputSchema?.required) ? inputSchema.required : [];
  if (!props || typeof props !== 'object' || required.length === 0) return '{}';
  const seed = {};
  for (const key of required) {
    if (!Object.hasOwn(props, key)) continue;
    const spec = props[key];
    const rawType = Array.isArray(spec?.type) ? spec.type[0] : spec?.type;
    if (spec && Object.hasOwn(spec, 'default')) seed[key] = spec.default;
    else if (Array.isArray(spec?.enum) && spec.enum.length > 0) seed[key] = spec.enum[0];
    else if (rawType === 'number' || rawType === 'integer') seed[key] = 0;
    else if (rawType === 'boolean') seed[key] = false;
    else if (rawType === 'array') seed[key] = [];
    else if (rawType === 'object') seed[key] = {};
    else seed[key] = '';
  }
  return Object.keys(seed).length > 0 ? JSON.stringify(seed, null, 2) : '{}';
}

function renderSchemaHints(esc, inputSchema) {
  const props = inputSchema?.properties;
  if (!props || typeof props !== 'object' || Object.keys(props).length === 0) {
    return '<div class="st-rs">No input parameters required.</div>';
  }
  const reqSet = new Set(Array.isArray(inputSchema.required) ? inputSchema.required : []);
  return `
    <div class="schema-list" aria-label="Tool parameters">
      ${Object.entries(props).map(([name, spec]) => {
        const typeLabel = Array.isArray(spec?.type) ? spec.type.join('|') : (spec?.type || 'any');
        const req = reqSet.has(name) ? '<span class="req" title="Required">*</span>' : '';
        const titleAttr = spec?.description ? ` title="${esc(spec.description)}"` : '';
        return `<span class="schema-param"${titleAttr}>${esc(name)}${req}: ${esc(typeLabel)}</span>`;
      }).join('')}
    </div>`;
}

function seg(esc, field, options, current, label) {
  return `
    <span class="st-seg" role="group" aria-label="${esc(label)}" data-cp-field="${esc(field)}">
      ${options.map(([val, text, tip]) => `<button type="button" data-val="${esc(val)}" aria-pressed="${val === current}"${tip ? ` title="${esc(tip)}"` : ''}>${esc(text)}</button>`).join('')}
    </span>`;
}

function rule(esc, title, desc, control) {
  return `
    <div class="st-rule">
      <div class="st-rule-c"><div class="st-rt">${esc(title)}</div>${desc ? `<div class="st-rs">${esc(desc)}</div>` : ''}</div>
      ${control}
    </div>`;
}

/* ---------- popup shell ---------- */

// Show Profile assignment chips on Connection panels and Add Connection dialogs.
const PROJECTS_SHOWN = true;

const BACK_ICON = '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.5 6l-6 6 6 6"/></svg>';

// A connection opens as a page of its own over the dashboard. It adds one history entry, so the
// browser's Back closes it like the back arrow does. The URL does not change.
let pageInHistory = false;

// The page's top bar: the logo sits where the header logo is, so it stays still when the page opens.
// backAttr is data-cp-back on a painted page and data-cp-close while it loads or shows an error.
function pageBarHtml(esc, backLabel, { backAttr = 'data-cp-back', backClass = '' } = {}) {
  return `
    <div class="cp-pg-bar">
      <button type="button" class="cp-back ${backClass}" ${backAttr}>${BACK_ICON}<span>${esc(backLabel)}</span></button>
      <a class="cp-pg-logo" href="#home" aria-label="Loop, go to Home"><img src="./logo.svg" alt="" width="64" height="28"></a>
    </div>`;
}

function backLabelNow() {
  const t = String(document.title || '').split(' · ')[0].trim();
  return t && t !== 'Loop' && t.length <= 24 ? t : 'Back';
}

if (typeof window !== 'undefined') {
  window.addEventListener('popstate', () => {
    if (!pageInHistory) return;
    pageInHistory = false;
    if (pop?.page) closeConnectionPopup();
  });
  // Another page of the dashboard opened: the connection page goes with it.
  window.addEventListener('hashchange', () => {
    if (pop?.inline) {
      if (!/^#?(home|connections)?([?/]|$)/.test(location.hash)) closeConnectionPopup({ immediate: true, quiet: true });
      return;
    }
    if (!pop?.page) return;
    pageInHistory = false;
    closeConnectionPopup({ immediate: true, keepHistory: true });
  });
  document.addEventListener('click', (e) => {
    if (!pop?.page || !e.target?.closest?.('.nav a')) return;
    pageInHistory = false;
    closeConnectionPopup({ immediate: true, keepHistory: true });
  }, true);
}

function mount(ctx, label, sheetClass = 'cp-sheet', { returnFocus: inheritedFocus = null, page = false, slot = null } = {}) {
  // An open Home row reports its changes when another panel takes its place, so Home draws them.
  closeConnectionPopup({ immediate: true, quiet: !pop?.inline, keepHistory: page });
  const returnFocus = inheritedFocus
    || (document.activeElement instanceof HTMLElement ? document.activeElement : null);
  const el = document.createElement('div');
  if (slot) {
    // On Home a connection opens inside its own row: no page, no history entry, no scroll lock.
    el.className = 'st-root cp-root cp-inline';
    el.setAttribute('role', 'region');
    el.setAttribute('aria-label', label);
    el.innerHTML = '<div class="ap-in cp-in"><div class="st-wait" role="status"><div class="spin" aria-hidden="true"></div></div></div>';
    slot.append(el);
    slot.classList.add('is-conn-open');
  } else if (page) {
    el.className = 'st-root cp-root cp-page';
    el.setAttribute('role', 'region');
    el.setAttribute('aria-label', label);
    el.innerHTML = `<div class="ap-in cp-in">${pageBarHtml(ctx.esc, backLabelNow(), { backAttr: 'data-cp-close', backClass: 'is-in' })}<div class="st-wait" role="status"><div class="spin" aria-hidden="true"></div></div></div>`;
    document.body.appendChild(el);
    document.documentElement.classList.add('st-lock');
    if (!pageInHistory) {
      try { history.pushState(history.state, '', location.href); pageInHistory = true; } catch { /* history off */ }
    }
  } else {
    el.className = 'st-root cp-root';
    el.innerHTML = `
    <div class="st-veil" data-cp-close></div>
    <div class="st-sheet ${sheetClass}" role="dialog" aria-label="${ctx.esc(label)}">
      <div class="ap-in cp-in"><div class="st-wait" role="status"><div class="spin" aria-hidden="true"></div></div></div>
      <button type="button" class="st-x" data-cp-close aria-label="Close">${X_ICON}</button>
    </div>`;
    placeInline(el); // opens under the row that was clicked, not over the page
  }
  pop = { el, ctx, returnFocus, changed: false, page, inline: Boolean(slot), backLabel: page ? backLabelNow() : '' };
  el.addEventListener('click', (e) => {
    if (e.target.closest('[data-cp-close]')) closeConnectionPopup();
  });
  el.addEventListener('keydown', onKeydown);
  // A click in the panel is not lost: an answer that comes while the pointer is down paints after the
  // click, and not at all when the click opened another account.
  const mine = pop;
  el.addEventListener('pointerdown', () => {
    if (!alive(mine) || mine.pressing) return;
    mine.pressing = true;
    const done = () => {
      window.removeEventListener('pointerup', done, true);
      window.removeEventListener('pointercancel', done, true);
      mine.pressing = false;
      if (mine.pendingPaint) setTimeout(() => flushLatePaint(mine), 0);
    };
    window.addEventListener('pointerup', done, true);
    window.addEventListener('pointercancel', done, true);
  });
  // A choice in a drop-down list can come with no pointerup (the browser's own list takes it): the
  // press ends with the change, so a late answer is not held back for it.
  el.addEventListener('change', (e) => {
    if (!mine.pressing || !(e.target instanceof HTMLSelectElement)) return;
    mine.pressing = false;
    if (mine.pendingPaint) setTimeout(() => flushLatePaint(mine), 0);
  });
  requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('is-open')));
  if (!page && !slot) el.querySelector('.st-x')?.focus({ preventScroll: true });
  return pop;
}

// A late answer for the open panel: it paints now, or right after the click that is under way. A click
// that opened another account makes it drop (alive is false then).
function paintWhenFree(p, focus = null) {
  if (!alive(p)) return;
  if (!p.pressing) {
    paintConnection(p, focus);
    return;
  }
  p.pendingPaint = { focus };
  setTimeout(() => flushLatePaint(p), 1000);
}

function flushLatePaint(p) {
  const wait = p.pendingPaint;
  if (!wait) return;
  p.pendingPaint = null;
  if (alive(p)) paintConnection(p, wait.focus);
}

function onKeydown(e) {
  if (!pop) return;
  if (e.key === 'Escape') {
    e.preventDefault();
    // On the connection page, Esc goes back one level like the back arrow.
    if (pop.page && pop.view && pop.view !== 'main') {
      const from = pop.view;
      pop.view = 'main';
      pop.tab = 'overview';
      paintConnection(pop, `[data-cp-go="${from}"]`);
      return;
    }
    closeConnectionPopup();
    return;
  }
  // Inline panels and the connection page are part of the page: Tab moves on like any other content.
  if (e.key !== 'Tab' || pop.page || pop.inline || pop.el.classList.contains('xp-panel')) return;
  const items = [...pop.el.querySelectorAll(FOCUSABLE_SELECTOR)]
    .filter((n) => n.offsetParent !== null);
  if (!items.length) return;
  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;
  if (!pop.el.contains(active)) {
    e.preventDefault();
    (e.shiftKey ? last : first).focus();
    return;
  }
  if (e.shiftKey && active === first) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && active === last) {
    e.preventDefault();
    first.focus();
  }
}

export function closeConnectionPopup({ immediate = false, quiet = false, keepHistory = false } = {}) {
  if (!pop) return;
  const { el, ctx, returnFocus, changed, page } = pop;
  pop = null;
  if (page && pageInHistory && !keepHistory) {
    pageInHistory = false;
    try { history.back(); } catch { /* history off */ }
  }
  // Leave scroll lock active if Settings or another .st-root popup is still open.
  if (!document.querySelector('.st-root:not(.cp-root)')) {
    document.documentElement.classList.remove('st-lock');
  }
  el.classList.remove('is-open');
  const inline = el.classList.contains('cp-inline');
  if (inline) el.parentElement?.classList.remove('is-conn-open');
  const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  if (inline || immediate || reduced) el.remove();
  else setTimeout(() => el.remove(), CLOSE_MS);
  if (!immediate && returnFocus?.isConnected) returnFocus.focus({ preventScroll: true });
  if (!quiet) ctx.onClose?.(changed);
}

const inner = (p) => p.el.querySelector('.cp-in');
const alive = (p) => pop === p;

function transitionToConnection(p, connId, opts = {}) {
  const { ctx, returnFocus } = p;
  const nextCtx = { ...ctx, onClose: () => ctx.onClose?.(true) };
  // Another account or app opens in the same Home row.
  const slot = p.inline ? p.el.parentElement : null;
  const stay = slot ? { slot, rowKey: p.rowKey, group: p.group, members: p.members, picked: true } : {};
  p.changed = false; // the follow-up popup reports changed=true when it closes
  closeConnectionPopup({ immediate: true, quiet: true, keepHistory: true });
  return openConnectionPopup(nextCtx, connId, { ...opts, ...stay, _returnFocus: returnFocus });
}

/* ---------- 1. Connection configuration popup ---------- */

// Opens a connection under its Home row. A second click on the same row closes it.
export function openConnectionInline(ctx, trigger, connId, opts = {}) {
  const slot = trigger?.closest?.('li');
  if (!slot) return openConnectionPopup(ctx, connId, opts);
  const plain = Object.keys(opts).every((k) => k === 'group' || k === 'members');
  if (plain && pop?.inline && pop.el.parentElement === slot) return closeConnectionPopup();
  const rowKey = {
    id: slot.querySelector('[data-open-conn]')?.dataset.openConn || slot.querySelector('[data-hm-row]')?.dataset.hmRow || String(connId || ''),
    group: slot.closest('[data-hm-group]')?.dataset.hmGroup || '',
  };
  return openConnectionPopup(ctx, connId, { ...opts, slot, rowKey });
}

// Back from a sign-in: the connection opens under its Home row, as a click there does. With no row to
// open under (Home shows another profile, say), it opens as its own page.
export async function openConnectionOnHome(ctx, connId, opts = {}) {
  const id = String(connId || '');
  const find = (selector, match) => [...document.querySelectorAll(selector)].find((n) => !n.closest('.hm-add') && match(n));
  const group = find('.hm [data-hm-members]', (n) => n.dataset.hmMembers.split(' ').includes(id));
  const row = group || find('.hm [data-open-conn], .hm [data-hm-row]', (n) => (n.dataset.openConn || n.dataset.hmRow) === id);
  const slot = row?.closest('li');
  if (!slot) return openConnectionPopup(ctx, id, opts);
  const members = group ? group.dataset.hmMembers.split(' ') : [];
  await openConnectionInline(ctx, row, id, { ...opts, group: Boolean(group), members, picked: true });
  pop?.el.parentElement?.scrollIntoView({ block: 'nearest' });
  return undefined;
}

// A saved connection with no account yet opens under its Home row: Accounts, Add account, More and Remove.
// opts.addOpen opens the Add account form at once (right after "New connection").
export async function openServiceInline(ctx, trigger, ref = {}, opts = {}) {
  const slot = trigger?.closest?.('li');
  if (!slot) return undefined;
  if (!opts.addOpen && pop?.inline && pop.el.parentElement === slot) return closeConnectionPopup();
  const rowKey = {
    id: slot.querySelector('[data-open-svc]')?.dataset.openSvc || String(ref.id || ref.key || ''),
    group: slot.closest('[data-hm-group]')?.dataset.hmGroup || '',
  };
  await mountService(ctx, slot, rowKey, ref, opts);
  return undefined;
}

async function mountService(ctx, slot, rowKey, ref = {}, opts = {}) {
  const p = mount(ctx, ref.name || 'Connection', 'cp-sheet', { slot });
  p.kind = 'service';
  p.blank = true;
  p.rowKey = rowKey;
  p.svcRef = { id: String(ref.id || ''), key: String(ref.key || ''), name: String(ref.name || '') };
  p.connId = '';
  p.mcp = null;
  p.group = false;
  p.members = [];
  p.picked = true;
  p.moreOpen = false;
  p.confirmRemove = false;
  p.addAccountOpen = Boolean(opts.addOpen);
  p.flashNote = opts.note || '';
  await loadService(p);
  return p;
}

// Home drew its list again: the open row keeps its panel, with what you typed in it.
export function keepInlineConnection(root) {
  if (!pop?.inline || root.contains(pop.el)) return;
  const { id, group } = pop.rowKey;
  const find = (scope) => [...(scope?.querySelectorAll('[data-open-conn], [data-hm-row], [data-open-svc]') || [])].find((n) => (n.dataset.openConn || n.dataset.hmRow || n.dataset.openSvc) === id);
  const section = [...root.querySelectorAll('[data-hm-group]')].find((n) => n.dataset.hmGroup === group);
  // A blank connection that got its first account has a new row: find it by the open account.
  const byConn = () => (pop.connId
    ? [...root.querySelectorAll('[data-open-conn], [data-hm-row], [data-hm-members]')]
      .find((n) => (n.dataset.openConn || n.dataset.hmRow) === pop.connId || String(n.dataset.hmMembers || '').split(' ').includes(pop.connId))
    : null);
  const slot = (find(section) || find(root) || byConn())?.closest('li');
  if (!slot) {
    closeConnectionPopup({ immediate: true, quiet: true });
    return;
  }
  slot.append(pop.el);
  slot.classList.add('is-conn-open');
}

export async function openConnectionPopup(ctx, connId, opts = {}) {
  const slot = opts?.slot || null;
  const p = mount(ctx, 'Connection', 'cp-sheet', { returnFocus: opts?._returnFocus || null, page: !slot, slot });
  p.kind = 'connection';
  p.rowKey = opts?.rowKey || null;
  // A row for many accounts shows the accounts first; the settings follow the one you pick.
  p.group = Boolean(opts?.group);
  // With many accounts, all rows start closed on Home. An account opens when it was picked: a click on its
  // row, the way back from its sign-in, or a Home button for it (Sign in, Connect, Update key).
  const plainKeys = ['group', 'members', 'slot', 'rowKey', '_returnFocus'];
  p.picked = Boolean(opts?.picked) || Object.keys(opts || {}).some((k) => !plainKeys.includes(k) && opts[k]);
  p.members = Array.isArray(opts?.members) ? opts.members : [];
  p.toolPage = 0;
  p.toolOpen = '';
  p.moreOpen = false;
  // On Home: the tool list of the open account shows after a click on its Tools line.
  p.toolsOpen = opts?.tab === 'tools';
  p.accClosed = false;
  p.connId = String(connId || '');
  p.tab = opts?.tab === 'tools' ? 'tools' : 'overview';
  p.view = p.tab === 'tools' ? 'tools' : 'main';
  p.autoSignIn = Boolean(opts?.autoSignIn);
  p.connectAccount = Boolean(opts?.connectAccount);
  p.focusCredentials = Boolean(opts?.focusCredentials);
  p.authModeHint = opts?.authModeHint || null;
  p.oauthError = opts?.oauthError
    ? (typeof ctx?.formatOAuthError === 'function' ? ctx.formatOAuthError(opts.oauthError) : String(opts.oauthError))
    : '';
  p.oauthResult = opts?.oauthResult && typeof opts.oauthResult === 'object' ? opts.oauthResult : null;
  // Deep links (public/views/auth-screens.js): repair=1 and forAgent=<agentId>. They only change what shows
  // first; nothing is saved until the owner clicks.
  p.repair = Boolean(opts?.repair);
  p.fromLink = Boolean(opts?.fromLink || opts?.repair || opts?.forAgent);
  p.repairTabs = false;
  p.repairChoice = '';
  p.forAgentId = typeof opts?.forAgent === 'string' ? opts.forAgent : '';
  p.forAgentDone = false;
  p.enablingForAgent = false;
  p.toolQuery = '';
  p.openTesters = new Map();
  p.confirmRemove = false;
  p.credOpen = false;
  p.credTab = null;
  p.credDraft = null;
  p.agents = [];
  p.syncing = false;
  p.removing = false;
  p.savingDesc = false;
  p.savingKey = false;
  p.savingLogin = false;
  p.startingOAuth = false;
  await loadConnection(p);
}

async function loadConnection(p, focus = null) {
  if (p.blank) return loadService(p, focus);
  const { api, esc } = p.ctx;
  // Only the latest load of the open panel paints: an older answer that comes late is dropped.
  const seq = (p.loadSeq = (p.loadSeq || 0) + 1);
  const current = () => alive(p) && p.loadSeq === seq;
  let mcpsData;
  let policiesRes;
  let agentsRes;
  let servicesRes;
  let connectLinksRes;
  try {
    [mcpsData, policiesRes, agentsRes, servicesRes, connectLinksRes] = await Promise.all([
      api('/api/mcps'),
      api('/api/policies').catch(() => null),
      api('/api/agents').catch(() => null),
      api('/api/services').catch(() => null),
      api(`/api/mcps/${encodeURIComponent(p.connId)}/connect-links`).catch(() => null),
    ]);
  } catch (err) {
    if (!current()) return;
    inner(p).innerHTML = `${p.page ? pageBarHtml(esc, p.backLabel || 'Back', { backAttr: 'data-cp-close' }) : ''}
      <div class="ap-msg">
        <p>${esc(err.message || 'Could not load connection.')}</p>
        <button type="button" class="btn sm" data-cp-retry>Try again</button>
        <button type="button" class="btn sm ghost" data-cp-close>Back</button>
      </div>`;
    inner(p).querySelector('[data-cp-retry]')?.addEventListener('click', () => loadConnection(p));
    return;
  }
  if (!current()) return;

  const list = Array.isArray(mcpsData?.mcps) ? mcpsData.mcps : [];
  const rawMcp = list.find((m) => m.id === p.connId);
  if (!rawMcp) {
    inner(p).innerHTML = `${p.page ? pageBarHtml(esc, p.backLabel || 'Back', { backAttr: 'data-cp-close' }) : ''}
      <div class="ap-msg">
        <p>This connection is no longer in Loop.</p>
        <button type="button" class="btn sm" data-cp-close>Back</button>
      </div>`;
    return;
  }

  const policies = policiesRes?.policies || mcpsData?.policies || {};
  const toolApprovals = {
    ...(policies?.tools && typeof policies.tools === 'object' ? policies.tools : {}),
    ...(mcpsData?.toolApprovals && typeof mcpsData.toolApprovals === 'object' ? mcpsData.toolApprovals : {}),
  };

  p.mcpsData = mcpsData;
  p.localConnectLinked = Boolean(mcpsData?.localConnectLinked);
  p.policies = { ...policies, tools: toolApprovals };
  p.toolApprovals = toolApprovals;
  p.profileRecords = extractProfiles(mcpsData);
  p.agents = Array.isArray(agentsRes?.agents) ? agentsRes.agents : [];
  p.connectLinks = Array.isArray(connectLinksRes?.links) ? connectLinksRes.links : [];
  p.services = Array.isArray(servicesRes?.services) ? servicesRes.services : [];
  p.computer = servicesRes?.computer && typeof servicesRes.computer === 'object' ? servicesRes.computer : null;
  p.service = p.services
    .find((svc) => Array.isArray(svc.accounts) && svc.accounts.some((acc) => acc.connectionId === p.connId)) || null;
  // Right after Add account (and its sign-in) or when a friend connects, ask which agents use it.
  try {
    if (sessionStorage.getItem(PICK_AGENTS_KEY) === p.connId && (p.service?.accounts?.length || 0) > 1) p.pickAgents = true;
  } catch { /* storage off */ }
  p.mcp = {
    ...rawMcp,
    approval: normApproval(p.ctx, rawMcp.approval ?? policies?.connections?.[rawMcp.id], 'inherit'),
    ...(rawMcp.lent ? { lentOwner: p.ctx.lentBy?.(rawMcp.id) || '' } : {}),
  };
  p.categories = buildCategoriesList(mcpsData, policiesRes, p.mcp);

  if (!p.credTab) p.credTab = defaultCredTab(p.mcp, p.authModeHint);
  if (!p.credDraft) {
    const eligible = eligibleAgentsForConn(p.agents, p.mcp);
    const sharedIds = p.mcp.agentLogin?.vaultKey
      ? eligible.filter((a) => Array.isArray(a.secrets) && a.secrets.includes(p.mcp.agentLogin.vaultKey)).map((a) => a.id)
      : [];
    p.credDraft = {
      headerMode: 'bearer',
      customHeader: '',
      token: '',
      origin: suggestLoginOrigin(p.mcp),
      username: p.mcp.agentLogin?.username || '',
      password: '',
      clientId: '',
      clientSecret: '',
      agentIds: new Set(sharedIds.length > 0 ? sharedIds : eligible.map((a) => a.id)),
    };
  }
  // A link to a connection whose saved key was rejected opens the "Paste a new API key" form at once.
  if (p.fromLink && p.mcp.tokenRejected) p.repair = true;
  const repairBroken = showRepairBar(p);
  if (p.repair && p.mcp.tokenRejected && !p.repairFocused) {
    p.repairFocused = true;
    p.credTab = 'api_key';
    p.focusCredentials = true;
  }
  if (p.focusCredentials || p.mcp.tokenRejected || (!repairBroken && p.mcp.authRequired && p.mcp.signInBroken && !p.mcp.agentLogin)) {
    p.credOpen = true;
  }

  const initialFocus = focus
    || (p.tab === 'tools' ? '#cp-tool-q' : null)
    || (p.focusCredentials ? credFocusSelector(p.credTab) : null)
    || (showConnectCard(p) ? '[data-cp-connect-form] input[name="accountLabel"]' : null);
  p.focusCredentials = false;
  paintWhenFree(p, initialFocus);
  loadHubAlternatives(p);

  if (p.autoSignIn) {
    p.autoSignIn = false;
    if (p.mcp.readiness?.action === 'sign_in') {
      await startConnectionOAuth(p);
    } else if (p.mcp.tokenRejected || (p.mcp.authRequired && p.mcp.signInBroken)) {
      p.credOpen = true;
      paintConnection(p, credFocusSelector(p.credTab));
    }
  }
}

function credFocusSelector(tab) {
  if (tab === 'agent_login') return '[data-cp-login-form] input[name="username"]';
  if (tab === 'oauth_client') return '[data-cp-oauth-client-form] input[name="clientId"]';
  return '[data-cp-key-form] input[name="token"]';
}

function paintConnection(p, focus = null) {
  if (p.blank) return paintService(p, focus);
  const { esc } = p.ctx;
  const { mcp } = p;
  const counts = toolCountsOf(p.ctx, mcp);
  if (p.inline) {
    p.painted = true;
    inner(p).innerHTML = inlineHtml(p, counts);
    bindConnection(p);
    bindInline(p);
    refreshBlankRow(p, counts);
    if (focus) p.el.querySelector(focus)?.focus({ preventScroll: true });
    return;
  }
  const view = p.view === 'tools' || p.view === 'more' ? p.view : 'main';
  const backLabel = view === 'main' ? (p.backLabel || 'Back') : (p.service?.name || mcp.name);
  const body = view === 'tools' ? toolsPageHtml(p, counts) : view === 'more' ? morePageHtml(p) : mainPageHtml(p, counts);
  const firstPaint = !p.painted;
  p.painted = true;
  // Slide only when the view changes, not when a status refresh paints the same view again.
  const moved = !firstPaint && p.paintedView && p.paintedView !== view;
  const dir = firstPaint ? 'is-fwd' : moved ? (view === 'main' ? 'is-bwd' : 'is-fwd') : '';
  p.paintedView = view;
  inner(p).innerHTML = `
    ${pageBarHtml(esc, backLabel, { backClass: moved ? 'is-in' : '' })}
    <div class="cp-pg ${dir}" data-view="${esc(view)}">${body}</div>`;
  // The page is named like its title: the name of the connection, not of the open account.
  const pageName = p.service?.name || mcp.name;
  p.el.setAttribute('aria-label', view === 'main' ? pageName : `${pageName}: ${view === 'tools' ? 'Tools' : 'More settings'}`);
  bindConnection(p);
  bindPage(p);
  if (focus) p.el.querySelector(focus)?.focus({ preventScroll: true });
  else if (firstPaint) p.el.querySelector('[data-cp-back]')?.focus({ preventScroll: true });
}

const LINE_ICONS = {
  power: '<path d="M12 3v8"/><path d="M6.3 7.3a8 8 0 1 0 11.4 0"/>',
  shield: '<path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
  tools: '<rect x="4" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.5"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M7 10l3 2.5L7 15M12.5 15H17"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  alert: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5h.01"/>',
  sliders: '<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>',
  trash: '<path d="M4 7h16M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13"/>',
};
const LINE_CHEV = '<svg class="cp-line-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>';
const LINE_DOWN = '<svg class="cp-line-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 4.5l3 3 3-3"/></svg>';

// One 48px line of the connection page: icon lane, name, quiet value, and a tail.
function lineHtml(esc, { icon, name, value = '', tail = 'chev', attrs = '', tone = '', tag = 'button', mono = false, expanded = null }) {
  const ic = `<span class="cp-line-ic" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${LINE_ICONS[icon] || ''}</svg></span>`;
  const end = tail === 'chev' ? LINE_CHEV : tail === 'down' ? LINE_DOWN : (tail && tail !== 'none' ? tail : '');
  const val = value ? `<span class="cp-line-v ${mono ? 'mono' : ''}">${esc(value)}</span>` : '';
  const exp = expanded === null ? '' : ` aria-expanded="${expanded}"`;
  const inside = `${ic}<span class="cp-line-n">${esc(name)}</span>${val}${end}`;
  return tag === 'button'
    ? `<button type="button" class="cp-line ${tone ? `is-${tone}` : ''}" ${attrs}${exp}>${inside}</button>`
    : `<div class="cp-line ${tone ? `is-${tone}` : ''}" ${attrs}>${inside}</div>`;
}

// The page says how the connection is in one line, with at most one fix beside it.
function pageStatus(p, counts) {
  const { mcp } = p;
  const r = mcp.readiness || {};
  const isStdio = getTransport(mcp) === 'stdio';
  const sync = (label) => `<button type="button" class="btn sm" data-cp-sync ${p.syncing ? 'disabled' : ''}>${p.syncing ? 'Trying…' : label}</button>`;
  const post = postSignInFailure(p);
  if (mcp.enabled === false) return { cls: '', text: 'Off. Agents cannot use it.', action: '' };
  if (r.action === 'sign_in' && !mcp.signInBroken) {
    return { cls: 'warn', text: 'Needs sign-in', action: `<button type="button" class="btn sm fill cp-signin" data-cp-oauth ${p.startingOAuth ? 'disabled' : ''}>${p.startingOAuth ? 'Signing in…' : 'Sign in'}</button>` };
  }
  if (mcp.tokenRejected) return { cls: 'no', text: 'The saved key does not work', action: '' };
  if (post) return { cls: 'no', text: post.bannerTitle, action: post.canRetry ? sync('Try again') : '' };
  if (mcp.readiness?.state === 'unsupported_workspace') return { cls: 'no', text: 'Cannot run in hosted mode', action: '' };
  if (mcp.lastError && !mcp.authRequired) {
    return { cls: 'warn', text: isStdio ? 'Can’t start on this computer' : 'Can’t reach the server', action: sync('Try again') };
  }
  if (!r.ready && (r.state === 'no_tools' || r.state === 'not_synced')) return { cls: 'warn', text: r.label || 'No tools yet', action: sync('Refresh') };
  if (!r.ready) return { cls: r.state === 'disabled' ? '' : 'warn', text: r.label || 'Not ready', action: '' };
  const tools = `${counts.total} ${counts.total === 1 ? 'tool' : 'tools'}`;
  if (mcp.lent) return { cls: 'ok', text: `Ready · ${tools} from ${mcp.lentOwner || 'another Loop'}`, action: '' };
  // "Read succeeded" only after an actual read went through.
  const proof = mcp.readEvidence;
  if (proof?.connectionId === mcp.id && proof.succeededAt) return { cls: 'ok', text: `Ready · ${tools} · Read succeeded`, action: '' };
  return { cls: 'ok', text: `Ready · ${tools}`, action: '' };
}

function postSignInFailure(p) {
  const { mcp } = p;
  if (!p.oauthResult || mcp.readiness?.ready) return null;
  const summary = postSignInSummary({
    ...p.oauthResult,
    name: mcp.name || p.oauthResult.name,
    readiness: mcp.readiness || p.oauthResult.readiness,
    discoveryError: mcp.lastError || p.oauthResult.discoveryError,
    readEvidence: mcp.readEvidence || p.oauthResult.readEvidence || null,
  });
  return summary && !summary.ready ? summary : null;
}

const STATUS_CLS = { ok: 'is-ok', warn: 'is-warn', no: 'is-no' };

function mainPageHtml(p, counts) {
  const { esc, renderConnLogo } = p.ctx;
  const { mcp } = p;
  const st = pageStatus(p, counts);
  const logoHtml = typeof renderConnLogo === 'function' ? renderConnLogo(mcp, { badge: true }) : '';
  const isStdio = getTransport(mcp) === 'stdio';
  const isHub = getTransport(mcp) === 'hub';
  // The place of the account shows here, on the connection's own page: the computer's name, or Loop.
  const here = accountRows(p).find((a) => a.connectionId === p.connId) || null;
  const hubFromLabel = isHub && mcp.hubProvider
    ? (mcp.hubProvider === 'composio' ? 'From Composio' : mcp.hubProvider === 'treg' ? 'From treg' : `From ${mcp.hubProvider}`)
    : '';
  const tags = [
    mcp.accountLabel && !(p.service?.accounts?.length > 1) ? `<span class="cp-loc-pill">${esc(mcp.accountLabel)}</span>` : '',
    hubFromLabel ? `<span class="cp-loc-pill">${esc(hubFromLabel)}</span>` : '',
    here ? `<span class="cp-loc-pill is-${here.place === 'loop' ? 'cloud' : 'local'}">${esc(here.placeName)}</span>` : '',
  ].filter(Boolean).join('');

  // Approval: the value says the rule in use; the three modes open under the line.
  const connApproval = normApproval(p.ctx, mcp.approval, 'inherit');
  const effective = getEffectiveConnApproval(p.ctx, mcp, p.policies);
  const approvalValue = connApproval === 'inherit' ? `${modeLabel(effective)} (default)` : modeLabel(connApproval);
  const approvalOpen = Boolean(p.approvalOpen);

  const toolsValue = counts.total
    ? `${counts.enabled} of ${counts.total} on`
    : st.cls === 'ok' ? 'None' : 'Shows when it works';

  const stdioCmd = isStdio ? [mcp.command || '', ...(Array.isArray(mcp.args) ? mcp.args : [])].filter(Boolean).join(' ') : '';
  let where = { name: 'Runs', value: stdioCmd, icon: 'terminal', mono: true };
  if (isHub) where = { name: 'Hub', value: `${mcp.hubApp || mcp.name} via ${mcp.hubProvider === 'composio' ? 'Composio' : mcp.hubProvider === 'treg' ? 'treg' : (mcp.hubProvider || 'hub')}`, icon: 'globe', mono: false };
  else if (mcp.lent) where = { name: 'Lent by', value: mcp.lentOwner || 'Another Loop', icon: 'globe', mono: false };
  else if (!isStdio) {
    let host = mcp.url || '';
    try { host = new URL(mcp.url).host; } catch { /* keep the raw value */ }
    where = { name: 'Server', value: host, icon: 'globe', mono: true };
  }

  const r = mcp.readiness || {};
  const post = postSignInFailure(p);
  const errText = post?.bannerDetail || mcp.lastError || (r.state === 'unsupported_workspace' ? r.nextStep : '') || '';
  const hasError = Boolean(errText || r.handoff);
  const errOpen = Boolean(p.errorOpen);
  const signedIn = (mcp.appSignIns || []).filter((s) => s.state === 'ready').map((s) => formatAppSignInName(s)).filter(Boolean).join(', ');

  return `
    <header class="cp-top cp-ph" ${post ? 'data-cp-post-signin-error' : ''}>
      <button type="button" class="cp-logo-btn" data-cp-logo title="Change logo" aria-label="Change logo for ${esc(mcp.name)}">
        ${logoHtml}
        <span class="cp-logo-edit" aria-hidden="true">${PENCIL_ICON}</span>
      </button>
      <div class="cp-top-c">
        <h2 class="cp-name" id="cp-title"><span>${esc(p.service?.name || mcp.name)}</span>${tags}</h2>
        <div class="ap-st cp-st ${STATUS_CLS[st.cls] || ''}">${st.cls ? '<i aria-hidden="true"></i>' : ''}${esc(st.text)}</div>
      </div>
      ${st.action && !showConnectCard(p) ? `<div class="cp-top-r">${st.action}</div>` : ''}
    </header>
    ${forAgentBarHtml(p)}
    ${repairBarHtml(p)}
    ${connectCardHtml(p)}
    ${appSignInsHtml(p)}
    ${pageAlertsHtml(p)}
    ${namePendingHtml(p)}
    ${accountsHtml(p)}
    ${hubAppsHtml(p)}
    <section class="cp-sec cp-pg-sec" aria-labelledby="cp-set-t">
      <h3 class="cp-sec-t" id="cp-set-t">Settings</h3>
      <div class="cp-lines">
        ${lineHtml(esc, {
          icon: 'power', name: 'On', tag: 'div',
          tail: `<button type="button" class="sw ${mcp.enabled ? 'on' : ''}" role="switch" aria-checked="${Boolean(mcp.enabled)}" aria-label="Agents can use ${esc(mcp.name)}" data-cp-toggle><span class="sw-knob" aria-hidden="true"></span></button>`,
        })}
        ${lineHtml(esc, { icon: 'shield', name: 'Approval', value: approvalValue, tail: approvalOpen ? 'down' : 'chev', attrs: 'data-cp-approval-open', expanded: approvalOpen })}
        ${approvalOpen ? `<div class="cp-approval cp-line-x">${rule(esc, 'Before a tool runs', approvalDescOf(p), seg(esc, 'approval', APPROVAL_OPTIONS, connApproval, `Approval rule for ${mcp.name}`))}</div>` : ''}
        ${lineHtml(esc, { icon: 'tools', name: 'Tools', value: toolsValue, tail: counts.total ? 'chev' : 'none', tag: counts.total ? 'button' : 'div', attrs: counts.total ? 'data-cp-go="tools"' : '' })}
      </div>
    </section>
    <section class="cp-sec cp-pg-sec" aria-labelledby="cp-det-t">
      <h3 class="cp-sec-t" id="cp-det-t">Details</h3>
      <div class="cp-lines">
        ${where.value ? lineHtml(esc, {
          icon: where.icon,
          name: where.name,
          value: where.value,
          tail: isHub && mcp.parentConnectionId ? 'chev' : 'none',
          tag: isHub && mcp.parentConnectionId ? 'button' : 'div',
          attrs: isHub && mcp.parentConnectionId ? `data-cp-hub-open="${esc(mcp.parentConnectionId)}"` : '',
          mono: where.mono,
        }) : ''}
        ${isHub && mcp.hubMaxCostUsd ? lineHtml(esc, { icon: 'shield', name: 'Max cost per call', value: `$${mcp.hubMaxCostUsd}`, tail: 'none', tag: 'div' }) : ''}
        ${signedIn ? lineHtml(esc, { icon: 'globe', name: 'Signed in to', value: signedIn, tail: 'none', tag: 'div' }) : ''}
        ${hasError ? lineHtml(esc, { icon: 'alert', name: 'Last error', value: errOpen ? 'Hide' : 'Show', tail: errOpen ? 'down' : 'chev', attrs: 'data-cp-err-open', expanded: errOpen }) : ''}
        ${hasError && errOpen ? `
          <div class="cp-line-x cp-err">
            ${errText ? `<pre class="cp-err-msg">${esc(errText)}</pre>` : ''}
            ${r.nextStep && r.nextStep !== errText ? `<p class="st-rs">${esc(r.nextStep)}</p>` : ''}
            ${r.handoff ? '<div class="cp-acc-acts"><button type="button" class="btn sm" data-cp-copy-handoff>Copy a repair request for your agent</button></div>' : ''}
          </div>` : ''}
        ${lineHtml(esc, { icon: 'sliders', name: 'More settings', value: '', attrs: 'data-cp-go="more"' })}
        ${p.confirmRemove && showRepairBar(p) ? '' : p.confirmRemove ? removeHtml(p) : lineHtml(esc, { icon: 'trash', name: 'Remove connection', tone: 'no', tail: 'none', attrs: 'data-cp-remove' })}
      </div>
    </section>`;
}

// The tools of an open Home row: a few at a time in a box of one height, so nothing below it moves.
const TOOLS_PER_PAGE = 5;

function toolRange(p, length) {
  const pages = Math.max(1, Math.ceil(length / TOOLS_PER_PAGE));
  p.toolPage = Math.min(Math.max(p.toolPage || 0, 0), pages - 1);
  const from = p.toolPage * TOOLS_PER_PAGE;
  return { pages, from, to: Math.min(from + TOOLS_PER_PAGE, length) };
}

function inlineToolsHtml(p, counts, tools, filtered) {
  const { esc } = p.ctx;
  const { mcp } = p;
  const fixed = tools.length > TOOLS_PER_PAGE ? ' is-fixed' : '';
  const isOn = (t) => !counts.disabledSet.has(t.name) && t.enabled !== false;
  const mark = (t) => (t.annotations?.destructiveHint === true ? '<span class="cp-il-tag">deletes</span>' : '');
  const sw = (t) => `<button type="button" class="sw ${isOn(t) ? 'on' : ''}" role="switch" aria-checked="${isOn(t)}" aria-label="Enable tool ${esc(t.name)}" data-cp-tool-toggle="${esc(t.name)}"><span class="sw-knob" aria-hidden="true"></span></button>`;
  const range = toolRange(p, filtered.length);
  const open = p.toolOpen ? tools.find((t) => t.name === p.toolOpen) : null;

  if (open) {
    const pinned = Boolean(open.pinned || pinnedSetOf(p.ctx, mcp).has(open.name));
    const tester = p.openTesters.get(open.name);
    const override = normApproval(p.ctx, p.toolApprovals?.[`${mcp.id}__${open.name}`], 'inherit');
    return `
      <div class="cp-il-box${fixed}">
        <div class="cp-tool-item">
          <div class="cp-il-t">
            <button type="button" class="cp-il-name" data-cp-tool-back aria-label="Back to all tools"><span class="cp-il-back" aria-hidden="true">‹</span><span class="mono">${esc(open.name)}</span>${mark(open)}</button>
            ${sw(open)}
          </div>
          ${open.description ? `<p class="cp-il-desc" title="${esc(open.description)}">${esc(open.description)}</p>` : ''}
          <div class="cp-il-r"><span class="cp-il-k">Rule</span>${toolRuleHtml(p, open, override)}</div>
          <div class="cp-il-r"><span class="cp-il-k" title="A pinned tool is exposed directly in Search-first mode.">Pin for agents</span><button type="button" class="cp-il-a" data-cp-tool-pin="${esc(open.name)}" data-pinned="${pinned}" aria-pressed="${pinned}">${pinned ? 'Pinned' : 'Pin'}</button></div>
          <div class="cp-il-r"><span class="cp-il-k">Try it</span><button type="button" class="cp-il-a" data-cp-tool-test="${esc(open.name)}" aria-expanded="${Boolean(tester)}">${tester ? 'Close' : 'Test'}</button></div>
          ${tester ? testerHtml(esc, open, tester) : ''}
        </div>
      </div>
      <div class="cp-il-pg"><button type="button" class="cp-il-a" data-cp-tool-back>Back to ${range.from + 1}–${range.to} of ${filtered.length}</button></div>`;
  }

  const rows = filtered.slice(range.from, range.to).map((t) => `
    <div class="cp-il-t${isOn(t) ? '' : ' is-off'}">
      <button type="button" class="cp-il-name" data-cp-tool-open="${esc(t.name)}" title="${esc(t.description || t.name)}"><span class="mono">${esc(t.name)}</span>${mark(t)}</button>
      ${sw(t)}
      <button type="button" class="cp-il-go" data-cp-tool-open="${esc(t.name)}" aria-label="Settings of ${esc(t.name)}" tabindex="-1">${LINE_CHEV}</button>
    </div>`).join('');
  const arrow = (step, label, glyph, off) => `<button type="button" class="cp-il-arrow" data-cp-tool-page="${step}" aria-label="${label}" ${off ? 'disabled' : ''}>${glyph}</button>`;
  return `
    <div class="cp-il-box${fixed}">${rows || `<p class="cp-il-none">No tools match “${esc(p.toolQuery.trim())}”.</p>`}</div>
    ${fixed ? `
      <div class="cp-il-pg">
        <span>${filtered.length ? `${range.from + 1}–${range.to} of ${filtered.length}` : '0 tools'}</span>
        <span class="cp-il-end"></span>
        ${arrow(-1, 'Previous tools', '‹', p.toolPage === 0)}
        <span>${p.toolPage + 1} / ${range.pages}</span>
        ${arrow(1, 'Next tools', '›', p.toolPage >= range.pages - 1)}
      </div>` : ''}`;
}

// A connection open under its Home row: its accounts, and the open account's settings under its row.
function inlineHtml(p, counts) {
  return `<div class="cp-il">${accountsHtml(p, counts)}</div>`;
}

// An account on a computer, in More: "Copy on Loop" when the server can copy it (canCopyToLoop), else
// "Add on Loop", which opens Add account with Where: Loop. An account on Loop shows neither.
function copyOnLoopHtml(p, acc, { page = false } = {}) {
  const { esc } = p.ctx;
  if (acc?.place !== 'computer') return '';
  const quiet = 'works when this computer is offline';
  if (acc.canCopyToLoop) {
    const note = p.copyNote;
    const act = note?.ok ? '' : `<button type="button" class="${page ? 'btn sm' : 'cp-il-a cp-acx-strong'}" data-cp-copy-loop ${p.copying ? 'disabled' : ''}>${p.copying ? 'Adding…' : 'Add'}</button>`;
    if (page) return rule(esc, 'Copy on Loop', note ? note.text : `Loop adds a copy that ${quiet}. This one stays as it is.`, act);
    return `
      <div class="cp-il-r" title="${esc(`Loop adds a second account on Loop. This one stays on ${acc.placeName}.`)}">
        <span class="cp-il-k">Copy on Loop<span class="cp-acx-q"> · ${quiet}</span></span>
        ${note ? `<span class="cp-il-v ${note.ok ? '' : 'cp-acx-err'}" title="${esc(note.text)}" role="status">${esc(note.text)}</span>` : ''}
        ${act}
      </div>`;
  }
  const act = `<button type="button" class="${page ? 'btn sm' : 'cp-il-a cp-acx-strong'}" data-cp-add-on-loop>Add</button>`;
  if (page) return rule(esc, 'Add on Loop', `A new account on Loop ${quiet}. This one stays as it is.`, act);
  return `
    <div class="cp-il-r" title="${esc(`Opens Add account with Where: Loop. This account stays on ${acc.placeName}.`)}">
      <span class="cp-il-k">Add on Loop<span class="cp-acx-q"> · ${quiet}</span></span>
      ${act}
    </div>`;
}

// An account of a computer, in the Loop that keeps the records of the computers: its copy on Loop, "Add"
// when Loop can ask the computer for one, else why not. One account, two places: an agent on that computer
// uses the account there, each other agent uses the copy.
function copyOnHubHtml(p, acc, ca) {
  const { esc } = p.ctx;
  const computer = acc?.placeName || 'the computer';
  const quiet = `works when ${computer} is offline`;
  const key = `<span class="cp-il-k">Copy on Loop<span class="cp-acx-q"> · ${esc(quiet)}</span></span>`;
  if (ca.copyOnLoop) {
    const all = Array.isArray(p.mcpsData?.mcps) ? p.mcpsData.mcps : [];
    const copy = all.find((m) => m.id === ca.copyOnLoop) || null;
    const needsSignIn = copy?.readiness?.action === 'sign_in';
    const state = needsSignIn ? 'Needs one sign-in' : copy?.enabled === false ? 'Off' : (copy?.name || 'On Loop');
    return `
      <div class="cp-il-r" title="${esc(`One account, two places. A call from ${computer} runs there. Each other call runs on Loop, also when ${computer} is offline.`)}">
        ${key}
        <span class="cp-il-v" title="${esc(state)}">${esc(state)}</span>
        <button type="button" class="cp-il-a${needsSignIn ? ' cp-acx-strong' : ''}" data-cp-hub-open="${esc(ca.copyOnLoop)}">${needsSignIn ? 'Sign in' : 'Open'}</button>
      </div>`;
  }
  if (!ca.canCopy) {
    if (!ca.kind) return '';
    const why = ca.kind === 'program' ? `Not possible. It uses ${computer}` : 'Not possible. Add the app on Loop';
    const tip = ca.kind === 'program'
      ? `A program runs on ${computer}, and Loop cannot start it there for a different computer when ${computer} is offline.`
      : `This app signs in through a hub on ${computer}. Add the hub on Loop to use the app when ${computer} is offline.`;
    return `
      <div class="cp-il-r" title="${esc(tip)}">
        <span class="cp-il-k">Copy on Loop</span>
        <span class="cp-il-v" title="${esc(why)}">${esc(why)}</span>
      </div>`;
  }
  const note = p.copyNote;
  return `
    <div class="cp-il-r" title="${esc(`Loop adds a second account on Loop. This one stays on ${computer}.`)}">
      ${key}
      ${note ? `<span class="cp-il-v ${note.ok ? '' : 'cp-acx-err'}" title="${esc(note.text)}" role="status">${esc(note.text)}</span>` : ''}
      ${note?.ok ? '' : `<button type="button" class="cp-il-a cp-acx-strong" data-cp-copy-hub ${p.copying ? 'disabled' : ''}>${p.copying ? 'Adding…' : 'Add'}</button>`}
    </div>`;
}

// The settings of the open account, under its row: what to do first, then On, Rule, Tools and Other
// computers. More shows the other settings in the same place; Less goes back.
function accountBodyHtml(p, counts, acc, { many = false, isDefault = false } = {}) {
  const { esc } = p.ctx;
  const { mcp } = p;
  const st = pageStatus(p, counts);
  const r = mcp.readiness || {};
  const on = mcp.enabled !== false;
  // Before the sign-in there is nothing to set: show the one thing to do.
  const signInOnly = on && (r.action === 'sign_in' || Boolean(mcp.tokenRejected));
  const row = (name, value, { title = '' } = {}) => `<div class="cp-il-r"${title ? ` title="${esc(title)}"` : ''}><span class="cp-il-k">${esc(name)}</span>${value}</div>`;
  const text = (value, cls = '') => `<span class="cp-il-v ${cls}" title="${esc(value)}">${esc(value)}</span>`;
  const connectCard = showConnectCard(p);
  const signInRow = on && r.action === 'sign_in' && !mcp.signInBroken && !connectCard
    ? row('Sign in to use its tools', `<button type="button" class="btn sm fill cp-signin" data-cp-oauth ${p.startingOAuth ? 'disabled' : ''}>${p.startingOAuth ? 'Signing in…' : 'Sign in'}</button>`)
    : '';
  const showStatus = on && st.cls !== 'ok' && !connectCard && !signInRow;
  const isStdio = getTransport(mcp) === 'stdio';
  const isHub = getTransport(mcp) === 'hub';
  const onComputer = acc?.place === 'computer';
  const source = acc?.source || null;

  const connApproval = normApproval(p.ctx, mcp.approval, 'inherit');
  const remoteAccess = OTHER_COMPUTERS_LEVELS.includes(mcp.remoteAccess) ? mcp.remoteAccess : 'remote_auto';
  // An account of a computer in the Loop that keeps the records of the computers, or a program on this computer.
  const ca = computerAccountOf(p, acc);
  const otherComputers = Boolean(ca) || (isStdio && !isPersonal(p.ctx));
  const otherLine = otherComputersLine(remoteAccess, acc?.placeName, { shared: ca ? ca.shared !== false : true });
  const mainLines = `
    ${row('On', `<button type="button" class="sw ${mcp.enabled ? 'on' : ''}" role="switch" aria-checked="${Boolean(mcp.enabled)}" aria-label="Agents can use ${esc(mcp.name)}" data-cp-toggle><span class="sw-knob" aria-hidden="true"></span></button>`)}
    <div class="cp-approval">${row('Rule', seg(esc, 'approval', APPROVAL_OPTIONS, connApproval, `Approval rule for ${mcp.name}`), { title: approvalDescOf(p) })}</div>
    ${counts.total ? `
      <button type="button" class="cp-il-r cp-acx-line" data-cp-tools-open aria-expanded="${Boolean(p.toolsOpen)}">
        <span class="cp-il-k">Tools</span><span class="cp-il-v" data-cp-tools-sub>${esc(counts.enabled)} of ${esc(counts.total)} on</span>${p.toolsOpen ? LINE_DOWN : LINE_CHEV}
      </button>
      ${p.toolsOpen ? `
        <div class="cp-acx-tools">
          ${counts.total > TOOLS_PER_PAGE && !p.toolOpen ? `<div class="cp-acx-find"><input type="search" id="cp-tool-q" class="cp-il-find" value="${esc(p.toolQuery)}" placeholder="Search tools" aria-label="Search tools on ${esc(mcp.name)}" autocomplete="off"></div>` : ''}
          <div id="cp-tool-list-wrap">${toolsListHtml(p, counts)}</div>
        </div>` : ''}` : row('Tools', text(st.cls === 'ok' ? 'None' : 'Shows when it works'))}
    ${otherComputers ? `<div class="cp-other">${row('Other computers', seg(esc, 'remoteAccess', OTHER_COMPUTERS_OPTIONS, remoteAccess, `Other computers for ${mcp.name}`), { title: 'May agents on your other computers use this account?' })}<p class="cp-acx-q cp-other-line" data-cp-other-line>${esc(otherLine)}</p></div>` : ''}`;

  // More: short lines, then every other setting of the account.
  const post = postSignInFailure(p);
  const errText = post?.bannerDetail || mcp.lastError || (r.state === 'unsupported_workspace' ? r.nextStep : '') || '';
  const hasError = Boolean(errText || r.handoff);
  const providerName = mcp.hubProvider === 'composio' ? 'Composio' : mcp.hubProvider === 'treg' ? 'treg' : (mcp.hubProvider || 'hub');
  // An account of a computer: the page shows the computer, not the address that Loop calls it through.
  const runs = ca
    ? `${ca.kind === 'program' ? 'A program' : ca.address || 'An account'} on ${acc?.placeName || 'its computer'}`
    : isStdio
      ? [mcp.command || '', ...(Array.isArray(mcp.args) ? mcp.args : [])].filter(Boolean).join(' ')
      : isHub ? `${mcp.hubApp || mcp.name} via ${providerName}` : mcp.lent ? '' : String(mcp.url || '');
  // A connection of Loop that is the copy of an account of a computer.
  const copyOf = mcp.lent ? null : (acc?.copyOf || mcp.copyOf || null);
  const curKey = p.service?.key || mcp.serviceKey || '';
  const others = (Array.isArray(p.services) ? p.services : [])
    .filter((s) => s && typeof s.key === 'string' && s.key && s.key !== curKey)
    .sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
  const moveSelect = !mcp.lent && curKey && others.length ? `
    <select class="ap-select cp-acx-sel" data-cp-move-service aria-label="Connection of this account" title="Put this account in another connection">
      <option value="${esc(curKey)}" selected>${esc(p.service?.name || mcp.name)}</option>
      ${others.map((s) => `<option value="${esc(s.key)}">${esc(s.name || s.key)}</option>`).join('')}
    </select>` : '';
  // The category is the connection's: Home shows all its accounts under it.
  const activeCat = p.service?.category || mcp.category || 'general';
  const categorySelect = `
    <select class="ap-select cp-acx-sel" data-cp-category aria-label="Category for ${esc(p.service?.name || mcp.name)}" title="Where it shows on Home. It is the same for every account.">
      ${(p.categories || []).map((c) => `<option value="${esc(c.id)}" ${c.id === activeCat ? 'selected' : ''}>${esc(c.label)}</option>`).join('')}
    </select>`;
  const copyRow = mcp.lent ? '' : ca ? copyOnHubHtml(p, acc, ca) : copyOnLoopHtml(p, acc);
  const moreLines = `
    <div class="cp-acx-more" id="cp-il-more">
      ${runs ? row('Runs', `<span class="cp-il-v${ca ? '' : ' mono'}" title="${esc(runs)}">${esc(runs)}</span>`) : ''}
      ${copyOf?.computer ? row('Also on', text(`${copyOf.computer} · agents there use that one`), { title: `One account, two places. A call from ${copyOf.computer} runs there. Each other call runs on Loop, also when ${copyOf.computer} is offline.` }) : ''}
      ${mcp.lent ? row('Lent by', text(mcp.lentOwner || 'Another Loop')) : ''}
      ${source?.agent ? row('From', text(`${source.agent}, and it stays there`), { title: source.path || '' }) : ''}
      ${copyRow}
      ${moveSelect ? row('Connection', moveSelect) : ''}
      ${row('Category', categorySelect)}
      ${isHub && mcp.parentConnectionId ? row('Hub', `<button type="button" class="cp-il-a" data-cp-hub-open="${esc(mcp.parentConnectionId)}">${esc(mcp.hubApp || mcp.name)}</button>`) : ''}
      ${isHub && mcp.hubMaxCostUsd ? row('Max cost per call', text(`$${mcp.hubMaxCostUsd}`)) : ''}
      ${row('Logo', '<button type="button" class="cp-il-a" data-cp-logo>Change</button>')}
      ${hasError ? row('Last error', `<button type="button" class="cp-il-a" data-cp-err-open aria-expanded="${Boolean(p.errorOpen)}">${p.errorOpen ? 'Hide' : 'Show'}</button>`) : ''}
      ${hasError && p.errorOpen ? `
        <div class="cp-line-x cp-err">
          ${errText ? `<pre class="cp-err-msg">${esc(errText)}</pre>` : ''}
          ${r.nextStep && r.nextStep !== errText ? `<p class="st-rs">${esc(r.nextStep)}</p>` : ''}
          ${r.handoff ? '<div class="cp-acc-acts"><button type="button" class="btn sm" data-cp-copy-handoff>Copy a repair request for your agent</button></div>' : ''}
        </div>` : ''}
      ${readOnlyPresetHtml(mcp, esc)}
      ${hubAppsHtml(p)}
      ${settingsHtml(p, { inline: true })}
    </div>`;

  const removeLabel = onComputer ? 'Remove from Loop' : 'Remove';
  const removeTitle = onComputer
    ? `Removes only the Loop entry. The connection stays in ${source?.agent || 'your agents'}.`
    : 'Removes this account from Loop.';
  // "Remove salehub from Loop? It stays in Claude Code on MacBook Pro."
  const computerEnd = onComputer && acc?.placeName ? ` (${acc.placeName})` : '';
  const shortName = computerEnd && String(mcp.name || '').endsWith(computerEnd) ? String(mcp.name).slice(0, -computerEnd.length) : String(mcp.name || 'this account');
  const removeAsk = onComputer ? `Remove ${shortName} from Loop?` : 'Remove this account?';
  const removeNote = onComputer
    ? `It stays ${source?.agent ? `in ${source.agent} ` : ''}on ${acc?.placeName || 'its computer'}.${ca?.copyOnLoop ? ' Its copy on Loop stays.' : ''}`
    : copyOf?.computer ? `The account on ${copyOf.computer} stays.` : '';
  return `
    ${forAgentBarHtml(p)}
    ${repairBarHtml(p)}
    ${connectCardHtml(p)}
    ${appSignInsHtml(p)}
    ${namePendingHtml(p)}
    ${p.moreOpen ? moreLines : `
      ${signInRow}
      ${showStatus ? `<div class="cp-il-r is-status"><span class="ap-st cp-st ${STATUS_CLS[st.cls] || ''}">${st.cls ? '<i aria-hidden="true"></i>' : ''}${esc(st.text)}</span>${st.action}</div>` : ''}
      ${pageAlertsHtml(p)}
      ${signInOnly ? '' : mainLines}`}
    ${p.confirmRemove && !showRepairBar(p) ? removeHtml(p, removeAsk, removeNote) : ''}
    <div class="cp-il-foot">
      <button type="button" class="cp-il-a" data-cp-il-more aria-expanded="${Boolean(p.moreOpen)}" aria-controls="cp-il-more">${p.moreOpen ? 'Less' : 'More'}</button>
      ${r.action === 'sign_in' ? '' : `<button type="button" class="cp-il-a" data-cp-sync ${p.syncing ? 'disabled' : ''}>${p.syncing ? 'Refreshing…' : 'Refresh'}</button>`}
      ${signInOnly ? '<button type="button" class="cp-il-a" data-cp-toggle>Turn off</button>' : ''}
      ${many && !isDefault && acc ? `<button type="button" class="cp-il-a" data-cp-acc-default="${esc(acc.connectionId)}" ${p.settingDefault ? 'disabled' : ''} title="New agents start on the default account">Set default</button>` : ''}
      ${p.confirmRemove ? '' : `<span class="cp-il-end"><button type="button" class="cp-il-a is-no" data-cp-remove title="${esc(removeTitle)}">${removeLabel}</button></span>`}
    </div>`;
}

function bindInline(p) {
  const flip = (selector, key) => p.el.querySelector(selector)?.addEventListener('click', () => {
    p[key] = !p[key];
    paintConnection(p, selector);
  });
  flip('[data-cp-il-more]', 'moreOpen');
  flip('[data-cp-err-open]', 'errorOpen');
  flip('[data-cp-tools-open]', 'toolsOpen');
}

// Copy on Loop and Connection, on Home (More of an account) and on the connection's page.
function bindAccountExtras(p) {
  const { api, toast } = p.ctx;
  // Copy on Loop: a second account on Loop. The account on this computer stays as it is.
  p.el.querySelector('[data-cp-copy-loop]')?.addEventListener('click', async () => {
    if (p.copying) return;
    p.copying = true;
    p.copyNote = null;
    paintConnection(p, '[data-cp-copy-loop]');
    let note;
    try {
      const res = await api(`/api/local/mcps/${encodeURIComponent(p.connId)}/copy-to-cloud`, { method: 'POST', body: '{}' });
      note = res?.ok === false
        ? { ok: false, text: res.error || 'Loop could not add the copy.' }
        : { ok: true, text: 'Added on Loop. This account stays here.' };
    } catch (err) {
      note = { ok: false, text: err?.data?.error || err?.message || 'Loop could not add the copy.' };
    }
    if (!alive(p)) return;
    p.copying = false;
    p.copyNote = note;
    if (note.ok) {
      p.changed = true;
      await loadConnection(p);
    } else {
      paintConnection(p, '[data-cp-copy-loop]');
    }
  });
  // Copy on Loop of an account of a computer: Loop asks that computer for the copy.
  p.el.querySelector('[data-cp-copy-hub]')?.addEventListener('click', async () => {
    const ca = computerAccountOf(p);
    if (p.copying || !ca) return;
    p.copying = true;
    p.copyNote = null;
    paintConnection(p, '[data-cp-copy-hub]');
    let note;
    try {
      const res = await api(`/api/connect/devices/${encodeURIComponent(ca.deviceId)}/accounts/${encodeURIComponent(ca.connId)}/copy`, { method: 'POST', body: '{}' });
      note = res?.ok === false
        ? { ok: false, text: res.error || 'Loop could not add the copy.' }
        : { ok: true, text: res?.signInNeeded ? 'Added on Loop. Sign in to the copy one time.' : 'Added on Loop.' };
    } catch (err) {
      note = { ok: false, text: err?.data?.error || err?.message || 'Loop could not add the copy.' };
    }
    if (!alive(p)) return;
    p.copying = false;
    p.copyNote = note;
    if (note.ok) {
      p.changed = true;
      toast(note.text, 'ok');
      await loadConnection(p);
    } else {
      paintConnection(p, '[data-cp-copy-hub]');
    }
  });
  // Add on Loop: a program cannot be copied, so Add account opens with Where: Loop.
  p.el.querySelector('[data-cp-add-on-loop]')?.addEventListener('click', () => {
    p.addAccountOpen = true;
    p.aa = { ...newAddAccount(), where: 'loop' };
    p.moreOpen = false;
    p.confirmRemove = false;
    paintConnection(p, '[data-cp-aa="name"]');
    p.el.querySelector('[data-cp-aa-form]')?.scrollIntoView({ block: 'nearest' });
  });
  // Connection: put this account in another connection of Home.
  p.el.querySelector('[data-cp-move-service]')?.addEventListener('change', async (e) => {
    const key = e.currentTarget.value;
    const cur = p.service?.key || p.mcp?.serviceKey || '';
    if (!key || key === cur) return;
    const target = (p.services || []).find((s) => s.key === key);
    const movedId = p.connId;
    const src = p.service ? { id: p.service.id || '', key: p.service.key || '', name: p.service.name || '', saved: Boolean(p.service.saved) } : null;
    const others = accountRows(p).map((a) => a.connectionId).filter((id) => id && id !== movedId);
    try {
      await api(`/api/mcps/${encodeURIComponent(movedId)}`, { method: 'PATCH', body: JSON.stringify({ serviceKey: key }) });
      if (!alive(p)) return;
      const note = `Moved to ${target?.name || 'the other connection'}.`;
      const { ctx } = p;
      const slot = p.inline ? p.el.parentElement : null;
      // As its own page, or when the connection has nothing left to show: close, as before.
      if (!slot || typeof ctx.refreshHome !== 'function' || (!others.length && !(src?.saved && (src.id || src.key)))) {
        p.changed = true;
        toast(note, 'ok');
        closeConnectionPopup();
        return;
      }
      // On Home: this connection stays open in place, with its other accounts or blank; Home loads again,
      // and the account shows in the row of the other connection.
      p.changed = false;
      if (others.length) {
        p.members = (Array.isArray(p.members) ? p.members : []).filter((id) => id !== movedId);
        // The row of this connection is found by an account that stays in it: the row of the moved account
        // belongs to the other connection once Home has loaded again.
        p.rowKey = { ...(p.rowKey || {}), id: others[0] };
        await transitionToConnection(p, others[0]);
        // Only the panel that this step opened gets the line: a click meanwhile can have opened another.
        const next = pop;
        if (next?.inline && !next.blank && next.connId === others[0] && next.mcp) {
          next.flashNote = note;
          paintConnection(next);
        }
      } else {
        const group = p.rowKey?.group || '';
        closeConnectionPopup({ immediate: true, quiet: true, keepHistory: true });
        await mountService(ctx, slot, { id: `svc:${src.id || src.key}`, group }, src, { note });
      }
      ctx.refreshHome();
    } catch (err) {
      if (!alive(p)) return;
      toast(err?.message || 'Could not change the connection.', 'err');
      paintConnection(p, '[data-cp-move-service]');
    }
  });
}

// Only what needs the owner now: a failed sign-in and the sign-in or key form.
function pageAlertsHtml(p) {
  const { esc } = p.ctx;
  const oauthErr = p.oauthError ? `
    <div class="vd-row" role="alert">
      <span class="vd-k">Sign-in</span>
      <span class="vd-v ap-inst-err" title="${esc(p.oauthError)}">${esc(p.oauthError)}</span>
      <button type="button" class="vd-act" data-cp-dismiss-oauth-err>Dismiss</button>
    </div>` : '';
  return `${oauthErr}${credentialsCardHtml(p)}`;
}

function toolsPageHtml(p, counts) {
  const { esc } = p.ctx;
  return `
    <div class="cp-pg-h">
      <h2 class="cp-pg-t" id="cp-title">Tools</h2>
      <p class="cp-pg-sub">An agent sees only the tools that are on.</p>
    </div>
    ${toolsPaneHtml(p, counts)}`;
}

function morePageHtml(p) {
  const { esc } = p.ctx;
  return `
    <div class="cp-pg-h">
      <h2 class="cp-pg-t" id="cp-title">More settings</h2>
      <p class="cp-pg-sub">${esc(p.mcp.name)}</p>
    </div>
    ${settingsHtml(p)}`;
}

function bindPage(p) {
  const el = p.el;
  el.querySelector('[data-cp-back]')?.addEventListener('click', () => {
    if (p.view && p.view !== 'main') {
      const from = p.view;
      p.view = 'main';
      p.tab = 'overview';
      paintConnection(p, `[data-cp-go="${from}"]`);
      return;
    }
    closeConnectionPopup();
  });
  el.querySelector('.cp-pg-logo')?.addEventListener('click', (e) => {
    e.preventDefault();
    closeConnectionPopup();
    if (location.hash !== '#home') location.hash = '#home';
  });
  el.querySelectorAll('[data-cp-go]').forEach((btn) => btn.addEventListener('click', () => {
    p.view = btn.dataset.cpGo === 'tools' ? 'tools' : 'more';
    p.tab = p.view === 'tools' ? 'tools' : 'overview';
    paintConnection(p, '[data-cp-back]');
    p.el.scrollTop = 0;
  }));
  el.querySelector('[data-cp-approval-open]')?.addEventListener('click', () => {
    p.approvalOpen = !p.approvalOpen;
    paintConnection(p, '[data-cp-approval-open]');
  });
  el.querySelector('[data-cp-err-open]')?.addEventListener('click', () => {
    p.errorOpen = !p.errorOpen;
    paintConnection(p, '[data-cp-err-open]');
  });
}

// Broken OAuth sign-in: show the two-button repair bar whenever signInBroken is set, not only with ?repair=1.
function showRepairBar(p) {
  const { mcp } = p;
  return Boolean(mcp && mcp.enabled !== false && mcp.signInBroken && !mcp.tokenRejected && p.repairChoice !== 'key');
}

function repairBarHtml(p) {
  if (!showRepairBar(p)) return '';
  const { esc } = p.ctx;
  const { mcp } = p;
  const transport = getTransport(mcp);
  const canRetryOAuth = Boolean(mcp.url) && !isApiTransportName(transport) && transport !== 'stdio';
  const topHubAlt = Array.isArray(p.hubAlternatives) ? p.hubAlternatives[0] : null;
  const hubBtnLabel = topHubAlt
    ? (p.switchingToHub
      ? 'Connecting…'
      : (topHubAlt.supportsOAuth && !topHubAlt.connected ? `Sign in via ${topHubAlt.hubName}` : `Use via ${topHubAlt.hubName}`))
    : '';
  return `
    <div role="region" aria-label="Fix ${esc(mcp.name)}" data-cp-repair-bar>
      <div class="vd-row">
        <span class="vd-k">Repair</span>
        <span class="vd-v ap-inst-err" title="${esc(mcp.signInBroken)}">Sign-in to ${esc(mcp.name)} cannot start</span>
      </div>
      <p class="vd-note is-err">${esc(mcp.signInBroken)}</p>
      ${p.confirmRemove ? removeHtml(p) : `
        <div class="vd-row">
          <span class="vd-k">Action</span>
          <span class="vd-v"></span>
          ${topHubAlt ? `<button type="button" class="vd-act" data-cp-repair-hub${p.switchingToHub ? ' disabled' : ''}>${esc(hubBtnLabel)}</button>` : ''}
          ${canRetryOAuth ? `<button type="button" class="vd-act" data-cp-repair-retry${p.startingOAuth ? ' disabled' : ''}>${p.startingOAuth ? 'Opening…' : 'Try sign-in again'}</button>` : ''}
          <button type="button" class="vd-act" data-cp-repair-key>Use an API key instead</button>
          <button type="button" class="vd-act is-no" data-cp-repair-remove>Remove connection</button>
        </div>`}
    </div>`;
}

// The agent of a forAgent link, and what the owner's one click does for it.
function forAgentPlan(p) {
  const { mcp } = p;
  if (!p.forAgentId || p.forAgentDone || !mcp) return null;
  const agent = (p.agents || []).find((a) => a?.id === p.forAgentId);
  if (!agent) return null;
  const turnOn = mcp.enabled === false;
  const allow = Array.isArray(agent.allowedConnections) && !agent.toolGrants && !agent.allowedConnections.includes(mcp.id);
  if (!turnOn && !allow) return null;
  return { agent, turnOn, allow };
}

function forAgentBarHtml(p) {
  const plan = forAgentPlan(p);
  if (!plan) return '';
  const { esc } = p.ctx;
  const { mcp } = p;
  const name = plan.agent.name || plan.agent.id;
  const label = plan.turnOn ? `Turn on and allow ${name}` : `Allow ${name}`;
  return `
    <div class="vd-row" role="region" aria-label="${esc(label)}" data-cp-for-agent-bar>
      <span class="vd-k">Access</span>
      <span class="vd-v" title="${esc(`${name} asked to use ${mcp.name}`)}">${esc(name)} asked to use ${esc(mcp.name)}</span>
      <button type="button" class="vd-act" data-cp-enable-for-agent ${p.enablingForAgent ? 'disabled' : ''}>${p.enablingForAgent ? 'Saving…' : esc(label)}</button>
    </div>`;
}

const BLOCKED_BY_TEXT = {
  shared_actions: 'it uses only the actions you shared with it',
  agent_off: 'the agent is turned off',
  connections_module_off: 'connections are off for this agent',
  other_project: 'the connection is not in the agent’s project',
  access_set: 'its access set does not include this connection',
  account_choice: 'it uses another account of this service',
  // The server sends account_choice for this state too; the page tells them apart by the agent's own value.
  account_none: 'it is set to No account for this connection',
};

function credentialsCardHtml(p) {
  const { esc } = p.ctx;
  const { mcp } = p;
  const isRemote = getTransport(mcp) !== 'stdio';
  if (!isRemote) return '';

  // Saved agent login calm summary (when not currently editing)
  if (mcp.agentLogin && !p.credOpen && !mcp.tokenRejected) {
    const eligible = eligibleAgentsForConn(p.agents, mcp);
    const sharedNames = eligible
      .filter((a) => Array.isArray(a.secrets) && a.secrets.includes(mcp.agentLogin.vaultKey))
      .map((a) => a.name);
    const detailParts = [
      mcp.agentLogin.username || '',
      mcp.agentLogin.origin || '',
    ].filter(Boolean);
    const summaryText = `${detailParts.join(' · ')}${sharedNames.length ? ` · ${sharedNames.join(', ')}` : ''}`;
    return `
      <div class="vd-row" role="status">
        <span class="vd-k">Agent login</span>
        <span class="vd-v" title="${esc(summaryText)}">${esc(summaryText)}</span>
        <button type="button" class="vd-act" data-cp-edit-login>Update</button>
        <button type="button" class="vd-act" data-cp-open-creds="api_key">Use API key</button>
      </div>`;
  }

  // Instant OAuth is available and the user hasn't expanded manual input fields yet
  if (mcp.readiness?.action === 'sign_in' && !mcp.signInBroken && !p.credOpen) {
    const topHubAlt = Array.isArray(p.hubAlternatives) ? p.hubAlternatives[0] : null;
    const hubBtnLabel = topHubAlt
      ? (p.switchingToHub
        ? 'Connecting…'
        : (topHubAlt.supportsOAuth && !topHubAlt.connected ? `Sign in via ${topHubAlt.hubName}` : `Use via ${topHubAlt.hubName}`))
      : '';
    return `
      <div class="vd-row">
        <span class="vd-k">Key</span>
        <span class="vd-v">${showConnectCard(p) ? 'Use a key instead' : 'Or enter an API key or login'}</span>
        ${topHubAlt ? `<button type="button" class="vd-act" data-cp-repair-hub${p.switchingToHub ? ' disabled' : ''}>${esc(hubBtnLabel)}</button>` : ''}
        <button type="button" class="vd-act" data-cp-open-creds="api_key">Use API key</button>
      </div>`;
  }

  if (!p.credOpen && !mcp.tokenRejected) return '';

  const draft = p.credDraft || {
    headerMode: 'bearer', customHeader: '', token: '', origin: suggestLoginOrigin(mcp),
    username: '', password: '', clientId: '', clientSecret: '', agentIds: new Set(),
  };
  const tab = p.credTab || defaultCredTab(mcp, p.authModeHint);
  const canHide = !mcp.tokenRejected && !(mcp.authRequired && mcp.signInBroken && !mcp.agentLogin);
  const callbackUrl = `${location.origin}/oauth/callback`;
  const eligible = eligibleAgentsForConn(p.agents, mcp);

  // Key rotation from a link: one form, "Paste a new API key". The other ways stay one click away.
  const rotate = Boolean(p.repair && mcp.tokenRejected && tab === 'api_key' && !p.repairTabs);
  const heading = rotate
    ? 'Paste a new API key'
    : mcp.tokenRejected
      ? 'Token rejected — enter new credentials'
      : `Connect ${mcp.name}`;
  const sub = rotate
    ? `${mcp.name} rejected the saved key. Paste the new one here. Loop saves it encrypted in your Vault, and agents never see it.`
    : mcp.tokenRejected
    ? 'This server rejected the saved key. Paste a new one. Loop keeps it in your encrypted Vault.'
    : tab === 'agent_login'
      ? 'Enter your account login so your agent can sign in for you. Saved encrypted in Vault and locked to this site.'
      : tab === 'oauth_client'
        ? 'Enter your OAuth app credentials and Loop will open sign-in immediately.'
        : 'Paste an API key or token. Loop saves it encrypted in Vault and connects right away.';

  let formHtml = '';
  if (tab === 'agent_login') {
    formHtml = `
      <form class="form-grid cp-signin-form" data-cp-login-form>
        <label class="field">
          <span class="lbl">Sign-in website</span>
          <input type="url" name="origin" required placeholder="https://mail.google.com" value="${esc(draft.origin)}" autocomplete="url" ${p.savingLogin ? 'disabled' : ''}>
        </label>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Email or username</span>
            <input type="text" name="username" placeholder="you@example.com" value="${esc(draft.username)}" autocomplete="username" ${p.savingLogin ? 'disabled' : ''}>
          </label>
          <label class="field">
            <span class="lbl">Password</span>
            <input type="password" name="password" required placeholder="Account password" value="${esc(draft.password)}" autocomplete="current-password" ${p.savingLogin ? 'disabled' : ''}>
          </label>
        </div>
        ${eligible.length > 0 ? `
          <div class="field">
            <span class="lbl">Share login with agents</span>
            <div class="pf-chips cp-agent-chips" role="group" aria-label="Agents that can use this login">
              ${eligible.map((a) => {
                const on = draft.agentIds instanceof Set ? draft.agentIds.has(a.id) : true;
                return `<button type="button" class="pf-chip" data-cp-login-agent="${esc(a.id)}" aria-pressed="${on}" ${p.savingLogin ? 'disabled' : ''}>
                  <span class="pf-chip-ic" aria-hidden="true">${on ? CHECK_ICON : ''}</span>
                  <span>${esc(a.name)}</span>
                </button>`;
              }).join('')}
            </div>
          </div>
        ` : ''}
        <div class="cp-signin-acts">
          <button type="submit" class="btn sm fill" ${p.savingLogin ? 'disabled' : ''}>${p.savingLogin ? 'Saving…' : 'Save login for agent'}</button>
        </div>
      </form>`;
  } else if (tab === 'oauth_client') {
    formHtml = `
      <form class="form-grid cp-signin-form" data-cp-oauth-client-form>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Client ID</span>
            <input type="text" name="clientId" required placeholder="Paste OAuth Client ID" value="${esc(draft.clientId)}" autocomplete="off" spellcheck="false" ${p.startingOAuth ? 'disabled' : ''}>
          </label>
          <label class="field">
            <span class="lbl">Client Secret (optional)</span>
            <input type="password" name="clientSecret" placeholder="Paste OAuth Client Secret" value="${esc(draft.clientSecret)}" autocomplete="new-password" ${p.startingOAuth ? 'disabled' : ''}>
          </label>
        </div>
        <div class="vd-row">
          <span class="vd-k">Callback URL</span>
          <span class="vd-v mono" title="${esc(callbackUrl)}">${esc(callbackUrl)}</span>
          <button type="button" class="vd-act" data-cp-copy-callback="${esc(callbackUrl)}">Copy</button>
        </div>
        <div class="cp-signin-acts">
          <button type="submit" class="btn sm fill" ${p.startingOAuth ? 'disabled' : ''}>${p.startingOAuth ? 'Opening sign-in…' : 'Continue to sign in'}</button>
        </div>
      </form>`;
  } else {
    formHtml = `
      <form class="form-grid cp-signin-form" data-cp-key-form>
        <div class="cp-key-row">
          <label class="field cp-key-token-field">
            <span class="lbl">${draft.headerMode === 'bearer' ? 'API key or Bearer token' : 'Header value'}</span>
            <input type="password" name="token" required placeholder="Paste API key or bearer token" value="${esc(draft.token)}" autocomplete="new-password" aria-label="API key or token for ${esc(mcp.name)}" ${p.savingKey ? 'disabled' : ''}>
          </label>
          <label class="field cp-key-header-field">
            <span class="lbl">Send as</span>
            <select name="headerMode" class="ap-select" ${p.savingKey ? 'disabled' : ''}>
              <option value="bearer" ${draft.headerMode === 'bearer' ? 'selected' : ''}>Bearer token</option>
              <option value="X-Api-Key" ${draft.headerMode === 'X-Api-Key' ? 'selected' : ''}>X-Api-Key</option>
              <option value="Api-Key" ${draft.headerMode === 'Api-Key' ? 'selected' : ''}>Api-Key</option>
              <option value="custom" ${draft.headerMode === 'custom' ? 'selected' : ''}>Custom header</option>
            </select>
          </label>
        </div>
        ${draft.headerMode === 'custom' ? `
          <label class="field">
            <span class="lbl">Header name</span>
            <input type="text" name="customHeader" required placeholder="e.g. X-Auth-Token" value="${esc(draft.customHeader)}" autocomplete="off" spellcheck="false" ${p.savingKey ? 'disabled' : ''}>
          </label>
        ` : ''}
        <div class="cp-signin-acts">
          <button type="submit" class="btn sm fill" ${p.savingKey ? 'disabled' : ''}>${p.savingKey ? 'Connecting…' : 'Save & connect'}</button>
        </div>
      </form>`;
  }

  return `
    <div class="cp-signin-card ph-no-record ph-no-capture" role="${mcp.tokenRejected ? 'alert' : 'region'}" aria-label="Connect ${esc(mcp.name)}">
      <div class="vd-row">
        <span class="vd-k${mcp.tokenRejected ? ' ap-inst-err' : ''}">${mcp.tokenRejected ? 'Key' : 'Sign-in'}</span>
        <span class="vd-v${mcp.tokenRejected ? ' ap-inst-err' : ''}">${esc(heading)}</span>
        ${canHide ? '<button type="button" class="vd-act" data-cp-close-creds>Hide</button>' : ''}
      </div>
      <p class="vd-note">${esc(sub)}</p>
      ${rotate ? '<div class="vd-foot"><button type="button" class="vd-act" data-cp-repair-more>Other ways to connect</button></div>' : `<div class="cp-signin-tabs">
        <span class="st-seg" role="tablist" aria-label="Sign-in method">
          <button type="button" role="tab" data-cp-cred-tab="api_key" aria-selected="${tab === 'api_key'}" tabindex="${tab === 'api_key' ? 0 : -1}">API key</button>
          <button type="button" role="tab" data-cp-cred-tab="agent_login" aria-selected="${tab === 'agent_login'}" tabindex="${tab === 'agent_login' ? 0 : -1}">Agent login</button>
          <button type="button" role="tab" data-cp-cred-tab="oauth_client" aria-selected="${tab === 'oauth_client'}" tabindex="${tab === 'oauth_client' ? 0 : -1}">OAuth app</button>
        </span>
      </div>`}
      ${formHtml}
    </div>`;
}

// An agent added or renamed this connection: its name stays out of other agents' startup
// context until the owner approves it (lib/context-names.mjs).
function namePendingHtml(p) {
  const { esc } = p.ctx;
  const { mcp } = p;
  if (!mcp.namePending) return '';
  const who = mcp.addedBy?.name || 'An agent';
  return `
    <div class="vd-row" role="status">
      <span class="vd-k">Added by</span>
      <span class="vd-v" title="${esc(`${who} · hidden from startup context until approved`)}">${esc(who)} · Name pending approval</span>
      <button type="button" class="vd-act" data-cp-approve-name ${p.approvingName ? 'disabled' : ''}>${p.approvingName ? 'Approving…' : 'Approve name'}</button>
    </div>`;
}

function formatAppSignInName(s) {
  const base = s?.app || s?.host || '';
  if (!base) return '';
  if (s?.accountLabel && !base.toLowerCase().includes(String(s.accountLabel).toLowerCase())) {
    return `${base} (${s.accountLabel})`;
  }
  return base;
}

// The host of a sign-in address that Loop may open (https, or http on this computer), or ''.
function signInHost(raw) {
  try {
    return safeAuthorizeUrl(raw).host;
  } catch {
    return '';
  }
}

// Sign-ins that this connection asked for during a call, for an app behind it (lib/app-sign-ins.mjs). One row,
// one Open action: it names the verified https host; the whole address is one click away, before it opens.
// The account id shows only when two open sign-ins to the same app need it to tell them apart.
function appSignInsHtml(p) {
  const { esc } = p.ctx;
  const open = (p.mcp.appSignIns || []).filter((s) => s.state === 'open');
  const sameName = (s) => open.filter((o) => formatAppSignInName(o) === formatAppSignInName(s)).length > 1;
  return open.map((s) => {
    const named = formatAppSignInName(s);
    const title = s.app ? `Sign in to ${named}` : `${p.mcp.name} asks for a sign-in`;
    const acctDetail = s.accountId && sameName(s) ? `Account ${s.accountId}` : '';
    const says = !s.app && s.message ? `It says: “${s.message}”` : '';
    const host = s.url ? signInHost(s.url) : '';
    if (!s.url || !host) {
      const reason = [acctDetail, s.url && !host ? 'Not a secure (https) page.' : 'Sign-in link ended.'].filter(Boolean).join(' · ');
      return `
    <div role="status" data-cp-app-signin-row="${esc(s.id)}">
      <div class="vd-row">
        <span class="vd-k">App sign-in</span>
        <span class="vd-v" title="${esc(`${title} · ${reason}`)}">${esc(title)} · ${esc(reason)}</span>
        <button type="button" class="vd-act" data-cp-app-ask-again="${esc(s.id)}" aria-label="Ask again: ${esc(title)}">Ask again</button>
        <button type="button" class="vd-act is-no" data-cp-app-remove="${esc(s.id)}" aria-label="Remove: ${esc(title)}">Remove</button>
      </div>
    </div>`;
    }
    const sub = s.opened
      ? [acctDetail, 'Waiting for your agent.'].filter(Boolean).join(' · ')
      : [`Opens ${host} (secure)`, acctDetail, says].filter(Boolean).join(' · ');
    return `
    <div class="cp-app-signin" role="status" data-cp-app-signin-row="${esc(s.id)}">
      <div class="vd-row">
        <span class="vd-k">App sign-in</span>
        <span class="vd-v" title="${esc(`${title} · ${sub}`)}">${esc(title)} · ${esc(sub)}</span>
        <a class="vd-act" href="${esc(s.url)}" target="_blank" rel="noopener noreferrer" data-cp-app-signin="${esc(s.id)}" aria-label="${esc(`${s.opened ? 'Open again' : 'Open'}: ${title} at ${host}`)}">${s.opened ? 'Open again' : 'Open'}</a>
      </div>
      <details class="cp-app-addr"><summary>Full address</summary><p class="vd-note mono">${esc(s.url)}</p></details>
    </div>`;
  }).join('');
}

function wireTablistKeys(root, selector, activate) {
  const tabs = [...root.querySelectorAll(selector)];
  if (tabs.length < 2) return;
  tabs.forEach((tab, idx) => {
    tab.addEventListener('keydown', (e) => {
      let nextIdx = -1;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx < 0 || nextIdx === idx) return;
      e.preventDefault();
      activate(tabs[nextIdx]);
    });
  });
}

/* ---------- Accounts: each sign-in of a service, and which agents use it ---------- */

const PICK_AGENTS_KEY = 'loop.pickAgentsFor';
const ACCOUNT_NAMES = ['Personal', 'Work', 'All projects', 'One project', 'Read-only'];
const ACC_CHEV = '<svg class="cp-acc-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>';

// Every connection can get another account, of any kind and in any place. A lent one is not ours to change.
function canAddAccount(mcp) {
  return !mcp?.lent;
}

function hubAppsHtml(p) {
  const { esc } = p.ctx;
  const { mcp } = p;
  if (!mcp?.isHubParent || mcp.enabled === false) return '';
  const providerName = mcp.hubProvider === 'composio' ? 'Composio' : mcp.hubProvider === 'treg' ? 'treg' : 'Hub';
  const state = p.hubApps || { open: false, loading: false, query: '', apps: [], extractedChildren: [], error: '', busyApp: '', maxCostUsd: '' };
  const placeholder = mcp.hubProvider === 'treg'
    ? 'Search treg endpoints (X, TikTok, YouTube, SEO…)'
    : 'Search Composio apps (Google Calendar, Gmail, Slack…)';
  const children = Array.isArray(state.extractedChildren) ? state.extractedChildren : [];
  return `
    <section class="cp-sec cp-pg-sec" aria-labelledby="cp-hub-apps-t">
      <h3 class="cp-sec-t" id="cp-hub-apps-t">Apps in ${esc(providerName)}</h3>
      ${mcp.hubProvider === 'composio' ? `<p><a class="cat-pill" href="#catalog/apps/${encodeURIComponent(mcp.id)}">Browse Composio apps</a></p>` : ''}
      <p class="st-rs">Extract any app or capability from ${esc(providerName)} as its own Connection on Home with separate access and approvals.</p>
      <div class="cp-acc-inline">
        <input type="text" data-cp-hub-query placeholder="${esc(placeholder)}" value="${esc(state.query || '')}" autocomplete="off">
        <button type="button" class="btn sm fill" data-cp-hub-search ${state.loading ? 'disabled' : ''}>${state.loading ? 'Searching…' : (state.loaded ? 'Search' : 'Browse apps')}</button>
      </div>
      ${mcp.hubProvider === 'treg' ? `
        <div class="cp-acc-inline cp-mt-8">
          <input type="number" step="0.01" min="0.01" max="100" data-cp-hub-maxcost placeholder="Optional max cost per call in USD (e.g. 0.05)" value="${esc(state.maxCostUsd || '')}">
        </div>` : ''}
      ${state.error ? `<p class="st-rs" role="alert">${esc(state.error)}</p>` : ''}
      ${children.length ? `
        <div class="cp-lines cp-mt-10">
          ${children.map((ch) => lineHtml(esc, {
            icon: 'globe',
            name: ch.name + (ch.accountLabel ? ` (${ch.accountLabel})` : ''),
            value: 'In Loop',
            tail: 'chev',
            attrs: `data-cp-hub-open="${esc(ch.id)}"`,
          })).join('')}
        </div>` : ''}
      ${Array.isArray(state.apps) && state.apps.length ? `
        <div class="cp-lines cp-mt-10">
          ${state.apps.slice(0, 16).map((item) => {
            const busy = state.busyApp === item.app;
            const extractedList = Array.isArray(item.extracted) ? item.extracted : [];
            const firstExtracted = extractedList[0] || null;
            const activeAcc = Array.isArray(item.accounts) ? item.accounts.find((x) => x.status === 'ACTIVE') || item.accounts[0] : null;
            const subText = [
              item.description ? item.description.slice(0, 90) : '',
              item.estimatedCostUsd !== undefined ? `~$${item.estimatedCostUsd}/call` : '',
              activeAcc ? `Account: ${activeAcc.label}` : '',
            ].filter(Boolean).join(' · ');
            return `
              <div class="cp-line">
                <span class="cp-line-body">
                  <span class="cp-line-n">${esc(item.name || item.app)}</span>
                  ${subText ? `<span class="cp-line-v">${esc(subText)}</span>` : ''}
                </span>
                <span class="cp-acc-acts">
                  ${mcp.hubProvider === 'composio' && !item.connected ? `<button type="button" class="btn sm" data-cp-hub-auth="${esc(item.app)}" ${busy ? 'disabled' : ''}>Sign in</button>` : ''}
                  ${firstExtracted ? `<button type="button" class="btn sm" data-cp-hub-open="${esc(firstExtracted.id)}">Open</button>` : ''}
                  <button type="button" class="btn sm fill" data-cp-hub-extract="${esc(item.app)}" data-cp-hub-name="${esc(item.name || item.app)}" data-cp-hub-account="${esc(activeAcc?.id || '')}" data-cp-hub-label="${esc(activeAcc?.label || '')}" ${busy ? 'disabled' : ''}>${busy ? 'Adding…' : (firstExtracted ? 'Add another' : 'Add to Loop')}</button>
                </span>
              </div>`;
          }).join('')}
        </div>` : ''}
    </section>`;
}

async function loadHubApps(p, query = '') {
  const { api, toast } = p.ctx;
  if (!p.mcp?.isHubParent) return;
  if (!p.hubApps) p.hubApps = { loaded: false, loading: false, query: '', apps: [], extractedChildren: [], error: '', busyApp: '', maxCostUsd: '' };
  p.hubApps.query = query;
  p.hubApps.loading = true;
  p.hubApps.error = '';
  paintConnection(p);
  try {
    const qs = query ? `?q=${encodeURIComponent(query)}` : '';
    const res = await api(`/api/mcps/${encodeURIComponent(p.mcp.id)}/hub/apps${qs}`);
    if (!alive(p)) return;
    p.hubApps.loaded = true;
    p.hubApps.loading = false;
    p.hubApps.apps = Array.isArray(res?.apps) ? res.apps : [];
    p.hubApps.extractedChildren = Array.isArray(res?.extractedChildren) ? res.extractedChildren : [];
    p.hubApps.error = res?.error || '';
    paintConnection(p, '[data-cp-hub-query]');
  } catch (err) {
    if (!alive(p)) return;
    p.hubApps.loading = false;
    p.hubApps.error = err?.message || 'Could not load hub apps.';
    toast(p.hubApps.error, 'err');
    paintConnection(p);
  }
}

// One account alone shows its own label, or Default. Among more accounts each shows its label or name.
function accountDisplayLabel(acc, many = false) {
  if (acc?.accountLabel) return acc.accountLabel;
  if (!many) return 'Default';
  return acc?.label || acc?.name || 'Default';
}

// The place of an account: a computer, shown by its name, or Loop. Both glyphs are drawn on a 20px grid.
const LAPTOP_GLYPH = '<svg class="cp-acx-g" width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4.5" width="14" height="9" rx="1.5"/><path d="M1.5 16h17"/></svg>';
const CLOUD_GLYPH = '<svg class="cp-acx-g" width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 15.5h8.5a3.5 3.5 0 0 0 .4-7A5 5 0 0 0 5.3 9 3.3 3.3 0 0 0 6 15.5z"/></svg>';
const KIND_LABELS = { mcp: 'MCP', api: 'API', app: 'App' };
const KIND_TITLES = { mcp: 'An MCP server', api: 'An API that Loop calls with a key', app: 'An app sign-in through a hub' };
const isRelayUrl = (url) => typeof url === 'string' && url.startsWith('https://relay.useloop.sh/d/');

// The server sends kind; an older server does not, so it comes from the transport.
function accountKind(acc, m) {
  const k = String(acc?.kind || '').toLowerCase();
  if (KIND_LABELS[k]) return k;
  const t = String(acc?.transport || (m ? getTransport(m) : '') || '').toLowerCase();
  if (t === 'hub') return 'app';
  if (t === 'rest' || isApiTransportName(t)) return 'api';
  return 'mcp';
}

// The server sends place, placeName and placeOnline; the fallback: a program on a computer, else Loop.
function accountPlace(p, acc, m) {
  let place = acc?.place === 'computer' || acc?.place === 'loop' ? acc.place : '';
  if (!place) {
    const t = String(acc?.transport || (m ? getTransport(m) : '') || '');
    const inCloud = Boolean(m && (m.home === 'cloud' || m.cloudRouted));
    place = (t === 'stdio' || isRelayUrl(m?.url)) && !inCloud ? 'computer' : 'loop';
  }
  const placeName = String(acc?.placeName || '')
    || (place === 'loop' ? 'Loop' : (m?.originDeviceName || p.computer?.name || 'This computer'));
  return { place, placeName, placeOnline: acc?.placeOnline !== false };
}

// The accounts of the open connection, in the service's order, with kind and place. A member of the
// Home row that the service view leaves out (an older server lists only web accounts) comes from /api/mcps.
function accountRows(p) {
  const all = Array.isArray(p.mcpsData?.mcps) ? p.mcpsData.mcps : [];
  const mcpOf = (id) => (p.mcp && id === p.connId ? p.mcp : all.find((m) => m.id === id)) || null;
  const list = Array.isArray(p.service?.accounts) ? [...p.service.accounts] : [];
  const seen = new Set(list.map((a) => a.connectionId));
  for (const id of [...(Array.isArray(p.members) ? p.members : []), p.connId]) {
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const m = mcpOf(id);
    if (!m) continue;
    const r = m.readiness || {};
    list.push({
      connectionId: m.id,
      name: m.name,
      accountLabel: m.accountLabel || '',
      label: m.accountLabel || m.name,
      ready: r.ready !== false,
      enabled: m.enabled !== false,
      needsSignIn: r.action === 'sign_in',
      readinessAction: r.action || null,
      transport: getTransport(m),
    });
  }
  return list.map((acc) => {
    const m = mcpOf(acc.connectionId);
    const src = acc.source && typeof acc.source === 'object' ? acc.source : null;
    // canCopyToLoop: the server can copy this account to Loop (a program cannot run there). Missing is false.
    const canCopy = acc.canCopyToLoop === true || (acc.canCopyToLoop === undefined && m?.canCopyToLoop === true);
    return { ...acc, m, kind: accountKind(acc, m), ...accountPlace(p, acc, m), source: src || (m?.source && typeof m.source === 'object' ? m.source : null), canCopyToLoop: canCopy };
  });
}

// A blank connection that got its first account: its Home row (still "No account") shows the new status
// at once, without a close of the panel. Home draws the full row the next time it paints.
function refreshBlankRow(p, counts) {
  const st = p.el.parentElement?.querySelector(':scope > [data-open-svc] .ctl-st');
  if (!st || !p.mcp) return;
  const rows = accountRows(p);
  const r = p.mcp.readiness || {};
  let text;
  let warn = false;
  if (rows.length > 1) text = `${rows.length} accounts`;
  else if (r.ready === false) {
    text = r.label || 'Status unavailable';
    warn = r.state !== 'disabled';
  } else {
    const n = (counts || toolCountsOf(p.ctx, p.mcp)).enabled;
    text = `${n} ${n === 1 ? 'tool' : 'tools'}`;
  }
  st.textContent = text;
  st.classList.toggle('warn', warn);
}

// The state lane of an account row: tools, a Sign in pill, Off, Offline, or a Connect Link.
function accountStateHtml(p, a, open) {
  const { esc } = p.ctx;
  const lane = (text, cls = '', title = '') => `<span class="cp-acx-s ${cls}"${title ? ` title="${esc(title)}"` : ''}>${esc(text)}</span>`;
  const cl = latestConnectLinkFor(p, a.connectionId);
  if (cl?.state === 'active') return lane(`Waiting · ${cl.minsLeft} min`, 'is-warn', `Waiting for the sign-in. The link ends in ${cl.minsLeft} min.`);
  if (cl?.state === 'expired' && !a.ready) return lane('Link expired', 'is-no');
  if (a.enabled === false) return lane('Off', 'is-off');
  if (a.place === 'computer' && !a.placeOnline) return lane('Offline', 'is-warn', `${a.placeName} is offline. This account works again when Loop runs on ${a.placeName}.`);
  if (a.needsSignIn || a.readinessAction === 'sign_in') {
    return open
      ? lane('Needs sign-in', 'is-warn')
      : `<span class="cp-acx-s"><button type="button" class="btn sm fill cp-acx-pill" data-cp-acc-signin="${esc(a.connectionId)}">Sign in</button></span>`;
  }
  if (a.ready !== false) {
    if (!a.m) return lane('Ready');
    const n = toolCountsOf(p.ctx, a.m).enabled;
    return lane(`${n} ${n === 1 ? 'tool' : 'tools'}`);
  }
  const text = a.m?.readiness?.label || 'Not ready';
  return lane(text, 'is-warn', a.m?.readiness?.nextStep || text);
}

function accountRowHtml(p, a, { open = false, current = false, many = false, isDefault = false, counts = null } = {}) {
  const { esc } = p.ctx;
  const label = accountDisplayLabel(a, many);
  const kind = KIND_LABELS[a.kind] || 'MCP';
  const placeTitle = a.place === 'computer'
    ? `On ${a.placeName}. It works while ${a.placeName} is online.`
    : 'On Loop. It works at all times.';
  const cl = latestConnectLinkFor(p, a.connectionId);
  const waiting = cl?.state === 'active';
  const expired = cl?.state === 'expired' && !a.ready;
  const cancelling = waiting && p.cancellingLinkId === cl.link.id;
  const linkActs = waiting ? `
      ${cl.link.connectUrl ? `<button type="button" class="cp-il-a" data-cp-link-copy="${esc(cl.link.id)}">Copy link</button>` : ''}
      <button type="button" class="cp-il-a is-no" data-cp-link-cancel="${esc(cl.link.id)}" ${cancelling ? 'disabled' : ''}>${cancelling ? 'Cancelling…' : 'Cancel link'}</button>`
    : expired ? `<button type="button" class="cp-il-a" data-cp-link-resend="${esc(a.accountLabel || a.label || '')}" ${p.addingAccount ? 'disabled' : ''}>Send a new link</button>` : '';
  return `
    <li class="cp-acx${open ? ' is-open' : ''}"${current ? ' aria-current="true"' : ''}>
      <div class="cp-acx-row" data-cp-acc-row="${esc(a.connectionId)}">
        <button type="button" class="cp-acx-n" data-cp-account="${esc(a.connectionId)}" aria-expanded="${open}" title="${esc(label)}">
          <span class="cp-acx-nt">${esc(label)}</span>${many && isDefault && label !== 'Default' ? '<span class="cp-acx-tag" title="New agents start on this account">Default</span>' : ''}
        </button>
        <span class="cp-acx-k" title="${esc(KIND_TITLES[a.kind] || '')}">${kind}</span>
        <span class="cp-acx-p" title="${esc(placeTitle)}">${a.place === 'computer' ? LAPTOP_GLYPH : CLOUD_GLYPH}<span class="cp-acx-pn">${esc(a.placeName)}</span></span>
        ${accountStateHtml(p, a, open)}
        <span class="cp-acx-c">${open ? LINE_DOWN : LINE_CHEV}</span>
      </div>
      ${linkActs ? `<div class="cp-acx-sub">${linkActs}</div>` : ''}
      ${open && counts ? `<div class="cp-acx-body">${accountBodyHtml(p, counts, a, { many, isDefault })}</div>` : ''}
    </li>`;
}

// The server's value for "no account of this connection" (ACCOUNT_NONE in lib/services.mjs). In
// GET /api/services such an agent has choice 'none'. The page shows it as "No account", does not count
// it as a user of the connection, and never changes the value by itself.
const NO_ACCOUNT = '!none';
const usesNoAccount = (entry) => entry?.choice === 'none';

// The agents that use one account: held to it, or allowed every account of the service.
function agentsOnAccount(p, connId) {
  const svc = p.service;
  if (!svc) return [];
  return svc.agents.filter((a) => a.connectionId === connId || (a.choice === 'any' && svc.accounts.length > 1));
}

function accountLabelOf(p, connId) {
  const many = (p.service?.accounts?.length || 0) > 1;
  const acc = p.service?.accounts.find((a) => a.connectionId === connId);
  return acc ? accountDisplayLabel(acc, many) : '';
}

// Connect (from a Home row): name the account first, then sign in. A service can have many accounts,
// for example three Google Calendars, so the name tells them apart.
function showConnectCard(p) {
  const { mcp } = p;
  return Boolean(p.connectAccount && mcp && mcp.enabled !== false && mcp.readiness?.action === 'sign_in' && !mcp.signInBroken);
}

function connectCardHtml(p) {
  if (!showConnectCard(p)) return '';
  const { esc } = p.ctx;
  const { mcp } = p;
  const others = (p.service?.accounts || []).filter((a) => a.connectionId !== p.connId);
  const taken = new Set(others.map((a) => String(a.accountLabel || '').toLowerCase()));
  const chips = ACCOUNT_NAMES.filter((n) => !taken.has(n.toLowerCase()));
  const draft = p.connectDraft ?? (mcp.accountLabel || '');
  const busy = Boolean(p.connectBusy || p.startingOAuth);
  return `
    <section class="cp-sec cp-connect" aria-labelledby="cp-connect-t">
      <form data-cp-connect-form>
        <label class="vd-row" id="cp-connect-t">
          <span class="vd-k">Account label</span>
          <input type="text" class="vd-in" name="accountLabel" maxlength="60" placeholder="Work, Personal, Client X" aria-label="Account label" autocomplete="off" value="${esc(draft)}">
          <button type="submit" class="vd-act" ${busy ? 'disabled' : ''}>${busy ? 'Connecting…' : 'Continue'}</button>
        </label>
        ${chips.length ? `<div class="vd-foot">${chips.map((n) => `<button type="button" class="cp-il-a" data-cp-connect-chip="${esc(n)}">${esc(n)}</button>`).join('')}</div>` : ''}
        <p class="vd-note">Next, sign in to this account.</p>
      </form>
    </section>`;
}

function bindConnectCard(p) {
  const { api, toast } = p.ctx;
  const form = inner(p).querySelector('[data-cp-connect-form]');
  if (!form) return;
  const input = form.querySelector('input[name="accountLabel"]');
  input.addEventListener('input', () => { p.connectDraft = input.value; });
  form.querySelectorAll('[data-cp-connect-chip]').forEach((chip) => chip.addEventListener('click', () => {
    input.value = chip.dataset.cpConnectChip;
    p.connectDraft = input.value;
    input.focus();
  }));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (p.connectBusy || p.startingOAuth) return;
    const accountLabel = String(input.value || '').trim();
    p.connectBusy = true;
    paintConnection(p);
    try {
      if (accountLabel !== String(p.mcp.accountLabel || '')) {
        const res = await api(`/api/mcps/${encodeURIComponent(p.connId)}`, {
          method: 'PATCH',
          body: JSON.stringify({ accountLabel }),
        });
        if (!alive(p)) return;
        p.mcp = mergeMcp(p.mcp, res?.mcp || { accountLabel });
        p.mcp.accountLabel = res?.mcp?.accountLabel ?? accountLabel;
        p.changed = true;
      }
      p.connectBusy = false;
      await startConnectionOAuth(p);
    } catch (err) {
      if (!alive(p)) return;
      p.connectBusy = false;
      toast(err?.message || 'Could not save the account label.', 'err');
      paintConnection(p, '[data-cp-connect-form] input[name="accountLabel"]');
    }
  });
}

function latestConnectLinkFor(p, connectionId) {
  const links = Array.isArray(p.connectLinks) ? p.connectLinks : [];
  const matching = links.filter((l) => l && l.connectionId === connectionId);
  if (!matching.length) return null;
  const active = matching.find((l) => l.active);
  if (active) {
    const msLeft = Math.max(0, Date.parse(active.expiresAt || 0) - Date.now());
    const minsLeft = Math.max(1, Math.ceil(msLeft / 60_000));
    return { state: 'active', link: active, minsLeft };
  }
  const latest = matching[0];
  if (latest?.expired && !latest.used && !latest.revoked) {
    return { state: 'expired', link: latest, minsLeft: 0 };
  }
  return null;
}

// The accounts of a connection: a head line with Add account, then one row for each account. On Home
// (counts given) the open account shows its settings under its row. With one account it is open at once.
function accountsHtml(p, counts = null) {
  const { esc } = p.ctx;
  const rows = accountRows(p);
  if (!rows.length) return '';
  const svc = p.service;
  const many = rows.length > 1;
  const defaultId = svc?.defaultConnectionId || '';
  const openId = !counts || p.accClosed ? null : !many ? rows[0].connectionId : (p.picked ? p.connId : null);
  const list = rows.map((a) => accountRowHtml(p, a, {
    open: a.connectionId === openId && a.connectionId === p.connId,
    current: !counts && a.connectionId === p.connId,
    many,
    isDefault: Boolean(defaultId) && a.connectionId === defaultId,
    counts,
  })).join('');
  const agents = Array.isArray(svc?.agents) ? svc.agents : [];
  // An agent set to "No account" is in the list under this line, but it is not a user of the connection.
  const using = agents.filter((a) => !usesNoAccount(a)).length;
  const usedBy = many && !openId && agents.length ? `
    <button type="button" class="cp-il-r cp-acx-line" data-cp-used-open aria-expanded="${Boolean(p.usedOpen)}" title="Each agent uses one account. New agents start on the default account.">
      <span class="cp-il-k">Used by</span><span class="cp-il-v">${using} ${using === 1 ? 'agent' : 'agents'}</span>${p.usedOpen ? LINE_DOWN : LINE_CHEV}
    </button>
    ${p.usedOpen ? usedByHtml(p) : ''}` : '';
  return `
    <section class="cp-acx-sec" aria-labelledby="cp-acc-t">
      <div class="cp-acx-head">
        <span class="cp-acx-ht" id="cp-acc-t">${p.addAccountOpen ? 'Add account' : 'Accounts'}</span>
        ${p.addAccountOpen
          ? '<button type="button" class="cp-il-a" data-cp-acc-cancel>Cancel</button>'
          : canAddAccount(p.mcp) ? '<button type="button" class="cp-il-a cp-acx-strong" data-cp-add-account>Add account</button>' : ''}
      </div>
      ${p.addAccountOpen ? addAccountFormHtml(p) : ''}
      ${p.pickAgents && svc ? pickAgentsHtml(p) : ''}
      <ul class="cp-acx-list">${list}</ul>
      ${p.importResult && !p.addAccountOpen ? importResultHtml(esc, p.importResult) : ''}
      ${p.flashNote && !p.addAccountOpen ? `<p class="cp-acx-q cp-acx-pad" role="status">${esc(p.flashNote)}</p>` : ''}
      ${p.connectLinkCopiedLabel ? `<p class="vd-note" data-cp-connect-link-copied>Link copied. Send it to ${esc(p.connectLinkCopiedLabel)}. It works one time.</p>` : ''}
      ${usedBy}
    </section>`;
}

/* ---------- Add account: in place, under the Accounts head ---------- */

// What the form can offer for this connection: a known sign-in, a known address, this computer.
function addAccountContext(p) {
  const rows = p.blank ? [] : accountRows(p);
  const usable = rows.filter((a) => a.m && !a.m.lent);
  const hubSrc = usable.find((a) => getTransport(a.m) === 'hub') || null;
  const webSrc = usable.find((a) => {
    const t = getTransport(a.m);
    return t !== 'stdio' && t !== 'hub' && a.m.url && !isRelayUrl(a.m.url);
  }) || null;
  const mcpWebSrc = webSrc && !isApiTransportName(getTransport(webSrc.m)) ? webSrc : null;
  const name = p.service?.name || p.svcRef?.name || p.mcp?.name || '';
  const key = p.service?.key || p.svcRef?.key || p.mcp?.serviceKey || '';
  const low = name.trim().toLowerCase();
  const catalogItem = low && Array.isArray(p.catalogItems)
    ? p.catalogItems.find((it) => it && it.available !== false && (it.auth === 'oauth' || it.auth === 'google')
      && (String(it.name || '').toLowerCase() === low || String(it.id || '').toLowerCase() === low || (key && String(it.id || '').toLowerCase() === key.toLowerCase())))
    : null;
  // The computer choice needs a computer that can run programs and has a name (a hosted server that is not
  // the owner's computer sends no name). Your agents needs canImportAgents, and an import route that answers.
  const canLocal = p.computer
    ? p.computer.canRunLocal === true && Boolean(p.computer.name)
    : canRunLocalPrograms(p.ctx);
  return {
    name,
    key,
    hubSrc,
    webSrc,
    signInSrc: hubSrc || mcpWebSrc,
    catalogItem,
    canSignIn: Boolean(hubSrc || mcpWebSrc || catalogItem),
    canLocal: canLocal && !p.mcp?.lent,
    canImport: p.computer?.canImportAgents === true && !p.importClosed,
    computerName: p.computer?.name || 'This computer',
    count: rows.length,
    taken: new Set(rows.map((a) => String(a.accountLabel || '').toLowerCase()).filter(Boolean)),
    // Send link makes a Connect Link from an account with an address or an app sign-in.
    linkSrc: p.blank ? null : ((hubSrc || webSrc)?.connectionId || null),
  };
}

// The How in use: the owner's pick, else Sign in when Loop knows one, else the kind of the accounts there.
function effectiveHow(aa, c) {
  if (aa.how && (aa.how !== 'signin' || c.canSignIn)) return aa.how;
  if (c.canSignIn) return 'signin';
  return c.webSrc && isApiTransportName(getTransport(c.webSrc.m)) ? 'key' : 'url';
}

function newAddAccount() {
  return { name: '', where: 'loop', how: '', from: 'agents', key: '', url: '', command: '', args: '', env: '', picks: new Set(), showAll: false, busy: false, error: '', note: '' };
}

// Each agent's servers on this computer (GET /api/import/sources), loaded once while the form is open.
async function loadImportSources(p) {
  const aa = p.aa;
  if (!aa || aa.sources || aa.sourcesLoading) return;
  aa.sourcesLoading = true;
  try {
    const res = await p.ctx.api('/api/import/sources');
    aa.sources = Array.isArray(res?.sources) ? res.sources : [];
    // As drawn: the first new server with the same name as the connection starts picked.
    const low = String(addAccountContext(p).name || '').trim().toLowerCase();
    const same = low && !aa.picks.size ? importCandidates(p, low).find((s) => s.state === 'new' && String(s.name || '').toLowerCase() === low) : null;
    if (same) aa.picks.add(same.key);
  } catch (err) {
    aa.sources = [];
    // Closed here (403): Your agents goes away without a word, and the program fields show.
    if (err?.status === 403) p.importClosed = true;
    else aa.sourcesError = err?.message || 'Could not read your agents.';
  }
  aa.sourcesLoading = false;
  if (alive(p) && p.aa === aa) paintConnection(p);
}

async function loadCatalogItems(p) {
  if (p.catalogItems || p.catalogLoading) return;
  p.catalogLoading = true;
  try {
    const res = await p.ctx.api('/api/catalog');
    p.catalogItems = Array.isArray(res?.items) ? res.items : [];
  } catch {
    p.catalogItems = [];
  }
  p.catalogLoading = false;
  if (alive(p) && p.addAccountOpen) paintConnection(p);
}

// The servers of the agents on this computer that Loop can add: name matches first.
function importCandidates(p, low) {
  const out = [];
  // Loop's own address in an agent's settings is Loop itself: adding it to Loop makes a loop.
  const isLoopItself = (s) => {
    const at = String(s.preview || '');
    return (/useloop\.sh\/mcp|(?:127\.0\.0\.1|localhost):\d+\/mcp\b/i.test(at) && /\bloop\b/i.test(String(s.name || ''))) || at.includes(`${location.host}/mcp`);
  };
  for (const src of p.aa?.sources || []) {
    for (const s of Array.isArray(src.servers) ? src.servers : []) {
      if (!s?.key || s.status === 'self' || isLoopItself(s)) continue;
      out.push({ ...s, agent: src.label || s.agent || 'Agent', state: importState(s) });
    }
  }
  const score = (s) => {
    const n = String(s.name || '').toLowerCase();
    if (!low) return 1;
    return n === low ? 0 : (n.includes(low) || low.includes(n)) ? 0.5 : 1;
  };
  const rank = { new: 0, inloop: 1, cannot: 2 };
  return out.sort((a, b) => score(a) - score(b) || rank[a.state] - rank[b.state]);
}

// A server of an agent: new (Loop can add it), inloop (Loop has it), or cannot (Loop cannot add it).
export function importState(s) {
  if (s?.updateTargetId || s?.status === 'exists' || s?.status === 'update') return 'inloop';
  if (s?.status === 'unsupported' || s?.status === 'duplicate') return 'cannot';
  return 'new';
}

export const IN_LOOP_TITLE = 'Loop has it. To put it in this connection, open that account, then More, then Connection.';

// What an import did, in one short line, with the skipped names and reasons for a line under it.
export function importResultSummary(res) {
  const n = (list) => (Array.isArray(list) ? list.length : 0);
  const parts = [];
  if (n(res?.added)) parts.push(`Added ${n(res.added)}.`);
  if (n(res?.updated)) parts.push(`Updated ${n(res.updated)}.`);
  if (n(res?.skipped)) parts.push(`Skipped ${n(res.skipped)}.`);
  const skipped = (Array.isArray(res?.skipped) ? res.skipped : []).map((s) => `${s?.name || 'A server'}: ${s?.reason || 'Loop did not add it.'}`);
  const updated = (Array.isArray(res?.updated) ? res.updated : []).map((u) => `${u?.name || 'A connection'}: updated in Loop, settings kept.`);
  return { text: parts.join(' ') || 'Nothing added.', detail: [...updated, ...skipped].join('\n'), skipped };
}

function importResultHtml(esc, r) {
  if (!r) return '';
  const under = r.skipped.length ? `<p class="cp-acx-q cp-acx-sub-q" title="${esc(r.skipped.join('\n'))}">${esc(r.skipped.slice(0, 2).join(' · '))}${r.skipped.length > 2 ? ` · ${r.skipped.length - 2} more` : ''}</p>` : '';
  return `<p class="cp-acx-q cp-acx-pad" role="status"${r.detail ? ` title="${esc(r.detail)}"` : ''}>${esc(r.text)}</p>${under}`;
}

function addAccountFormHtml(p) {
  const { esc } = p.ctx;
  if (!p.aa) p.aa = newAddAccount();
  const aa = p.aa;
  const c = addAccountContext(p);
  if (aa.where === 'computer' && !c.canLocal) aa.where = 'loop';
  const how = effectiveHow(aa, c);
  const row =(k, v, { title = '', cls = '' } = {}) => `<div class="cp-il-r ${cls}"${title ? ` title="${esc(title)}"` : ''}><span class="cp-il-k">${esc(k)}</span>${v}</div>`;
  const field = (name, value, placeholder, { type = 'text', mono = false, label = '' } = {}) => `<input type="${type}" class="vd-in cp-acx-in${mono ? ' mono' : ''}${type === 'password' ? ' ph-no-record ph-no-capture' : ''}" data-cp-aa="${name}" value="${esc(value)}" placeholder="${esc(placeholder)}" aria-label="${esc(label || placeholder)}" autocomplete="${type === 'password' ? 'new-password' : 'off'}" spellcheck="false">`;
  const where = c.canLocal
    ? row('Where', `<span class="st-seg" data-cp-aa-seg="where" role="group" aria-label="Where the account is">
        <button type="button" data-val="loop" aria-pressed="${aa.where === 'loop'}" title="Loop runs it. It works at all times.">Loop</button>
        <button type="button" data-val="computer" aria-pressed="${aa.where === 'computer'}" title="It runs on ${esc(c.computerName)}. It works while that computer is on.">${esc(c.computerName)}</button>
      </span>`)
    : '';
  const taken = c.taken;
  const chips = ACCOUNT_NAMES.filter((n) => !taken.has(n.toLowerCase())).slice(0, 3);
  const nameRow = `
    ${row('Name', field('name', aa.name, 'Optional', { label: 'Account name' }))}
    ${chips.length && !aa.name ? `<div class="cp-acx-chips">${chips.map((n) => `<button type="button" class="cp-il-a" data-cp-aa-chip="${esc(n)}">${esc(n)}</button>`).join('')}</div>` : ''}`;

  let lines = '';
  let note = '';
  let submit = 'Add account';
  let noPick = false;
  if (aa.where === 'loop') {
    const hows = [
      c.canSignIn ? ['signin', 'Sign in', 'Sign in to the app. Loop keeps the sign-in.'] : null,
      ['key', 'API key', 'Paste a key. Loop keeps it in your Vault.'],
      ['url', 'MCP address', 'The address of an MCP server.'],
    ].filter(Boolean);
    lines += row('How', `<span class="st-seg" data-cp-aa-seg="how" role="group" aria-label="How you connect">${hows.map(([v, l, t]) => `<button type="button" data-val="${v}" aria-pressed="${how === v}" title="${esc(t)}">${l}</button>`).join('')}</span>`);
    if (how === 'key') {
      lines += row('Key', field('key', aa.key, 'Paste the key', { type: 'password', label: 'API key' }));
      if (!c.webSrc) lines += row('Address', field('url', aa.url, 'https://api.example.com', { mono: true, label: 'Address' }));
      note = 'Loop keeps the key in your Vault.';
    } else if (how === 'url') {
      lines += row('Address', field('url', aa.url, 'https://example.com/mcp', { mono: true, label: 'MCP address' }));
    } else if (how === 'signin' && !c.signInSrc && c.catalogItem) {
      note = `Signs in to ${c.catalogItem.name || c.name}.`;
    }
    if (c.linkSrc) {
      lines += `<div class="cp-acx-chips"><button type="button" class="cp-il-a" data-cp-acc-link ${p.addingAccount ? 'disabled' : ''} title="A link that works one time, so someone else can sign in without a Loop account">Send link</button></div>`;
    }
  } else {
    // Without import (canImportAgents not true, or a 403), the computer choice has only the program fields.
    const fromAgents = c.canImport && aa.from === 'agents';
    if (c.canImport) {
      lines += row('From', `<span class="st-seg" data-cp-aa-seg="from" role="group" aria-label="Where it comes from">
          <button type="button" data-val="agents" aria-pressed="${aa.from === 'agents'}" title="A server that an agent on this computer already has">Your agents</button>
          <button type="button" data-val="program" aria-pressed="${aa.from === 'program'}" title="A program that Loop starts on this computer">A program</button>
        </span>`);
    }
    if (fromAgents) {
      if (!aa.sources) {
        lines += `<p class="cp-acx-q cp-acx-pad">${aa.sourcesLoading ? 'Reading your agents…' : ''}</p>`;
      } else if (aa.sourcesError) {
        lines += `<p class="cp-acx-q cp-acx-pad" role="status">${esc(aa.sourcesError)}</p>`;
      } else {
        const low = c.name.trim().toLowerCase();
        const all = importCandidates(p, low);
        const matches = all.filter((s) => { const n = String(s.name || '').toLowerCase(); return low && (n === low || n.includes(low) || low.includes(n)); });
        const shown = aa.showAll || !matches.length ? all : matches;
        // Only a new server can be picked. One that Loop has says In Loop; one it cannot add says why on hover.
        const lane = (s) => (s.state === 'inloop'
          ? '<span class="cp-acx-k">In Loop</span>'
          : s.state === 'cannot'
            ? '<span class="cp-acx-k">Cannot add</span>'
            : `<span class="cp-acx-k">${KIND_LABELS[accountKind({ kind: s.kind, transport: s.transport })] || 'MCP'}</span>`);
        const tip = (s) => (s.state === 'inloop' ? IN_LOOP_TITLE : s.state === 'cannot' ? (s.reason || 'Loop cannot add this server.') : (s.preview || s.name));
        lines += shown.length ? `<ul class="cp-acx-picks">${shown.map((s) => `
          <li><label class="cp-acx-pick${s.state === 'new' ? '' : ' is-off'}" title="${esc(tip(s))}">
            <input type="checkbox" data-cp-aa-pick="${esc(s.key)}" ${s.state === 'new' && aa.picks.has(s.key) ? 'checked' : ''} ${s.state === 'new' ? '' : 'disabled'}>
            <span class="cp-acx-pn mono">${esc(s.name)}</span>
            <span class="cp-acx-pa" title="${esc(s.configPath || s.agent)}">${esc(s.agent)}</span>
            ${lane(s)}
          </label></li>`).join('')}</ul>`
          : '<p class="cp-acx-q cp-acx-pad">Your agents have no server that Loop can add.</p>';
        if (!aa.showAll && matches.length && all.length > matches.length) {
          lines += `<div class="cp-acx-chips"><button type="button" class="cp-il-a cp-acx-strong" data-cp-aa-all>Show all ${all.length}</button></div>`;
        }
        const picked = all.filter((s) => s.state === 'new' && aa.picks.has(s.key));
        const agentsOf = [...new Set(picked.map((s) => s.agent))];
        note = agentsOf.length
          ? `It stays in ${agentsOf.join(' and ')}, active as before. Loop removes nothing.`
          : 'It stays in your agent, active as before. Loop removes nothing.';
        if (picked.length > 1) submit = `Add ${picked.length} accounts`;
        if (!picked.length) noPick = true;
      }
    } else {
      lines += row('Command', field('command', aa.command, 'npx', { mono: true, label: 'Command' }));
      lines += row('Arguments', field('args', aa.args, '-y @scope/server', { mono: true, label: 'Arguments' }));
      lines += row('Env', `<textarea class="vd-in cp-acx-in mono" data-cp-aa="env" rows="2" placeholder="KEY=value" aria-label="Environment, one KEY=value a line" spellcheck="false">${esc(aa.env)}</textarea>`, { title: 'One KEY=value a line. Loop keeps a copy of secret values in your Vault.' });
      note = `Loop starts it on ${c.computerName}.`;
    }
  }
  return `
    <form class="cp-acx-form" data-cp-aa-form novalidate>
      ${nameRow}
      ${where}
      ${lines}
      ${aa.error ? `<p class="cp-acx-err" role="alert">${esc(aa.error)}</p>` : ''}
      ${aa.where === 'computer' ? importResultHtml(esc, aa.result) : ''}
      <div class="cp-acx-go">
        <span class="cp-acx-q">${esc(aa.note || note)}</span>
        <button type="submit" class="btn sm fill" ${aa.busy || noPick ? 'disabled' : ''}>${aa.busy ? 'Adding…' : esc(submit)}</button>
      </div>
    </form>`;
}

// After a new account: it opens under the same Home row, and starts its sign-in when it needs one.
// A blank connection becomes a connection with this account, in the same row; Home draws it when it closes.
async function openNewAccount(p, id, { signIn = false, focusCredentials = false, importResult = null } = {}) {
  try { sessionStorage.setItem(PICK_AGENTS_KEY, id); } catch { /* storage off */ }
  p.changed = true;
  await transitionToConnection(p, id, { autoSignIn: signIn, focusCredentials });
  // After an import: what happened shows in place, under the accounts.
  if (importResult && pop && alive(pop) && pop.connId === id) {
    pop.importResult = importResult;
    paintConnection(pop);
  }
}

async function submitAddAccount(p) {
  const { api, toast } = p.ctx;
  const aa = p.aa;
  if (!aa || aa.busy) return;
  const c = addAccountContext(p);
  const name = String(aa.name || '').trim();
  const serviceKey = c.key || undefined;
  const nextLabel = () => {
    if (name) return name;
    for (let n = c.count + 1; n < c.count + 50; n += 1) {
      if (!c.taken.has(`account ${n}`)) return `Account ${n}`;
    }
    return `Account ${Date.now() % 1000}`;
  };
  const fail = (msg) => {
    aa.busy = false;
    aa.error = msg;
    if (alive(p)) paintConnection(p);
  };
  aa.error = '';
  aa.note = '';
  aa.busy = true;
  paintConnection(p);
  try {
    if (aa.where === 'computer' && aa.from === 'agents' && c.canImport) {
      // Only new servers: one that Loop has would change that connection, not add one here.
      const isNew = new Set(importCandidates(p, '').filter((s) => s.state === 'new').map((s) => s.key));
      const keys = [...aa.picks].filter((k) => isNew.has(k));
      if (!keys.length) return fail('Pick a server first.');
      const res = await api('/api/import/sources', { method: 'POST', body: JSON.stringify({ keys, profile: 'all', ...(serviceKey ? { serviceKey } : {}) }) });
      const result = importResultSummary(res);
      const added = Array.isArray(res?.added) ? res.added : [];
      const first = added[0];
      if (!first?.id) {
        // Nothing new: the line says why, and the list loads again.
        aa.busy = false;
        aa.result = result;
        aa.picks = new Set();
        aa.sources = null;
        p.changed = true;
        if (alive(p)) {
          paintConnection(p);
          loadImportSources(p);
        }
        return undefined;
      }
      if (name && added.length === 1 && !first.accountLabel) {
        await api(`/api/mcps/${encodeURIComponent(first.id)}`, { method: 'PATCH', body: JSON.stringify({ accountLabel: name }) }).catch(() => {});
      }
      return openNewAccount(p, first.id, { importResult: result });
    }
    if (aa.where === 'computer') {
      const command = String(aa.command || '').trim();
      if (!command) return fail('Enter the command, for example npx.');
      const args = typeof p.ctx.parseArgsInput === 'function' ? p.ctx.parseArgsInput(aa.args) : String(aa.args || '').split(/\s+/).filter(Boolean);
      const env = typeof p.ctx.parseEnvLines === 'function' ? p.ctx.parseEnvLines(aa.env) : {};
      const res = await sendWithKeyMoveConfirm(
        (b) => api('/api/mcps', { method: 'POST', body: JSON.stringify(b) }),
        { name: c.name || command, ...(name ? { accountLabel: name } : {}), transport: 'stdio', command, args, env, profiles: ['all'], ...(serviceKey ? { serviceKey } : {}) },
      );
      if (!res?.mcp?.id) return fail('Loop did not add the account.');
      return openNewAccount(p, res.mcp.id);
    }
    const how = effectiveHow(aa, c);
    if (how === 'signin') {
      if (c.signInSrc) {
        const isHubConn = getTransport(c.signInSrc.m) === 'hub';
        const res = await api(`/api/mcps/${encodeURIComponent(c.signInSrc.connectionId)}/accounts`, {
          method: 'POST',
          body: JSON.stringify({ accountLabel: nextLabel(), ...(isHubConn ? { authorize: true } : {}), ...(serviceKey ? { serviceKey } : {}) }),
        });
        const id = res?.mcp?.id;
        if (!id) return fail('Loop did not add the account.');
        if (res?.signIn?.signInUrl) {
          try { window.open(safeAuthorizeUrl(res.signIn.signInUrl), '_blank', 'noopener'); } catch { /* ignore */ }
        }
        return openNewAccount(p, id, { signIn: !isHubConn && res.mcp.readiness?.action === 'sign_in', focusCredentials: !isHubConn && res.mcp.readiness?.action !== 'sign_in' });
      }
      if (c.catalogItem) {
        const res = await api(`/api/catalog/${encodeURIComponent(c.catalogItem.id)}/add`, {
          method: 'POST',
          body: JSON.stringify({ ...(name ? { accountLabel: name } : {}), ...(serviceKey ? { serviceKey } : {}) }),
        });
        const id = res?.connection?.id;
        if (!id) return fail('Loop did not add the account.');
        if (res?.signIn?.url) {
          try { window.open(safeAuthorizeUrl(res.signIn.url), '_blank', 'noopener'); } catch { /* ignore */ }
          return openNewAccount(p, id);
        }
        return openNewAccount(p, id, { signIn: true });
      }
      return fail('Loop does not know the sign-in of this app. Use an API key or an MCP address.');
    }
    if (how === 'key') {
      const token = String(aa.key || '').trim();
      if (!token) return fail('Paste the key first.');
      const url = String(aa.url || '').trim();
      if (c.webSrc && !url) {
        const res = await api(`/api/mcps/${encodeURIComponent(c.webSrc.connectionId)}/accounts`, {
          method: 'POST',
          body: JSON.stringify({ accountLabel: nextLabel(), token, ...(serviceKey ? { serviceKey } : {}) }),
        });
        if (!res?.mcp?.id) return fail('Loop did not add the account.');
        aa.key = '';
        return openNewAccount(p, res.mcp.id);
      }
      if (!/^https?:\/\//i.test(url)) return fail('Enter the address, starting with https://.');
      let transport = 'http';
      try {
        const probe = await api('/api/mcps/probe', { method: 'POST', body: JSON.stringify({ url }) });
        if (probe?.transport) transport = probe.transport;
      } catch { /* the key decides; save with http */ }
      const res = await sendWithKeyMoveConfirm(
        (b) => api('/api/mcps', { method: 'POST', body: JSON.stringify(b) }),
        { name: c.name || suggestNameFromUrl(url), ...(name ? { accountLabel: name } : {}), url, transport, token, profiles: ['all'], ...(serviceKey ? { serviceKey } : {}) },
      );
      if (!res?.mcp?.id) return fail('Loop did not add the account.');
      aa.key = '';
      return openNewAccount(p, res.mcp.id);
    }
    // MCP address: Loop looks at the server first, as Add connection does.
    const url = String(aa.url || '').trim();
    if (!/^https?:\/\//i.test(url)) return fail('Enter the address, starting with https://.');
    const probe = await api('/api/mcps/probe', { method: 'POST', body: JSON.stringify({ url }) });
    if (probe?.status === 'redirect' && probe.redirectUrl) {
      aa.url = probe.redirectUrl;
      return fail('The server gave another address. It is in the field now. Press Add account again.');
    }
    if (probe?.status === 'api_key') {
      aa.how = 'key';
      aa.url = probe.url || url;
      return fail('This server needs a key. Paste it, then press Add account.');
    }
    if (probe?.status !== 'ready' && probe?.status !== 'oauth') return fail(probe?.error || 'Could not reach this server.');
    const res = await api('/api/mcps', {
      method: 'POST',
      body: JSON.stringify({
        name: c.name || probe.suggestedName || suggestNameFromUrl(probe.url || url),
        ...(name ? { accountLabel: name } : {}),
        url: probe.url || url,
        transport: probe.transport || 'http',
        profiles: ['all'],
        ...(probe.status === 'oauth' ? { skipSync: true } : {}),
        ...(serviceKey ? { serviceKey } : {}),
      }),
    });
    if (!res?.mcp?.id) return fail('Loop did not add the account.');
    return openNewAccount(p, res.mcp.id, { signIn: probe.status === 'oauth' });
  } catch (err) {
    if (err?.cancelled) return fail(err.message);
    return fail(err?.message || 'Could not add the account.');
  }
}

function bindAddAccountForm(p) {
  const root = inner(p);
  const form = root.querySelector('[data-cp-aa-form]');
  if (!form || !p.aa) return;
  const aa = p.aa;
  if (aa.where === 'computer' && aa.from === 'agents' && addAccountContext(p).canImport) loadImportSources(p);
  if (aa.where === 'loop') loadCatalogItems(p);
  form.querySelectorAll('[data-cp-aa]').forEach((input) => input.addEventListener('input', () => {
    aa[input.dataset.cpAa] = input.value;
    if (input.dataset.cpAa === 'name') {
      const chips = form.querySelector('.cp-acx-chips [data-cp-aa-chip]')?.parentElement;
      if (chips) chips.hidden = Boolean(input.value);
    }
  }));
  form.querySelectorAll('[data-cp-aa-chip]').forEach((chip) => chip.addEventListener('click', () => {
    aa.name = chip.dataset.cpAaChip;
    paintConnection(p, '[data-cp-aa="name"]');
  }));
  form.querySelectorAll('[data-cp-aa-seg] button').forEach((btn) => btn.addEventListener('click', () => {
    const field = btn.closest('[data-cp-aa-seg]').dataset.cpAaSeg;
    aa[field] = btn.dataset.val;
    aa.error = '';
    aa.note = '';
    paintConnection(p, `[data-cp-aa-seg="${field}"] button[data-val="${CSS.escape(btn.dataset.val)}"]`);
  }));
  form.querySelectorAll('[data-cp-aa-pick]').forEach((box) => box.addEventListener('change', () => {
    if (box.checked) aa.picks.add(box.dataset.cpAaPick);
    else aa.picks.delete(box.dataset.cpAaPick);
    paintConnection(p, `[data-cp-aa-pick="${CSS.escape(box.dataset.cpAaPick)}"]`);
  }));
  form.querySelector('[data-cp-aa-all]')?.addEventListener('click', () => {
    aa.showAll = true;
    paintConnection(p);
  });
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    submitAddAccount(p);
  });
}

/* ---------- A saved connection with no account yet, open under its Home row ---------- */

async function loadService(p, focus = null) {
  const { api, esc } = p.ctx;
  const seq = (p.loadSeq = (p.loadSeq || 0) + 1);
  const current = () => alive(p) && p.loadSeq === seq;
  let res;
  let policiesRes;
  try {
    [res, policiesRes] = await Promise.all([api('/api/services'), api('/api/policies').catch(() => null)]);
  } catch (err) {
    if (!current()) return;
    inner(p).innerHTML = `<div class="cp-il"><p class="cp-acx-empty" role="alert">${esc(err?.message || 'Could not load this connection.')}</p></div>`;
    return;
  }
  if (!current()) return;
  p.services = Array.isArray(res?.services) ? res.services : [];
  p.computer = res?.computer && typeof res.computer === 'object' ? res.computer : null;
  const ref = p.svcRef || {};
  const svc = p.services.find((s) => (ref.id && s.id === ref.id) || (ref.key && s.key === ref.key)) || null;
  if (svc?.accounts?.length) {
    // It got an account meanwhile (in another tab, say): it opens as a connection.
    await transitionToConnection(p, svc.accounts[0].connectionId);
    return;
  }
  if (svc) {
    p.service = svc;
    p.svcRef = { id: svc.id || ref.id || '', key: svc.key || ref.key || '', name: svc.name || ref.name || '' };
  }
  p.categories = buildCategoriesList(null, policiesRes, { category: p.service?.category || '' });
  paintService(p, focus);
}

function paintService(p, focus = null) {
  const { esc } = p.ctx;
  const name = p.svcRef?.name || 'Connection';
  const canEdit = Boolean(p.svcRef?.id);
  const curCat = p.service?.category || '';
  p.painted = true;
  const more = p.moreOpen ? `
    <div class="cp-acx-more" id="cp-il-more">
      ${canEdit ? `<div class="cp-il-r">
        <span class="cp-il-k">Name</span>
        <input type="text" class="vd-in cp-acx-in" data-cp-svc-name maxlength="80" value="${esc(p.svcNameDraft ?? name)}" aria-label="Name of the connection" autocomplete="off">
        <button type="button" class="cp-il-a cp-acx-strong" data-cp-svc-rename ${p.svcSaving ? 'disabled' : ''}>${p.svcSaving ? 'Saving…' : 'Save'}</button>
      </div>` : ''}
      ${canEdit ? `<div class="cp-il-r">
        <span class="cp-il-k">Category</span>
        <select class="ap-select cp-acx-sel" data-cp-svc-category aria-label="Category of ${esc(name)}" title="Where it shows on Home">
          ${curCat ? '' : '<option value="" selected>None</option>'}
          ${(p.categories || []).map((c) => `<option value="${esc(c.id)}" ${c.id === curCat ? 'selected' : ''}>${esc(c.label)}</option>`).join('')}
        </select>
      </div>` : ''}
    </div>` : '';
  inner(p).innerHTML = `
    <div class="cp-il">
      <section class="cp-acx-sec" aria-labelledby="cp-acc-t">
        <div class="cp-acx-head">
          <span class="cp-acx-ht" id="cp-acc-t">${p.addAccountOpen ? 'Add account' : 'Accounts'}</span>
          ${p.addAccountOpen
            ? '<button type="button" class="cp-il-a" data-cp-acc-cancel>Cancel</button>'
            : '<button type="button" class="cp-il-a cp-acx-strong" data-cp-add-account>Add account</button>'}
        </div>
        ${p.addAccountOpen ? addAccountFormHtml(p) : '<p class="cp-acx-empty">No account yet. Add one to connect.</p>'}
        ${p.flashNote && !p.addAccountOpen ? `<p class="cp-acx-q cp-acx-pad" role="status">${esc(p.flashNote)}</p>` : ''}
      </section>
      ${p.addAccountOpen ? '' : `
        ${more}
        ${p.confirmRemove ? `
          <div class="vd-row" role="alertdialog" aria-label="Remove ${esc(name)}">
            <span class="vd-k ap-inst-err">Remove ${esc(name)}?</span>
            <span class="vd-v"></span>
            <button type="button" class="vd-act" data-cp-svc-remove-no ${p.removing ? 'disabled' : ''}>Cancel</button>
            <button type="button" class="vd-act is-no" data-cp-svc-remove-yes ${p.removing ? 'disabled' : ''}>${p.removing ? 'Removing…' : 'Remove'}</button>
          </div>` : ''}
        <div class="cp-il-foot">
          <button type="button" class="cp-il-a" data-cp-il-more aria-expanded="${Boolean(p.moreOpen)}" aria-controls="cp-il-more">${p.moreOpen ? 'Less' : 'More'}</button>
          ${canEdit && !p.confirmRemove ? '<span class="cp-il-end"><button type="button" class="cp-il-a is-no" data-cp-svc-remove title="Removes this connection from Home. It has no account.">Remove</button></span>' : ''}
        </div>`}
    </div>`;
  bindService(p);
  if (focus) p.el.querySelector(focus)?.focus({ preventScroll: true });
}

function bindService(p) {
  const { api, toast } = p.ctx;
  const root = inner(p);
  const id = p.svcRef?.id || '';
  root.querySelector('[data-cp-add-account]')?.addEventListener('click', () => {
    p.addAccountOpen = true;
    p.aa = newAddAccount();
    p.confirmRemove = false;
    paintService(p, '[data-cp-aa="name"]');
  });
  root.querySelector('[data-cp-acc-cancel]')?.addEventListener('click', () => {
    p.addAccountOpen = false;
    p.aa = null;
    paintService(p, '[data-cp-add-account]');
  });
  bindAddAccountForm(p);
  root.querySelector('[data-cp-il-more]')?.addEventListener('click', () => {
    p.moreOpen = !p.moreOpen;
    paintService(p, '[data-cp-il-more]');
  });
  const save = async (body, focus) => {
    if (!id || p.svcSaving) return;
    p.svcSaving = true;
    paintService(p);
    try {
      const res = await api(`/api/services/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) });
      if (!alive(p)) return;
      const svc = res?.service || {};
      p.service = { ...(p.service || {}), ...svc, accounts: [] };
      p.svcRef = { ...p.svcRef, name: svc.name || body.name || p.svcRef.name, key: svc.key || p.svcRef.key };
      p.svcNameDraft = undefined;
      p.changed = true;
      p.svcSaving = false;
      toast('Saved.', 'ok');
      paintService(p, focus);
    } catch (err) {
      if (!alive(p)) return;
      p.svcSaving = false;
      toast(err?.message || 'Could not save.', 'err');
      paintService(p, focus);
    }
  };
  const nameIn = root.querySelector('[data-cp-svc-name]');
  nameIn?.addEventListener('input', () => { p.svcNameDraft = nameIn.value; });
  const rename = () => {
    const name = String(nameIn?.value || '').trim();
    if (!name || name === p.svcRef.name) return;
    save({ name }, '[data-cp-svc-name]');
  };
  root.querySelector('[data-cp-svc-rename]')?.addEventListener('click', rename);
  nameIn?.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    rename();
  });
  root.querySelector('[data-cp-svc-category]')?.addEventListener('change', (e) => {
    const category = e.currentTarget.value;
    if (category) save({ category }, '[data-cp-svc-category]');
  });
  root.querySelector('[data-cp-svc-remove]')?.addEventListener('click', () => {
    p.confirmRemove = true;
    paintService(p, '[data-cp-svc-remove-no]');
  });
  root.querySelector('[data-cp-svc-remove-no]')?.addEventListener('click', () => {
    p.confirmRemove = false;
    paintService(p, '[data-cp-svc-remove]');
  });
  root.querySelector('[data-cp-svc-remove-yes]')?.addEventListener('click', async () => {
    if (!id || p.removing) return;
    p.removing = true;
    paintService(p);
    try {
      await api(`/api/services/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!alive(p)) return;
      p.changed = true;
      toast(`Removed ${p.svcRef.name || 'the connection'}.`, 'ok');
      closeConnectionPopup();
    } catch (err) {
      if (!alive(p)) return;
      p.removing = false;
      p.confirmRemove = false;
      toast(err?.message || 'Could not remove it.', 'err');
      paintService(p);
    }
  });
}

function usedByHtml(p) {
  const { esc } = p.ctx;
  const svc = p.service;
  if (!svc.agents.length) return '';
  const using = svc.agents.filter((a) => !usesNoAccount(a)).length;
  return `
    <div class="cp-acc-used">
      <div class="vd-row"><span class="vd-k">Used by</span><span class="vd-v">${using} ${using === 1 ? 'agent' : 'agents'}</span></div>
      <ul class="cp-il-members">${svc.agents.map((a) => {
        const on = usesNoAccount(a) ? 'No account' : a.choice === 'any' ? 'Any account' : accountLabelOf(p, a.connectionId) || 'Default account';
        return `<li><button type="button" class="cp-il-r cp-il-member" data-cp-acc-agent="${esc(a.id)}">
          <span class="cp-il-k">${esc(a.name)}</span>
          <span class="cp-il-v">${esc(on)}</span>
          ${ACC_CHEV}
        </button></li>`;
      }).join('')}</ul>
    </div>`;
}

function pickAgentsHtml(p) {
  const { esc } = p.ctx;
  const label = accountLabelOf(p, p.connId) || 'this account';
  const svc = p.service;
  const agents = p.agents.filter((a) => a && a.enabled !== false);
  if (!p.pickDraft) p.pickDraft = new Set(agentsOnAccount(p, p.connId).filter((a) => a.choice !== 'any').map((a) => a.id));
  const nowOn = (id) => {
    const entry = svc.agents.find((a) => a.id === id);
    if (!entry) return 'Cannot use this app';
    if (usesNoAccount(entry)) return 'No account now';
    if (entry.choice === 'any') return 'Uses any account now';
    return entry.connectionId === p.connId ? 'Uses this account' : `Uses ${accountLabelOf(p, entry.connectionId) || 'the default account'} now`;
  };
  return `
    <div role="group" aria-labelledby="cp-pick-t">
      <div class="vd-row">
        <span class="vd-k" id="cp-pick-t">Who uses ${esc(label)}?</span>
        <span class="vd-v">Unchecked agents keep their account</span>
      </div>
      <ul class="cp-il-members">${agents.map((a) => {
        const reachable = svc.agents.some((x) => x.id === a.id);
        return `<li><label class="vd-row ${reachable ? '' : 'is-off'}">
          <span class="vd-k">${esc(a.name)}</span>
          <span class="vd-v">${esc(nowOn(a.id))}</span>
          <input type="checkbox" data-cp-pick="${esc(a.id)}" ${p.pickDraft.has(a.id) ? 'checked' : ''} ${reachable ? '' : 'disabled'}>
        </label></li>`;
      }).join('') || '<li class="vd-note">No agents yet.</li>'}</ul>
      <div class="vd-foot">
        <button type="button" class="cp-il-a" data-cp-pick-skip>Not now</button>
        <button type="button" class="btn sm fill" data-cp-pick-done ${p.savingPick ? 'disabled' : ''}>${p.savingPick ? 'Saving…' : 'Save'}</button>
      </div>
    </div>`;
}

function endPickAgents(p) {
  p.pickAgents = false;
  p.pickDraft = null;
  try { sessionStorage.removeItem(PICK_AGENTS_KEY); } catch { /* storage off */ }
}

function bindAccounts(p) {
  const { api, toast } = p.ctx;
  const root = inner(p);
  bindConnectCard(p);
  root.querySelector('[data-cp-add-account]')?.addEventListener('click', () => {
    p.addAccountOpen = true;
    p.aa = newAddAccount();
    paintConnection(p, '[data-cp-aa="name"]');
  });
  root.querySelector('[data-cp-acc-cancel]')?.addEventListener('click', () => {
    p.addAccountOpen = false;
    p.aa = null;
    paintConnection(p, '[data-cp-add-account]');
  });
  bindAddAccountForm(p);
  const form = root.querySelector('[data-cp-aa-form]');
  // A row opens its account in place and closes the one that was open; another account opens in its stead.
  root.querySelectorAll('[data-cp-acc-row]').forEach((rowEl) => rowEl.addEventListener('click', (e) => {
    if (e.target.closest('button:not([data-cp-account]), a, input, select')) return;
    const id = rowEl.dataset.cpAccRow;
    if (!id) return;
    if (id !== p.connId) {
      transitionToConnection(p, id);
      return;
    }
    if (!p.inline) return;
    const isOpen = rowEl.closest('.cp-acx')?.classList.contains('is-open');
    p.accClosed = Boolean(isOpen);
    p.picked = true;
    p.moreOpen = false;
    p.confirmRemove = false;
    paintConnection(p, `[data-cp-account="${CSS.escape(id)}"]`);
  }));
  root.querySelectorAll('[data-cp-acc-signin]').forEach((btn) => btn.addEventListener('click', () => {
    const id = btn.dataset.cpAccSignin;
    if (!id) return;
    if (id !== p.connId) {
      transitionToConnection(p, id, { autoSignIn: true });
      return;
    }
    p.accClosed = false;
    p.picked = true;
    startConnectionOAuth(p);
  }));
  root.querySelector('[data-cp-used-open]')?.addEventListener('click', () => {
    p.usedOpen = !p.usedOpen;
    paintConnection(p, '[data-cp-used-open]');
  });
  const createAndCopyLink = async (accountLabel) => {
    if (!accountLabel || p.addingAccount) return;
    p.addingAccount = true;
    paintConnection(p);
    try {
      const linkFrom = addAccountContext(p).linkSrc || p.connId;
      const res = await api(`/api/mcps/${encodeURIComponent(linkFrom)}/connect-links`, {
        method: 'POST',
        body: JSON.stringify({ accountLabel }),
      });
      if (!res?.connectUrl) throw new Error('Loop did not return a Connect Link.');
      p.changed = true;
      p.addingAccount = false;
      p.addAccountOpen = false;
      p.connectLinkCopiedLabel = res.link?.accountLabel || accountLabel;
      try { await navigator.clipboard?.writeText(res.connectUrl); } catch { /* ignore */ }
      toast(`Link copied. Send it to ${p.connectLinkCopiedLabel}. It works one time.`, 'ok');
      await loadConnection(p);
    } catch (err) {
      p.addingAccount = false;
      toast(err?.message || 'Could not create Connect Link.', 'err');
      paintConnection(p, '[data-cp-aa="name"]');
    }
  };
  form?.querySelector('[data-cp-acc-link]')?.addEventListener('click', () => {
    const accountLabel = String(p.aa?.name || '').trim();
    if (!accountLabel) {
      toast('Enter a name first, for example Jake.', 'err');
      form.querySelector('[data-cp-aa="name"]')?.focus();
      return;
    }
    createAndCopyLink(accountLabel);
  });
  root.querySelectorAll('[data-cp-link-copy]').forEach((btn) => btn.addEventListener('click', async () => {
    const linkId = btn.dataset.cpLinkCopy;
    const found = (p.connectLinks || []).find((l) => l.id === linkId);
    if (!found?.connectUrl) return;
    try {
      await navigator.clipboard?.writeText(found.connectUrl);
      p.connectLinkCopiedLabel = found.accountLabel || 'them';
      toast(`Link copied. Send it to ${p.connectLinkCopiedLabel}. It works one time.`, 'ok');
      paintConnection(p);
    } catch {
      toast('Could not copy the link.', 'err');
    }
  }));
  root.querySelectorAll('[data-cp-link-cancel]').forEach((btn) => btn.addEventListener('click', async () => {
    const linkId = btn.dataset.cpLinkCancel;
    if (!linkId || p.cancellingLinkId) return;
    const found = (p.connectLinks || []).find((l) => l.id === linkId);
    p.cancellingLinkId = linkId;
    paintConnection(p);
    try {
      const res = await api(`/api/connect-links/${encodeURIComponent(linkId)}`, { method: 'DELETE' });
      p.cancellingLinkId = null;
      p.connectLinkCopiedLabel = '';
      p.changed = true;
      toast('Link cancelled.', 'ok');
      const fallback = (p.service?.accounts || []).find((a) => a.connectionId !== found?.connectionId);
      if (res?.removedAccount && found?.connectionId === p.connId && fallback) {
        await transitionToConnection(p, fallback.connectionId);
      } else {
        await loadConnection(p);
      }
    } catch (err) {
      p.cancellingLinkId = null;
      toast(err?.message || 'Could not cancel link.', 'err');
      paintConnection(p);
    }
  }));
  root.querySelectorAll('[data-cp-link-resend]').forEach((btn) => btn.addEventListener('click', () => {
    const label = btn.dataset.cpLinkResend || '';
    if (label) createAndCopyLink(label);
  }));
  root.querySelectorAll('[data-cp-acc-default]').forEach((btn) => btn.addEventListener('click', async () => {
    const id = btn.dataset.cpAccDefault;
    if (!id || p.settingDefault) return;
    p.settingDefault = true;
    paintConnection(p);
    try {
      await api(`/api/mcps/${encodeURIComponent(id)}/default-account`, { method: 'POST' });
      p.settingDefault = false;
      p.changed = true;
      toast(`${accountLabelOf(p, id) || 'This account'} is now the default for new agents.`, 'ok');
      await loadConnection(p);
    } catch (err) {
      p.settingDefault = false;
      toast(err?.message || 'Could not set default account.', 'err');
      paintConnection(p);
    }
  }));
  root.querySelectorAll('[data-cp-acc-agent]').forEach((btn) => btn.addEventListener('click', () => {
    const id = btn.dataset.cpAccAgent;
    if (id && typeof p.ctx.openAgent === 'function') {
      closeConnectionPopup({ immediate: true, quiet: true });
      p.ctx.openAgent(id, 'access');
    }
  }));
  root.querySelectorAll('[data-cp-pick]').forEach((box) => box.addEventListener('change', () => {
    if (!p.pickDraft) p.pickDraft = new Set();
    if (box.checked) p.pickDraft.add(box.dataset.cpPick);
    else p.pickDraft.delete(box.dataset.cpPick);
  }));
  root.querySelector('[data-cp-pick-skip]')?.addEventListener('click', () => {
    if (p.mcp?.connectLinkNotice) {
      api(`/api/mcps/${encodeURIComponent(p.connId)}/connect-link-notice/dismiss`, { method: 'POST', body: '{}' }).catch(() => {});
      p.mcp.connectLinkNotice = false;
      p.changed = true;
    }
    endPickAgents(p);
    paintConnection(p);
  });
  root.querySelector('[data-cp-pick-done]')?.addEventListener('click', async () => {
    const key = p.service?.key;
    if (!key || p.savingPick) return;
    p.savingPick = true;
    paintConnection(p);
    const picked = [...(p.pickDraft || [])];
    try {
      for (const id of picked) {
        const agent = p.agents.find((a) => a.id === id);
        if (!agent) continue;
        const accountChoice = { ...(agent.accountChoice || {}), [key]: p.connId };
        await api(`/api/agents/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ accountChoice }) });
      }
      if (p.mcp?.connectLinkNotice) {
        await api(`/api/mcps/${encodeURIComponent(p.connId)}/connect-link-notice/dismiss`, { method: 'POST', body: '{}' }).catch(() => {});
        p.mcp.connectLinkNotice = false;
      }
      p.savingPick = false;
      endPickAgents(p);
      p.changed = true;
      toast(picked.length ? `${picked.length} ${picked.length === 1 ? 'agent uses' : 'agents use'} ${accountLabelOf(p, p.connId) || 'this account'} now.` : 'No agent moved.', 'ok');
      await loadConnection(p);
    } catch (err) {
      p.savingPick = false;
      toast(err?.message || 'Could not save.', 'err');
      paintConnection(p);
    }
  });
}

function approvalDescOf(p) {
  const { mcp } = p;
  const connApproval = normApproval(p.ctx, mcp.approval, 'inherit');
  const effectiveApproval = getEffectiveConnApproval(p.ctx, mcp, p.policies);
  // With no rule of its own, a connection follows the Tools rules of the Vault page, which can be
  // stricter for tools that change things, can delete or carry no safety label.
  const kindRules = p.policies?.toolKinds || {};
  const kindsOn = (mode) => [
    kindRules.destructive === mode ? 'can delete' : '',
    kindRules.unmarked === mode ? 'have no safety label' : '',
    kindRules.write === mode ? 'change things' : '',
    kindRules.payment === mode ? 'move money' : '',
  ].filter(Boolean).join(' or ');
  const inheritedText = [
    modeLabel(effectiveApproval),
    ...['always_ask', 'guard']
      .filter((mode) => stricterMode(effectiveApproval, mode) !== effectiveApproval && kindsOn(mode))
      .map((mode) => `${modeLabel(mode)} for tools that ${kindsOn(mode)}`),
  ].join(', ');
  const approvalDesc = connApproval === 'inherit'
    ? `Follows the Vault page: ${inheritedText}.`
    : modeLine(connApproval);
  return approvalDesc;
}

// inline: the More view of an account on Home, which shows Other computers, Copy on Loop and Category itself.
function settingsHtml(p, { inline = false } = {}) {
  const { esc } = p.ctx;
  const { mcp, profileRecords } = p;
  const assignedProfiles = new Set((Array.isArray(mcp.profiles) ? mcp.profiles : []).filter((id) => id && id !== 'all'));
  const isStdio = getTransport(mcp) === 'stdio';
  const isLocalWorkspace = !isPersonal(p.ctx);
  const isCloudRouted = Boolean(mcp.cloudRouted);
  const currentRemoteAccess = OTHER_COMPUTERS_LEVELS.includes(mcp.remoteAccess) ? mcp.remoteAccess : 'remote_auto';
  const pageCa = computerAccountOf(p);
  const pageComputer = accountRows(p).find((a) => a.connectionId === p.connId)?.placeName || '';
  const remoteAccessDesc = otherComputersLine(currentRemoteAccess, pageComputer, { shared: pageCa ? pageCa.shared !== false : true });
  const stdioCmd = isStdio
    ? [mcp.command || '', ...(Array.isArray(mcp.args) ? mcp.args : [])].filter(Boolean).join(' ')
    : '';
  const authSummary = mcp.hasOAuth
    ? 'OAuth'
    : mcp.hasAuth
      ? (Array.isArray(mcp.headerKeys) && mcp.headerKeys.length > 0
        ? `Saved credentials (${mcp.headerKeys.join(', ')})`
        : 'Saved credentials')
      : mcp.agentLogin
        ? `Agent login in Vault (${mcp.agentLogin.origin})`
        : 'None';
  const resourceCount = Array.isArray(mcp.resources) ? mcp.resources.length : 0;
  const promptCount = Array.isArray(mcp.prompts) ? mcp.prompts.length : 0;
  const partnerSkills = Array.isArray(mcp.skills) ? mcp.skills : [];
  const skillCount = partnerSkills.length;

  return `
    <div class="cp-sec">
    <h3 class="cp-sec-t">Settings</h3>
    <div class="st-rules cp-rules">
      ${skillCount > 0 ? rule(
        esc,
        'Partner skills',
        mcp.partnerSkillsEnabled
          ? `${skillCount} ${skillCount === 1 ? 'skill' : 'skills'} enabled. Agents see only the skills their grant allows.`
          : `Off — ${skillCount} ${skillCount === 1 ? 'skill' : 'skills'} offered by this provider. Enable to let authorized agents load them.`,
        `<button type="button" class="sw ${mcp.partnerSkillsEnabled ? 'on' : ''}" role="switch" aria-checked="${Boolean(mcp.partnerSkillsEnabled)}" aria-label="Enable partner Skills for ${esc(mcp.name)}" data-cp-partner-skills><span class="sw-knob" aria-hidden="true"></span></button>`,
      ) : ''}
      ${skillCount > 0 ? `
      <div class="st-rule cp-prof-rule">
        <div class="st-rule-c">
          <div class="st-rt">Offered skills</div>
          <ul class="st-rs cp-partner-skills-list" aria-label="Partner skills offered by ${esc(mcp.name)}">
            ${partnerSkills.map((sk) => `<li><strong>${esc(sk.name || sk.slug)}</strong>${sk.description ? ` — ${esc(sk.description)}` : ''}</li>`).join('')}
          </ul>
        </div>
      </div>` : ''}
      ${inline || mcp.lent ? '' : copyOnLoopHtml(p, accountRows(p).find((a) => a.connectionId === p.connId), { page: true })}
      ${isCloudRouted ? rule(
        esc,
        'Where it runs',
        'It runs on Loop. No copy stays on this computer.',
        `<button type="button" class="btn sm" data-cp-demote ${p.demoting ? 'disabled' : ''}>${p.demoting ? 'Switching…' : 'Switch back to local'}</button>`,
      ) : ''}
      ${((isStdio && isLocalWorkspace) || pageCa) && !inline ? rule(
        esc,
        'Other computers',
        remoteAccessDesc,
        seg(esc, 'remoteAccess', OTHER_COMPUTERS_OPTIONS, currentRemoteAccess, `Other computers for ${mcp.name}`),
      ) : ''}
      ${mcp.hasAuth || mcp.hasOAuth || mcp.credential ? `<div class="cp-credential">${rule(
        esc,
        'Who can use this account',
        credentialHint(mcp.credential, p.agents),
        `<select class="ap-select" data-cp-credential aria-label="Who can use the account of ${esc(mcp.name)}">${credentialOptions(mcp.credential, p.agents, esc)}</select>`,
      )}</div>` : ''}
    ${PROJECTS_SHOWN && profileRecords.length > 0 ? `
    <div class="st-rule cp-prof-rule">
      <div class="st-rule-c"><div class="st-rt">Profiles</div><div class="st-rs">Always in General; add others.</div></div>
        <div class="pf-chips" role="group" aria-label="Profiles for ${esc(mcp.name)}">
          ${profileRecords.map((rec) => {
            const on = assignedProfiles.has(rec.id);
            return `<button type="button" class="pf-chip" data-cp-profile="${esc(rec.id)}" aria-pressed="${on}">
              <span class="pf-chip-ic" aria-hidden="true">${on ? CHECK_ICON : ''}</span>
              <span>${esc(rec.name)}</span>
            </button>`;
          }).join('')}
        </div>
      </div>` : ''}
    </div>
    ${isStdio && isLocalWorkspace && mcp.portable === false ? `
      <div class="cp-portable-card">
        <div class="cp-portable-head">
          <div>
            <div class="st-rt">Not portable yet</div>
            <div class="st-rs">${esc(mcp.nonPortableReason || 'This command points to a local path, so other computers cannot install it with one click.')}</div>
          </div>
          <button type="button" class="btn sm" data-cp-portable-toggle aria-expanded="${Boolean(p.portableOpen)}">${p.portableOpen ? 'Hide' : 'Make portable'}</button>
        </div>
        ${p.portableOpen ? `
          <form class="form-grid cp-portable-form" data-cp-portable-form>
            <div class="form-row">
              <label class="field">
                <span class="lbl">Source</span>
                <select name="source" class="ap-select">
                  <option value="npm">npm package (npx)</option>
                  <option value="pypi">Python package (uvx)</option>
                  <option value="docker">Docker image</option>
                  <option value="git">Git repository</option>
                </select>
              </label>
              <label class="field">
                <span class="lbl">Package or repository</span>
                <input type="text" name="pkg" required placeholder="@org/mcp-notes" spellcheck="false">
              </label>
            </div>
            <div class="form-row">
              <label class="field">
                <span class="lbl">Pinned version</span>
                <input type="text" name="version" required placeholder="1.2.3" spellcheck="false">
              </label>
              <label class="field">
                <span class="lbl">SHA-256 hash (optional)</span>
                <input type="text" name="sha256" placeholder="64-character hex digest" spellcheck="false">
              </label>
            </div>
            <div class="cp-signin-acts">
              <button type="submit" class="btn sm fill" ${p.savingPortable ? 'disabled' : ''}>${p.savingPortable ? 'Saving…' : 'Save portable setup'}</button>
            </div>
          </form>
        ` : ''}
      </div>
    ` : ''}
    </div>

    <div class="cp-sec cp-details">
      <h3 class="cp-sec-t">Details</h3>
      <div class="st-rt cp-desc-t">Account label</div>
      <p class="st-rs">Shown in setup, OAuth consent, and approval cards to separate accounts (for example Personal or Work).</p>
      <form class="drawer-desc-form cp-desc-form" data-cp-account-form>
        <input
          type="text"
          name="accountLabel"
          maxlength="60"
          value="${esc(mcp.accountLabel || '')}"
          placeholder="e.g. Work or Personal"
          aria-label="Account label for ${esc(mcp.name)}"
        >
        <button type="submit" class="btn sm" ${p.savingAccountLabel ? 'disabled' : ''}>${p.savingAccountLabel ? 'Saving…' : 'Save'}</button>
      </form>
      <div class="st-rt cp-desc-t">Description</div>
      <p class="st-rs">What agents see about this connection.</p>
      <form class="drawer-desc-form cp-desc-form" data-cp-desc-form>
        <input
          type="text"
          name="description"
          maxlength="500"
          value="${esc(mcp.description || '')}"
          placeholder="e.g. Issue tracker and project planning"
          aria-label="Description for ${esc(mcp.name)}"
        >
        <button type="submit" class="btn sm" ${p.savingDesc ? 'disabled' : ''}>${p.savingDesc ? 'Saving…' : 'Save'}</button>
      </form>
      <dl class="cp-meta">
        <div class="cp-meta-row">
          <dt>Tool prefix</dt>
          <dd><code class="inline-code">${esc(mcp.id)}__</code></dd>
        </div>
        ${(mcp.appSignIns || []).some((s) => s.state === 'ready') ? `
        <div class="cp-meta-row">
          <dt>Signed in to</dt>
          <dd>${esc(mcp.appSignIns.filter((s) => s.state === 'ready').map((s) => formatAppSignInName(s)).join(', '))}</dd>
        </div>` : ''}
        <div class="cp-meta-row">
          <dt>Transport</dt>
          <dd>${esc(transportLabel(mcp))}</dd>
        </div>
        ${isStdio ? `
          <div class="cp-meta-row">
            <dt>Command</dt>
            <dd class="mono">${esc(stdioCmd || '—')}</dd>
          </div>
          ${mcp.cwd ? `
            <div class="cp-meta-row">
              <dt>Working dir</dt>
              <dd class="mono">${esc(mcp.cwd)}</dd>
            </div>
          ` : ''}
        ` : `
          <div class="cp-meta-row">
            <dt>${mcp.lent ? 'Account' : 'Server URL'}</dt>
            <dd ${mcp.lent ? '' : 'class="mono"'}>${mcp.lent ? `${esc(mcp.lentOwner || 'The owner')} lends it. ${esc(mcp.lentOwner || 'The owner')}’s approval rules apply too, and their Activity shows what your agents do with it.` : esc(mcp.url || '—')}</dd>
          </div>
        `}
        <div class="cp-meta-row" ${mcp.lent ? 'hidden' : ''}>
          <dt>Auth</dt>
          <dd>
            <span>${esc(authSummary)}</span>
            ${mcp.hasOAuth && !mcp.authRequired && !mcp.tokenRejected
              ? ` <button type="button" class="ap-link cp-reauth" data-cp-oauth ${p.startingOAuth ? 'disabled' : ''}>${p.startingOAuth ? 'Starting…' : 'Re-authenticate'}</button>`
              : ''}
          </dd>
        </div>
        <div class="cp-meta-row">
          <dt>Last synced</dt>
          <dd>${esc(formatSyncTime(mcp.lastSyncAt))}</dd>
        </div>
        ${resourceCount > 0 || promptCount > 0 || skillCount > 0 ? `
          <div class="cp-meta-row">
            <dt>Extras</dt>
            <dd>${esc([
              skillCount > 0 ? `${skillCount} ${skillCount === 1 ? 'partner skill' : 'partner skills'}` : '',
              resourceCount > 0 ? `${resourceCount} ${resourceCount === 1 ? 'resource' : 'resources'}` : '',
              promptCount > 0 ? `${promptCount} ${promptCount === 1 ? 'prompt' : 'prompts'}` : '',
            ].filter(Boolean).join(' · '))}</dd>
          </div>
        ` : ''}
      </dl>
      ${apiSettingsHtml(p)}
      ${getTransport(mcp) === 'stdio' && !isPersonal(p.ctx) ? `<div class="cp-danger-row"><button type="button" class="ap-link" data-cp-uninstall ${p.uninstalling ? 'disabled' : ''}>${p.uninstalling ? 'Uninstalling…' : 'Uninstall from this computer'}</button></div>` : ''}
    </div>`;
}

// The address and headers of a REST, OpenAPI or GraphQL connection, which the owner can change here.
function apiSettingsHtml(p) {
  const { esc } = p.ctx;
  const { mcp } = p;
  if (!isApiTransportName(getTransport(mcp)) || mcp.lent) return '';
  const warnings = Array.isArray(mcp.syncWarnings) ? mcp.syncWarnings : [];
  return `
    <div class="st-rt cp-desc-t">API address and headers</div>
    <p class="st-rs">Put keys in the Vault and write them as <code class="inline-code">{{vault:KEY}}</code>, for example <code class="inline-code">Authorization: Bearer {{vault:BOAT_API_KEY}}</code>. A value shown as •••• stays as it is.</p>
    ${mcp.specUrl ? `<p class="st-rs">Spec: <span class="mono">${esc(mcp.specUrl)}</span></p>` : ''}
    <form class="form-grid cp-api-form ph-no-record ph-no-capture" data-cp-api-form>
      <label class="field">
        <span class="lbl">Base URL</span>
        <input type="url" name="url" value="${esc(mcp.url || '')}" required aria-label="API address of ${esc(mcp.name)}">
      </label>
      <label class="field">
        <span class="lbl">Headers</span>
        <textarea name="headers" class="code-input ph-no-record ph-no-capture" rows="3" spellcheck="false" placeholder="X-Api-Key: {{vault:API_KEY}}">${esc(apiHeaderLines(mcp))}</textarea>
      </label>
      <button type="submit" class="btn sm" ${p.savingApi ? 'disabled' : ''}>${p.savingApi ? 'Saving…' : 'Save'}</button>
    </form>
    ${warnings.length ? `<div role="status">${warnings.map((w) => `<div class="vd-row"><span class="vd-k">Note</span><span class="vd-v" title="${esc(w)}">${esc(w)}</span></div>`).join('')}</div>` : ''}`;
}

// `note`: one line under the question, for example where the account stays.
function removeHtml(p, title = 'Remove connection?', note = '') {
  const { esc } = p.ctx;
  const { mcp } = p;
  if (!p.confirmRemove) return '';
  return `
    <div class="vd-row" role="alertdialog" aria-label="Remove ${esc(mcp.name)}">
      <span class="vd-k ap-inst-err">${esc(title)}</span>
      <span class="vd-v"></span>
      <button type="button" class="vd-act" data-cp-remove-cancel ${p.removing ? 'disabled' : ''}>Cancel</button>
      <button type="button" class="vd-act is-no" data-cp-remove-confirm ${p.removing ? 'disabled' : ''}>${p.removing ? 'Removing…' : 'Remove'}</button>
    </div>${note ? `<p class="vd-note cp-remove-note">${esc(note)}</p>` : ''}`;
}

function toolsPaneHtml(p, counts) {
  const { esc } = p.ctx;
  const { mcp } = p;
  const tools = Array.isArray(mcp.tools) ? mcp.tools : [];
  return `
    <div class="cp-tools-h">
      <span class="cp-count" data-cp-tools-sub>${esc(counts.enabled)} of ${esc(counts.total)} on</span>
      ${mcp.readiness?.action === 'sign_in' ? '' : `<button type="button" class="ap-link cp-refresh" data-cp-sync title="Ask the server for its latest tools" ${p.syncing ? 'disabled' : ''}>${p.syncing ? 'Refreshing…' : 'Refresh'}</button>`}
    </div>
    ${readOnlyPresetHtml(mcp, esc)}
    ${tools.length > 0 ? `
      <div class="cp-tool-bar">
        <input
          type="search"
          id="cp-tool-q"
          class="cp-tool-search"
          value="${esc(p.toolQuery)}"
          placeholder="Search tools by name or description…"
          aria-label="Search tools on ${esc(mcp.name)}"
          autocomplete="off"
        >
      </div>
    ` : ''}
    <div id="cp-tool-list-wrap">${toolsListHtml(p, counts)}</div>`;
}

function testerHtml(esc, t, tester) {
  return `
              <div class="tool-tester cp-tool-test">
                ${renderSchemaHints(esc, t.inputSchema)}
                <label class="field">
                  <span class="lbl">Arguments (JSON)</span>
                  <textarea
                    class="code-input ph-no-record ph-no-capture"
                    rows="3"
                    data-cp-tester-args="${esc(t.name)}"
                    spellcheck="false"
                  >${esc(tester.argsText)}</textarea>
                </label>
                <div class="tester-bar">
                  <button
                    type="button"
                    class="btn sm fill"
                    data-cp-run-tool="${esc(t.name)}"
                    ${tester.running ? 'disabled' : ''}
                  >${tester.running ? 'Running…' : 'Run'}</button>
                  <button
                    type="button"
                    class="btn sm ghost"
                    data-cp-reset-tester="${esc(t.name)}"
                    ${tester.running ? 'disabled' : ''}
                  >Reset {}</button>
                </div>
                ${tester.output !== null ? `
                  <div class="tester-out">
                    <div class="drawer-title">
                      <span>Output</span>
                      ${tester.isError ? '<span class="ap-inst-err">Error</span>' : '<span class="ap-st is-ok">OK</span>'}
                    </div>
                    <pre class="code mini">${esc(tester.output)}</pre>
                  </div>
                ` : ''}
              </div>
  `;
}

function toolsListHtml(p, counts) {
  const { esc } = p.ctx;
  const { mcp } = p;
  const tools = Array.isArray(mcp.tools) ? mcp.tools : [];
  if (tools.length === 0) {
    const emptyText = mcp.readiness?.nextStep || 'Refresh tools to check again.';
    return `<p class="ap-empty">${esc(emptyText)}</p>`;
  }

  const tokens = String(p.toolQuery || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
  const filtered = tokens.length === 0
    ? tools
    : tools.filter((t) => {
      const hay = `${t.name || ''} ${t.description || ''}`.toLowerCase();
      return tokens.every((tok) => hay.includes(tok));
    });

  if (p.inline) return inlineToolsHtml(p, counts, tools, filtered);

  if (filtered.length === 0) {
    return `
      <div class="cp-empty">
        <p class="ap-empty">No tools match “${esc(p.toolQuery.trim())}”.</p>
        <button type="button" class="btn sm ghost" data-cp-clear-search>Clear search</button>
      </div>`;
  }

  const pinnedSet = pinnedSetOf(p.ctx, mcp);
  return `
    <div class="tool-list cp-tool-list">
      ${filtered.map((t) => {
        const isEnabled = !counts.disabledSet.has(t.name) && t.enabled !== false;
        const isPinned = Boolean(t.pinned || pinnedSet.has(t.name));
        const tester = p.openTesters.get(t.name);
        const toolKey = `${mcp.id}__${t.name}`;
        const toolOverride = normApproval(p.ctx, p.toolApprovals?.[toolKey], 'inherit');
        const isDestructive = t.annotations?.destructiveHint === true;

        return `
          <div class="tool-item cp-tool-item ${isEnabled ? '' : 'off'}">
            <div class="cp-il-t${isEnabled ? '' : ' is-off'}">
              <span class="cp-il-name" title="${esc(t.description || toolKey)}">
                <span class="mono">${esc(t.name)}</span>
                ${isDestructive ? '<span class="cp-il-tag">deletes</span>' : ''}
              </span>
              <button
                type="button"
                class="cp-il-a"
                data-cp-tool-pin="${esc(t.name)}"
                data-pinned="${isPinned ? 'true' : 'false'}"
                aria-pressed="${isPinned}"
                title="Pin this tool so it is exposed directly in Search-first mode."
              >${isPinned ? 'Pinned' : 'Pin'}</button>
              ${toolRuleHtml(p, t, toolOverride)}
              <button
                type="button"
                class="cp-il-a"
                data-cp-tool-test="${esc(t.name)}"
                aria-expanded="${Boolean(tester)}"
              >${tester ? 'Close' : 'Test'}</button>
              <button
                type="button"
                class="sw ${isEnabled ? 'on' : ''}"
                role="switch"
                aria-checked="${isEnabled}"
                aria-label="Enable tool ${esc(t.name)}"
                data-cp-tool-toggle="${esc(t.name)}"
              ><span class="sw-knob" aria-hidden="true"></span></button>
            </div>

            ${tester ? testerHtml(esc, t, tester) : ''}
          </div>`;
      }).join('')}
    </div>`;
}

function updateToolsListOnly(p, focusSelector = null) {
  const wrap = p.el.querySelector('#cp-tool-list-wrap');
  if (!wrap) {
    paintConnection(p, focusSelector);
    return;
  }
  const counts = toolCountsOf(p.ctx, p.mcp);
  wrap.innerHTML = toolsListHtml(p, counts);
  const sub = p.el.querySelector('[data-cp-tools-sub]');
  if (sub) sub.textContent = `${counts.enabled} of ${counts.total} on`;
  paintStatus(p);
  bindToolsList(p);
  if (focusSelector) p.el.querySelector(focusSelector)?.focus();
}

function paintStatus(p) {
  const statusEl = p.el.querySelector('.cp-st');
  if (statusEl) {
    const status = pageStatus(p, toolCountsOf(p.ctx, p.mcp));
    statusEl.className = `ap-st cp-st ${STATUS_CLS[status.cls] || ''}`;
    statusEl.innerHTML = `${status.cls ? '<i aria-hidden="true"></i>' : ''}${p.ctx.esc(status.text)}`;
  }
}

async function loadHubAlternatives(p) {
  const { api } = p.ctx;
  const mcp = p.mcp;
  if (!mcp || mcp.hubProvider || getTransport(mcp) === 'hub' || getTransport(mcp) === 'stdio') return;
  if (!mcp.signInBroken && !mcp.authRequired) return;
  if (p.hubAlternativesFor === mcp.id) return;
  p.hubAlternativesFor = mcp.id;
  p.hubAlternatives = [];
  try {
    const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/hub-alternatives`);
    if (!alive(p) || p.mcp?.id !== mcp.id || p.connId !== mcp.id) return;
    const alts = Array.isArray(res?.alternatives) ? res.alternatives : [];
    p.hubAlternatives = alts;
    if (alts.length > 0) paintWhenFree(p);
  } catch {
    // Hub alternatives are optional; ignore failures.
  }
}

async function switchConnectionToHub(p, alt) {
  if (!alt || p.switchingToHub) return;
  const { api, toast } = p.ctx;
  const { mcp } = p;
  p.switchingToHub = true;
  paintConnection(p);
  try {
    const res = await api(`/api/mcps/${encodeURIComponent(alt.parentConnectionId)}/hub/extract`, {
      method: 'POST',
      body: JSON.stringify({
        app: alt.app,
        name: mcp.name || alt.appName,
        authorize: Boolean(alt.supportsOAuth && !alt.connected),
        replaceConnectionId: mcp.id,
      }),
    });
    if (!alive(p)) return;
    p.switchingToHub = false;
    p.changed = true;
    p.hubAlternatives = [];
    p.hubAlternativesFor = null;
    p.repairChoice = null;
    p.credOpen = false;
    if (res?.signInUrl) {
      window.open(safeAuthorizeUrl(res.signInUrl), '_blank', 'noopener');
      toast(`Opened ${alt.hubName} sign-in in a new tab.`, 'ok');
    } else {
      toast(`Switched ${mcp.name || alt.appName} to ${alt.hubName}.`, 'ok');
    }
    if (res?.mcp?.id) {
      await transitionToConnection(p, res.mcp.id);
    } else {
      await loadConnection(p);
    }
  } catch (err) {
    if (!alive(p)) return;
    p.switchingToHub = false;
    toast(err?.message || `Could not switch to ${alt.hubName}.`, 'err');
    paintConnection(p);
  }
}

async function startConnectionOAuth(p, { clientId = '', clientSecret = '' } = {}) {
  const { api, toast } = p.ctx;
  const { mcp } = p;
  p.startingOAuth = true;
  paintConnection(p);
  try {
    const init = { method: 'POST' };
    if (clientId) {
      init.body = JSON.stringify({
        clientId,
        ...(clientSecret ? { clientSecret } : {}),
      });
    }
    const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/oauth/start`, init);
    if (!alive(p)) return;
    const target = safeAuthorizeUrl(res.authorizeUrl);
    location.href = target.href;
  } catch (err) {
    if (!alive(p)) return;
    p.startingOAuth = false;
    if (!clientId && err?.data?.signInBroken) {
      p.mcp.signInBroken = err.data.detail || err.message || 'Sign-in needs input.';
      p.authModeHint = err.data.authModeHint || null;
      p.credTab = defaultCredTab(p.mcp, p.authModeHint);
      p.credOpen = true;
      p.changed = true;
      await loadConnection(p); // re-read the persisted sign-in failure and recovery action
      return;
    }
    toast(err.message || 'Could not start sign-in.', 'err');
    paintConnection(p);
  }
}

async function syncConnection(p) {
  const { api, toast } = p.ctx;
  const { mcp } = p;
  if (p.syncing) return;
  p.syncing = true;
  paintConnection(p);
  try {
    const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/sync`, { method: 'POST' });
    if (!alive(p)) return;
    if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
    p.changed = true;
    p.syncing = false;
    if (p.mcp.readiness?.ready) p.oauthResult = null;
    if (p.mcp.tokenRejected) {
      toast('Token was rejected by this server.', 'err');
    } else if (p.mcp.lastError) {
      toast(p.mcp.lastError, 'err');
    } else {
      const counts = toolCountsOf(p.ctx, p.mcp);
      toast(`Synced ${counts.total} ${counts.total === 1 ? 'tool' : 'tools'}.`, 'ok');
    }
    paintConnection(p);
  } catch (err) {
    if (!alive(p)) return;
    p.syncing = false;
    toast(err.message || 'Could not sync connection.', 'err');
    paintConnection(p);
  }
}

function bindConnection(p) {
  const { api, toast, openLogoDialog, copyText } = p.ctx;
  const { mcp } = p;
  const el = p.el;
  bindAccounts(p);
  bindAccountExtras(p);

  // Hub parent & extracted child navigation / extraction actions
  el.querySelectorAll('[data-cp-hub-open]').forEach((btn) => btn.addEventListener('click', () => {
    const targetId = btn.dataset.cpHubOpen;
    if (targetId && targetId !== p.connId) transitionToConnection(p, targetId);
  }));
  const hubQueryInput = el.querySelector('[data-cp-hub-query]');
  hubQueryInput?.addEventListener('input', (e) => {
    if (!p.hubApps) p.hubApps = { loaded: false, loading: false, query: '', apps: [], extractedChildren: [], error: '', busyApp: '', maxCostUsd: '' };
    p.hubApps.query = e.currentTarget.value;
  });
  hubQueryInput?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      loadHubApps(p, hubQueryInput.value);
    }
  });
  el.querySelector('[data-cp-hub-maxcost]')?.addEventListener('input', (e) => {
    if (!p.hubApps) p.hubApps = { loaded: false, loading: false, query: '', apps: [], extractedChildren: [], error: '', busyApp: '', maxCostUsd: '' };
    p.hubApps.maxCostUsd = e.currentTarget.value;
  });
  el.querySelector('[data-cp-hub-search]')?.addEventListener('click', () => {
    loadHubApps(p, hubQueryInput?.value || '');
  });
  el.querySelectorAll('[data-cp-hub-auth]').forEach((btn) => btn.addEventListener('click', async () => {
    const appSlug = btn.dataset.cpHubAuth;
    if (!appSlug) return;
    if (!p.hubApps) p.hubApps = { loaded: true, loading: false, query: '', apps: [], extractedChildren: [], error: '', busyApp: '', maxCostUsd: '' };
    p.hubApps.busyApp = appSlug;
    paintConnection(p);
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/hub/apps/${encodeURIComponent(appSlug)}/authorize`, {
        method: 'POST',
        body: '{}',
      });
      if (!alive(p)) return;
      p.hubApps.busyApp = '';
      if (res?.signInUrl) {
        window.open(safeAuthorizeUrl(res.signInUrl), '_blank', 'noopener');
        toast('Opened sign-in page in a new tab.', 'ok');
      } else {
        toast('No sign-in link returned.', 'err');
      }
      paintConnection(p);
    } catch (err) {
      if (!alive(p)) return;
      p.hubApps.busyApp = '';
      toast(err?.message || 'Could not start app sign-in.', 'err');
      paintConnection(p);
    }
  }));
  el.querySelectorAll('[data-cp-hub-extract]').forEach((btn) => btn.addEventListener('click', async () => {
    const appSlug = btn.dataset.cpHubExtract;
    const appName = btn.dataset.cpHubName || appSlug;
    const accountId = btn.dataset.cpHubAccount || '';
    const accountLabel = btn.dataset.cpHubLabel || '';
    if (!appSlug) return;
    if (!p.hubApps) p.hubApps = { loaded: true, loading: false, query: '', apps: [], extractedChildren: [], error: '', busyApp: '', maxCostUsd: '' };
    p.hubApps.busyApp = appSlug;
    paintConnection(p);
    try {
      const maxCostUsd = p.hubApps.maxCostUsd ? Number(p.hubApps.maxCostUsd) : undefined;
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/hub/extract`, {
        method: 'POST',
        body: JSON.stringify({
          app: appSlug,
          name: appName,
          ...(accountId ? { accountId } : {}),
          ...(accountLabel ? { accountLabel } : {}),
          ...(Number.isFinite(maxCostUsd) && maxCostUsd > 0 ? { maxCostUsd } : {}),
        }),
      });
      if (!alive(p)) return;
      p.hubApps.busyApp = '';
      p.changed = true;
      toast(res?.alreadyExists ? `${appName} is already in Loop.` : `Added ${appName} to Loop.`, 'ok');
      if (res?.mcp?.id) {
        await transitionToConnection(p, res.mcp.id);
      } else {
        await loadHubApps(p, p.hubApps.query || '');
      }
    } catch (err) {
      if (!alive(p)) return;
      p.hubApps.busyApp = '';
      toast(err?.message || 'Could not extract app.', 'err');
      paintConnection(p);
    }
  }));

  el.querySelectorAll('[data-cp-app-signin]').forEach((link) => {
    const sign = (mcp.appSignIns || []).find((s) => s.id === link.dataset.cpAppSignin);
    try { safeAuthorizeUrl(sign?.url); } catch { link.removeAttribute('href'); }
    // The browser follows the link itself; Loop only notes that the owner opened it.
    link.addEventListener('click', () => {
      api(`/api/mcps/${encodeURIComponent(mcp.id)}/app-sign-ins/${encodeURIComponent(sign.id)}/open`, { method: 'POST', body: '{}' })
        .then(() => { sign.opened = true; })
        .catch(() => { sign.url = null; })
        .finally(() => { p.changed = true; if (alive(p)) paintConnection(p); });
    });
  });
  // A link that ended: read the connection again. A call of the agent that asks again brings a new link here.
  el.querySelectorAll('[data-cp-app-ask-again]').forEach((btn) => btn.addEventListener('click', async () => {
    btn.disabled = true;
    const id = btn.dataset.cpAppAskAgain;
    const before = (mcp.appSignIns || []).find((s) => s.id === id);
    const name = (before && formatAppSignInName(before)) || mcp.name;
    try {
      await loadConnection(p);
      if (!alive(p)) return;
      const fresh = (p.mcp?.appSignIns || []).find((s) => s.id === id && s.state === 'open' && s.url);
      if (fresh) toast(`A new sign-in link for ${name} is ready.`, 'ok');
      else toast(`No new link yet. Ask your agent to repeat its last ${name} call; the new link shows here.`);
    } catch (err) {
      btn.disabled = false;
      toast(err?.message || 'Could not check for a new link.', 'err');
    }
  }));
  el.querySelectorAll('[data-cp-app-remove]').forEach((btn) => btn.addEventListener('click', async () => {
    btn.disabled = true;
    try {
      await api(`/api/mcps/${encodeURIComponent(mcp.id)}/app-sign-ins/${encodeURIComponent(btn.dataset.cpAppRemove)}`, { method: 'DELETE' });
      mcp.appSignIns = (mcp.appSignIns || []).filter((s) => s.id !== btn.dataset.cpAppRemove);
      p.changed = true;
      if (alive(p)) paintConnection(p);
    } catch (err) {
      btn.disabled = false;
      toast(err.message || 'Could not remove it.', 'err');
    }
  }));

  el.querySelector('[data-cp-copy-handoff]')?.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(mcp.readiness.handoff); toast('Repair request copied.', 'ok'); }
    catch { toast('Select and copy the repair request shown above.', 'err'); }
  });

  el.querySelector('[data-cp-apply-read-only]')?.addEventListener('click', async ({currentTarget}) => {
    currentTarget.disabled = true;
    let changed = 0;
    try {
      for (const toolName of readOnlyPresetTargets(mcp)) {
        if (!alive(p)) break;
        await api(`/api/mcps/${encodeURIComponent(mcp.id)}/tools/toggle`, { method: 'POST', body: JSON.stringify({toolName, enabled:false}) });
        changed++;
        p.changed = true;
      }
      if (alive(p)) toast(`Turned off ${changed} tools.`, 'ok');
    } catch { toast(`Stopped after turning off ${changed} tools. Review the remaining tools.`, 'err'); }
    if (alive(p)) await loadConnection(p);
  });

  // Refresh / Try again
  el.querySelectorAll('[data-cp-sync]').forEach((btn) => {
    btn.addEventListener('click', () => syncConnection(p));
  });

  el.querySelector('[data-cp-logo]')?.addEventListener('click', () => {
    if (typeof openLogoDialog !== 'function') return;
    openLogoDialog(mcp, () => {
      if (!alive(p)) return;
      p.changed = true;
      toast('Logo updated.', 'ok');
      loadConnection(p);
    });
  });

  el.querySelector('[data-cp-uninstall]')?.addEventListener('click', async () => {
    if (p.uninstalling) return;
    const ok = await confirmDialog({
      title: `Uninstall "${mcp.name}"?`,
      message: 'Removes it from this computer. Your saved setup stays in Loop, ready to install again.',
      confirmLabel: 'Uninstall',
      danger: true,
    });
    if (!ok) return;
    p.uninstalling = true;
    paintConnection(p);
    try {
      const setupId = mcp.toolSetupId || mcp.id;
      await api(`/api/local/tool-setups/${encodeURIComponent(setupId)}/uninstall`, { method: 'POST', body: '{}' });
      if (!alive(p)) return;
      p.changed = true;
      toast(`Uninstalled "${mcp.name}" from this computer.`, 'ok');
      closeConnectionPopup();
    } catch (err) {
      if (!alive(p)) return;
      p.uninstalling = false;
      toast(err.message || 'Could not uninstall from this computer.', 'err');
      paintConnection(p);
    }
  });

  el.querySelector('[data-cp-demote]')?.addEventListener('click', async () => {
    if (p.demoting) return;
    p.demoting = true;
    paintConnection(p);
    try {
      await api(`/api/local/mcps/${encodeURIComponent(mcp.id)}/demote`, { method: 'POST', body: '{}' });
      if (!alive(p)) return;
      p.changed = true;
      toast(`Switched "${mcp.name}" back to this computer.`, 'ok');
      await loadConnection(p);
    } catch (err) {
      if (!alive(p)) return;
      p.demoting = false;
      toast(err.message || 'Could not switch back to local.', 'err');
      paintConnection(p);
    }
  });

  el.querySelectorAll('[data-cp-field="remoteAccess"] [data-val]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (btn.getAttribute('aria-pressed') === 'true') return;
      const prev = mcp.remoteAccess || 'remote_auto';
      const next = btn.dataset.val;
      const ca = computerAccountOf(p);
      p.mcp.remoteAccess = next;
      paintConnection(p, `[data-cp-field="remoteAccess"] [data-val="${CSS.escape(next)}"]`);
      try {
        // An account of a computer: the Loop that keeps the records of the computers saves the level.
        const res = ca
          ? await api(`/api/connect/devices/${encodeURIComponent(ca.deviceId)}/accounts/${encodeURIComponent(ca.connId)}`, {
              method: 'PATCH',
              body: JSON.stringify({ remoteAccess: next }),
            })
          : await api(`/api/local/mcps/${encodeURIComponent(mcp.id)}/remote-access`, {
              method: 'PATCH',
              body: JSON.stringify({ remoteAccess: next }),
            });
        if (!alive(p)) return;
        p.mcp.remoteAccess = res?.connection?.remoteAccess || res?.remoteAccess || next;
        p.changed = true;
        toast(`Other computers: ${OTHER_COMPUTERS_OPTIONS.find(([id]) => id === p.mcp.remoteAccess)?.[1] || 'saved'}.`, 'ok');
        paintConnection(p, `[data-cp-field="remoteAccess"] [data-val="${CSS.escape(p.mcp.remoteAccess)}"]`);
      } catch (err) {
        if (!alive(p)) return;
        p.mcp.remoteAccess = prev;
        toast(err.message || 'Loop could not save this.', 'err');
        paintConnection(p, `[data-cp-field="remoteAccess"] [data-val="${CSS.escape(prev)}"]`);
      }
    });
  });

  el.querySelector('[data-cp-portable-toggle]')?.addEventListener('click', () => {
    p.portableOpen = !p.portableOpen;
    paintConnection(p, p.portableOpen ? '[data-cp-portable-form] input[name="pkg"]' : '[data-cp-portable-toggle]');
  });

  el.querySelector('[data-cp-portable-form]')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (p.savingPortable) return;
    const form = e.currentTarget;
    const fd = new FormData(form);
    const source = String(fd.get('source') || 'npm');
    const pkg = String(fd.get('pkg') || '').trim();
    const version = String(fd.get('version') || '').trim();
    const sha256 = String(fd.get('sha256') || '').trim();
    if (!pkg || !version) return;
    p.savingPortable = true;
    paintConnection(p);
    try {
      await api(`/api/local/mcps/${encodeURIComponent(mcp.id)}/make-portable`, {
        method: 'POST',
        body: JSON.stringify({
          installSpec: {
            source,
            package: pkg,
            version,
            ...(sha256 ? { sha256 } : {}),
            command: source === 'npm' ? 'npx' : source === 'pypi' ? 'uvx' : source === 'docker' ? 'docker' : (mcp.command || 'node'),
            args: source === 'npm' ? ['-y', `${pkg}@${version}`] : source === 'pypi' ? [`${pkg}==${version}`] : Array.isArray(mcp.args) ? mcp.args : [],
          },
        }),
      });
      if (!alive(p)) return;
      p.portableOpen = false;
      p.savingPortable = false;
      p.changed = true;
      toast(`Saved portable setup for "${mcp.name}".`, 'ok');
      await loadConnection(p);
    } catch (err) {
      if (!alive(p)) return;
      p.savingPortable = false;
      toast(err.message || 'Could not save portable setup.', 'err');
      paintConnection(p);
    }
  });

  el.querySelector('[data-cp-remove]')?.addEventListener('click', () => {
    p.confirmRemove = true;
    paintConnection(p, '[data-cp-remove-cancel]');
  });

  el.querySelector('[data-cp-remove-cancel]')?.addEventListener('click', () => {
    p.confirmRemove = false;
    paintConnection(p, '[data-cp-remove]');
  });

  el.querySelector('[data-cp-remove-confirm]')?.addEventListener('click', async () => {
    if (p.removing) return;
    p.removing = true;
    paintConnection(p);
    try {
      // On Home, the other accounts of the connection stay open in the same row.
      const nextAcc = p.inline ? accountRows(p).find((a) => a.connectionId !== mcp.id) : null;
      await api(`/api/mcps/${encodeURIComponent(mcp.id)}`, { method: 'DELETE' });
      if (!alive(p)) return;
      p.changed = true;
      toast(`Removed "${accountLabelOf(p, mcp.id) || mcp.name}" from Loop.`, 'ok');
      if (nextAcc) {
        await transitionToConnection(p, nextAcc.connectionId);
        return;
      }
      closeConnectionPopup();
    } catch (err) {
      if (!alive(p)) return;
      p.removing = false;
      toast(err.message || 'Could not remove connection.', 'err');
      paintConnection(p);
    }
  });

  // Repair view (repair=1): switch to a connected hub, retry OAuth, use an API key, or remove.
  el.querySelectorAll('[data-cp-repair-hub]').forEach((btn) => btn.addEventListener('click', () => {
    const topHubAlt = Array.isArray(p.hubAlternatives) ? p.hubAlternatives[0] : null;
    if (topHubAlt) switchConnectionToHub(p, topHubAlt);
  }));
  el.querySelector('[data-cp-repair-retry]')?.addEventListener('click', () => {
    startConnectionOAuth(p);
  });
  el.querySelector('[data-cp-repair-key]')?.addEventListener('click', () => {
    p.repairChoice = 'key';
    p.credTab = 'api_key';
    p.credOpen = true;
    paintConnection(p, credFocusSelector('api_key'));
  });
  el.querySelector('[data-cp-repair-remove]')?.addEventListener('click', () => {
    p.confirmRemove = true;
    paintConnection(p, '[data-cp-remove-cancel]');
  });
  el.querySelector('[data-cp-repair-more]')?.addEventListener('click', () => {
    p.repairTabs = true;
    paintConnection(p, '[data-cp-cred-tab="api_key"]');
  });

  // "Turn on and allow <agent>" (forAgent link): one owner click, one owner call.
  el.querySelector('[data-cp-enable-for-agent]')?.addEventListener('click', async () => {
    const plan = forAgentPlan(p);
    if (!plan || p.enablingForAgent) return;
    p.enablingForAgent = true;
    paintConnection(p);
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/enable-for-agent`, {
        method: 'POST',
        body: JSON.stringify({ agentId: plan.agent.id }),
      });
      if (!alive(p)) return;
      p.enablingForAgent = false;
      p.forAgentDone = true;
      p.changed = true;
      if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
      const name = plan.agent.name || plan.agent.id;
      if (res?.agentCanUse === false) {
        const svcKey = p.service?.key || mcp.serviceKey || '';
        const setToNone = usesNoAccount((p.service?.agents || []).find((x) => x.id === plan.agent.id))
          || (Boolean(svcKey) && plan.agent.accountChoice?.[svcKey] === NO_ACCOUNT);
        const why = res.blockedBy === 'account_choice' && setToNone ? 'account_none' : res.blockedBy;
        toast(`Done, but ${name} still cannot use ${mcp.name}: ${BLOCKED_BY_TEXT[why] || 'its access settings keep it out'}.`, 'err');
      } else {
        toast(`${name} can use ${mcp.name} now.`, 'ok');
      }
      await loadConnection(p);
    } catch (err) {
      if (!alive(p)) return;
      p.enablingForAgent = false;
      toast(err.message || 'Could not turn it on for this agent.', 'err');
      paintConnection(p);
    }
  });

  // Dismiss OAuth error banner
  el.querySelector('[data-cp-dismiss-oauth-err]')?.addEventListener('click', () => {
    p.oauthError = '';
    paintConnection(p);
  });

  // OAuth Sign in / Re-auth (instant redirect)
  el.querySelectorAll('[data-cp-oauth]').forEach((btn) => {
    btn.addEventListener('click', () => startConnectionOAuth(p));
  });

  // Open / switch / close credentials & agent-login input panel
  el.querySelectorAll('[data-cp-open-creds]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetTab = btn.dataset.cpOpenCreds || defaultCredTab(mcp, p.authModeHint);
      p.credTab = targetTab;
      p.credOpen = true;
      paintConnection(p, credFocusSelector(targetTab));
    });
  });
  el.querySelector('[data-cp-edit-login]')?.addEventListener('click', () => {
    p.credTab = 'agent_login';
    p.credOpen = true;
    paintConnection(p, credFocusSelector('agent_login'));
  });
  el.querySelector('[data-cp-close-creds]')?.addEventListener('click', () => {
    p.credOpen = false;
    paintConnection(p);
  });

  el.querySelectorAll('[data-cp-cred-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset.cpCredTab;
      if (!next || next === p.credTab) return;
      p.credTab = next;
      paintConnection(p, credFocusSelector(next));
    });
  });
  wireTablistKeys(el, '[data-cp-cred-tab]', (tabBtn) => {
    const next = tabBtn.dataset.cpCredTab;
    if (!next || next === p.credTab) return;
    p.credTab = next;
    paintConnection(p, `[data-cp-cred-tab="${CSS.escape(next)}"]`);
  });

  // API key / custom header form
  const keyForm = el.querySelector('[data-cp-key-form]');
  if (keyForm) {
    keyForm.addEventListener('input', (e) => {
      if (!p.credDraft) return;
      if (e.target?.name === 'token') p.credDraft.token = e.target.value;
      if (e.target?.name === 'customHeader') p.credDraft.customHeader = e.target.value;
    });
    keyForm.addEventListener('change', (e) => {
      if (e.target?.name === 'headerMode' && p.credDraft) {
        p.credDraft.headerMode = e.target.value;
        paintConnection(p, e.target.value === 'custom' ? '[data-cp-key-form] input[name="customHeader"]' : '[data-cp-key-form] input[name="token"]');
      }
    });
    keyForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (p.savingKey) return;
      const token = String(keyForm.querySelector('input[name="token"]')?.value || '').trim();
      if (!token) return;
      const mode = p.credDraft?.headerMode || 'bearer';
      const customHeader = String(keyForm.querySelector('input[name="customHeader"]')?.value || p.credDraft?.customHeader || '').trim();
      let patchBody;
      if (mode === 'bearer') {
        patchBody = { token };
      } else {
        const headerName = mode === 'custom' ? customHeader : mode;
        if (!headerName || /[\r\n:\s]/.test(headerName)) {
          toast('Enter a valid header name (e.g. X-Api-Key).', 'err');
          return;
        }
        // Only this header changes: the connection's other headers stay as they are.
        patchBody = { headersPatch: { [headerName]: token } };
      }
      p.savingKey = true;
      paintConnection(p);
      try {
        await sendWithKeyMoveConfirm(
          (b) => api(`/api/mcps/${encodeURIComponent(mcp.id)}`, { method: 'PATCH', body: JSON.stringify(b) }),
          patchBody,
        );
        if (!alive(p)) return;
        const syncRes = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/sync`, { method: 'POST' });
        if (!alive(p)) return;
        if (syncRes?.mcp) p.mcp = mergeMcp(p.mcp, syncRes.mcp);
        p.changed = true;
        if (p.mcp.tokenRejected) {
          toast('That key was rejected by the server.', 'err');
        } else if (p.mcp.authRequired) {
          toast('Server still requested sign-in. Check the key or header name.', 'err');
        } else if (p.mcp.lastError) {
          toast(p.mcp.lastError, 'err');
        } else {
          if (p.credDraft) p.credDraft.token = '';
          p.credOpen = false;
          const counts = toolCountsOf(p.ctx, p.mcp);
          toast(`Connected${counts.total ? ` — ${counts.total} ${counts.total === 1 ? 'tool' : 'tools'} ready.` : '.'}`, 'ok');
        }
      } catch (err) {
        if (!alive(p)) return;
        toast(err.message || 'Could not save credentials.', 'err');
      } finally {
        if (alive(p)) {
          p.savingKey = false;
          paintConnection(p);
        }
      }
    });
  }

  // Agent login form (saved encrypted in Vault, bound to https origin, shared with selected agents)
  const loginForm = el.querySelector('[data-cp-login-form]');
  if (loginForm) {
    loginForm.addEventListener('input', (e) => {
      if (!p.credDraft) return;
      if (e.target?.name === 'origin') p.credDraft.origin = e.target.value;
      if (e.target?.name === 'username') p.credDraft.username = e.target.value;
      if (e.target?.name === 'password') p.credDraft.password = e.target.value;
    });
    loginForm.querySelectorAll('[data-cp-login-agent]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const aid = btn.dataset.cpLoginAgent;
        if (!aid || !p.credDraft) return;
        if (!(p.credDraft.agentIds instanceof Set)) p.credDraft.agentIds = new Set();
        if (p.credDraft.agentIds.has(aid)) p.credDraft.agentIds.delete(aid);
        else p.credDraft.agentIds.add(aid);
        paintConnection(p, `[data-cp-login-agent="${CSS.escape(aid)}"]`);
      });
    });
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (p.savingLogin) return;
      const origin = String(loginForm.querySelector('input[name="origin"]')?.value || '').trim();
      const username = String(loginForm.querySelector('input[name="username"]')?.value || '').trim();
      const password = String(loginForm.querySelector('input[name="password"]')?.value || '');
      if (!origin || !password) return;
      const agentIds = p.credDraft?.agentIds instanceof Set ? [...p.credDraft.agentIds] : undefined;
      p.savingLogin = true;
      paintConnection(p);
      try {
        const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/login`, {
          method: 'POST',
          body: JSON.stringify({
            origin,
            username,
            password,
            ...(Array.isArray(agentIds) ? { agentIds } : {}),
          }),
        });
        if (!alive(p)) return;
        if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
        if (res?.login?.key && Array.isArray(p.agents)) {
          const grantedIds = new Set((res.login.sharedWith || []).map((a) => a.id));
          for (const a of p.agents) {
            if (grantedIds.has(a.id)) {
              const list = Array.isArray(a.secrets) ? a.secrets : [];
              if (!list.includes(res.login.key)) a.secrets = [...list, res.login.key];
            }
          }
        }
        if (p.credDraft) p.credDraft.password = '';
        p.credOpen = false;
        p.changed = true;
        const who = (res?.login?.sharedWith || []).map((a) => a.name).join(', ');
        toast(who ? `Login saved in Vault and shared with ${who}.` : 'Login saved in Vault.', 'ok');
      } catch (err) {
        if (!alive(p)) return;
        toast(err.message || 'Could not save login.', 'err');
      } finally {
        if (alive(p)) {
          p.savingLogin = false;
          paintConnection(p);
        }
      }
    });
  }

  // OAuth App (static Client ID + Secret -> immediate OAuth redirect)
  const oauthClientForm = el.querySelector('[data-cp-oauth-client-form]');
  if (oauthClientForm) {
    oauthClientForm.addEventListener('input', (e) => {
      if (!p.credDraft) return;
      if (e.target?.name === 'clientId') p.credDraft.clientId = e.target.value;
      if (e.target?.name === 'clientSecret') p.credDraft.clientSecret = e.target.value;
    });
    oauthClientForm.querySelector('[data-cp-copy-callback]')?.addEventListener('click', (e) => {
      const cb = e.currentTarget.dataset.cpCopyCallback || `${location.origin}/oauth/callback`;
      if (typeof copyText === 'function') copyText(cb, 'Copied callback URL.');
      else navigator.clipboard?.writeText?.(cb).then(() => toast('Copied callback URL.', 'ok')).catch(() => {});
    });
    oauthClientForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (p.startingOAuth) return;
      const clientId = String(oauthClientForm.querySelector('input[name="clientId"]')?.value || '').trim();
      const clientSecret = String(oauthClientForm.querySelector('input[name="clientSecret"]')?.value || '').trim();
      if (!clientId) return;
      await startConnectionOAuth(p, { clientId, clientSecret });
    });
  }

  el.querySelector('[data-cp-approve-name]')?.addEventListener('click', async () => {
    p.approvingName = true;
    paintConnection(p);
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/approve-name`, { method: 'POST' });
      if (!alive(p)) return;
      if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
      p.changed = true;
      toast('Name approved. Agents see it in their startup context from their next session.', 'ok');
    } catch (err) {
      if (!alive(p)) return;
      toast(err.message || 'Could not approve the name.', 'err');
    } finally {
      if (alive(p)) {
        p.approvingName = false;
        paintConnection(p);
      }
    }
  });

  // Enabled switch
  el.querySelector('[data-cp-toggle]')?.addEventListener('click', async () => {
    const prev = Boolean(mcp.enabled);
    const next = !prev;
    p.mcp.enabled = next;
    paintConnection(p, '[data-cp-toggle]');
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/toggle`, {
        method: 'POST',
        body: JSON.stringify({ enabled: next }),
      });
      if (!alive(p)) return;
      if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
      p.changed = true;
      paintConnection(p, '[data-cp-toggle]');
    } catch (err) {
      if (!alive(p)) return;
      p.mcp.enabled = prev;
      toast(err.message || 'Could not update connection.', 'err');
      paintConnection(p, '[data-cp-toggle]');
    }
  });

  // Partner Skills opt-in switch (Owner only)
  el.querySelector('[data-cp-partner-skills]')?.addEventListener('click', async () => {
    const prev = Boolean(mcp.partnerSkillsEnabled);
    const next = !prev;
    p.mcp.partnerSkillsEnabled = next;
    paintConnection(p, '[data-cp-partner-skills]');
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ partnerSkillsEnabled: next }),
      });
      if (!alive(p)) return;
      if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
      p.changed = true;
      toast(next ? 'Partner Skills enabled for this connection.' : 'Partner Skills disabled for this connection.', 'ok');
      paintConnection(p, '[data-cp-partner-skills]');
    } catch (err) {
      if (!alive(p)) return;
      p.mcp.partnerSkillsEnabled = prev;
      toast(err.message || 'Could not update partner Skills setting.', 'err');
      paintConnection(p, '[data-cp-partner-skills]');
    }
  });

  // Category select
  el.querySelector('[data-cp-credential]')?.addEventListener('change', async (e) => {
    const sel = e.currentTarget;
    const before = [...sel.options].find((o) => o.defaultSelected)?.value ?? '';
    const credential = credentialFromValue(sel.value);
    sel.disabled = true;
    try {
      const res = await saveCredential(() => el.querySelector('.cp-credential'), {
        what: `the account of ${mcp.name}`,
        passwordName: p.ctx.passwordName?.(),
        send: (password) => api(`/api/mcps/${encodeURIComponent(mcp.id)}`, {
          method: 'PATCH',
          body: JSON.stringify({ credential, ...(password ? { password } : {}) }),
        }),
      });
      if (!alive(p)) return;
      if (!res) {
        sel.value = before;
        sel.disabled = false;
        return;
      }
      const saved = res?.mcp?.credential ?? res?.credential ?? (credential ? { ...credential, holder: credential.holder || 'owner' } : null);
      if (saved) p.mcp.credential = saved;
      else delete p.mcp.credential;
      p.changed = true;
      toast('Saved who can use this account.', 'ok');
      paintConnection(p, '[data-cp-credential]');
    } catch (err) {
      if (!alive(p)) return;
      toast(err.message || 'Could not save who can use this account.', 'err');
      sel.value = before;
      sel.disabled = false;
    }
  });

  // Approval rule segmented control
  el.querySelectorAll('[data-cp-field="approval"] [data-val]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (btn.getAttribute('aria-pressed') === 'true') return;
      const prev = normApproval(p.ctx, mcp.approval, 'inherit');
      const next = btn.dataset.val;
      p.mcp.approval = next;
      paintConnection(p, `[data-cp-field="approval"] [data-val="${CSS.escape(next)}"]`);
      try {
        const res = await saveRule(() => el.querySelector('.cp-approval'), {
          what: mcp.name,
          passwordName: p.ctx.passwordName?.(),
          send: (password) => api('/api/policies', {
            method: 'PATCH',
            body: JSON.stringify({ connections: { [mcp.id]: next }, password }),
          }),
        });
        if (!alive(p)) return;
        if (!res) {
          p.mcp.approval = prev;
          paintConnection(p, `[data-cp-field="approval"] [data-val="${CSS.escape(prev)}"]`);
          return;
        }
        if (res?.policies && typeof res.policies === 'object') {
          p.policies = res.policies;
          p.toolApprovals = { ...(res.policies.tools || {}) };
        }
        const saved = res?.policies?.connections
          ? normApproval(p.ctx, res.policies.connections[mcp.id], 'inherit')
          : normApproval(p.ctx, next, 'inherit');
        p.mcp.approval = saved;
        p.changed = true;
        toast('Approval rule updated.', 'ok');
        paintConnection(p, `[data-cp-field="approval"] [data-val="${CSS.escape(saved)}"]`);
      } catch (err) {
        if (!alive(p)) return;
        p.mcp.approval = prev;
        toast(err.message || 'Could not update approval rule.', 'err');
        paintConnection(p, `[data-cp-field="approval"] [data-val="${CSS.escape(prev)}"]`);
      }
    });
  });

  // Profile chips toggle
  el.querySelectorAll('[data-cp-profile]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const profileId = btn.dataset.cpProfile;
      if (!profileId) return;
      const nextSet = new Set((Array.isArray(mcp.profiles) ? mcp.profiles : []).filter((id) => id && id !== 'all'));
      const removing = nextSet.has(profileId);
      if (removing) nextSet.delete(profileId);
      else nextSet.add(profileId);
      const nextProfiles = ['all', ...Array.from(nextSet).sort((a, b) => a.localeCompare(b))];
      btn.disabled = true;
      try {
        const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}`, {
          method: 'PATCH',
          body: JSON.stringify({ profiles: nextProfiles }),
        });
        if (!alive(p)) return;
        p.mcp = mergeMcp(p.mcp, res?.mcp || { profiles: nextProfiles });
        if (!Array.isArray(res?.mcp?.profiles)) p.mcp.profiles = nextProfiles;
        p.changed = true;
        const pName = profileNameOf(profileId, p.profileRecords);
        toast(removing ? `Removed "${mcp.name}" from ${pName}.` : `Added "${mcp.name}" to ${pName}.`, 'ok');
        paintConnection(p, `[data-cp-profile="${CSS.escape(profileId)}"]`);
      } catch (err) {
        if (!alive(p)) return;
        btn.disabled = false;
        toast(err.message || 'Could not update projects.', 'err');
      }
    });
  });

  // Account label form
  el.querySelector('[data-cp-account-form]')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (p.savingAccountLabel) return;
    const input = e.currentTarget.querySelector('input[name="accountLabel"]');
    const accountLabel = String(input?.value || '').trim();
    p.savingAccountLabel = true;
    paintConnection(p);
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ accountLabel }),
      });
      if (!alive(p)) return;
      p.mcp = mergeMcp(p.mcp, res?.mcp || { accountLabel });
      p.mcp.accountLabel = res?.mcp?.accountLabel ?? (accountLabel || '');
      p.changed = true;
      toast('Account label saved.', 'ok');
    } catch (err) {
      if (!alive(p)) return;
      toast(err.message || 'Could not save account label.', 'err');
    } finally {
      if (alive(p)) {
        p.savingAccountLabel = false;
        paintConnection(p, '[data-cp-account-form] input[name="accountLabel"]');
      }
    }
  });

  // API address and headers form (REST, OpenAPI, GraphQL)
  el.querySelector('[data-cp-api-form]')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (p.savingApi) return;
    const form = e.currentTarget;
    const url = String(form.querySelector('input[name="url"]')?.value || '').trim();
    const edited = apiHeadersPatch(mcp.apiHeaders, form.querySelector('textarea[name="headers"]')?.value || '');
    if (edited.error) {
      toast(edited.error, 'err');
      return;
    }
    const body = {
      ...(url && url !== mcp.url ? { url } : {}),
      ...(Object.keys(edited.patch).length ? { headersPatch: edited.patch } : {}),
    };
    if (!Object.keys(body).length) {
      toast('Nothing changed.', 'ok');
      return;
    }
    p.savingApi = true;
    paintConnection(p);
    try {
      // A saved key bound to the old address goes to the new one only after the owner says yes.
      const res = await sendWithKeyMoveConfirm(
        (b) => api(`/api/mcps/${encodeURIComponent(mcp.id)}`, { method: 'PATCH', body: JSON.stringify(b) }),
        body,
      );
      if (!alive(p)) return;
      if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
      const syncRes = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/sync`, { method: 'POST' }).catch(() => null);
      if (!alive(p)) return;
      if (syncRes?.mcp) p.mcp = mergeMcp(p.mcp, syncRes.mcp);
      p.changed = true;
      toast(p.mcp.lastError || (p.mcp.authRequired ? 'Saved. The API did not take the key yet.' : 'Saved.'), p.mcp.lastError || p.mcp.authRequired ? 'err' : 'ok');
    } catch (err) {
      if (!alive(p)) return;
      toast(err.message || 'Could not save the API settings.', 'err');
    } finally {
      if (alive(p)) {
        p.savingApi = false;
        paintConnection(p, '[data-cp-api-form] input[name="url"]');
      }
    }
  });

  // Description form
  el.querySelector('[data-cp-desc-form]')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (p.savingDesc) return;
    const input = e.currentTarget.querySelector('input[name="description"]');
    const description = String(input?.value || '').trim();
    p.savingDesc = true;
    paintConnection(p);
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ description }),
      });
      if (!alive(p)) return;
      p.mcp = mergeMcp(p.mcp, res?.mcp || { description });
      p.mcp.description = res?.mcp?.description ?? description;
      p.changed = true;
      toast('Description saved.', 'ok');
    } catch (err) {
      if (!alive(p)) return;
      toast(err.message || 'Could not save description.', 'err');
    } finally {
      if (alive(p)) {
        p.savingDesc = false;
        paintConnection(p, '[data-cp-desc-form] input[name="description"]');
      }
    }
  });

  // Tools search input (live-filters list without stealing focus)
  el.querySelector('#cp-tool-q')?.addEventListener('input', (e) => {
    p.toolQuery = e.currentTarget.value;
    p.toolPage = 0;
    updateToolsListOnly(p);
  });

  bindToolsList(p);
}

function bindToolsList(p) {
  const { api, toast } = p.ctx;
  const { mcp } = p;
  const wrap = p.el.querySelector('#cp-tool-list-wrap');
  if (!wrap) return;

  wrap.querySelector('[data-cp-clear-search]')?.addEventListener('click', () => {
    p.toolQuery = '';
    const input = p.el.querySelector('#cp-tool-q');
    if (input) input.value = '';
    updateToolsListOnly(p, '#cp-tool-q');
  });

  // Home row: pages of tools, and one tool's settings in the same space.
  wrap.querySelectorAll('[data-cp-tool-page]').forEach((btn) => btn.addEventListener('click', () => {
    const step = Number(btn.dataset.cpToolPage);
    p.toolPage += step;
    updateToolsListOnly(p, `[data-cp-tool-page="${step}"]:not(:disabled), [data-cp-tool-page="${-step}"]`);
  }));
  wrap.querySelectorAll('[data-cp-tool-open]').forEach((btn) => btn.addEventListener('click', () => {
    p.toolOpen = btn.dataset.cpToolOpen;
    paintConnection(p, '[data-cp-tool-back]');
  }));
  wrap.querySelectorAll('[data-cp-tool-back]').forEach((btn) => btn.addEventListener('click', () => {
    const name = p.toolOpen;
    p.toolOpen = '';
    paintConnection(p, `[data-cp-tool-open="${CSS.escape(name)}"]`);
  }));

  // Pin / unpin tool
  wrap.querySelectorAll('[data-cp-tool-pin]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const toolName = btn.dataset.cpToolPin;
      const nextPinned = btn.dataset.pinned !== 'true';
      btn.disabled = true;
      try {
        const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/tools/pin`, {
          method: 'POST',
          body: JSON.stringify({ toolName, pinned: nextPinned }),
        });
        if (!alive(p)) return;
        if (res?.mcp) p.mcp = mergeMcp(p.mcp, res.mcp);
        p.changed = true;
        toast(nextPinned ? `Pinned "${mcp.id}__${toolName}" top-level.` : `Unpinned "${mcp.id}__${toolName}".`, 'ok');
        updateToolsListOnly(p, `[data-cp-tool-pin="${CSS.escape(toolName)}"]`);
      } catch (err) {
        if (!alive(p)) return;
        btn.disabled = false;
        toast(err.message || 'Could not update pin.', 'err');
      }
    });
  });

  // Per-tool approval toggle
  wrap.querySelectorAll('[data-cp-tool-approval]').forEach((select) => {
    select.addEventListener('change', async () => {
      const toolName = select.dataset.cpToolApproval;
      const next = select.value;
      const toolKey = `${mcp.id}__${toolName}`;
      const again = `[data-cp-tool-approval="${CSS.escape(toolName)}"]`;
      select.disabled = true;
      try {
        const res = await saveRule(() => select.closest('.cp-tool-item'), {
          what: toolName,
          passwordName: p.ctx.passwordName?.(),
          send: (password) => api('/api/policies', {
            method: 'PATCH',
            body: JSON.stringify({ tools: { [toolKey]: next }, password }),
          }),
        });
        if (!alive(p)) return;
        if (!res) {
          updateToolsListOnly(p, again);
          return;
        }
        if (res?.policies && typeof res.policies === 'object') {
          p.policies = res.policies;
          p.toolApprovals = { ...(res.policies.tools || {}) };
        } else if (next === 'inherit') {
          delete p.toolApprovals[toolKey];
        } else {
          p.toolApprovals[toolKey] = next;
        }
        p.changed = true;
        toast(next === 'inherit' ? `"${toolName}" follows the default.` : `"${toolName}" is on ${modeLabel(next)}.`, 'ok');
        updateToolsListOnly(p, again);
      } catch (err) {
        if (!alive(p)) return;
        toast(err.message || 'Could not update tool approval.', 'err');
        updateToolsListOnly(p, again);
      }
    });
  });

  // Per-tool enable/disable switch
  wrap.querySelectorAll('[data-cp-tool-toggle]').forEach((sw) => {
    sw.addEventListener('click', async () => {
      const toolName = sw.dataset.cpToolToggle;
      const nextEnabled = sw.getAttribute('aria-checked') !== 'true';
      sw.disabled = true;
      try {
        const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/tools/toggle`, {
          method: 'POST',
          body: JSON.stringify({ toolName, enabled: nextEnabled }),
        });
        if (!alive(p)) return;
        if (res?.mcp) {
          p.mcp = mergeMcp(p.mcp, res.mcp);
        } else {
          const set = new Set(p.mcp.disabledTools || []);
          if (nextEnabled) set.delete(toolName);
          else set.add(toolName);
          p.mcp.disabledTools = Array.from(set);
        }
        p.changed = true;
        paintConnection(p, `[data-cp-tool-toggle="${CSS.escape(toolName)}"]`);
      } catch (err) {
        if (!alive(p)) return;
        sw.disabled = false;
        toast(err.message || 'Could not update tool.', 'err');
      }
    });
  });

  // Toggle inline tool tester
  wrap.querySelectorAll('[data-cp-tool-test]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const toolName = btn.dataset.cpToolTest;
      if (p.openTesters.has(toolName)) {
        p.openTesters.delete(toolName);
        updateToolsListOnly(p, `[data-cp-tool-test="${CSS.escape(toolName)}"]`);
      } else {
        const tool = (Array.isArray(mcp.tools) ? mcp.tools : []).find((t) => t.name === toolName);
        p.openTesters.set(toolName, {
          argsText: seedArgsFromSchema(tool?.inputSchema),
          output: null,
          isError: false,
          running: false,
        });
        updateToolsListOnly(p, `[data-cp-tester-args="${CSS.escape(toolName)}"]`);
      }
    });
  });

  // Track tester JSON edits
  wrap.querySelectorAll('[data-cp-tester-args]').forEach((ta) => {
    ta.addEventListener('input', () => {
      const st = p.openTesters.get(ta.dataset.cpTesterArgs);
      if (st) st.argsText = ta.value;
    });
  });

  // Reset tester JSON
  wrap.querySelectorAll('[data-cp-reset-tester]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const toolName = btn.dataset.cpResetTester;
      const st = p.openTesters.get(toolName);
      if (!st) return;
      st.argsText = '{}';
      st.output = null;
      st.isError = false;
      updateToolsListOnly(p, `[data-cp-tester-args="${CSS.escape(toolName)}"]`);
    });
  });

  // Run tool test
  wrap.querySelectorAll('[data-cp-run-tool]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const toolName = btn.dataset.cpRunTool;
      const st = p.openTesters.get(toolName);
      if (!st || st.running) return;

      let parsedArgs;
      try {
        const raw = (st.argsText || '{}').trim() || '{}';
        parsedArgs = JSON.parse(raw);
        if (!parsedArgs || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
          throw new Error('Arguments must be a JSON object.');
        }
      } catch (err) {
        toast(err.message || 'Arguments must be valid JSON.', 'err');
        return;
      }

      st.running = true;
      updateToolsListOnly(p);
      try {
        const res = await api(`/api/mcps/${encodeURIComponent(mcp.id)}/tools/test`, {
          method: 'POST',
          body: JSON.stringify({ toolName, arguments: parsedArgs }),
        });
        if (!alive(p)) return;
        const formatted = formatTestOutput(p.ctx, res);
        st.output = formatted.text;
        st.isError = formatted.isError;
      } catch (err) {
        if (!alive(p)) return;
        st.output = err.message || 'Tool call failed.';
        st.isError = true;
      } finally {
        if (alive(p)) {
          st.running = false;
          updateToolsListOnly(p, `[data-cp-run-tool="${CSS.escape(toolName)}"]`);
        }
      }
    });
  });
}

/* ---------- 2. Add Connection & Import JSON popup ---------- */

const SECRET_QUERY_KEY_RE = /(key|token|secret|passw|pwd|auth|credential|bearer|cookie|session|private|signature|jwt)|^(?:sig|pass|pat)$/i;

function remoteEndpointKey(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return '';
  try {
    const u = new URL(rawUrl.trim());
    const base = `${u.host.toLowerCase()}${u.pathname.replace(/\/+$/, '')}`;
    const kept = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lk = String(k || '').trim().toLowerCase();
      if (!lk || SECRET_QUERY_KEY_RE.test(lk)) continue;
      const sv = String(v ?? '').trim();
      if (sv.includes('{{vault:')) continue;
      kept.push(`${lk}=${sv}`);
    }
    if (!kept.length) return base;
    kept.sort();
    return `${base}?${kept.join('&')}`;
  } catch {
    return '';
  }
}

function findExistingRemoteMatch(existingMcps, rawUrl) {
  const key = remoteEndpointKey(rawUrl);
  if (!key || !Array.isArray(existingMcps)) return null;
  const matches = existingMcps.filter((m) => {
    if (!m || m.lent) return false;
    const t = getTransport(m);
    if (t === 'stdio' || !m.url) return false;
    return remoteEndpointKey(m.url) === key;
  });
  if (!matches.length) return null;
  return matches.find((m) => m.enabled !== false && m.readiness?.ready)
    || matches.find((m) => m.enabled !== false)
    || matches[0];
}

export async function openAddConnectionPopup(ctx, opts = {}) {
  const p = mount(ctx, 'Add connection', 'ap-flow cp-add-sheet');
  p.kind = 'add';
  const allowLocal = canRunLocalPrograms(ctx);
  // Reading the settings of the other apps on this Mac stays with a local workspace.
  const allowAgentsImport = !isPersonal(ctx);
  const requestedProfile = typeof opts?.profile === 'string' && opts.profile.trim()
    ? opts.profile.trim().toLowerCase()
    : currentActiveProfile(ctx);

  p.add = {
    tab: opts?.tab === 'catalog' || opts?.tab === 'api' || opts?.tab === 'hubs' || opts?.tab === 'import' || (opts?.tab === 'agents' && allowAgentsImport && typeof ctx.renderImportFromAgents === 'function') ? opts.tab : 'add',
    allowLocal,
    allowAgentsImport,
    // The Catalog row "Command on a computer" opens the local program form at once.
    transportMode: opts?.transportMode === 'stdio' && allowLocal ? 'stdio' : 'remote',
    profileRecords: [],
    existingMcps: [],
    selectedProfiles: new Set(),
    catalog: {
      items: null,
      loading: false,
      query: '',
      addingId: '',
      error: '',
    },
    apiImport: {
      kind: 'openapi',
      url: '',
      specText: '',
      name: '',
      accountLabel: '',
      authHeader: 'Authorization',
      authValue: '',
      description: '',
      submitting: false,
      error: '',
    },
    cli: {
      name: '',
      program: '',
      allow: '',
      timeout: '',
      maxOutput: '',
      env: '',
      accountLabel: '',
      description: '',
      submitting: false,
    },
    hub: {
      provider: 'composio',
      apiKey: '',
      accountLabel: '',
      maxCostUsd: '',
      submitting: false,
      error: '',
    },
    remote: {
      url: '',
      name: '',
      accountLabel: '',
      transport: 'auto',
      token: '',
      probeToken: '',
      headers: '',
      description: '',
      probing: false,
      submitting: false,
      status: null,
      error: '',
      redirectUrl: '',
      suggestedName: '',
      probeTransport: '',
      existingMatch: null,
      existingLabel: '',
      existingUrl: '',
      existingTransport: '',
      advancedOpen: false,
    },
    stdio: {
      name: '',
      accountLabel: '',
      description: '',
      command: '',
      args: '',
      env: '',
      cwd: '',
      submitting: false,
    },
    imp: {
      json: '',
      profile: 'all',
      submitting: false,
      summary: null,
    },
  };

  const [profileRes, mcpsRes] = await Promise.all([
    ctx.api('/api/profiles').catch(() => null),
    ctx.api('/api/mcps').catch(() => null),
  ]);
  if (!alive(p)) return;

  const profileData = profileRes || mcpsRes;
  p.add.existingMcps = Array.isArray(mcpsRes?.mcps) ? mcpsRes.mcps : [];
  const records = extractProfiles(profileData);
  const explicitProfile = typeof opts?.profile === 'string' ? opts.profile.trim().toLowerCase() : '';
  if (explicitProfile && explicitProfile !== 'all' && !records.some((r) => r.id === explicitProfile)) {
    records.push({ id: explicitProfile, name: explicitProfile, description: '' });
  }
  p.add.profileRecords = records;
  if (requestedProfile && requestedProfile !== 'all') {
    if (records.some((r) => r.id === requestedProfile)) {
      p.add.selectedProfiles.add(requestedProfile);
      p.add.imp.profile = requestedProfile;
    }
  }

  if (p.add.tab === 'catalog') void loadCatalogForAdd(p);
  paintAdd(p, { catalog: '#cp-cat-search', api: '#cp-api-url', import: '#cp-import-json', agents: '[data-cp-add-tab="agents"]' }[p.add.tab] || '#cp-add-url');
}

async function loadCatalogForAdd(p) {
  const a = p.add;
  if (!a?.catalog || a.catalog.loading || Array.isArray(a.catalog.items)) return;
  a.catalog.loading = true;
  a.catalog.error = '';
  paintAdd(p);
  try {
    const res = await p.ctx.api('/api/catalog');
    if (!alive(p)) return;
    a.catalog.items = Array.isArray(res?.items) ? res.items : [];
  } catch (err) {
    if (!alive(p)) return;
    a.catalog.error = err?.message || 'Could not load catalog.';
    a.catalog.items = [];
  } finally {
    if (alive(p)) {
      a.catalog.loading = false;
      paintAdd(p, '#cp-cat-search');
    }
  }
}

function selectedProfilesPayload(selectedSet) {
  const tags = Array.from(selectedSet || []).filter((id) => id && id !== 'all').sort((a, b) => a.localeCompare(b));
  return ['all', ...tags];
}

function renderProfileHint(esc, selectedSet, profileRecords) {
  if (!PROJECTS_SHOWN) return '';
  const names = Array.from(selectedSet || [])
    .filter((id) => id && id !== 'all')
    .map((id) => profileNameOf(id, profileRecords));
  if (names.length === 0) return '';
  return `<p class="pf-add-hint">Will be added to <strong>${esc(names.join(', '))}</strong></p>`;
}

function renderAddProfileChips(esc, selectedSet, profileRecords) {
  if (!PROJECTS_SHOWN || !Array.isArray(profileRecords) || profileRecords.length === 0) return '';
  return `
    <div class="field">
      <span class="lbl">Profiles (optional)</span>
      <div class="pf-chips" role="group" aria-label="Assign profiles">
        ${profileRecords.map((rec) => {
          const on = selectedSet.has(rec.id);
          return `<button type="button" class="pf-chip" data-cp-add-profile="${esc(rec.id)}" aria-pressed="${on}">
            <span class="pf-chip-ic" aria-hidden="true">${on ? CHECK_ICON : ''}</span>
            <span>${esc(rec.name)}</span>
          </button>`;
        }).join('')}
      </div>
      <span class="hint">General always has it. Pick the profiles that get it too.</span>
    </div>`;
}

function renderImportSummary(esc, summary) {
  if (!summary) return '';
  const updatedCount = Number(summary.updatedCount || 0);
  const importedNames = Array.isArray(summary.addedNames) && summary.addedNames.length > 0 && summary.addedNames.length <= 8
    ? ` (${summary.addedNames.join(', ')})`
    : '';
  const updatedNames = Array.isArray(summary.updatedNames) && summary.updatedNames.length > 0 && summary.updatedNames.length <= 8
    ? ` (${summary.updatedNames.join(', ')})`
    : '';
  const leadParts = [];
  if (summary.addedCount > 0 || updatedCount === 0) {
    leadParts.push(`Imported ${summary.addedCount} connection${summary.addedCount === 1 ? '' : 's'}${importedNames}`);
  }
  if (updatedCount > 0) {
    leadParts.push(`Updated ${updatedCount} connection${updatedCount === 1 ? '' : 's'}${updatedNames}`);
  }
  const vaultNote = summary.secretsMoved > 0
    ? ` · Loop keeps a copy of ${summary.secretsMoved} key${summary.secretsMoved === 1 ? '' : 's'} in your Vault`
    : '';
  const summaryLine = `${leadParts.join(' · ')}${vaultNote}`;
  return `
    <div role="status">
      <div class="vd-row">
        <span class="vd-k">Import</span>
        <span class="vd-v" title="${esc(summaryLine)}">${esc(summaryLine)}</span>
      </div>
      ${summary.skipped?.length ? `
        <div class="vd-row"><span class="vd-k">Skipped</span><span class="vd-v">${esc(summary.skipped.length)}</span></div>
        ${summary.skipped.map((item) => {
          if (typeof item === 'string') return `<p class="vd-note">${esc(item)}</p>`;
          const name = item?.name || item?.key || item?.id || 'Server';
          const reason = item?.existing?.name ? `Already in Loop as ${item.existing.name}.` : item?.reason || item?.error || 'Skipped';
          return `<div class="vd-row"><span class="vd-k">${esc(name)}</span><span class="vd-v" title="${esc(reason)}">${esc(reason)}</span></div>`;
        }).join('')}
      ` : ''}
      ${summary.dropped?.length ? `
        <div class="vd-row"><span class="vd-k">Dropped</span><span class="vd-v">${esc(summary.dropped.length)}</span></div>
        ${summary.dropped.map((entry) => {
          const items = Array.isArray(entry.settings)
            ? entry.settings.map((s) => (typeof s === 'string' ? s : (s?.setting || s?.field || s?.reason || JSON.stringify(s)))).join(', ')
            : String(entry.settings || '');
          return `<div class="vd-row"><span class="vd-k">${esc(entry.name || 'Settings')}</span><span class="vd-v" title="${esc(items)}">${esc(items)}</span></div>`;
        }).join('')}
      ` : ''}
    </div>`;
}

function paintAdd(p, focus = null) {
  const { esc } = p.ctx;
  const a = p.add;

  const isCatalog = a.tab === 'catalog';
  const isApi = a.tab === 'api';
  const isHubs = a.tab === 'hubs';
  const isImport = a.tab === 'import';
  const isAgentsImport = a.allowAgentsImport && a.tab === 'agents' && typeof p.ctx.renderImportFromAgents === 'function';
  const isStdio = a.allowLocal && a.transportMode === 'stdio';
  const isCli = a.allowLocal && a.transportMode === 'cli';
  const r = a.remote;
  const s = a.stdio;
  const c = a.cli;
  const ap = a.apiImport;
  const cat = a.catalog;
  const imp = a.imp;
  const h = a.hub || { provider: 'composio', apiKey: '', accountLabel: '', maxCostUsd: '', submitting: false, error: '' };
  const hasAdvanced = Boolean(
    r.advancedOpen
    || (r.transport && r.transport !== 'auto')
    || r.token
    || r.headers
    || r.description,
  );

  let title = 'Add connection';
  let sub = a.allowLocal
    ? 'Paste a remote MCP server URL, or open Advanced for local command servers and CLI tools.'
    : 'Paste a remote HTTPS MCP server URL. Loop detects OAuth or API keys automatically.';
  if (isCatalog) {
    title = 'Catalog';
    sub = 'Connect verified MCP servers and app hubs in one click.';
  } else if (isApi) {
    title = 'Import REST or GraphQL API';
    sub = 'Turn an OpenAPI spec URL, GraphQL endpoint, or pasted OpenAPI spec into Loop tools.';
  } else if (isHubs) {
    title = 'App hubs & keys';
    sub = 'Add a Composio or treg API key (stored in Vault) or extract specific apps from a connected hub.';
  } else if (isImport) {
    title = 'Import JSON';
    sub = a.allowLocal
      ? 'Paste any mcp_config.json, Claude Code, Codex, Cursor, or 1MCP configuration. Loop adds them and keeps a copy of the keys in your encrypted Vault.'
      : 'Paste any mcp_config.json, Claude Code, Codex, Cursor, or 1MCP configuration. Loop adds the remote URL servers and keeps a copy of the keys in your Vault; local commands are skipped in hosted workspaces.';
  } else if (isAgentsImport) {
    title = 'Import from your agents';
    sub = 'Use the servers that Claude Code, Codex, Cursor, Antigravity and other apps on this computer already have. Loop adds them and keeps a copy of the keys in your encrypted Vault. They stay in your agents.';
  } else if (isCli) {
    title = 'Add CLI tool';
    sub = 'Wrap one command-line program with Vault-injected environment variables and optional subcommand allowlists.';
  } else if (isStdio) {
    title = 'Add local connection';
    sub = 'Run a local command-line MCP server on this computer.';
  }

  let bodyHtml = '';
  let footHtml = '';

  if (isCatalog) {
    const q = String(cat.query || '').trim().toLowerCase();
    const list = (Array.isArray(cat.items) ? cat.items : []).filter((it) => (
      !q || `${it.name || ''} ${it.id || ''} ${it.description || ''}`.toLowerCase().includes(q)
    ));
    bodyHtml = `
      ${renderProfileHint(esc, a.selectedProfiles, a.profileRecords)}
      <div class="form-grid">
        <label class="field">
          <span class="lbl">Search catalog</span>
          <input id="cp-cat-search" type="search" placeholder="Filter services (e.g. GitHub, Linear, Composio…)" value="${esc(cat.query || '')}">
        </label>
        ${renderAddProfileChips(esc, a.selectedProfiles, a.profileRecords)}
        ${cat.loading
          ? '<div class="st-wait" role="status"><div class="spin" aria-hidden="true"></div></div>'
          : cat.error
            ? `<div class="vd-row" role="alert"><span class="vd-k ap-inst-err">Error</span><span class="vd-v ap-inst-err">${esc(cat.error)}</span></div>`
            : list.length
              ? `<div class="cp-cat-list">${list.map((it) => {
                  const adding = cat.addingId === it.id;
                  const disabled = adding || !it.available;
                  return `
                    <div class="vd-row">
                      <span class="vd-k">${esc(it.name || it.id)}</span>
                      <span class="vd-v" title="${esc(it.description || '')}">${esc(it.description || it.url || '')}${it.connected ? ' · Already connected' : ''}${!it.available && it.reason ? ` · ${esc(it.reason)}` : ''}</span>
                      <button type="button" class="vd-act" data-cp-cat-add="${esc(it.id)}" ${disabled ? 'disabled' : ''}>${adding ? 'Adding…' : it.connected ? 'Add account' : 'Connect'}</button>
                    </div>`;
                }).join('')}</div>`
              : '<p class="st-rs">No catalog services match your search.</p>'}
      </div>`;
    footHtml = `<span class="ap-grow"></span><button type="button" class="btn sm ghost" data-cp-close>Close</button>`;
  } else if (isApi) {
    bodyHtml = `
      ${renderProfileHint(esc, a.selectedProfiles, a.profileRecords)}
      <form id="cp-api-form" class="form-grid ph-no-record ph-no-capture">
        <div class="form-row">
          <label class="field">
            <span class="lbl">API type</span>
            <select name="kind" class="ap-select">
              <option value="openapi" ${ap.kind !== 'graphql' ? 'selected' : ''}>OpenAPI / REST</option>
              <option value="graphql" ${ap.kind === 'graphql' ? 'selected' : ''}>GraphQL</option>
            </select>
          </label>
          <label class="field">
            <span class="lbl">Name (optional)</span>
            <input name="name" type="text" maxlength="80" placeholder="Auto-detected from spec" value="${esc(ap.name)}">
          </label>
        </div>
        <label class="field">
          <span class="lbl">${ap.kind === 'graphql' ? 'GraphQL endpoint URL' : 'OpenAPI spec URL'}</span>
          <input id="cp-api-url" name="url" type="url" placeholder="${ap.kind === 'graphql' ? 'https://api.example.com/graphql' : 'https://api.example.com/openapi.json'}" value="${esc(ap.url)}">
        </label>
        ${ap.kind !== 'graphql' ? `
          <label class="field">
            <span class="lbl">Or paste OpenAPI JSON/YAML spec (optional)</span>
            <textarea name="specText" class="code-input" rows="4" spellcheck="false" placeholder="Leave blank when using a spec URL above.">${esc(ap.specText)}</textarea>
          </label>` : ''}
        <div class="form-row">
          <label class="field">
            <span class="lbl">Auth header (optional)</span>
            <input name="authHeader" type="text" placeholder="Authorization" value="${esc(ap.authHeader)}">
          </label>
          <label class="field">
            <span class="lbl">API key / header value (optional)</span>
            <input name="authValue" type="password" placeholder="Bearer ... or {{vault:KEY}}" autocomplete="new-password" value="${esc(ap.authValue)}">
          </label>
        </div>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Account label (optional)</span>
            <input name="accountLabel" type="text" maxlength="60" placeholder="e.g. Prod or Staging" value="${esc(ap.accountLabel)}">
          </label>
          <label class="field">
            <span class="lbl">Description (optional)</span>
            <input name="description" type="text" maxlength="300" placeholder="Short note for agents" value="${esc(ap.description)}">
          </label>
        </div>
        ${renderAddProfileChips(esc, a.selectedProfiles, a.profileRecords)}
        ${ap.error ? `<div class="vd-row" role="alert"><span class="vd-k ap-inst-err">Error</span><span class="vd-v ap-inst-err">${esc(ap.error)}</span></div>` : ''}
      </form>`;
    footHtml = `
      <span class="ap-grow"></span>
      <button type="button" class="btn sm ghost" data-cp-close>Cancel</button>
      <button type="submit" form="cp-api-form" class="btn sm fill" ${ap.submitting ? 'disabled' : ''}>${ap.submitting ? 'Importing…' : 'Import API'}</button>`;
  } else if (isHubs) {
    const connectedHubs = (a.existingMcps || []).filter((m) => m.isHubParent && m.enabled !== false);
    const isTreg = h.provider === 'treg';
    bodyHtml = `
      ${connectedHubs.length ? `
        <div>
          ${connectedHubs.map((hub) => `
            <div class="vd-row">
              <span class="vd-k">Connected hub</span>
              <span class="vd-v">${esc(hub.name)}${hub.accountLabel ? ` (${esc(hub.accountLabel)})` : ''}</span>
              <button type="button" class="vd-act" data-cp-open-hub="${esc(hub.id)}">Browse apps</button>
            </div>`).join('')}
        </div>` : ''}
      ${renderProfileHint(esc, a.selectedProfiles, a.profileRecords)}
      <form id="cp-hub-key-form" class="form-grid ph-no-record ph-no-capture">
        <label class="field">
          <span class="lbl">Hub provider</span>
          <select id="cp-hub-provider" name="provider" class="ap-select">
            <option value="composio" ${!isTreg ? 'selected' : ''}>Composio (1,500+ apps — Gmail, Calendar, Slack, Notion, CRM)</option>
            <option value="treg" ${isTreg ? 'selected' : ''}>treg (4,100+ live APIs — X, TikTok, YouTube, SEO, models)</option>
          </select>
        </label>
        <label class="field">
          <span class="lbl">${isTreg ? 'treg API key (X-Treg-Token)' : 'Composio project API key (ak_...)'}</span>
          <input id="cp-hub-key" name="apiKey" type="password" required placeholder="${isTreg ? 'Paste your treg API key' : 'ak_...'}" autocomplete="new-password" value="${esc(h.apiKey || '')}">
          <span class="hint">Stored encrypted in your Loop Vault. ${isTreg ? 'Verified against treg.to.' : 'Have a personal uak_ key? Use Composio Connect OAuth below.'}</span>
        </label>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Account label (optional)</span>
            <input name="accountLabel" type="text" maxlength="60" placeholder="e.g. Personal, Work, Team" value="${esc(h.accountLabel || '')}">
          </label>
          ${isTreg ? `
            <label class="field">
              <span class="lbl">Max cost per call in USD (optional)</span>
              <input name="maxCostUsd" type="number" step="0.01" min="0.01" max="100" placeholder="e.g. 0.05" value="${esc(h.maxCostUsd || '')}">
            </label>` : ''}
        </div>
        ${renderAddProfileChips(esc, a.selectedProfiles, a.profileRecords)}
        ${h.error ? `<div class="vd-row" role="alert"><span class="vd-k ap-inst-err">Error</span><span class="vd-v ap-inst-err" title="${esc(h.error)}">${esc(h.error)}</span></div>` : ''}
        ${!isTreg ? `
          <div class="advanced-local-row">
            <span class="hint">Prefer one-click Composio OAuth sign-in without an API key?</span>
            <button type="button" class="btn sm" data-cp-hub-composio-oauth>Sign in with Composio Connect</button>
          </div>` : ''}
      </form>`;
    footHtml = `
      <span class="ap-grow"></span>
      <button type="button" class="btn sm ghost" data-cp-close>Cancel</button>
      <button type="submit" form="cp-hub-key-form" class="btn sm fill" ${h.submitting ? 'disabled' : ''}>${h.submitting ? 'Verifying…' : `Add ${isTreg ? 'treg' : 'Composio'} key`}</button>`;
  } else if (isAgentsImport) {
    bodyHtml = a.imported ? renderImportSummary(esc, a.imported) : '<div id="cp-agents-import-slot"></div>';
    footHtml = `<span class="ap-grow"></span><button type="button" class="btn sm ${a.imported ? 'fill' : 'ghost'}" data-cp-close>${a.imported ? 'Done' : 'Cancel'}</button>`;
  } else if (isImport) {
    const placeholder = a.allowLocal
      ? '{ "mcpServers": { "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] } } }'
      : '{ "mcpServers": { "linear": { "url": "https://mcp.linear.app/mcp" } } }';
    const selectedProfileName = profileNameOf(imp.profile, a.profileRecords);
    bodyHtml = `
      ${PROJECTS_SHOWN && imp.profile && imp.profile !== 'all' ? `<p class="pf-add-hint">Will be added to <strong>${esc(selectedProfileName)}</strong></p>` : ''}
      ${imp.summary ? renderImportSummary(esc, imp.summary) : ''}
      <form id="cp-import-form" class="form-grid ph-no-record ph-no-capture">
        <label class="field">
          <span class="lbl">Configuration JSON</span>
          <textarea
            id="cp-import-json"
            name="json"
            required
            class="code-input"
            rows="7"
            spellcheck="false"
            placeholder="${esc(placeholder)}"
          >${esc(imp.json)}</textarea>
        </label>
        ${PROJECTS_SHOWN ? `
        <label class="field">
          <span class="lbl">Profile</span>
          <select name="profile" class="ap-select cp-profile-select">
            <option value="all" ${imp.profile === 'all' ? 'selected' : ''}>General</option>
            ${a.profileRecords.map((rec) => `<option value="${esc(rec.id)}" ${imp.profile === rec.id ? 'selected' : ''}>${esc(rec.name)}</option>`).join('')}
          </select>
        </label>` : ''}
      </form>`;
    footHtml = `
      <span class="ap-grow"></span>
      <button type="button" class="btn sm ghost" data-cp-close>${imp.summary ? 'Done' : 'Cancel'}</button>
      <button type="submit" form="cp-import-form" class="btn sm fill" ${imp.submitting ? 'disabled' : ''}>${imp.submitting ? 'Importing…' : 'Import connections'}</button>`;
  } else if (isCli) {
    bodyHtml = `
      <div class="advanced-local-row">
        <span class="hint">Wrapping a local CLI program as a guarded Loop tool.</span>
        <button type="button" class="btn sm ghost" data-cp-transport-mode="remote">Use a Server URL instead</button>
      </div>
      ${renderProfileHint(esc, a.selectedProfiles, a.profileRecords)}
      <form id="cp-add-form" class="form-grid">
        <div class="form-row">
          <label class="field">
            <span class="lbl">Name</span>
            <input id="cp-cli-name" name="name" type="text" required placeholder="e.g. GitHub CLI" value="${esc(c.name)}">
          </label>
          <label class="field">
            <span class="lbl">Program</span>
            <input name="program" type="text" required class="code-input" placeholder="e.g. gh, stripe, aws, kubectl" spellcheck="false" value="${esc(c.program)}">
          </label>
        </div>
        <label class="field">
          <span class="lbl">Allowed subcommand prefixes (optional, one per line)</span>
          <textarea name="allow" class="code-input" rows="3" placeholder="issue list&#10;pr view" spellcheck="false">${esc(c.allow)}</textarea>
          <span class="hint">Restricts agents to these subcommand prefixes (<code class="inline-code">--allow</code>). Leave blank to allow any subcommand.</span>
        </label>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Timeout seconds (optional)</span>
            <input name="timeout" type="number" min="1" max="230" placeholder="60" value="${esc(c.timeout)}">
          </label>
          <label class="field">
            <span class="lbl">Max output bytes (optional)</span>
            <input name="maxOutput" type="number" min="1024" max="1048576" placeholder="262144" value="${esc(c.maxOutput)}">
          </label>
        </div>
        <label class="field">
          <span class="lbl">Environment Variables (optional)</span>
          <textarea name="env" class="code-input ph-no-record ph-no-capture" rows="3" placeholder="GH_TOKEN={{vault:GH_TOKEN}}" spellcheck="false">${esc(c.env)}</textarea>
          <span class="hint">One <code class="inline-code">KEY=VALUE</code> per line. Supports <code class="inline-code">{{vault:KEY}}</code> placeholders.</span>
        </label>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Account label (optional)</span>
            <input name="accountLabel" type="text" maxlength="60" placeholder="e.g. Work or Personal" value="${esc(c.accountLabel)}">
          </label>
          <label class="field">
            <span class="lbl">Description (optional)</span>
            <input name="description" type="text" maxlength="500" placeholder="Short description for agents" value="${esc(c.description)}">
          </label>
        </div>
        ${renderAddProfileChips(esc, a.selectedProfiles, a.profileRecords)}
      </form>`;
    footHtml = `
      <span class="ap-grow"></span>
      <button type="button" class="btn sm ghost" data-cp-close>Cancel</button>
      <button type="submit" form="cp-add-form" class="btn sm fill" ${c.submitting ? 'disabled' : ''}>${c.submitting ? 'Adding…' : 'Add CLI tool'}</button>`;
  } else if (isStdio) {
    bodyHtml = `
      <div class="advanced-local-row">
        <span class="hint">Running a local MCP command on this computer.</span>
        <button type="button" class="btn sm ghost" data-cp-transport-mode="remote">Use a Server URL instead</button>
      </div>
      ${renderProfileHint(esc, a.selectedProfiles, a.profileRecords)}
      <form id="cp-add-form" class="form-grid">
        <div class="form-row">
          <label class="field">
            <span class="lbl">Name</span>
            <input id="cp-stdio-name" name="name" type="text" required placeholder="e.g. Local Filesystem" value="${esc(s.name)}">
          </label>
          <label class="field">
            <span class="lbl">Account label (optional)</span>
            <input name="accountLabel" type="text" maxlength="60" placeholder="e.g. Work or Personal" value="${esc(s.accountLabel)}">
          </label>
        </div>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Command</span>
            <input name="command" type="text" required class="code-input" placeholder="npx" spellcheck="false" value="${esc(s.command)}">
          </label>
          <label class="field">
            <span class="lbl">Arguments (optional)</span>
            <input name="args" type="text" class="code-input" placeholder="-y @modelcontextprotocol/server-filesystem /tmp" spellcheck="false" value="${esc(s.args)}">
          </label>
        </div>
        <label class="field">
          <span class="lbl">Environment Variables (optional)</span>
          <textarea name="env" class="code-input ph-no-record ph-no-capture" rows="3" placeholder="GITHUB_TOKEN={{vault:GITHUB_TOKEN}}" spellcheck="false">${esc(s.env)}</textarea>
          <span class="hint">One <code class="inline-code">KEY=VALUE</code> per line. Supports <code class="inline-code">{{vault:KEY}}</code> placeholders.</span>
        </label>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Working Directory (optional)</span>
            <input name="cwd" type="text" class="code-input" placeholder="/path/to/workspace" spellcheck="false" value="${esc(s.cwd)}">
          </label>
          <label class="field">
            <span class="lbl">Description (optional)</span>
            <input name="description" type="text" maxlength="500" placeholder="e.g. Read and edit files in a folder." value="${esc(s.description)}">
          </label>
        </div>
        ${renderAddProfileChips(esc, a.selectedProfiles, a.profileRecords)}
      </form>`;
    footHtml = `
      <span class="ap-grow"></span>
      <button type="button" class="btn sm ghost" data-cp-close>Cancel</button>
      <button type="submit" form="cp-add-form" class="btn sm fill" ${s.submitting ? 'disabled' : ''}>${s.submitting ? 'Adding…' : 'Add connection'}</button>`;
  } else {
    const busy = r.probing || r.submitting;
    const submitLabel = r.status === 'api_key'
      ? (busy ? 'Connecting…' : 'Save & Connect')
      : (r.probing ? 'Checking…' : r.submitting ? 'Connecting…' : 'Connect');
    bodyHtml = `
      ${renderProfileHint(esc, a.selectedProfiles, a.profileRecords)}
      <form id="cp-add-form" class="form-grid">
        <label class="field">
          <span class="lbl">Server URL</span>
          <input id="cp-add-url" name="url" type="url" required placeholder="https://mcp.linear.app/mcp" value="${esc(r.url)}">
        </label>
        <div class="form-row">
          <label class="field">
            <span class="lbl">Name (optional)</span>
            <input name="name" type="text" placeholder="Auto-detected from server" value="${esc(r.name)}">
          </label>
          <label class="field">
            <span class="lbl">Account label (optional)</span>
            <input name="accountLabel" type="text" maxlength="60" placeholder="e.g. Work or Personal" value="${esc(r.accountLabel)}">
          </label>
        </div>

        ${renderAddProfileChips(esc, a.selectedProfiles, a.profileRecords)}

        ${r.status === 'redirect' ? `
          <div class="vd-row" role="status">
            <span class="vd-k">Redirect</span>
            <span class="vd-v mono" title="${esc(r.redirectUrl || '')}">${esc(r.redirectUrl || '')}</span>
            <button type="button" class="vd-act" data-cp-use-redirect ${busy ? 'disabled' : ''}>Use new address</button>
          </div>
        ` : ''}

        ${r.status === 'exists' && r.existingMatch ? (() => {
          const m = r.existingMatch;
          const mProfiles = Array.isArray(m.profiles) ? m.profiles : ['all'];
          const missingProjects = PROJECTS_SHOWN ? Array.from(a.selectedProfiles || []).filter((id) => id && id !== 'all' && !mProfiles.includes(id)) : [];
          const missingNames = missingProjects.map((id) => profileNameOf(id, a.profileRecords)).join(', ');
          const stateText = m.enabled === false
            ? 'Turned off in Loop.'
            : m.readiness?.ready
              ? `Ready · ${Array.isArray(m.tools) ? m.tools.length : 0} tools`
              : (m.readiness?.label || 'Needs sign-in');
          const openLabel = m.enabled === false
            ? `Turn on ${m.name}`
            : m.readiness?.action === 'sign_in'
              ? `Sign in to ${m.name}`
              : `Open ${m.name}`;
          const urlChanged = Boolean(r.existingUrl && m.url && r.existingUrl !== m.url);
          return `
          <div role="status" data-cp-exists-card>
            <div class="vd-row">
              <span class="vd-k">Status</span>
              <span class="vd-v" title="${esc(`${m.name} is already in your Loop. ${stateText}`)}">${esc(m.name)} is already in your Loop · ${esc(stateText)}</span>
            </div>
            <label class="vd-row">
              <span class="vd-k">New account</span>
              <input id="cp-exists-label" class="vd-in" name="existingLabel" type="text" maxlength="60" placeholder="Work, Personal, Client X" aria-label="Account label for new account" autocomplete="off" value="${esc(r.existingLabel || '')}" ${busy ? 'disabled' : ''}>
              <button type="button" class="vd-act" data-cp-exists-add ${busy ? 'disabled' : ''}>${busy ? 'Adding…' : 'Add account'}</button>
            </label>
            <div class="vd-foot">
              <button type="button" class="vd-act" data-cp-exists-open ${busy ? 'disabled' : ''}>${esc(openLabel)}</button>
              ${missingProjects.length ? `<button type="button" class="vd-act" data-cp-exists-share ${busy ? 'disabled' : ''}>Add to ${esc(missingNames)}</button>` : ''}
              ${urlChanged ? `<button type="button" class="vd-act" data-cp-exists-update ${busy ? 'disabled' : ''}>Update address</button>` : ''}
            </div>
          </div>`;
        })() : ''}

        ${r.status === 'api_key' ? `
          <div role="status">
            <div class="vd-row">
              <span class="vd-k">Key</span>
              <span class="vd-v">API key required · saved encrypted in Vault</span>
            </div>
            <label class="vd-row">
              <span class="vd-k">API key</span>
              <input id="cp-probe-token" class="vd-in ph-no-record ph-no-capture" name="probeToken" type="password" required placeholder="Paste API key or bearer token" autocomplete="new-password" value="${esc(r.probeToken)}">
            </label>
          </div>
        ` : ''}

        ${r.status === 'error' ? `
          <div class="vd-row" role="alert">
            <span class="vd-k ap-inst-err">Error</span>
            <span class="vd-v ap-inst-err" title="${esc(r.error || 'Could not reach this server.')}">${esc(r.error || 'Could not reach this server.')}</span>
          </div>
        ` : ''}

        <details class="advanced-details" data-cp-advanced ${hasAdvanced ? 'open' : ''}>
          <summary>Advanced</summary>
          <div class="form-grid advanced-body">
            ${a.allowLocal ? `
              <div class="advanced-local-row">
                <span class="hint">Need a local MCP command or CLI program on this computer?</span>
                <span class="cp-local-modes">
                  <button type="button" class="btn sm" data-cp-transport-mode="stdio">Local MCP</button>
                  <button type="button" class="btn sm" data-cp-transport-mode="cli">CLI tool</button>
                </span>
              </div>
            ` : ''}
            <label class="field">
              <span class="lbl">Transport</span>
              <select name="transport">
                <option value="auto" ${(r.transport || 'auto') === 'auto' ? 'selected' : ''}>Auto</option>
                <option value="http" ${r.transport === 'http' ? 'selected' : ''}>Streamable HTTP (http)</option>
                <option value="sse" ${r.transport === 'sse' ? 'selected' : ''}>Server-Sent Events (sse)</option>
              </select>
            </label>
            <label class="field">
              <span class="lbl">Bearer Token (optional)</span>
              <input name="token" type="password" value="${esc(r.token)}" placeholder="Saved encrypted in Vault — leave blank if public or OAuth" autocomplete="new-password">
            </label>
            <label class="field">
              <span class="lbl">Extra Headers (optional)</span>
              <textarea name="headers" class="code-input ph-no-record ph-no-capture" rows="3" placeholder="X-Api-Key: {{vault:API_KEY}}" spellcheck="false">${esc(r.headers)}</textarea>
              <span class="hint">One <code class="inline-code">Header: Value</code> per line. Supports <code class="inline-code">{{vault:KEY}}</code> placeholders.</span>
            </label>
            <label class="field">
              <span class="lbl">Description (optional)</span>
              <input name="description" type="text" maxlength="500" value="${esc(r.description)}" placeholder="e.g. Issue tracker and project planning">
            </label>
          </div>
        </details>
      </form>`;
    footHtml = `
      <span class="ap-grow"></span>
      <button type="button" class="btn sm ghost" data-cp-close>Cancel</button>
      ${r.status === 'exists' ? '' : `<button type="submit" form="cp-add-form" class="btn sm fill" ${busy ? 'disabled' : ''}>${esc(submitLabel)}</button>`}`;
  }

  inner(p).innerHTML = `
    <div class="ap-flow-in cp-add-in">
      <div class="ap-flow-top cp-add-top">
        <h2 class="ap-flow-t" id="cp-title">${esc(title)}</h2>
        <p class="st-sub">${esc(sub)}</p>
        <div class="ap-tabs cp-add-tabs">
          <span class="st-seg" role="tablist" aria-label="Add connection mode">
            <button type="button" role="tab" data-cp-add-tab="add" aria-selected="${!isCatalog && !isApi && !isHubs && !isImport && !isAgentsImport}" tabindex="${!isCatalog && !isApi && !isHubs && !isImport && !isAgentsImport ? 0 : -1}">New</button>
            <button type="button" role="tab" data-cp-add-tab="catalog" aria-selected="${isCatalog}" tabindex="${isCatalog ? 0 : -1}">Catalog</button>
            <button type="button" role="tab" data-cp-add-tab="api" aria-selected="${isApi}" tabindex="${isApi ? 0 : -1}">API</button>
            <button type="button" role="tab" data-cp-add-tab="hubs" aria-selected="${isHubs}" tabindex="${isHubs ? 0 : -1}">Hubs</button>
            <button type="button" role="tab" data-cp-add-tab="import" aria-selected="${isImport}" tabindex="${isImport ? 0 : -1}">Import JSON</button>
            ${a.allowAgentsImport && typeof p.ctx.renderImportFromAgents === 'function' ? `<button type="button" role="tab" data-cp-add-tab="agents" aria-selected="${isAgentsImport}" tabindex="${isAgentsImport ? 0 : -1}">This computer</button>` : ''}
          </span>
        </div>
      </div>
      <div class="ap-flow-body cp-add-body">${bodyHtml}</div>
      <div class="ap-flow-foot cp-add-foot">${footHtml}</div>
    </div>`;

  p.el.querySelector('.st-sheet')?.setAttribute('aria-labelledby', 'cp-title');
  bindAdd(p);
  if (focus) p.el.querySelector(focus)?.focus();
}

async function runAddRemoteProbe(p) {
  const { api, toast } = p.ctx;
  const a = p.add;
  const r = a.remote;

  r.probing = true;
  r.status = null;
  r.error = '';
  r.redirectUrl = '';
  r.probeToken = '';
  paintAdd(p);

  let probe;
  try {
    const probeBody = { url: r.url };
    if (r.transport === 'http' || r.transport === 'sse') {
      probeBody.transport = r.transport;
    }
    probe = await api('/api/mcps/probe', {
      method: 'POST',
      body: JSON.stringify(probeBody),
    });
  } catch (err) {
    if (!alive(p)) return;
    r.probing = false;
    r.status = 'error';
    r.error = err.message || 'Could not probe this server.';
    paintAdd(p, '#cp-add-url');
    return;
  }
  if (!alive(p)) return;

  if (probe?.status === 'redirect') {
    r.probing = false;
    r.status = 'redirect';
    r.redirectUrl = probe.redirectUrl || '';
    paintAdd(p, '[data-cp-use-redirect]');
    return;
  }

  if (probe?.status === 'api_key') {
    const existingMatch = !String(r.accountLabel || '').trim()
      ? findExistingRemoteMatch(a.existingMcps, probe.url || r.url)
      : null;
    if (existingMatch) {
      r.probing = false;
      r.status = 'exists';
      r.existingMatch = existingMatch;
      r.existingUrl = probe.url || r.url;
      r.existingTransport = probe.transport || (r.transport === 'sse' ? 'sse' : 'http');
      r.existingLabel = '';
      paintAdd(p, '#cp-exists-label');
      return;
    }
    r.probing = false;
    r.status = 'api_key';
    r.url = probe.url || r.url;
    r.suggestedName = probe.suggestedName || '';
    r.probeTransport = probe.transport || '';
    paintAdd(p, '#cp-probe-token');
    return;
  }

  if (probe?.status === 'error' || !probe?.status) {
    r.probing = false;
    r.status = 'error';
    r.error = probe?.error || 'Could not reach this server.';
    paintAdd(p, '#cp-add-url');
    return;
  }

  const targetUrl = probe.url || r.url;
  const finalName = r.name || probe.suggestedName || suggestNameFromUrl(targetUrl);
  const accountLabel = String(r.accountLabel || '').trim();
  const chosenTransport = probe.transport || (r.transport === 'sse' ? 'sse' : 'http');
  const profiles = selectedProfilesPayload(a.selectedProfiles);

  if (!accountLabel) {
    const existingMatch = findExistingRemoteMatch(a.existingMcps, targetUrl);
    if (existingMatch) {
      r.probing = false;
      r.status = 'exists';
      r.existingMatch = existingMatch;
      r.existingUrl = targetUrl;
      r.existingTransport = chosenTransport;
      r.existingLabel = '';
      paintAdd(p, '#cp-exists-label');
      return;
    }
  }

  if (probe.status === 'ready') {
    try {
      const res = await api('/api/mcps', {
        method: 'POST',
        body: JSON.stringify({
          name: finalName,
          ...(accountLabel ? { accountLabel } : {}),
          url: targetUrl,
          transport: chosenTransport,
          profiles,
          description: r.description,
        }),
      });
      if (!alive(p)) return;
      p.changed = true;
      toast(`${res?.mcp?.name || finalName} connected.`, 'ok');
      if (res?.mcp?.id) {
        transitionToConnection(p, res.mcp.id);
      } else {
        closeConnectionPopup();
      }
    } catch (err) {
      if (!alive(p)) return;
      r.probing = false;
      r.status = 'error';
      r.error = err.message || 'Could not save this connection.';
      paintAdd(p);
    }
    return;
  }

  if (probe.status === 'oauth') {
    let created;
    try {
      const res = await api('/api/mcps', {
        method: 'POST',
        body: JSON.stringify({
          name: finalName,
          ...(accountLabel ? { accountLabel } : {}),
          url: targetUrl,
          transport: chosenTransport,
          profiles,
          description: r.description,
          skipSync: true,
        }),
      });
      created = res?.mcp;
      if (!created?.id) throw new Error('Connection created without an id.');
    } catch (err) {
      if (!alive(p)) return;
      r.probing = false;
      r.status = 'error';
      r.error = err.message || 'Could not add this connection.';
      paintAdd(p);
      return;
    }
    if (!alive(p)) return;
    p.changed = true;

    try {
      const startRes = await api(`/api/mcps/${encodeURIComponent(created.id)}/oauth/start`, { method: 'POST' });
      if (!alive(p)) return;
      const target = safeAuthorizeUrl(startRes.authorizeUrl);
      location.href = target.href;
      return;
    } catch (err) {
      if (!alive(p)) return;
      // Sync once so the saved connection records Needs sign-in (instead of Not synced yet) and surfaces credentials/sign-in inputs.
      await api(`/api/mcps/${encodeURIComponent(created.id)}/sync`, { method: 'POST' }).catch(() => {});
      if (!alive(p)) return;
      toast(`Saved ${created.name || finalName}. Enter its credentials or login below.`, 'err');
      transitionToConnection(p, created.id, {
        focusCredentials: true,
        authModeHint: err?.data?.authModeHint || null,
      });
    }
  }
}

function bindAdd(p) {
  const { api, toast, parseArgsInput, parseEnvLines, parseHeaderLines } = p.ctx;
  const a = p.add;
  const el = p.el;

  // Top mode tabs: New / Catalog / API / Hubs / Import JSON / This computer
  const focusForAddTab = (tab) => (
    tab === 'catalog' ? '#cp-cat-search'
      : tab === 'api' ? '#cp-api-url'
        : tab === 'hubs' ? '#cp-hub-key'
          : tab === 'import' ? '#cp-import-json'
            : tab === 'agents' ? null
              : (a.transportMode === 'stdio' ? '#cp-stdio-name' : a.transportMode === 'cli' ? '#cp-cli-name' : '#cp-add-url')
  );
  el.querySelectorAll('[data-cp-add-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset.cpAddTab;
      if (next === a.tab) return;
      a.tab = next;
      a.imported = null;
      if (next === 'catalog') void loadCatalogForAdd(p);
      paintAdd(p, focusForAddTab(next));
    });
  });
  wireTablistKeys(el, '[data-cp-add-tab]', (tabBtn) => {
    const next = tabBtn.dataset.cpAddTab;
    if (!next || next === a.tab) return;
    a.tab = next;
    a.imported = null;
    if (next === 'catalog') void loadCatalogForAdd(p);
    paintAdd(p, `[data-cp-add-tab="${CSS.escape(next)}"]`);
  });

  // Catalog tab handlers
  if (a.tab === 'catalog') {
    const catSearch = el.querySelector('#cp-cat-search');
    catSearch?.addEventListener('input', () => {
      const pos = catSearch.selectionStart;
      a.catalog.query = catSearch.value;
      paintAdd(p);
      const next = p.el.querySelector('#cp-cat-search');
      if (next) {
        next.focus();
        if (typeof pos === 'number') next.setSelectionRange(pos, pos);
      }
    });
    el.querySelectorAll('[data-cp-cat-add]').forEach((btn) => btn.addEventListener('click', async () => {
      const id = btn.dataset.cpCatAdd;
      if (!id || a.catalog.addingId) return;
      a.catalog.addingId = id;
      a.catalog.error = '';
      paintAdd(p);
      try {
        const profiles = selectedProfilesPayload(a.selectedProfiles);
        const res = await api(`/api/catalog/${encodeURIComponent(id)}/add`, {
          method: 'POST',
          body: JSON.stringify({ profiles }),
        });
        if (!alive(p)) return;
        a.catalog.addingId = '';
        p.changed = true;
        if (res?.signIn?.url) {
          location.href = safeAuthorizeUrl(res.signIn.url).href;
          return;
        }
        toast(`${res?.connection?.name || id} added.`, 'ok');
        if (res?.connection?.id) transitionToConnection(p, res.connection.id);
        else closeConnectionPopup();
      } catch (err) {
        if (!alive(p)) return;
        a.catalog.addingId = '';
        a.catalog.error = err?.message || 'Could not add catalog connection.';
        paintAdd(p);
      }
    }));
  }

  // API (OpenAPI / GraphQL) import form
  const apiForm = el.querySelector('#cp-api-form');
  if (apiForm && a.tab === 'api') {
    apiForm.addEventListener('change', (e) => {
      if (e.target?.name === 'kind') {
        a.apiImport.kind = e.target.value === 'graphql' ? 'graphql' : 'openapi';
        a.apiImport.error = '';
        paintAdd(p, '#cp-api-url');
      }
    });
    apiForm.addEventListener('input', (e) => {
      const t = e.target;
      if (t?.name && Object.hasOwn(a.apiImport, t.name)) {
        a.apiImport[t.name] = t.value;
        a.apiImport.error = '';
      }
    });
    apiForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (a.apiImport.submitting) return;
      const url = String(a.apiImport.url || '').trim();
      const specText = String(a.apiImport.specText || '').trim();
      if (!url && !specText) {
        a.apiImport.error = a.apiImport.kind === 'graphql' ? 'Enter a GraphQL endpoint URL.' : 'Enter an OpenAPI spec URL or paste a spec.';
        paintAdd(p, '#cp-api-url');
        return;
      }
      a.apiImport.submitting = true;
      a.apiImport.error = '';
      paintAdd(p);
      try {
        const res = await sendWithKeyMoveConfirm(
          (b) => api('/api/mcps/import-api', { method: 'POST', body: JSON.stringify(b) }),
          {
            kind: a.apiImport.kind,
            ...(url ? { url } : {}),
            ...(specText ? { specText } : {}),
            ...(a.apiImport.name.trim() ? { name: a.apiImport.name.trim() } : {}),
            ...(a.apiImport.description.trim() ? { description: a.apiImport.description.trim() } : {}),
            ...(a.apiImport.accountLabel.trim() ? { accountLabel: a.apiImport.accountLabel.trim() } : {}),
            ...(a.apiImport.authValue.trim() ? { authHeader: a.apiImport.authHeader.trim() || 'Authorization', authValue: a.apiImport.authValue.trim() } : {}),
          },
        );
        if (!alive(p)) return;
        const connId = res?.connection?.id;
        const profiles = selectedProfilesPayload(a.selectedProfiles);
        if (connId && profiles.some((pr) => pr !== 'all')) {
          await api(`/api/mcps/${encodeURIComponent(connId)}`, { method: 'PATCH', body: JSON.stringify({ profiles }) }).catch(() => {});
        }
        if (!alive(p)) return;
        a.apiImport.submitting = false;
        p.changed = true;
        toast(`Imported ${res?.connection?.name || 'API'} (${res?.toolCount ?? 0} tools).`, 'ok');
        if (connId) transitionToConnection(p, connId);
        else closeConnectionPopup();
      } catch (err) {
        if (!alive(p)) return;
        a.apiImport.submitting = false;
        a.apiImport.error = err?.message || 'Could not import API.';
        paintAdd(p, '#cp-api-url');
      }
    });
  }

  // Hubs tab handlers
  el.querySelectorAll('[data-cp-open-hub]').forEach((btn) => btn.addEventListener('click', async () => {
    const hubId = btn.dataset.cpOpenHub;
    if (!hubId) return;
    await transitionToConnection(p, hubId);
    if (alive(p)) loadHubApps(p, '');
  }));
  el.querySelector('[data-cp-hub-composio-oauth]')?.addEventListener('click', () => {
    a.tab = 'add';
    a.transportMode = 'remote';
    a.remote.url = 'https://connect.composio.dev/mcp';
    a.remote.name = 'Composio';
    a.remote.status = null;
    paintAdd(p);
    runAddRemoteProbe(p);
  });
  const hubForm = el.querySelector('#cp-hub-key-form');
  if (hubForm && a.tab === 'hubs') {
    hubForm.addEventListener('change', (e) => {
      if (e.target?.name === 'provider') {
        a.hub.provider = e.target.value === 'treg' ? 'treg' : 'composio';
        a.hub.error = '';
        paintAdd(p, '#cp-hub-key');
      }
    });
    hubForm.addEventListener('input', (e) => {
      const target = e.target;
      if (target?.name && Object.hasOwn(a.hub, target.name)) {
        a.hub[target.name] = target.value;
        a.hub.error = '';
      }
    });
    hubForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (a.hub.submitting) return;
      const apiKey = String(a.hub.apiKey || '').trim();
      if (!apiKey) {
        a.hub.error = 'Paste your API key.';
        paintAdd(p, '#cp-hub-key');
        return;
      }
      a.hub.submitting = true;
      a.hub.error = '';
      paintAdd(p);
      try {
        const profiles = selectedProfilesPayload(a.selectedProfiles);
        const maxCostUsd = a.hub.maxCostUsd ? Number(a.hub.maxCostUsd) : undefined;
        const res = await api('/api/mcps/hub-key', {
          method: 'POST',
          body: JSON.stringify({
            provider: a.hub.provider,
            apiKey,
            ...(a.hub.accountLabel?.trim() ? { accountLabel: a.hub.accountLabel.trim() } : {}),
            ...(Number.isFinite(maxCostUsd) && maxCostUsd > 0 ? { maxCostUsd } : {}),
            profiles,
          }),
        });
        if (!alive(p)) return;
        a.hub.submitting = false;
        a.hub.apiKey = '';
        p.changed = true;
        toast(`${res?.mcp?.name || 'Hub'} added and key saved in Vault.`, 'ok');
        if (res?.mcp?.id) {
          await transitionToConnection(p, res.mcp.id);
          if (alive(p)) loadHubApps(p, '');
        }
      } catch (err) {
        if (!alive(p)) return;
        a.hub.submitting = false;
        a.hub.error = err?.message || 'Could not add hub key.';
        paintAdd(p, '#cp-hub-key');
      }
    });
  }

  if (a.allowAgentsImport && a.tab === 'agents' && typeof p.ctx.renderImportFromAgents === 'function') {
    const slot = el.querySelector('#cp-agents-import-slot');
    if (slot) {
      p.ctx.renderImportFromAgents(slot, (res) => {
        if (!alive(p)) return;
        const updatedList = Array.isArray(res.updated) ? res.updated : [];
        if (res.added.length || updatedList.length) p.changed = true;
        a.imported = {
          addedCount: res.added.length,
          addedNames: res.added.map((item) => item.name || item.id),
          updatedCount: updatedList.length,
          updatedNames: updatedList.map((item) => item.name || item.id),
          secretsMoved: res.secretsMoved,
          skipped: res.skipped,
        };
        paintAdd(p, '.cp-add-foot [data-cp-close]');
      });
    }
  }

  // Switch between Remote URL, Local stdio, and CLI tool (when allowed)
  el.querySelectorAll('[data-cp-transport-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!a.allowLocal) {
        a.transportMode = 'remote';
        return;
      }
      const rawMode = btn.dataset.cpTransportMode;
      const nextMode = rawMode === 'stdio' || rawMode === 'cli' ? rawMode : 'remote';
      if (nextMode === 'stdio' && !a.stdio.name && a.remote.name) a.stdio.name = a.remote.name;
      if (nextMode === 'cli' && !a.cli.name && a.remote.name) a.cli.name = a.remote.name;
      if (nextMode === 'remote' && !a.remote.name && (a.stdio.name || a.cli.name)) a.remote.name = a.stdio.name || a.cli.name;
      a.transportMode = nextMode;
      paintAdd(p, nextMode === 'stdio' ? '#cp-stdio-name' : nextMode === 'cli' ? '#cp-cli-name' : '#cp-add-url');
    });
  });

  // Profile pills on Add tab
  el.querySelectorAll('[data-cp-add-profile]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.cpAddProfile;
      if (!id) return;
      if (a.selectedProfiles.has(id)) a.selectedProfiles.delete(id);
      else a.selectedProfiles.add(id);
      paintAdd(p, `[data-cp-add-profile="${CSS.escape(id)}"]`);
    });
  });

  // Keep <details> open state across repaints
  el.querySelector('[data-cp-advanced]')?.addEventListener('toggle', (e) => {
    a.remote.advancedOpen = Boolean(e.currentTarget.open);
  });

  // Use redirected URL from probe
  el.querySelector('[data-cp-use-redirect]')?.addEventListener('click', () => {
    if (!a.remote.redirectUrl) return;
    a.remote.url = a.remote.redirectUrl;
    runAddRemoteProbe(p);
  });

  // Existing-service choices (avoid creating accidental copies)
  el.querySelector('[data-cp-exists-open]')?.addEventListener('click', async () => {
    const m = a.remote.existingMatch;
    if (!m?.id || a.remote.submitting) return;
    if (m.enabled === false) {
      a.remote.submitting = true;
      paintAdd(p);
      try {
        await api(`/api/mcps/${encodeURIComponent(m.id)}/toggle`, { method: 'POST', body: JSON.stringify({ enabled: true }) });
        p.changed = true;
      } catch (err) {
        a.remote.submitting = false;
        toast(err?.message || 'Could not turn on this connection.', 'err');
        paintAdd(p);
        return;
      }
      if (!alive(p)) return;
      a.remote.submitting = false;
    }
    await transitionToConnection(p, m.id, { autoSignIn: m.readiness?.action === 'sign_in' });
  });

  el.querySelector('[data-cp-exists-share]')?.addEventListener('click', async () => {
    const m = a.remote.existingMatch;
    if (!m?.id || a.remote.submitting) return;
    const nextProfiles = [...new Set([...(Array.isArray(m.profiles) ? m.profiles : ['all']), ...selectedProfilesPayload(a.selectedProfiles)])];
    a.remote.submitting = true;
    paintAdd(p);
    try {
      await api(`/api/mcps/${encodeURIComponent(m.id)}`, { method: 'PATCH', body: JSON.stringify({ profiles: nextProfiles }) });
      if (!alive(p)) return;
      p.changed = true;
      a.remote.submitting = false;
      toast(`Added ${m.name} to this project.`, 'ok');
      await transitionToConnection(p, m.id);
    } catch (err) {
      if (!alive(p)) return;
      a.remote.submitting = false;
      toast(err?.message || 'Could not update projects.', 'err');
      paintAdd(p);
    }
  });

  el.querySelector('[data-cp-exists-update]')?.addEventListener('click', async () => {
    const m = a.remote.existingMatch;
    if (!m?.id || !a.remote.existingUrl || a.remote.submitting) return;
    a.remote.submitting = true;
    paintAdd(p);
    try {
      await sendWithKeyMoveConfirm(
        (b) => api(`/api/mcps/${encodeURIComponent(m.id)}`, { method: 'PATCH', body: JSON.stringify(b) }),
        {
          url: a.remote.existingUrl,
          ...(a.remote.existingTransport ? { transport: a.remote.existingTransport } : {}),
          applyToService: true,
        },
      );
      if (!alive(p)) return;
      p.changed = true;
      a.remote.submitting = false;
      toast(`Updated ${m.name}.`, 'ok');
      await transitionToConnection(p, m.id);
    } catch (err) {
      if (!alive(p)) return;
      a.remote.submitting = false;
      toast(err?.message || 'Could not update this connection.', 'err');
      paintAdd(p);
    }
  });

  const submitExistingAddAccount = async () => {
    const m = a.remote.existingMatch;
    const label = String(a.remote.existingLabel || '').trim();
    if (!m?.id || a.remote.submitting) return;
    if (!label) {
      toast('Enter an account label, for example Work or Client X.', 'err');
      p.el.querySelector('#cp-exists-label')?.focus();
      return;
    }
    a.remote.submitting = true;
    paintAdd(p);
    try {
      const res = await api(`/api/mcps/${encodeURIComponent(m.id)}/accounts`, {
        method: 'POST',
        body: JSON.stringify({
          accountLabel: label,
          ...(a.remote.existingUrl ? { url: a.remote.existingUrl } : {}),
        }),
      });
      if (!alive(p)) return;
      const newId = res?.mcp?.id;
      if (!newId) throw new Error('Loop did not add the account.');
      try { sessionStorage.setItem(PICK_AGENTS_KEY, newId); } catch { /* storage off */ }
      p.changed = true;
      a.remote.submitting = false;
      await transitionToConnection(p, newId, { autoSignIn: true, focusCredentials: res.mcp.readiness?.action !== 'sign_in' });
    } catch (err) {
      if (!alive(p)) return;
      a.remote.submitting = false;
      toast(err?.message || 'Could not add this account.', 'err');
      paintAdd(p, '#cp-exists-label');
    }
  };
  el.querySelector('[data-cp-exists-add]')?.addEventListener('click', submitExistingAddAccount);

  // Sync remote, stdio, or cli field drafts on input
  const addForm = el.querySelector('#cp-add-form');
  if (addForm && a.tab === 'add') {
    const isStdio = a.allowLocal && a.transportMode === 'stdio';
    const isCli = a.allowLocal && a.transportMode === 'cli';
    if (isCli) {
      addForm.addEventListener('input', (e) => {
        const target = e.target;
        if (target?.name && Object.hasOwn(a.cli, target.name)) {
          a.cli[target.name] = target.value;
        }
      });
    } else if (isStdio) {
      addForm.addEventListener('input', (e) => {
        const target = e.target;
        if (target?.name && Object.hasOwn(a.stdio, target.name)) {
          a.stdio[target.name] = target.value;
        }
      });
    } else {
      addForm.addEventListener('input', (e) => {
        const target = e.target;
        if (!target?.name) return;
        if (Object.hasOwn(a.remote, target.name)) {
          a.remote[target.name] = target.value;
        }
        if (target.name === 'url' && a.remote.status) {
          const pos = target.selectionStart;
          a.remote.status = null;
          a.remote.error = '';
          a.remote.redirectUrl = '';
          a.remote.probeToken = '';
          a.remote.existingMatch = null;
          a.remote.existingLabel = '';
          a.remote.existingUrl = '';
          a.remote.existingTransport = '';
          paintAdd(p);
          const nextInput = p.el.querySelector('#cp-add-url');
          if (nextInput) {
            nextInput.focus();
            if (typeof pos === 'number') nextInput.setSelectionRange(pos, pos);
          }
        }
      });
      addForm.addEventListener('change', (e) => {
        const target = e.target;
        if (target?.name === 'transport') a.remote.transport = target.value;
      });
    }

    // Ensure pressing Enter in any single-line input submits even when the submit button is linked via form="...".
    addForm.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && e.target?.tagName === 'INPUT') {
        e.preventDefault();
        if (e.target.id === 'cp-exists-label') {
          submitExistingAddAccount();
          return;
        }
        if (typeof addForm.requestSubmit === 'function') addForm.requestSubmit();
        else addForm.dispatchEvent(new Event('submit', { cancelable: true }));
      }
    });

    addForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const profiles = selectedProfilesPayload(a.selectedProfiles);

      if (isCli) {
        if (a.cli.submitting) return;
        const name = String(a.cli.name || '').trim();
        const program = String(a.cli.program || '').trim();
        if (!name || !program) {
          toast('Name and program are required.', 'err');
          return;
        }
        let payload;
        try {
          const env = typeof parseEnvLines === 'function' ? parseEnvLines(a.cli.env) : {};
          const args = ['--program', program];
          for (const line of String(a.cli.allow || '').split(/\r?\n/)) {
            const trimmed = line.trim();
            if (trimmed) args.push('--allow', trimmed);
          }
          const timeoutNum = Number(a.cli.timeout);
          if (a.cli.timeout !== '' && Number.isFinite(timeoutNum) && timeoutNum > 0) {
            args.push('--timeout', String(Math.floor(timeoutNum)));
          }
          const maxOutNum = Number(a.cli.maxOutput);
          if (a.cli.maxOutput !== '' && Number.isFinite(maxOutNum) && maxOutNum > 0) {
            args.push('--max-output', String(Math.floor(maxOutNum)));
          }
          const accountLabel = String(a.cli.accountLabel || '').trim();
          payload = {
            name,
            ...(accountLabel ? { accountLabel } : {}),
            description: String(a.cli.description || '').trim(),
            transport: 'stdio',
            command: 'loop-cli-tool',
            args,
            env,
            profiles,
          };
        } catch (err) {
          toast(err.message || 'Invalid CLI tool settings.', 'err');
          return;
        }
        a.cli.submitting = true;
        paintAdd(p);
        try {
          const res = await sendWithKeyMoveConfirm(
            (b) => api('/api/mcps', { method: 'POST', body: JSON.stringify(b) }),
            payload,
          );
          if (!alive(p)) return;
          p.changed = true;
          toast(`${res?.mcp?.name || payload.name} added.`, 'ok');
          if (res?.mcp?.id) transitionToConnection(p, res.mcp.id);
          else closeConnectionPopup();
        } catch (err) {
          if (!alive(p)) return;
          a.cli.submitting = false;
          toast(err.message || 'Could not add CLI tool.', 'err');
          paintAdd(p);
        }
        return;
      }

      if (isStdio) {
        if (a.stdio.submitting) return;
        let payload;
        try {
          const args = typeof parseArgsInput === 'function' ? parseArgsInput(a.stdio.args) : [];
          const env = typeof parseEnvLines === 'function' ? parseEnvLines(a.stdio.env) : {};
          const cwd = String(a.stdio.cwd || '').trim();
          const accountLabel = String(a.stdio.accountLabel || '').trim();
          payload = {
            name: String(a.stdio.name || '').trim(),
            ...(accountLabel ? { accountLabel } : {}),
            description: String(a.stdio.description || '').trim(),
            transport: 'stdio',
            command: String(a.stdio.command || '').trim(),
            args,
            env,
            ...(cwd ? { cwd } : {}),
            profiles,
          };
        } catch (err) {
          toast(err.message || 'Invalid local command settings.', 'err');
          return;
        }
        if (!payload.name || !payload.command) {
          toast('Name and command are required.', 'err');
          return;
        }

        a.stdio.submitting = true;
        paintAdd(p);
        try {
          const res = await sendWithKeyMoveConfirm(
            (b) => api('/api/mcps', { method: 'POST', body: JSON.stringify(b) }),
            payload,
          );
          if (!alive(p)) return;
          p.changed = true;
          toast(`${res?.mcp?.name || payload.name} added.`, 'ok');
          if (res?.mcp?.id) transitionToConnection(p, res.mcp.id);
          else closeConnectionPopup();
        } catch (err) {
          if (!alive(p)) return;
          a.stdio.submitting = false;
          toast(err.message || 'Could not add connection.', 'err');
          paintAdd(p);
        }
        return;
      }

      // Remote submit
      const r = a.remote;
      if (r.probing || r.submitting) return;
      r.url = String(r.url || '').trim();
      r.name = String(r.name || '').trim();
      r.accountLabel = String(r.accountLabel || '').trim();
      r.description = String(r.description || '').trim();
      r.token = String(r.token || '').trim();
      r.probeToken = String(r.probeToken || '').trim();
      if (!r.url) {
        toast('Enter a server URL.', 'err');
        p.el.querySelector('#cp-add-url')?.focus();
        return;
      }

      let parsedHeaders = {};
      try {
        parsedHeaders = typeof parseHeaderLines === 'function' ? parseHeaderLines(r.headers) : {};
      } catch (err) {
        toast(err.message || 'Invalid header format.', 'err');
        return;
      }

      const manualToken = r.probeToken || r.token;
      const hasManualHeaders = Object.keys(parsedHeaders).length > 0;

      // Direct save when the user explicitly supplied credentials or extra headers.
      if (manualToken || hasManualHeaders) {
        const finalName = r.name || r.suggestedName || suggestNameFromUrl(r.url);
        const chosenTransport = (r.transport === 'http' || r.transport === 'sse')
          ? r.transport
          : (r.probeTransport || 'http');
        r.submitting = true;
        paintAdd(p);
        try {
          const res = await sendWithKeyMoveConfirm(
            (b) => api('/api/mcps', { method: 'POST', body: JSON.stringify(b) }),
            {
              name: finalName,
              ...(r.accountLabel ? { accountLabel: r.accountLabel } : {}),
              description: r.description,
              transport: chosenTransport,
              url: r.url,
              token: manualToken,
              headers: parsedHeaders,
              profiles,
            },
          );
          if (!alive(p)) return;
          p.changed = true;
          const notice = connectionSaveToast(res?.mcp, finalName);
          toast(notice.message, notice.tone);
          if (res?.mcp?.id) transitionToConnection(p, res.mcp.id);
          else closeConnectionPopup();
        } catch (err) {
          if (!alive(p)) return;
          r.submitting = false;
          toast(err.message || 'Could not save connection.', 'err');
          paintAdd(p);
        }
        return;
      }

      // Clean URL-first Connect: probe first with zero credentials sent.
      await runAddRemoteProbe(p);
    });
  }

  // Import JSON form
  const importForm = el.querySelector('#cp-import-form');
  if (importForm && a.tab === 'import') {
    importForm.querySelector('textarea[name="json"]')?.addEventListener('input', (e) => {
      a.imp.json = e.currentTarget.value;
    });
    importForm.querySelector('select[name="profile"]')?.addEventListener('change', (e) => {
      a.imp.profile = e.currentTarget.value || 'all';
      paintAdd(p, '#cp-import-form select[name="profile"]');
    });
    importForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (a.imp.submitting) return;
      const rawJson = String(a.imp.json || '').trim();
      const profile = String(a.imp.profile || 'all').trim().toLowerCase() || 'all';
      a.imp.submitting = true;
      paintAdd(p);
      try {
        const res = await api('/api/mcps/import', {
          method: 'POST',
          body: JSON.stringify({ json: rawJson, profile }),
        });
        if (!alive(p)) return;
        const addedList = Array.isArray(res.added) ? res.added : [];
        const addedCount = Array.isArray(res.added) ? res.added.length : Number(res.added || 0);
        const updatedList = Array.isArray(res.updated) ? res.updated : [];
        const updatedCount = Array.isArray(res.updated) ? res.updated.length : Number(res.updated || 0);
        const skippedList = Array.isArray(res.skipped) ? res.skipped : [];
        const skippedCount = Array.isArray(res.skipped) ? res.skipped.length : Number(res.skipped || 0);
        const secretsMoved = Number(res.secretsMoved || 0);
        const droppedEntries = [];
        for (const item of [...addedList, ...updatedList]) {
          if (Array.isArray(item?.droppedSettings) && item.droppedSettings.length > 0) {
            droppedEntries.push({
              name: item.name || item.id || 'Connection',
              settings: item.droppedSettings,
            });
          }
        }
        if (Array.isArray(res.droppedSettings) && res.droppedSettings.length > 0) {
          for (const entry of res.droppedSettings) {
            if (typeof entry === 'string') {
              droppedEntries.push({ name: '', settings: [entry] });
            } else if (entry && typeof entry === 'object') {
              droppedEntries.push({
                name: entry.name || entry.server || entry.id || '',
                settings: Array.isArray(entry.settings)
                  ? entry.settings
                  : (Array.isArray(entry.dropped) ? entry.dropped : [entry.setting || entry.reason || JSON.stringify(entry)]),
              });
            }
          }
        }

        if (addedCount > 0 || updatedCount > 0) p.changed = true;
        a.imp.submitting = false;
        a.imp.summary = {
          addedCount,
          addedNames: addedList.map((item) => item?.name || item?.id).filter(Boolean),
          updatedCount,
          updatedNames: updatedList.map((item) => item?.name || item?.id).filter(Boolean),
          secretsMoved,
          skipped: skippedList,
          dropped: droppedEntries,
        };
        if (addedCount > 0 || updatedCount > 0) a.imp.json = '';
        const toastParts = [];
        if (addedCount > 0 || updatedCount === 0) toastParts.push(`Imported ${addedCount} connection${addedCount === 1 ? '' : 's'}`);
        if (updatedCount > 0) toastParts.push(`Updated ${updatedCount} connection${updatedCount === 1 ? '' : 's'}`);
        toast(
          `${toastParts.join(', ')}${secretsMoved ? `, a copy of ${secretsMoved} key${secretsMoved === 1 ? '' : 's'} in your Vault` : ''}${skippedCount ? ` (${skippedCount} skipped)` : ''}.`,
          (addedCount > 0 || updatedCount > 0) ? 'ok' : '',
        );
        paintAdd(p);
      } catch (err) {
        if (!alive(p)) return;
        a.imp.submitting = false;
        toast(err.message || 'Could not import configuration.', 'err');
        paintAdd(p);
      }
    });
  }
}
