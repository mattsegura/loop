// Developer onboarding (#welcome): a fast, calm connector flow.
//   1 Add your first tools (connect a hub, paste mcp.json, or add a server URL + optional Vault key)
//   2 Choose your memory (Loop Markdown, external memory backend, or no memory)
//   3 Your plan: only on a hosted Loop that sells plans (Loop Connect with its free trial, or Loop Local)
//   4 Connect your agents (Claude Code, Codex, Muse, Cursor, Antigravity, Prime Agent, or loop add)
//   -> Open Home (#home)
// The plan comes before the agents: hosted /mcp answers 402 to an account with no plan and no invite
// (lib/app/mcp-http.mjs), so without this step the first call of a new agent fails.
// #welcome/trial is the page after checkout. #welcome/look is a direct route only.
// This file also exports Home's "For you" checklist (views/home-view.js) and the "Connect a second agent" dialog.
// Nothing here sets inline style="..." attributes (the CSP disallows unsafe-inline styles).

import { esc } from '../core/utils.js';
import { agentMark } from '../agent-mark.js';
import { connInitial, tileToneIndex } from './connection-helpers.js';
import { agentRows } from '../agents-view.js';

export const DEFAULT_STEPS = Object.freeze(['tools', 'memory', 'agent']);
export const PLAN_STEPS = Object.freeze(['tools', 'memory', 'plan', 'agent']);
export const STEP_ORDER = Object.freeze(['tools', 'memory', 'agent', 'look', 'plan', 'trial']);
export const STEP_LABEL = Object.freeze({
  tools: 'Add your first tools',
  memory: 'Choose your memory',
  agent: 'Connect your agents',
  look: 'Your look',
  plan: 'Your plan',
  trial: 'Your plan',
});

export const MEMORY_OPTIONS = Object.freeze([
  { id: 'local', name: 'Loop Markdown', sub: 'Built-in Markdown notes with a compact startup index. Default.' },
  { id: 'external', name: 'External memory', sub: 'Use Mem0, Supermemory, Hindsight, Obsidian, or another connected memory server.' },
  { id: 'off', name: 'No memory', sub: 'Use Loop purely as a tool and Vault connector. No notes load at startup.' },
]);

export const LOOK_OPTIONS = Object.freeze([
  { id: 'midnight', name: 'Midnight', sub: 'Midnight blue, warm ivory, and slate. Default Loop.' },
  { id: 'ivory', name: 'Ivory', sub: 'Warm ivory with midnight blue and slate.' },
  { id: 'paper', name: 'Paper', sub: 'Warm white and espresso. Classic Loop.' },
  { id: 'night', name: 'Night', sub: 'Deep cocoa for late hours. Classic dark.' },
  { id: 'moss', name: 'Moss', sub: 'Soft sage paper with a forest green.' },
  { id: 'tide', name: 'Tide', sub: 'Cool mist with a harbour blue.' },
  { id: 'graphite', name: 'Graphite', sub: 'Dark slate with a brass accent.' },
]);

export const FOR_YOU_PROMPT = 'Look at the apps and tools I use all the time. Pick the one that would help me most, and add it to my Loop.';

const POLL_MS = 3000;
const POLL_HIDDEN_MS = 15000;
const SLOT_MS = 1500;
const NEXT_AGENTS = [
  { kind: 'codex', name: 'Codex' },
  { kind: 'cursor', name: 'Cursor' },
  { kind: 'claude-code', name: 'Claude Code' },
  { kind: 'antigravity', name: 'Antigravity' },
  { kind: 'muse', name: 'Muse' },
  { kind: 'prime-agent', name: 'Prime Agent' },
];

const CONNECT_AGENTS = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    hint: 'claude mcp add --transport http --scope user loop',
    copyText: (url) => `claude mcp add --transport http --scope user loop ${url}`,
    copyLabel: 'Copy command',
    copyToast: 'Command copied. Run it, then open /mcp in Claude Code.',
  },
  {
    id: 'codex',
    name: 'Codex',
    hint: 'codex mcp add loop && codex mcp login loop',
    copyText: (url) => `codex mcp add loop --url ${url} && codex mcp login loop`,
    copyLabel: 'Copy command',
    copyToast: 'Command copied. Run it in your terminal.',
  },
  {
    id: 'muse',
    name: 'Muse',
    hint: 'muse mcp login loop',
    copyText: (url) => agentPrompt(url),
    copyLabel: 'Copy prompt',
    copyToast: 'Prompt copied. Paste it in Muse.',
  },
  {
    id: 'cursor',
    name: 'Cursor',
    hint: 'Paste setup prompt or run loop add',
    copyText: (url) => agentPrompt(url),
    copyLabel: 'Copy prompt',
    copyToast: 'Prompt copied. Paste it in Cursor.',
  },
  {
    id: 'antigravity',
    name: 'Antigravity',
    hint: 'Paste setup prompt or run loop add',
    copyText: (url) => agentPrompt(url),
    copyLabel: 'Copy prompt',
    copyToast: 'Prompt copied. Paste it in Antigravity.',
  },
  {
    id: 'prime-agent',
    name: 'Prime Agent',
    hint: 'prime-agent mcp add loop --oauth',
    copyText: (url) => `prime-agent mcp add loop --url ${url} --oauth`,
    copyLabel: 'Copy command',
    copyToast: 'Command copied. Run it, then run /login in Prime Agent.',
  },
];

const LOCAL_INSTALL_COMMANDS = [
  { id: 'install', label: '1. Install Loop', cmd: 'curl -fsSL https://useloop.sh/install.sh | sh' },
  { id: 'start', label: '2. Start Loop and keep that window open', cmd: 'loop start' },
  { id: 'connect', label: '3. In a new window, add your agents', cmd: 'loop add' },
];

const SERVER_STEPS = Object.freeze(['holds', 'look', 'plan', 'trial', 'agent', 'ready', 'done']);
const INFINITY_PATH = 'M13 7c-2.2-3.2-4-5-6.3-5A5 5 0 0 0 6.7 12c2.3 0 4.1-1.8 6.3-5zm0 0c2.2 3.2 4 5 6.3 5a5 5 0 0 0 0-10c-2.3 0-4.1 1.8-6.3 5z';
const infinity = (cls = '', { dot = false, motion = true } = {}) => `
  <svg class="ob-inf ${cls}" viewBox="0 0 26 14" fill="none" aria-hidden="true">
    <path class="ob-inf-path" d="${INFINITY_PATH}" pathLength="100"/>
    ${dot ? `<circle class="ob-inf-dot" r="0.9" cx="13" cy="7">${motion ? `<animateMotion dur="4.5s" begin="1.4s" repeatCount="indefinite" path="${INFINITY_PATH.replace(/z/g, '')}"/>` : ''}</circle>` : ''}
  </svg>`.trim();
const CHECK = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true"><path d="M20 6 9 17l-5-5" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const COPY_IC = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>';
const CLOSE_IC = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';
const SETTINGS_CAPTION = '<p class="ob-fine ob-center">Change look or plan anytime in <a class="ob-link" href="#settings">Settings</a></p>';

/* ── Pure helpers ─────────────────────────────────────────────────────────── */

export function reducedMotion() {
  try { return Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches); } catch { return false; }
}

/** Add your first tools -> Choose your memory -> (Your plan) -> Connect your agents -> Home. */
export function stepsFor({ planStep = false } = {}) {
  return [...(planStep ? PLAN_STEPS : DEFAULT_STEPS)];
}

export function nextStep(step, { planStep = false } = {}) {
  const steps = stepsFor({ planStep });
  const at = steps.indexOf(step);
  return (at >= 0 && steps[at + 1]) || 'agent';
}

export function prevStep(step, { planStep = false } = {}) {
  if (step === 'trial') return 'plan';
  const steps = stepsFor({ planStep });
  return steps[Math.max(0, steps.indexOf(step) - 1)];
}

function normalizeRouteStep(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'welcome' || s === 'holds') return 'tools';
  if (s === 'ready') return 'agent';
  return STEP_ORDER.includes(s) ? s : '';
}

/** The step to show: direct route wins (look/plan/trial stay reachable), then saved step, else tools. Then see planFirst(). */
export function resolveStep({ routeStep = '', savedStep = '', billingEnabled = false } = {}) {
  const normRoute = normalizeRouteStep(routeStep);
  if (normRoute) {
    if (!billingEnabled && (normRoute === 'plan' || normRoute === 'trial')) return 'agent';
    return normRoute;
  }
  const normSaved = String(savedStep || '').trim().toLowerCase();
  if (normSaved === 'agent' || normSaved === 'ready') return 'agent';
  if (normSaved === 'memory') return 'memory';
  if ((normSaved === 'plan' || normSaved === 'trial') && billingEnabled) return normSaved;
  return 'tools';
}

export function parseWelcomeRoute(subSeg = '', params = new URLSearchParams()) {
  const raw = String(subSeg || '').toLowerCase();
  const step = normalizeRouteStep(raw);
  const checkout = params.get('checkout');
  const sessionId = String(params.get('session_id') || '');
  return {
    step,
    checkout: checkout === 'success' || checkout === 'cancel' ? checkout : '',
    sessionId: /^cs_(?:test|live)_[A-Za-z0-9_]{4,200}$/.test(sessionId) ? sessionId : '',
  };
}

export function agentPrompt(mcpUrl) {
  const url = String(mcpUrl || '').trim() || `${location.origin}/mcp`;
  return `Connect to my Loop. Add the MCP server ${url}, then give me the sign-in link so I can approve it.`;
}

/** "December 13, 2026" */
export function formatDay(iso) {
  const t = Date.parse(iso || '');
  if (!Number.isFinite(t)) return '';
  return new Date(t).toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
}

const priceOf = (billing, id, fallback) => billing?.plans?.find?.((p) => p.id === id)?.priceMonthly ?? fallback;

/** The three plan cards (used on #welcome/plan). */
export function planCards(billing = {}) {
  const trial = billing.trialEligible !== false;
  const teamPlan = billing?.plans?.find?.((p) => p.id === 'team');
  const teamWaitlist = teamPlan ? teamPlan.waitlistOnly !== false : !billing.teamCheckoutEnabled;
  const extraDevice = billing.extraDevicePriceMonthly || 5;
  return [
    {
      id: 'free',
      name: 'Loop Local',
      lede: 'Runs on your own computer. Yours for ever.',
      price: '$0',
      per: 'for ever',
      note: 'No card needed',
      features: ['Any number of apps and agents', 'One computer', 'Unlimited local activity', 'Open source (AGPL-3.0)'],
      cta: 'Continue',
    },
    {
      id: 'pro',
      name: 'Loop Connect',
      recommended: true,
      lede: 'Loop in the cloud, for agents on any computer.',
      price: `$${priceOf(billing, 'pro', 12)}`,
      per: 'a month',
      note: trial ? '7-day free trial' : '',
      features: ['Agents reach your Loop from anywhere', `2 devices, then $${extraDevice} a month each`, 'Unlimited connections and agents', 'Approve agents from your phone'],
      cta: trial ? 'Start 7-day free trial' : 'Continue to checkout',
    },
    {
      id: 'team',
      name: 'Loop Team',
      lede: 'Shared team workspace governance, unlimited devices, and 365-day audit logs.',
      price: `$${priceOf(billing, 'team', 24)}`,
      per: 'a seat, a month',
      note: teamWaitlist ? 'Coming soon' : trial ? '7-day free trial' : '',
      features: ['Everything in Loop Connect', 'Team workspace governance', '365-day audit logs', 'Unlimited devices'],
      waitlist: teamWaitlist,
      cta: teamWaitlist ? 'Join waitlist' : trial ? 'Start 7-day free trial' : 'Continue to checkout',
    },
  ];
}

/** Rows for "Your free trial has started." */
export function trialRows(billing = {}) {
  const plan = billing.plan === 'team' ? 'team' : 'pro';
  const card = planCards(billing).find((c) => c.id === plan);
  const until = formatDay(billing.trialEndsAt || billing.currentPeriodEnd);
  const devices = billing.entitlements?.limits?.maxDevices;
  const storage = billing.entitlements?.limits?.maxStorageBytes;
  return [
    ['Plan', card.name],
    ['Free until', until || 'Seven days from today'],
    ['Then', `${card.price} ${card.per}`],
    ['Devices', devices == null ? 'Any number' : `${devices} included`],
    ['Cloud storage', storage ? `${Math.round(storage / (1024 ** 3))} GB` : '1 GB'],
  ];
}

/** The first agent that has connected to Loop, or null. */
/** The agents of this Loop from GET /api/agents, each with the time that Loop last saw it. */
async function agentStatus(api) {
  const res = await api('/api/agents');
  const rows = agentRows(Array.isArray(res?.agents) ? res.agents : [], Array.isArray(res?.connected) ? res.connected : []);
  return { agents: rows.map((r) => ({ id: r.id, name: r.name, kind: r.kind, lastSeenAt: r.lastSeenAt })) };
}

export function connectedAgent(setup) {
  const agents = Array.isArray(setup?.agents) ? setup.agents : [];
  return agents.find((a) => a && a.lastSeenAt) || null;
}

/** "useloop.sh/w/2961…f8ba/mcp": no scheme, long parts cut in the middle. The full address stays in the copied prompt. */
export function shortUrl(url) {
  return String(url || '').replace(/^https?:\/\//, '').split('/')
    .map((part) => (part.length > 16 ? `${part.slice(0, 4)}…${part.slice(-4)}` : part)).join('/');
}

/* ── For you (Home) ───────────────────────────────────────────────────────── */

const FY_PREFIX = 'loop.forYou.v1.';
const FY_LAST = 'loop.forYou.last';

/** The local copy is kept for each account, so a shared browser does not mix them up. */
export function readForYouCache(account = '') {
  try {
    const key = account || localStorage.getItem(FY_LAST) || '';
    if (!key) return null;
    const raw = localStorage.getItem(FY_PREFIX + key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function writeForYouCache(account, forYou) {
  if (!account || !forYou) return;
  try {
    localStorage.setItem(FY_PREFIX + account, JSON.stringify({ show: Boolean(forYou.show), done: forYou.done || 0, steps: forYou.steps || [], firstAgent: forYou.firstAgent || null }));
    localStorage.setItem(FY_LAST, account);
  } catch {
    /* storage off: the server copy is enough */
  }
}

/** True while the For you list is open for the account that was last signed in on this browser. */
export function forYouOpen() {
  return Boolean(readForYouCache()?.show);
}

export function forYouHtml(fy) {
  if (!fy || !Array.isArray(fy.steps)) return '';
  const by = Object.fromEntries(fy.steps.map((s) => [s.id, Boolean(s.done)]));
  const first = fy.firstAgent?.name || '';
  const total = fy.total || fy.steps.length || 4;
  const done = fy.done ?? fy.steps.filter((s) => s.done).length;
  const step = (id, n, title, sub, action, extra = '') => `
    <li class="fy-step ${by[id] ? 'is-done' : ''}" data-fy-step="${id}">
      <span class="fy-n" aria-hidden="true">${by[id] ? CHECK : n}</span>
      <span class="fy-txt"><span class="fy-t">${title}</span><span class="fy-s">${sub}</span>${extra}</span>
      ${by[id] ? '<span class="fy-ok">Done</span>' : action}
    </li>`;
  return `
    <section class="fy" role="region" aria-labelledby="fy-title" data-fy-done="${done}">
      <div class="fy-head">
        <h2 class="fy-title" id="fy-title">For you</h2>
        <span class="fy-count">${done} of ${total} done</span>
        <button type="button" class="fy-hide" data-fy-hide>Hide</button>
      </div>
      <div class="fy-bar" aria-hidden="true"><span class="fy-bar-${Math.max(0, Math.min(4, done))}"></span></div>
      <ol class="fy-list">
        ${step('agent', 1, 'Connect your first agent', by.agent ? `${esc(first || 'Your agent')} is connected.` : 'Give your agent one prompt or one link. It sets up Loop by itself.',
          '<button type="button" class="btn sm fill" data-fy-agent>Connect</button>')}
        ${step('app', 2, 'Add an app', 'Add it once. Every agent you connect can use it.',
          `<button type="button" class="btn sm ${by.agent ? 'fill' : ''}" data-fy-app>Add an app</button>`)}
        ${step('add', 3, 'Have your agent add something to your Loop', `Give ${esc(first || 'your agent')} this prompt. It picks what helps you most.`,
          '<button type="button" class="btn sm" data-fy-copy>Copy prompt</button>',
          by.add ? '' : `<span class="fy-prompt"><span>${esc(FOR_YOU_PROMPT)}</span><button type="button" class="fy-copy" data-fy-copy>Copy</button></span>`)}
        ${step('second', 4, 'Connect a second agent', 'It gets everything in your Loop the moment it connects.',
          '<button type="button" class="btn sm" data-fy-second>Connect</button>')}
      </ol>
    </section>`;
}

/* ── The view ─────────────────────────────────────────────────────────────── */

let view = null;

export function destroyOnboarding() {
  if (!view) return;
  for (const t of view.timers) clearTimeout(t);
  view.timers.clear();
  view = null;
}

function later(fn, ms) {
  const v = view;
  if (!v) return 0;
  const id = setTimeout(() => {
    v.timers.delete(id);
    if (view === v) fn();
  }, ms);
  v.timers.add(id);
  return id;
}

function save(patch) {
  const v = view;
  if (!v) return Promise.resolve(null);
  return v.ctx.api('/api/onboarding', { method: 'PATCH', body: JSON.stringify(patch) })
    .then((res) => {
      if (view === v && res?.onboarding) {
        v.data = res;
        if (typeof res.onboarding.step === 'string') v.serverStep = res.onboarding.step;
      }
      return res;
    })
    .catch(() => null);
}

// Advances lib/routes/onboarding.mjs cleanly through its allowed transitions without 400/409 errors.
async function syncServerStep(uiStep) {
  const v = view;
  if (!v || v.data?.onboarding?.completedAt || v.data?.onboarding?.dismissedAt) return null;
  const target = uiStep === 'tools' ? 'holds' : uiStep === 'memory' ? 'look' : uiStep;
  if (!SERVER_STEPS.includes(target)) return null;
  const cur = SERVER_STEPS.includes(v.serverStep) ? v.serverStep : 'holds';
  if (cur === target || cur === 'done') return null;
  const curIdx = SERVER_STEPS.indexOf(cur);
  const tgtIdx = SERVER_STEPS.indexOf(target);
  if (tgtIdx < curIdx) return save({ step: target });
  // Stepping forward from holds must pass through look before plan/agent/ready.
  if (cur === 'holds' && tgtIdx > SERVER_STEPS.indexOf('look')) {
    await save({ step: 'look' });
    if (view !== v) return null;
  }
  if (target === 'ready' && v.serverStep !== 'agent') {
    await save({ step: 'agent' });
    if (view !== v) return null;
  }
  return save({ step: target });
}

function progressHtml(v) {
  const steps = stepsFor({ planStep: hasPlanStep(v) });
  const n = steps.indexOf(v.step === 'trial' ? 'plan' : v.step) + 1; // the page after checkout is a part of the plan step
  if (!n) {
    return `
      <div class="ob-progress">
        <p class="ob-step-k">${esc(STEP_LABEL[v.step])}</p>
      </div>`;
  }
  return `
    <div class="ob-progress">
      <ol class="ob-bars" aria-hidden="true">${steps.map((_, i) => `<li class="${i < n ? 'is-on' : ''} ${i === n - 1 ? 'is-now' : ''}"></li>`).join('')}</ol>
      <p class="ob-step-k">Step ${n} of ${steps.length} · ${esc(STEP_LABEL[v.step])}</p>
    </div>`;
}

function footHtml({ back = true, next = 'Continue', nextAttrs = 'data-ob-next', skip = '' } = {}) {
  const left = back
    ? '<button type="button" class="ob-link" data-ob-back>Back</button>'
    : skip
      ? `<button type="button" class="ob-link" data-ob-skip-step>${esc(skip)}</button>`
      : '<span></span>';
  return `
    <div class="ob-foot">
      ${left}
      <span class="ob-foot-r">
        ${back && skip ? `<button type="button" class="ob-link" data-ob-skip-step>${esc(skip)}</button>` : ''}
        ${next ? `<button type="button" class="btn fill ob-cta" ${nextAttrs}>${esc(next)}</button>` : ''}
      </span>
    </div>`;
}

/* ── Step 1: Add your first tools ─────────────────────────────────────────── */

function toolsHtml(v) {
  const addedSummary = v.addedCount > 0 ? `
    <div class="cp-sec st-list">
      <div class="vd-row" role="status" aria-live="polite">
        <span class="vd-k">Added ${v.addedCount} ${v.addedCount === 1 ? 'tool' : 'tools'}</span>
        <span class="vd-v">${esc(v.addedNames.slice(-4).join(', '))}</span>
      </div>
    </div>` : '';

  return `
    <h1 class="ob-h">Add your first tools</h1>
    <p class="ob-sub">Connect a hub, paste your mcp.json, or add a server URL. Keys save to your Vault automatically.</p>
    <form class="st-list ph-no-record ph-no-capture" data-ob-import-form>
      <label class="field" for="ob-mcp-json">
        <span class="st-grp">Paste mcp.json</span>
        <textarea
          id="ob-mcp-json"
          name="json"
          class="code-input ph-no-record ph-no-capture"
          rows="5"
          spellcheck="false"
          placeholder='{ "mcpServers": { "linear": { "url": "https://mcp.linear.app/mcp" } } }'
        >${esc(v.mcpJson || '')}</textarea>
      </label>
      <div class="vd-foot">
        <button type="submit" class="vd-act" data-ob-import-btn ${v.importBusy ? 'disabled' : ''}>${v.importBusy ? 'Importing…' : 'Import mcp.json'}</button>
        ${v.importStatus ? `<span class="vd-when ${v.importErr ? 'vd-note is-err' : 'ap-inst-state is-ok'}" role="status" aria-live="polite">${esc(v.importStatus)}</span>` : ''}
      </div>
    </form>
    <form class="cp-sec st-list ph-no-record ph-no-capture" data-ob-url-form>
      <div class="st-grp">Add a server URL</div>
      <label class="vd-row">
        <span class="vd-k">Name</span>
        <input class="vd-in" type="text" name="name" maxlength="80" placeholder="Linear" value="${esc(v.serverName || '')}" required>
      </label>
      <label class="vd-row">
        <span class="vd-k">Server URL</span>
        <input class="vd-in" type="url" name="url" placeholder="https://mcp.linear.app/mcp" value="${esc(v.serverUrl || '')}" required>
      </label>
      <label class="vd-row">
        <span class="vd-k">API key</span>
        <input class="vd-in ph-no-record ph-no-capture" type="password" name="token" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" data-protonpass-ignore="true" placeholder="Optional — saved to Vault" value="${esc(v.serverKey || '')}">
      </label>
      <div class="vd-foot">
        <button type="submit" class="vd-act" data-ob-url-btn ${v.urlBusy ? 'disabled' : ''}>${v.urlBusy ? 'Adding…' : 'Add server'}</button>
        ${v.urlStatus ? `<span class="vd-when ${v.urlErr ? 'vd-note is-err' : 'ap-inst-state is-ok'}" role="status" aria-live="polite">${esc(v.urlStatus)}</span>` : ''}
      </div>
    </form>
    ${addedSummary}
    ${footHtml({ back: false, skip: 'Skip for now', next: 'Continue' })}
    ${SETTINGS_CAPTION}`;
}

/* ── Step 2: Choose your memory ───────────────────────────────────────────── */

function memoryHtml(v) {
  const mode = v.memoryMode || 'local';
  const conns = Array.isArray(v.memoryConns) ? v.memoryConns : [];
  const externalPicker = mode === 'external'
    ? (conns.length > 0
      ? `
        <div class="cp-sec st-list">
          <label class="vd-row">
            <span class="vd-k">Memory server</span>
            <select class="vd-in" data-ob-memory-ext aria-label="External memory server">
              <option value="" ${!v.memoryExternalId ? 'selected' : ''}>Choose a connection later</option>
              ${conns.map((c) => `<option value="${esc(c.id)}" ${v.memoryExternalId === c.id ? 'selected' : ''}>${esc(c.name || c.id)}${c.detected ? ' · memory tools' : ''}</option>`).join('')}
            </select>
          </label>
        </div>`
      : '<p class="ob-look-note">Add a memory server (for example Mem0, Supermemory, Hindsight, or Obsidian) on Home, then select it in Memory.</p>')
    : '';
  return `
    <h1 class="ob-h">Choose your memory</h1>
    <p class="ob-sub">Use Loop Markdown, plug in your own memory backend, or keep memory off. Change this anytime in Memory.</p>
    <div class="ob-looks" data-ob-memory-group role="radiogroup" aria-label="Memory source">
      ${MEMORY_OPTIONS.map((o) => `
        <button type="button" role="radio" class="ob-look" data-ob-memory="${o.id}" aria-checked="${o.id === mode}" tabindex="${o.id === mode ? 0 : -1}">
          <span class="ob-radio" aria-hidden="true"></span>
          <span class="ob-look-txt"><span class="ob-look-t">${esc(o.name)}</span><span class="ob-look-d">${esc(o.sub)}</span></span>
        </button>`).join('')}
    </div>
    ${externalPicker}
    ${footHtml({ back: true, skip: 'Skip for now', next: v.memoryBusy ? 'Saving…' : 'Continue', nextAttrs: `data-ob-memory-next ${v.memoryBusy ? 'disabled' : ''}` })}
    ${SETTINGS_CAPTION}`;
}

/* ── Look (direct route), Plan (step 3 on a hosted Loop), Trial ───────────── */

function lookHtml(state) {
  return `
    <div class="ob-look-grid">
      <div class="ob-look-main">
        <h1 class="ob-h">Pick your look.</h1>
        <p class="ob-sub">Tap a Look to see your Loop in it. Change look or plan anytime in Settings.</p>
        <div class="ob-looks" role="radiogroup" aria-label="Look">
          ${LOOK_OPTIONS.map((o) => `
            <button type="button" role="radio" class="ob-look" data-ob-look="${o.id}" aria-checked="${o.id === state.look}" tabindex="${o.id === state.look ? 0 : -1}">
              <span class="ob-radio" aria-hidden="true"></span>
              <span class="ob-sw ob-sw-${o.id}" aria-hidden="true"><i></i><i></i><i></i></span>
              <span class="ob-look-txt"><span class="ob-look-t">${o.name}</span><span class="ob-look-d">${o.sub}</span></span>
            </button>`).join('')}
        </div>
        <label class="ob-toggle"><input type="checkbox" role="switch" data-ob-auto-night ${state.autoNight ? 'checked' : ''}><span class="ob-toggle-ui" aria-hidden="true"></span><span>Use Midnight when my computer is in dark mode</span></label>
        <p class="ob-look-note" data-ob-look-note aria-live="polite">${lookNote(state.look)}</p>
        ${footHtml({ back: true, next: 'Continue' })}
        ${SETTINGS_CAPTION}
      </div>
      ${lookPreviewHtml(state.look)}
    </div>`;
}

const PV_ICONS = {
  home: ['0 0 20 20', '1.6', '<path d="M3 9l7-6 7 6v8H3z"/>'],
  profiles: ['0 0 20 20', '1.6', '<path d="M10 5.6C8.5 4.4 6.3 3.9 3 4.1v11.4c3.3-.2 5.5.3 7 1.5 1.5-1.2 3.7-1.7 7-1.5V4.1c-3.3-.2-5.5.3-7 1.5z"/><path d="M10 5.6V17"/>'],
  vault: ['0 0 20 20', '1.6', '<rect x="4" y="9" width="12" height="8" rx="2"/><path d="M7 9V6.5a3 3 0 0 1 6 0V9"/>'],
  settings: ['0 0 24 24', '1.7', '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>'],
};
const pvIcon = (id) => {
  const [box, width, body] = PV_ICONS[id];
  return `<svg viewBox="${box}" fill="none" stroke="currentColor" stroke-width="${width}" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
};

export function greetingFor(hour) {
  if (hour >= 5 && hour < 12) return 'Good morning.';
  if (hour >= 12 && hour < 18) return 'Good afternoon.';
  return 'Good evening.';
}

function lookPreviewHtml(look) {
  const o = LOOK_OPTIONS.find((x) => x.id === look) || LOOK_OPTIONS[0];
  const host = globalThis.location?.host || 'useloop.sh';
  const step = ({ n, title, sub, done = false, action = '' }) => `
    <li class="ob-pv-step ${done ? 'is-done' : ''}">
      <span class="ob-pv-num">${done ? CHECK : n}</span>
      <span class="ob-pv-tx"><span class="ob-pv-t">${title}</span><span class="ob-pv-s">${sub}</span></span>
      ${action}
    </li>`;
  const row = (name, detail, tone, state) => `
    <li class="ob-pv-row">
      <span class="conn-logo-letter conn-tile-${tileToneIndex(name)} ob-pv-tile">${esc(connInitial(name))}</span>
      <span class="ob-pv-tx"><span class="ob-pv-t">${name}</span><span class="ob-pv-s">${detail}</span></span>
      <span class="ob-pv-chip is-${tone}"><i></i>${state}</span>
    </li>`;
  const nav = (id, label, on = false) => `<span class="${on ? 'is-on' : ''}">${pvIcon(id)}${label}</span>`;
  return `
    <div class="ob-pv-wrap" aria-hidden="true">
      <div class="ob-pv" data-ob-pv="${o.id}">
        <div class="ob-pv-bar"><span class="ob-pv-dots"><i></i><i></i><i></i></span><span class="ob-pv-url">${esc(host)}</span></div>
        <div class="ob-pv-app">
          <div class="ob-pv-in">
            <div class="ob-pv-top"><span class="ob-pv-logo"></span><span class="ob-pv-icons"><svg viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg></span></div>
            <p class="ob-pv-h">${greetingFor(new Date().getHours())}</p>
            <p class="ob-pv-sub">Three agents use your Loop. One app needs you.</p>
            <div class="ob-pv-card">
              <div class="ob-pv-ch"><b>For you</b><span>1 of 4 done</span></div>
              <ul class="ob-pv-list">
                ${step({ n: 1, title: 'Connect your first agent', sub: 'Claude Code is connected.', done: true })}
                ${step({ n: 2, title: 'Add an app', sub: 'Every agent you connect can use it.', action: '<span class="ob-pv-btn">Add app</span>' })}
              </ul>
            </div>
            <div class="ob-pv-card">
              <div class="ob-pv-ch"><b>Connections</b><span>3 apps</span></div>
              <ul class="ob-pv-list">
                ${row('Gmail', 'Claude Code and Codex use it', 'ok', 'Connected')}
                ${row('Linear', 'Sign in again to keep it working', 'warn', 'Needs sign-in')}
                ${row('Notion', 'Codex asked to use it', 'info', 'Waiting for you')}
              </ul>
            </div>
          </div>
          <div class="ob-pv-nav">${nav('home', 'Home', true)}${nav('profiles', 'Profiles')}${nav('vault', 'Vault')}${nav('settings', 'Settings')}</div>
        </div>
      </div>
      <p class="ob-pv-cap">Preview · <b data-ob-pv-name>${o.name}</b> · <span data-ob-pv-sub>${o.sub}</span></p>
    </div>`;
}

let lookVarsCache = null;
function lookVars() {
  if (lookVarsCache) return lookVarsCache;
  const out = {};
  try {
    for (const sheet of document.styleSheets) {
      let rules;
      try { rules = sheet.cssRules; } catch { continue; }
      for (const rule of rules || []) {
        const m = /^:root\[data-look="([a-z]+)"\]$/.exec(rule.selectorText || '');
        if (!m) continue;
        const vars = out[m[1]] || (out[m[1]] = {});
        for (let i = 0; i < rule.style.length; i++) vars[rule.style[i]] = rule.style.getPropertyValue(rule.style[i]).trim();
      }
    }
  } catch { return out; }
  if (Object.keys(out).length) lookVarsCache = out;
  return out;
}

function paintLookPreview(root, look) {
  const pv = root.querySelector('[data-ob-pv]');
  if (!pv) return;
  const o = LOOK_OPTIONS.find((x) => x.id === look) || LOOK_OPTIONS[0];
  const vars = lookVars()[o.id];
  if (vars && pv.style) {
    pv.removeAttribute('style');
    for (const [k, val] of Object.entries(vars)) pv.style.setProperty(k, val);
  }
  pv.setAttribute('data-ob-pv', o.id);
  const name = root.querySelector('[data-ob-pv-name]');
  const sub = root.querySelector('[data-ob-pv-sub]');
  if (name) name.textContent = o.name;
  if (sub) sub.textContent = o.sub;
}

export function lookNote(look, theme = (typeof window !== 'undefined' ? window.loopTheme?.get?.() : null)) {
  if (!theme || !look || theme.effective === look || theme.effective !== 'midnight') return '';
  const name = LOOK_OPTIONS.find((o) => o.id === look)?.name || look;
  return `Your computer is in dark mode, so Loop shows Midnight. Turn off the switch to see ${name}.`;
}

function paintLookNote(root, look) {
  const note = root.querySelector('[data-ob-look-note]');
  if (note) note.textContent = lookNote(look);
}

function planHtml(v) {
  const b = v.billing || {};
  const active = b.loopConnectActive && b.plan !== 'free';
  if (active || b.invited) {
    return `
      <h1 class="ob-h">Pick your plan.</h1>
      <p class="ob-sub">${active ? `${esc(b.planName || 'Loop Connect')} is already active on this Loop.` : 'Your invite includes Loop Connect.'} There is nothing to pay here.</p>
      ${footHtml()}
      ${SETTINGS_CAPTION}`;
  }
  const cards = planCards(b);
  const pick = cards.find((c) => c.id === v.plan) || cards[1];
  return `
    <h1 class="ob-h">Pick your plan.</h1>
    <p class="ob-sub">${b.trialEligible === false ? 'Cancel any time in Settings, under Plan.' : 'Both paid plans start with a 7-day free trial. Cancel before it ends and you pay nothing.'}</p>
    <div class="ob-plans" role="radiogroup" aria-label="Plan">
      ${cards.map((c) => `
        <button type="button" role="radio" class="ob-plan ${c.recommended ? 'is-rec' : ''}" data-ob-plan="${c.id}" aria-checked="${c.id === pick.id}" tabindex="${c.id === pick.id ? 0 : -1}">
          ${c.recommended ? '<span class="ob-rec">Recommended</span>' : ''}
          <span class="ob-plan-top"><span class="ob-plan-n">${c.name}</span><span class="ob-radio" aria-hidden="true"></span></span>
          <span class="ob-plan-l">${c.lede}</span>
          <span class="ob-price"><span class="ob-price-n">${c.price}</span><span class="ob-price-p">${c.per}</span></span>
          ${c.note ? `<span class="ob-plan-note">${c.note}</span>` : '<span class="ob-plan-note"></span>'}
          <ul class="ob-feat">${c.features.map((f) => `<li>${CHECK}<span>${esc(f)}</span></li>`).join('')}</ul>
        </button>`).join('')}
    </div>
    <form class="ob-waitlist" data-ob-waitlist ${pick.waitlist ? '' : 'hidden'}>
      <label><span>Email for the Loop Team waitlist</span><input type="email" name="email" required autocomplete="email" placeholder="you@example.com"></label>
    </form>
    <div class="ob-foot">
      <button type="button" class="ob-link" data-ob-back>Back</button>
      <span class="ob-foot-r"><button type="button" class="btn fill ob-cta" data-ob-plan-go><span class="ob-cta-l">${esc(pick.cta)}</span></button></span>
    </div>
    <div class="ob-foot ob-foot-fine">
      <p class="ob-fine">Prices in US dollars. Need SSO or a commercial licence? Talk to us about Enterprise.</p>
      <p class="ob-fine" data-ob-plan-fine>${pick.id === 'free' ? 'No card needed.' : pick.waitlist ? 'We email you when Loop Team opens.' : pick.note ? `Free for 7 days, then ${pick.price} ${pick.per}.` : `${pick.price} ${pick.per}.`}</p>
    </div>
    ${SETTINGS_CAPTION}`;
}

function trialHtml(v) {
  if (v.trialPending) {
    return `
      <div class="ob-center ob-trial">
        <div class="ob-wait" role="status"><span class="ob-dots" aria-hidden="true"><i></i><i></i><i></i></span><span>Waiting for Stripe to confirm your plan…</span></div>
        <button type="button" class="btn ob-cta" data-ob-trial-retry>Check again</button>
      </div>
      ${footHtml({ next: 'Continue' })}`;
  }
  const b = v.billing || {};
  const until = formatDay(b.trialEndsAt || b.currentPeriodEnd);
  const untilShort = until.replace(/, \d{4}$/, '');
  return `
    <div class="ob-center ob-trial">
      <svg class="ob-ring" viewBox="0 0 52 52" aria-hidden="true"><circle class="ob-ring-c" cx="26" cy="26" r="23" pathLength="100"/><path class="ob-ring-k" d="M16 27l7 7 14-15" pathLength="100"/></svg>
      <h1 class="ob-h">${b.trialing ? 'Your free trial has started.' : `${esc(b.planName || 'Your plan')} is active.`}</h1>
      <p class="ob-sub">${b.trialing && untilShort ? `You pay nothing until ${esc(untilShort)}. Stripe emailed the details.` : 'Stripe emailed the details.'}</p>
      <dl class="ob-rows">${trialRows(b).map(([k, val]) => `<div class="ob-row"><dt>${esc(k)}</dt><dd>${esc(val)}</dd></div>`).join('')}</dl>
      <button type="button" class="btn fill ob-cta" data-ob-next>Continue</button>
      ${b.trialing && untilShort ? `<p class="ob-fine">Cancel before ${esc(untilShort)} in Settings, under Plan, and pay nothing.</p>` : ''}
      ${SETTINGS_CAPTION}
    </div>`;
}

function hasHostedCloudPlan(v) {
  const b = v?.billing || {};
  return Boolean(b.billingEnabled && ((b.loopConnectActive && b.plan !== 'free') || b.invited));
}

function isHostedLocalChoice(v) {
  const b = v?.billing || {};
  const planChoice = v?.plan || v?.data?.onboarding?.planChoice || '';
  return Boolean(b.billingEnabled) && !hasHostedCloudPlan(v) && planChoice === 'free';
}

/**
 * The setup has the plan step: a hosted Loop that sells plans, and no invite.
 * It stays after the checkout, so the step count does not change on the last step.
 */
function hasPlanStep(v) {
  const b = v?.billing || {};
  if (!b.billingEnabled || b.invited) return false;
  return !hasHostedCloudPlan(v) || Boolean(v?.data?.onboarding?.planChoice);
}

/**
 * Hosted /mcp would answer 402: no plan, no invite, and Loop Local not picked.
 * Not after a checkout (sessionId): Stripe can be slow to confirm it, and a person must not pay two times.
 */
function needsPlan(v) {
  return Boolean(v?.billing?.billingEnabled) && !hasHostedCloudPlan(v) && !isHostedLocalChoice(v) && !v?.sessionId;
}

/** The agent step opens only for an account that can use it. Else the plan comes first. */
function planFirst(v, step) {
  return step === 'agent' && needsPlan(v) ? 'plan' : step;
}

/* ── Last step: Connect your agents ───────────────────────────────────────── */

function agentHtml(v) {
  const url = String(v.data?.mcpUrl || '').trim() || `${location.origin}/mcp`;
  if (isHostedLocalChoice(v)) {
    return `
      <h1 class="ob-h">Connect your agents</h1>
      <p class="ob-sub">Run these commands in your terminal to start Loop locally and add your agents.</p>
      <div class="st-list">
        ${LOCAL_INSTALL_COMMANDS.map((step) => `
          <div class="vd-row">
            <span class="vd-k">${esc(step.label)}</span>
            <span class="vd-v mono">${esc(step.cmd)}</span>
            <button type="button" class="vd-act" data-ob-copy-cmd="${esc(step.id)}">Copy</button>
          </div>
        `).join('')}
      </div>
      ${footHtml({ back: true, next: 'Open Home', nextAttrs: 'data-ob-finish' })}
      ${SETTINGS_CAPTION}`;
  }

  const agent = v.connected;
  const installableById = new Map((Array.isArray(v.installable) ? v.installable : []).map((a) => [a.id, a]));
  const canLocalInstall = !v.data?.hosted && installableById.size > 0;

  const statusHtml = agent ? `
    <div class="st-list">
      <div class="vd-row" role="status" aria-live="polite">
        <span class="vd-k">${esc(agent.name || 'Your agent')} is connected</span>
        <span class="vd-v ln-v"><span class="is-ok">Connected</span></span>
        <button type="button" class="vd-act" data-ob-second>Connect another</button>
      </div>
    </div>` : `
    <div class="ob-detect" role="status" aria-live="polite">
      <div class="ob-status">
        <span class="ob-pill"><span class="ob-ping" aria-hidden="true"></span>Waiting for your agent</span>
        <button type="button" class="ob-link" data-ob-recheck>Check again</button>
      </div>
    </div>`;

  const agentRowsHtml = CONNECT_AGENTS.map((a) => {
    const localInfo = installableById.get(a.id);
    const isInstalled = Boolean(v.installedAgents.has(a.id) || localInfo?.connected);
    const canInstall = canLocalInstall && Boolean(localInfo?.installed) && !isInstalled;
    const busy = v.installingAgent === a.id;
    const statusLabel = isInstalled ? 'Installed' : a.hint;
    return `
      <div class="vd-row" role="listitem">
        <span class="ln-ic">${agentMark({ kind: a.id, name: a.name }, esc, 'aa-mk')}</span>
        <span class="ln-tx">
          <span class="ln-t">${esc(a.name)}</span>
          <span class="ln-d" title="${esc(statusLabel)}">${esc(statusLabel)}</span>
        </span>
        ${canInstall ? `<button type="button" class="vd-act" data-ob-install-agent="${esc(a.id)}" ${busy ? 'disabled' : ''}>${busy ? 'Installing…' : 'Install'}</button>` : ''}
        <button type="button" class="vd-act" data-ob-agent-copy="${esc(a.id)}">${esc(a.copyLabel)}</button>
      </div>`;
  }).join('');

  const linkRow = v.tab === 'link' ? `
    <div class="vd-row ph-no-record ph-no-capture">
      <span class="vd-k">One-use link</span>
      <span class="vd-v mono">${v.linkError ? esc(v.linkError) : v.link?.url ? esc(v.link.url) : 'Creating one-use link…'}</span>
      ${v.link?.url ? '<button type="button" class="vd-act" data-ob-copy-link>Copy link</button>' : ''}
    </div>` : '';

  return `
    <h1 class="ob-h">Connect your agents</h1>
    <p class="ob-sub">Connect Claude Code, Codex, Muse, Cursor, Antigravity, Prime Agent, or run loop add.</p>
    ${statusHtml}
    <div class="st-list" role="list" aria-label="Supported agents">
      ${agentRowsHtml}
    </div>
    <div class="cp-sec st-list">
      <div class="vd-row">
        <span class="vd-k">CLI</span>
        <span class="vd-v mono">loop add</span>
        <button type="button" class="vd-act" data-ob-copy-cmd="connect">Copy</button>
      </div>
      <div class="vd-row">
        <span class="vd-k">MCP URL</span>
        <span class="vd-v mono" title="${esc(url)}">${esc(shortUrl(url))}</span>
        <button type="button" class="vd-act" data-ob-copy>Copy prompt</button>
      </div>
      ${linkRow}
      ${v.tab !== 'link' ? '<div class="vd-foot"><button type="button" class="vd-act" data-ob-tab="link">Use a one-use link instead</button></div>' : ''}
    </div>
    ${footHtml({ back: true, next: 'Open Home', nextAttrs: 'data-ob-finish' })}
    ${SETTINGS_CAPTION}`;
}

function stepHtml(v) {
  const s = v.step;
  if (s === 'look') return lookHtml(v.look);
  if (s === 'plan') return planHtml(v);
  if (s === 'trial') return trialHtml(v);
  if (s === 'memory') return memoryHtml(v);
  if (s === 'agent') return agentHtml(v);
  return toolsHtml(v);
}

function paint({ dir = '' } = {}) {
  const v = view;
  if (!v) return;
  v.root.innerHTML = `
    <section class="ob" data-ob-step="${v.step}" aria-labelledby="ob-live">
      ${progressHtml(v)}
      <div class="ob-body ${dir === 'none' ? '' : dir ? `ob-in-${dir}` : 'ob-in'}" id="ob-live">${stepHtml(v)}</div>
    </section>`;
  wire();
  const h = v.root.querySelector('.ob-h');
  if (dir && dir !== 'none' && h) {
    h.tabIndex = -1;
    h.focus({ preventScroll: true });
  }
}

export function goTo(step, { dir = 'fwd', persist = true } = {}) {
  const v = view;
  const target = planFirst(v, normalizeRouteStep(step));
  if (!v || !target) return;
  v.step = target;
  try { history.replaceState(null, '', `#welcome/${target}`); } catch {}
  window.__loopAnalytics?.pageview(`#welcome/${target}`, { section: 'welcome', step: target });
  if (persist) void syncServerStep(target);
  if (target === 'memory') void loadMemoryConfig();
  if (target === 'agent') startAgentStep();
  paint({ dir });
}

export function switchLook(look, from = null, also = null) {
  const apply = () => {
    also?.();
    window.loopTheme?.set?.(look);
  };
  const root = document.documentElement;
  if (reducedMotion() || typeof document.startViewTransition !== 'function' || document.hidden) {
    apply();
    return;
  }
  const r = from?.getBoundingClientRect?.() || { left: innerWidth / 2, top: innerHeight / 2, width: 0, height: 0 };
  const x = r.left + Math.min(r.width, 48) / 2 + 12;
  const y = r.top + r.height / 2;
  const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  root.style.setProperty('--ob-vt-x', `${Math.round(x)}px`);
  root.style.setProperty('--ob-vt-y', `${Math.round(y)}px`);
  root.style.setProperty('--ob-vt-r', `${Math.ceil(radius)}px`);
  root.setAttribute('data-ob-vt', '');
  const t = document.startViewTransition(apply);
  t.finished.catch(() => {}).finally(() => root.removeAttribute('data-ob-vt'));
}

function wireRadios(group, onPick) {
  if (!group) return;
  const radios = () => [...group.querySelectorAll('[role="radio"]')];
  const select = (btn, ev) => {
    radios().forEach((b) => {
      const on = b === btn;
      b.setAttribute('aria-checked', String(on));
      b.tabIndex = on ? 0 : -1;
    });
    onPick(btn, ev);
  };
  group.addEventListener('click', (e) => {
    const btn = e.target.closest('[role="radio"]');
    if (btn) select(btn, e);
  });
  group.addEventListener('keydown', (e) => {
    const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    const all = radios();
    const at = all.indexOf(document.activeElement);
    if (at < 0) return;
    e.preventDefault();
    const next = all[(at + step + all.length) % all.length];
    next.focus();
    select(next, null);
  });
}

async function handleImportMcpJson(e) {
  e.preventDefault();
  const v = view;
  if (!v || v.importBusy) return;
  const rawJson = String(v.mcpJson || '').trim();
  if (!rawJson) {
    v.importStatus = 'Paste your mcp.json first.';
    v.importErr = true;
    paint({ dir: 'none' });
    return;
  }
  try {
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Paste a valid JSON object.');
    }
  } catch (err) {
    v.importStatus = err?.message || 'Invalid JSON format.';
    v.importErr = true;
    v.ctx.toast?.(v.importStatus, 'err');
    paint({ dir: 'none' });
    return;
  }
  v.importBusy = true;
  v.importStatus = '';
  v.importErr = false;
  paint({ dir: 'none' });
  try {
    const res = await v.ctx.api('/api/mcps/import', {
      method: 'POST',
      body: JSON.stringify({ json: rawJson, profile: 'all' }),
    });
    if (view !== v) return;
    const addedList = Array.isArray(res?.added) ? res.added : [];
    const updatedList = Array.isArray(res?.updated) ? res.updated : [];
    const addedCount = addedList.length;
    const updatedCount = updatedList.length;
    const secretsMoved = Number(res?.secretsMoved || 0);
    const total = addedCount + updatedCount;
    const names = [...addedList, ...updatedList].map((item) => item?.name || item?.id).filter(Boolean);
    v.importBusy = false;
    if (total > 0) {
      v.mcpJson = '';
      v.addedCount += total;
      for (const n of names) {
        if (!v.addedNames.includes(n)) v.addedNames.push(n);
      }
      const lead = addedCount > 0
        ? `Added ${addedCount} ${addedCount === 1 ? 'tool' : 'tools'}`
        : `Updated ${updatedCount} ${updatedCount === 1 ? 'tool' : 'tools'}`;
      v.importStatus = secretsMoved > 0
        ? `${lead} · ${secretsMoved} ${secretsMoved === 1 ? 'key' : 'keys'} saved to Vault`
        : lead;
      v.importErr = false;
      v.ctx.toast?.(v.importStatus, 'ok');
      window.__loopAnalytics?.track?.('onboarding_mcp_json_imported', {
        added: addedCount,
        updated: updatedCount,
        secrets_moved: secretsMoved,
      });
    } else {
      v.importStatus = 'No new servers found in that mcp.json.';
      v.importErr = false;
      v.ctx.toast?.(v.importStatus);
    }
    paint({ dir: 'none' });
  } catch (err) {
    if (view !== v) return;
    v.importBusy = false;
    v.importStatus = err?.message || 'Could not import mcp.json.';
    v.importErr = true;
    v.ctx.toast?.(v.importStatus, 'err');
    paint({ dir: 'none' });
  }
}

async function handleAddServerUrl(e) {
  e.preventDefault();
  const v = view;
  if (!v || v.urlBusy) return;
  const name = String(v.serverName || '').trim();
  const url = String(v.serverUrl || '').trim();
  const token = String(v.serverKey || '').trim();
  if (!name || !url) {
    v.urlStatus = 'Enter both a name and a server URL.';
    v.urlErr = true;
    paint({ dir: 'none' });
    return;
  }
  v.urlBusy = true;
  v.urlStatus = '';
  v.urlErr = false;
  paint({ dir: 'none' });
  try {
    const res = await v.ctx.api('/api/mcps', {
      method: 'POST',
      body: JSON.stringify({
        name,
        transport: 'http',
        url,
        ...(token ? { token } : {}),
        profiles: ['all'],
      }),
    });
    if (view !== v) return;
    const savedName = res?.mcp?.name || name;
    v.urlBusy = false;
    v.serverName = '';
    v.serverUrl = '';
    v.serverKey = '';
    v.addedCount += 1;
    if (!v.addedNames.includes(savedName)) v.addedNames.push(savedName);
    // Loop saves the connection also when the first contact fails. Say what is true: a server such as Linear
    // needs a sign-in before its tools work, and a wrong address gives no tools at all.
    const needsSignIn = Boolean(res?.mcp?.authRequired);
    const noContact = !needsSignIn && Boolean(res?.mcp?.lastError);
    v.urlStatus = needsSignIn
      ? `Added ${savedName}. It needs sign-in: open it on Home after setup and choose Sign in.`
      : noContact
        ? `Added ${savedName}, but Loop could not reach it. Check the address${token ? ' and the key' : ''}; you can open it on Home after setup.`
        : token
          ? `Added ${savedName} · Key saved to Vault`
          : `Added ${savedName}`;
    v.urlErr = noContact;
    v.ctx.toast?.(v.urlStatus, noContact ? 'err' : needsSignIn ? '' : 'ok');
    window.__loopAnalytics?.track?.('onboarding_server_url_added', { has_key: Boolean(token) });
    paint({ dir: 'none' });
  } catch (err) {
    if (view !== v) return;
    v.urlBusy = false;
    v.urlStatus = err?.message || 'Could not add server.';
    v.urlErr = true;
    v.ctx.toast?.(v.urlStatus, 'err');
    paint({ dir: 'none' });
  }
}

async function installLocalAgent(id) {
  const v = view;
  if (!v || v.installingAgent) return;
  const entry = CONNECT_AGENTS.find((a) => a.id === id);
  if (!entry) return;
  v.installingAgent = id;
  paint({ dir: 'none' });
  try {
    const res = await v.ctx.api('/api/agents/install', {
      method: 'POST',
      body: JSON.stringify({ targets: [id] }),
    });
    if (view !== v) return;
    const first = Array.isArray(res?.results) ? res.results[0] : null;
    if (first && first.ok === false) {
      throw new Error(first.error || `Could not install into ${entry.name}.`);
    }
    v.installedAgents.add(id);
    v.ctx.toast?.(`Added Loop to ${entry.name}. Restart it to finish.`, 'ok');
    window.__loopAnalytics?.track?.('onboarding_agent_installed', { agent: id });
  } catch (err) {
    if (view !== v) return;
    v.ctx.toast?.(err?.message || `Could not install into ${entry.name}.`, 'err');
  }
  if (view !== v) return;
  v.installingAgent = '';
  paint({ dir: 'none' });
}

function wire() {
  const v = view;
  const root = v.root;

  root.querySelectorAll('[data-ob-owner-name]').forEach((inp) => inp.addEventListener('input', () => {
    v.ownerName = inp.value;
  }));

  // Step 1: Paste mcp.json
  const importForm = root.querySelector('[data-ob-import-form]');
  if (importForm) {
    importForm.querySelector('textarea[name="json"]')?.addEventListener('input', (e) => {
      v.mcpJson = e.currentTarget.value;
    });
    importForm.addEventListener('submit', handleImportMcpJson);
  }

  // Step 1: Add a server URL
  const urlForm = root.querySelector('[data-ob-url-form]');
  if (urlForm) {
    urlForm.querySelector('input[name="name"]')?.addEventListener('input', (e) => {
      v.serverName = e.currentTarget.value;
    });
    urlForm.querySelector('input[name="url"]')?.addEventListener('input', (e) => {
      v.serverUrl = e.currentTarget.value;
    });
    urlForm.querySelector('input[name="token"]')?.addEventListener('input', (e) => {
      v.serverKey = e.currentTarget.value;
    });
    urlForm.addEventListener('submit', handleAddServerUrl);
  }

  root.querySelector('[data-ob-next]')?.addEventListener('click', () => {
    if (v.step === 'look') save({ look: v.look.look, autoNight: v.look.autoNight });
    goTo(nextStep(v.step, { planStep: hasPlanStep(v) }));
  });
  root.querySelector('[data-ob-back]')?.addEventListener('click', () => goTo(prevStep(v.step, { planStep: hasPlanStep(v) }), { dir: 'back' }));
  root.querySelector('[data-ob-skip]')?.addEventListener('click', () => finish({ dismiss: true }));
  root.querySelector('[data-ob-skip-step]')?.addEventListener('click', () => {
    if (v.step === 'tools' || v.step === 'memory') goTo(nextStep(v.step, { planStep: hasPlanStep(v) }));
    else finish({ complete: true });
  });
  root.querySelector('[data-ob-finish]')?.addEventListener('click', () => finish({ complete: true }));

  // Step 2: Choose your memory wiring
  wireRadios(root.querySelector('[data-ob-memory-group]'), (btn) => {
    v.memoryMode = btn.dataset.obMemory || 'local';
    v.memoryTouched = true;
    paint({ dir: 'none' });
  });
  root.querySelector('[data-ob-memory-ext]')?.addEventListener('change', (e) => {
    v.memoryExternalId = e.currentTarget.value;
    v.memoryTouched = true;
  });
  root.querySelector('[data-ob-memory-next]')?.addEventListener('click', () => {
    void saveMemoryAndContinue();
  });

  // Direct #welcome/look wiring
  paintLookPreview(root, v.look.look);
  wireRadios(root.querySelector('.ob-looks'), (btn) => {
    v.look.look = btn.dataset.obLook;
    switchLook(v.look.look, btn, () => paintLookPreview(root, v.look.look));
    paintLookNote(root, v.look.look);
    save({ look: v.look.look });
  });
  root.querySelector('[data-ob-auto-night]')?.addEventListener('change', (e) => {
    v.look.autoNight = e.target.checked;
    window.loopTheme?.setAutoNight?.(v.look.autoNight);
    paintLookNote(root, v.look.look);
    save({ autoNight: v.look.autoNight });
  });

  // Step 3 on a hosted Loop: Your plan
  const planGroup = root.querySelector('.ob-plans');
  wireRadios(planGroup, (btn) => {
    v.plan = btn.dataset.obPlan;
    const card = planCards(v.billing).find((c) => c.id === v.plan);
    const label = root.querySelector('.ob-cta-l');
    if (label) {
      label.classList.remove('ob-swap');
      void label.offsetWidth;
      label.textContent = card.cta;
      label.classList.add('ob-swap');
    }
    const fine = root.querySelector('[data-ob-plan-fine]');
    if (fine) fine.textContent = card.id === 'free' ? 'No card needed.' : card.waitlist ? 'We email you when Loop Team opens.' : card.note ? `Free for 7 days, then ${card.price} ${card.per}.` : `${card.price} ${card.per}.`;
    const wl = root.querySelector('[data-ob-waitlist]');
    if (wl) wl.hidden = !card.waitlist;
  });
  root.querySelector('[data-ob-plan-go]')?.addEventListener('click', (e) => choosePlan(e.currentTarget));
  root.querySelector('[data-ob-waitlist]')?.addEventListener('submit', (e) => {
    e.preventDefault();
    choosePlan(root.querySelector('[data-ob-plan-go]'));
  });
  root.querySelector('[data-ob-trial-retry]')?.addEventListener('click', () => syncTrial(v.sessionId, { tries: 1 }));

  // Last step: Connect your agents wiring
  const url = String(v.data?.mcpUrl || '').trim() || `${location.origin}/mcp`;
  root.querySelectorAll('[data-ob-agent-copy]').forEach((btn) => btn.addEventListener('click', () => {
    const entry = CONNECT_AGENTS.find((a) => a.id === btn.dataset.obAgentCopy);
    if (!entry) return;
    v.ctx.copyText(entry.copyText(url), entry.copyToast);
    window.__loopAnalytics?.track?.('onboarding_agent_copied', { agent: entry.id });
  }));
  root.querySelectorAll('[data-ob-install-agent]').forEach((btn) => btn.addEventListener('click', () => {
    void installLocalAgent(btn.dataset.obInstallAgent);
  }));
  root.querySelectorAll('[data-ob-tab]').forEach((b) => b.addEventListener('click', () => {
    v.tab = b.dataset.obTab;
    if (v.tab === 'link' && !v.link) makeLink();
    paint({ dir: 'none' });
  }));
  root.querySelectorAll('[data-ob-copy-cmd]').forEach((btn) => btn.addEventListener('click', () => {
    const item = LOCAL_INSTALL_COMMANDS.find((c) => c.id === btn.dataset.obCopyCmd);
    if (item) v.ctx.copyText(item.cmd, 'Command copied.');
  }));
  root.querySelector('[data-ob-copy]')?.addEventListener('click', () => {
    v.ctx.copyText(agentPrompt(v.data?.mcpUrl), 'Prompt copied. Paste it in your agent.');
  });
  root.querySelector('[data-ob-copy-link]')?.addEventListener('click', () => {
    if (!v.link?.url) return;
    v.ctx.copyText(v.link.url, 'Link copied. Open it in your agent.');
  });
  root.querySelector('[data-ob-recheck]')?.addEventListener('click', () => checkAgent(true));
  root.querySelector('[data-ob-second]')?.addEventListener('click', () => openSecondAgent({
    api: v.ctx.api,
    copyText: v.ctx.copyText,
    firstAgent: v.connected,
    mcpUrl: v.data?.mcpUrl,
  }));
}

async function choosePlan(btn) {
  const v = view;
  if (!v || v.busy) return;
  const card = planCards(v.billing).find((c) => c.id === v.plan) || planCards(v.billing)[1];
  if (card.id === 'free') {
    v.plan = 'free';
    await save({ planChoice: 'free' });
    goTo('agent');
    return;
  }
  if (card.waitlist) {
    const form = v.root.querySelector('[data-ob-waitlist]');
    const input = form?.querySelector('input[name="email"]');
    if (!input?.value || (typeof form.reportValidity === 'function' && !form.reportValidity())) {
      input?.focus();
      return;
    }
    v.busy = true;
    try {
      await v.ctx.api('/api/billing/waitlist', { method: 'POST', body: JSON.stringify({ plan: 'team', email: input.value }) });
      v.ctx.toast('You are on the Loop Team waitlist. Pick a plan to go on now.', 'ok');
    } catch (err) {
      v.ctx.toast(err.message, 'err');
    }
    v.busy = false;
    return;
  }
  v.busy = true;
  if (btn) {
    btn.disabled = true;
    btn.querySelector('.ob-cta-l').textContent = 'Opening checkout…';
  }
  await save({ planChoice: card.id });
  try {
    const res = await v.ctx.api('/api/billing/checkout', { method: 'POST', body: JSON.stringify({ plan: card.id, returnTo: 'onboarding' }) });
    if (!res?.url) throw new Error('Stripe did not return a checkout page.');
    v.ctx.navigate ? v.ctx.navigate(res.url) : location.assign(res.url);
  } catch (err) {
    if (view !== v) return;
    v.busy = false;
    v.ctx.toast(err.message, 'err');
    if (btn) {
      btn.disabled = false;
      btn.querySelector('.ob-cta-l').textContent = card.cta;
    }
  }
}

async function syncTrial(sessionId, { tries = 4 } = {}) {
  const v = view;
  if (!v) return;
  let res = null;
  if (sessionId) {
    res = await v.ctx.api('/api/billing/checkout/sync', { method: 'POST', body: JSON.stringify({ sessionId }) }).catch(() => null);
  } else {
    res = await v.ctx.api('/api/billing').catch(() => null);
  }
  if (view !== v) return;
  if (res) v.billing = res;
  const pending = !res || res.pending === true || res.plan === 'free';
  if (pending && tries > 1) {
    v.trialPending = true;
    if (v.step === 'trial') paint({ dir: 'none' });
    later(() => syncTrial(sessionId, { tries: tries - 1 }), 1500);
    return;
  }
  v.trialPending = pending;
  if (v.step === 'trial') paint({ dir: 'none' });
}

async function makeLink() {
  const v = view;
  if (!v || v.linkBusy) return;
  v.linkBusy = true;
  v.linkError = '';
  try {
    let agentId = v.data?.onboarding?.agentId;
    if (!agentId) {
      const made = await v.ctx.api('/api/agents', { method: 'POST', body: JSON.stringify({ name: 'My agent', kind: 'other', key: false }) });
      agentId = made?.agent?.id;
      if (agentId) await save({ agentId });
    }
    if (!agentId) throw new Error('Loop could not make an agent for the link.');
    v.link = await v.ctx.api(`/api/agents/${encodeURIComponent(agentId)}/link`, { method: 'POST', body: JSON.stringify({ from: '' }) });
  } catch (err) {
    v.linkError = err.message || 'Loop could not make a link.';
  }
  v.linkBusy = false;
  if (view === v && v.step === 'agent') paint({ dir: 'none' });
}

async function checkAgent(manual = false) {
  const v = view;
  if (!v || v.step !== 'agent') return;
  try {
    const status = await agentStatus(v.ctx.api);
    if (view !== v) return;
    const agent = connectedAgent(status);
    if (agent && !v.connected) {
      v.connected = agent;
      save({ agentConnected: true, agentName: agent.name || null });
      paint({ dir: 'none' });
      v.root.querySelector('[data-ob-finish]')?.focus();
      return;
    }
  } catch {
    /* try again on the next tick */
  }
  if (manual && view === v) v.ctx.toast('Not yet. Restart your agent or send it a new message, then leave this page open.');
  if (view === v && !v.connected) later(() => checkAgent(), document.hidden ? POLL_HIDDEN_MS : POLL_MS);
}

async function loadMemoryConfig() {
  const v = view;
  if (!v || v.memoryLoaded) return;
  v.memoryLoaded = true;
  const res = await v.ctx.api('/api/memory').catch(() => null);
  if (view !== v || !res) return;
  if (Array.isArray(res.selectableConnections)) v.memoryConns = res.selectableConnections;
  if (!v.memoryTouched) {
    if (res.config?.mode && MEMORY_OPTIONS.some((o) => o.id === res.config.mode)) v.memoryMode = res.config.mode;
    if (typeof res.config?.externalConnectionId === 'string') v.memoryExternalId = res.config.externalConnectionId;
  }
  if (v.step === 'memory') paint({ dir: 'none' });
}

async function saveMemoryAndContinue() {
  const v = view;
  if (!v || v.memoryBusy) return;
  const mode = v.memoryMode || 'local';
  const shouldPatch = mode === 'local' || mode === 'off' || (mode === 'external' && Boolean(v.memoryExternalId));
  if (shouldPatch) {
    v.memoryBusy = true;
    paint({ dir: 'none' });
    const body = mode === 'external'
      ? { mode: 'external', externalConnectionId: v.memoryExternalId }
      : { mode };
    await v.ctx.api('/api/memory/config', { method: 'PATCH', body: JSON.stringify(body) }).catch(() => null);
    if (view !== v) return;
    v.memoryBusy = false;
  }
  goTo(nextStep('memory', { planStep: hasPlanStep(v) }));
}

async function loadInstallable() {
  const v = view;
  if (!v || v.installableLoaded || v.data?.hosted) return;
  v.installableLoaded = true;
  const res = await v.ctx.api('/api/agents/installable').catch(() => null);
  if (view !== v) return;
  if (Array.isArray(res?.agents)) {
    v.installable = res.agents;
    if (v.step === 'agent') paint({ dir: 'none' });
  }
}

function startAgentStep() {
  const v = view;
  if (!v || isHostedLocalChoice(v)) return;
  v.connected = connectedAgent(v.data?.setup) || v.connected || null;
  void loadInstallable();
  if (!v.connected && !v.polling) {
    v.polling = true;
    later(() => checkAgent(), POLL_MS);
  }
}

async function finish({ complete = false, dismiss = false, stay = false } = {}) {
  const v = view;
  if (!v) return;
  let res = null;
  if (complete) {
    await syncServerStep('ready');
    if (view !== v) return;
    res = await save({ complete: true });
    if (!res) res = await save({ dismiss: true });
  } else if (dismiss) {
    res = await save({ dismiss: true });
  }
  if (res?.forYou && res.account) writeForYouCache(res.account, res.forYou);
  if (view !== v || stay) return;
  v.ctx.onDone ? v.ctx.onDone() : (location.hash = '#home');
}

/**
 * Draws #welcome into root. ctx: { api, toast, copyText, subSeg, params, isCurrent, onDone, navigate }.
 */
export async function renderOnboarding(root, ctx) {
  destroyOnboarding();
  const route = parseWelcomeRoute(ctx.subSeg, ctx.params || new URLSearchParams());
  const [data, billing] = await Promise.all([
    ctx.api('/api/onboarding').catch(() => null),
    ctx.api('/api/billing').catch(() => null),
  ]);
  if (ctx.isCurrent && !ctx.isCurrent()) return;
  const theme = window.loopTheme?.get?.() || {};
  const initialOwnerName = String(ctx.ownerName || ctx.auth?.name || data?.ownerName || '').trim();
  const step = resolveStep({
    routeStep: route.step,
    savedStep: data?.onboarding?.step,
    billingEnabled: Boolean(billing?.billingEnabled),
  });
  view = {
    root,
    ctx,
    data,
    billing: billing || { billingEnabled: false },
    teamMine: { teams: [], pendingInvites: [] },
    ownerName: initialOwnerName,
    teamBusy: false,
    timers: new Set(),
    step,
    serverStep: data?.onboarding?.step || 'holds',
    look: {
      look: data?.onboarding?.look || theme.look || 'midnight',
      autoNight: typeof data?.onboarding?.autoNight === 'boolean' ? data.onboarding.autoNight : theme.autoNight !== false,
    },
    plan: data?.onboarding?.planChoice || 'pro',
    tab: 'prompt',
    sessionId: route.sessionId,
    connected: null,
    mcpJson: '',
    importBusy: false,
    importStatus: '',
    importErr: false,
    serverName: '',
    serverUrl: '',
    serverKey: '',
    urlBusy: false,
    urlStatus: '',
    urlErr: false,
    addedCount: 0,
    addedNames: [],
    installable: [],
    installableLoaded: false,
    installedAgents: new Set(),
    installingAgent: '',
    memoryMode: 'local',
    memoryExternalId: '',
    memoryConns: [],
    memoryLoaded: false,
    memoryTouched: false,
    memoryBusy: false,
  };
  view.step = planFirst(view, view.step);
  if (data?.account && data.forYou) writeForYouCache(data.account, data.forYou);
  try { history.replaceState(null, '', `#welcome/${view.step}`); } catch {}
  window.__loopAnalytics?.pageview(`#welcome/${view.step}`, { section: 'welcome', step: view.step });
  if (route.checkout === 'cancel' && view.step === 'plan') {
    ctx.toast('Checkout canceled. Nothing was charged. Your choices are still here.');
  }
  if (view.step === 'trial') {
    view.trialPending = true;
    void syncServerStep('trial');
    syncTrial(route.sessionId);
  } else if (view.step !== 'tools' && !data?.onboarding?.completedAt && !data?.onboarding?.dismissedAt) {
    void syncServerStep(view.step);
  }
  if (view.step === 'memory') void loadMemoryConfig();
  if (view.step === 'agent') startAgentStep();
  paint();
}

/* ── Connect a second agent (full-screen popup) ───────────────────────────── */

let secondOpen = null;

export function closeSecondAgent() {
  if (!secondOpen) return;
  const s = secondOpen;
  secondOpen = null;
  clearTimeout(s.slotTimer);
  clearTimeout(s.pollTimer);
  document.removeEventListener('keydown', s.onKey, true);
  s.el.remove();
  s.returnFocus?.focus?.();
}

/**
 * ctx: { api, copyText, firstAgent: { name, kind }, mcpUrl }.
 * Returns the popup element (tests read it).
 */
export function openSecondAgent(ctx) {
  closeSecondAgent();
  const first = ctx.firstAgent || { name: 'Your agent', kind: 'other' };
  const others = NEXT_AGENTS.filter((a) => a.name !== first.name);
  const el = document.createElement('div');
  el.className = 'ob-second';
  el.setAttribute('role', 'dialog');
  el.setAttribute('aria-modal', 'true');
  el.setAttribute('aria-labelledby', 'ob-second-t');
  const s = { el, i: 0, slotTimer: 0, pollTimer: 0, state: 'idle', seen: 0, returnFocus: document.activeElement, onKey: null };
  secondOpen = s;

  const slotHtml = () => {
    const a = others[s.i % others.length];
    return `${agentMark(a, esc, 'ob-agent-ic')}<span class="ob-slot-n">${esc(a.name)}</span><span class="ob-slot-k">Your next agent</span>`;
  };
  const paintSecond = () => {
    const connected = s.state === 'connected';
    el.innerHTML = `
      <button type="button" class="ob-x" data-ob-second-close aria-label="Close">${CLOSE_IC}</button>
      <div class="ob-second-in">
        <div class="ob-pair ${connected ? 'is-connected' : s.state === 'copied' ? 'is-waiting' : ''}" aria-hidden="true">
          <span class="ob-tile">${agentMark(first, esc, 'ob-agent-ic')}<span class="ob-pop"></span><span class="ob-slot-n">${esc(first.name)}</span><span class="ob-slot-k">Connected</span></span>
          <span class="ob-pair-line is-solid"></span>
          <span class="ob-pair-hub">${infinity()}</span>
          <span class="ob-pair-line ${connected ? 'is-solid' : ''}"></span>
          <span class="ob-tile ob-slot ${connected ? 'is-on' : ''}">${connected ? `${agentMark(s.agent, esc, 'ob-agent-ic')}<span class="ob-pop"></span><span class="ob-slot-n">${esc(s.agent.name)}</span><span class="ob-slot-k">Connected</span>` : slotHtml()}</span>
        </div>
        <h2 class="ob-h" id="ob-second-t">${connected ? `${esc(s.agent.name)} is connected.` : 'Connect a second agent.'}</h2>
        <p class="ob-sub" role="status" aria-live="polite">${connected ? `It can use everything ${esc(first.name)} can use.` : s.state === 'copied' ? 'Prompt copied. Paste it in your next agent.' : `It gets everything ${esc(first.name)} can use, the moment it connects.`}</p>
        <div class="ob-center">
          ${connected
            ? '<button type="button" class="btn fill ob-cta" data-ob-second-close>Done</button>'
            : `<button type="button" class="btn fill ob-cta" data-ob-second-copy>${s.state === 'copied' ? 'Copy again' : 'Connect'}</button>
               <p class="ob-fine">Works with any agent that can use MCP. <button type="button" class="ob-link" data-ob-second-link>Copy the link instead</button></p>`}
        </div>
      </div>`;
    el.querySelectorAll('[data-ob-second-close]').forEach((b) => b.addEventListener('click', closeSecondAgent));
    el.querySelector('[data-ob-second-copy]')?.addEventListener('click', () => {
      ctx.copyText(agentPrompt(ctx.mcpUrl), 'Prompt copied. Paste it in your next agent.');
      s.state = 'copied';
      paintSecond();
      el.querySelector('[data-ob-second-copy]')?.focus();
    });
    el.querySelector('[data-ob-second-link]')?.addEventListener('click', async () => {
      try {
        const made = await ctx.api('/api/agents', { method: 'POST', body: JSON.stringify({ name: 'My next agent', kind: 'other', key: false }) });
        const link = await ctx.api(`/api/agents/${encodeURIComponent(made.agent.id)}/link`, { method: 'POST', body: JSON.stringify({ from: '' }) });
        ctx.copyText(link.url, 'Link copied. Open it in your next agent.');
        s.state = 'copied';
        if (secondOpen === s) paintSecond();
      } catch (err) {
        ctx.toast?.(err.message, 'err');
      }
    });
  };
  const cycle = () => {
    if (secondOpen !== s || s.state === 'connected') return;
    s.i += 1;
    const slot = el.querySelector('.ob-slot');
    if (slot) {
      slot.innerHTML = slotHtml();
      slot.classList.remove('ob-slot-swap');
      void slot.offsetWidth;
      slot.classList.add('ob-slot-swap');
    }
    s.slotTimer = setTimeout(cycle, SLOT_MS);
  };
  const poll = async () => {
    if (secondOpen !== s) return;
    try {
      const status = await agentStatus(ctx.api);
      const seen = (status?.agents || []).filter((a) => a.lastSeenAt);
      if (!s.seen) s.seen = seen.length || 1;
      const fresh = seen.find((a) => a.name !== first.name && seen.length > s.seen) || null;
      if (fresh && secondOpen === s) {
        s.state = 'connected';
        s.agent = fresh;
        clearTimeout(s.slotTimer);
        paintSecond();
        return;
      }
    } catch {
      /* next tick */
    }
    if (secondOpen === s) s.pollTimer = setTimeout(poll, document.hidden ? POLL_HIDDEN_MS : POLL_MS);
  };
  s.onKey = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeSecondAgent();
    } else if (e.key === 'Tab') {
      const f = [...el.querySelectorAll('button')];
      if (!f.length) return;
      const at = f.indexOf(document.activeElement);
      if (e.shiftKey && at <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && at === f.length - 1) { e.preventDefault(); f[0].focus(); }
    }
  };
  document.addEventListener('keydown', s.onKey, true);
  paintSecond();
  document.body.appendChild(el);
  el.querySelector('[data-ob-second-copy]')?.focus();
  if (!reducedMotion()) s.slotTimer = setTimeout(cycle, SLOT_MS);
  s.pollTimer = setTimeout(poll, 0);
  return el;
}
