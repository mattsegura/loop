// Onboarding v3 in a real DOM (linkedom): the step flow (a Loop that sells plans has a plan step),
// Pick your look, the plan cards (Team is honest about its waitlist), the Stripe return, agent
// detection, the Connect a second agent popup, and Home's For you list (with the P2-9 fix).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseHTML } from 'linkedom';

const { window, document } = parseHTML('<!doctype html><html><head><meta name="theme-color" content="#0C1424"></head><body><main id="main"></main></body></html>');
const store = new Map();
const themeCalls = [];
globalThis.window = window;
globalThis.document = document;
globalThis.location = { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#welcome', search: '', href: 'http://127.0.0.1:8799/#welcome', assign(u) { this.assigned = u; } };
globalThis.history = { replaceState(_s, _t, next) { if (typeof next === 'string' && next.startsWith('#')) globalThis.location.hash = next; } };
globalThis.Element = window.Element;
globalThis.Node = window.Node;
globalThis.HTMLElement = window.HTMLElement;
globalThis.HTMLDialogElement = window.HTMLDialogElement || window.HTMLElement;
if (!globalThis.HTMLDialogElement.prototype.showModal) globalThis.HTMLDialogElement.prototype.showModal = function showModal() { this.setAttribute('open', ''); };
globalThis.Event = window.Event;
globalThis.CustomEvent = window.CustomEvent;
globalThis.CSS = { escape: (s) => String(s) };
globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
window.matchMedia = globalThis.matchMedia;
globalThis.MutationObserver = class { observe() {} disconnect() {} };
globalThis.requestAnimationFrame = (cb) => { cb(); return 1; };
globalThis.innerWidth = 1200;
globalThis.innerHeight = 800;
Object.defineProperty(globalThis, 'localStorage', {
  configurable: true,
  value: { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
});
window.HTMLElement.prototype.focus = function focus() {};
window.loopTheme = {
  get: () => ({ look: 'midnight', autoNight: true, effective: 'midnight', dark: true }),
  set: (look, opts) => { themeCalls.push(['set', look, opts]); },
  setAutoNight: (on) => { themeCalls.push(['auto', on]); },
};

const ob = await import('../public/views/onboarding-view.js');
const { renderHome } = await import('../public/views/home-view.js');

const tick = () => new Promise((r) => setTimeout(r, 0));
const BILLING_OFF = { billingEnabled: false, selfHosted: true, plan: 'free' };
const BILLING_ON = {
  billingEnabled: true, plan: 'free', trialEligible: true, loopConnectActive: false, extraDevicePriceMonthly: 5,
  plans: [{ id: 'free', priceMonthly: 0 }, { id: 'pro', priceMonthly: 12 }, { id: 'team', priceMonthly: 24, waitlistOnly: true }],
};

function fakeApi(routes) {
  const calls = [];
  const api = async (p, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    calls.push({ path: p, method: opts.method || 'GET', body });
    const handler = routes[`${opts.method || 'GET'} ${p}`] ?? routes[p];
    if (handler === undefined) throw new Error(`no route ${p}`);
    return typeof handler === 'function' ? handler(body) : handler;
  };
  return { api, calls };
}

function onboardingData(over = {}) {
  return {
    onboarding: { step: 'holds', look: null, autoNight: null, planChoice: null, completedAt: null, dismissedAt: null, ...over },
    needsOnboarding: true,
    account: 'acct1234acct1234',
    mcpUrl: 'https://useloop.sh/mcp',
    setup: { agents: [], connections: 0 },
    forYou: { show: false, steps: [], done: 0, total: 4 },
  };
}

async function mount({ billing = BILLING_OFF, data = onboardingData(), subSeg = '', params = '', extra = {} } = {}) {
  const root = document.createElement('div');
  document.body.appendChild(root);
  const toasts = [];
  const copies = [];
  const { api, calls } = fakeApi({
    'GET /api/onboarding': data,
    'PATCH /api/onboarding': (b) => ({ ...data, onboarding: { ...data.onboarding, ...b } }),
    '/api/billing': billing,
    '/api/setup/status': { agents: [] },
    ...extra,
  });
  let done = 0;
  await ob.renderOnboarding(root, {
    api,
    toast: (m) => toasts.push(m),
    copyText: (t, m) => copies.push([t, m]),
    subSeg,
    params: new URLSearchParams(params),
    isCurrent: () => true,
    onDone: () => { done += 1; },
    navigate: (u) => { location.assigned = u; },
  });
  return { root, calls, toasts, copies, done: () => done };
}

const stepOf = (root) => root.querySelector('.ob')?.dataset.obStep;
const click = (el) => el.dispatchEvent(new window.Event('click', { bubbles: true }));

test('step helpers: tools -> memory -> agent, with the plan before the agents where Loop sells plans', () => {
  assert.deepEqual(ob.stepsFor(), ['tools', 'memory', 'agent']);
  assert.deepEqual(ob.stepsFor({ planStep: true }), ['tools', 'memory', 'plan', 'agent']);
  assert.equal(ob.nextStep('tools'), 'memory');
  assert.equal(ob.nextStep('memory'), 'agent');
  assert.equal(ob.nextStep('memory', { planStep: true }), 'plan');
  assert.equal(ob.nextStep('plan', { planStep: true }), 'agent');
  assert.equal(ob.nextStep('look'), 'agent');
  assert.equal(ob.nextStep('trial', { planStep: true }), 'agent');
  assert.equal(ob.prevStep('agent'), 'memory');
  assert.equal(ob.prevStep('agent', { planStep: true }), 'plan');
  assert.equal(ob.prevStep('plan', { planStep: true }), 'memory');
  assert.equal(ob.prevStep('memory'), 'tools');
  assert.equal(ob.prevStep('trial'), 'plan');
  assert.equal(ob.resolveStep({ routeStep: 'plan', billingEnabled: false }), 'agent');
  assert.equal(ob.resolveStep({ routeStep: 'plan', billingEnabled: true }), 'plan');
  assert.equal(ob.resolveStep({ routeStep: 'memory' }), 'memory');
  assert.equal(ob.resolveStep({ routeStep: 'look' }), 'look');
  assert.equal(ob.resolveStep({ routeStep: 'welcome' }), 'tools');
  assert.equal(ob.resolveStep({ routeStep: 'bogus', savedStep: 'done' }), 'tools');
  assert.equal(ob.resolveStep({ savedStep: 'agent' }), 'agent');
  assert.equal(ob.resolveStep({ savedStep: 'plan', billingEnabled: true }), 'plan');
  assert.equal(ob.resolveStep({ savedStep: 'plan', billingEnabled: false }), 'tools');
  const r = ob.parseWelcomeRoute('trial', new URLSearchParams('checkout=success&session_id=cs_test_abcd1234'));
  assert.deepEqual(r, { step: 'trial', checkout: 'success', sessionId: 'cs_test_abcd1234' });
  assert.equal(ob.parseWelcomeRoute('trial', new URLSearchParams('session_id=../../evil')).sessionId, '');
  assert.match(ob.agentPrompt('https://useloop.sh/w/abc/mcp'), /Add the MCP server https:\/\/useloop\.sh\/w\/abc\/mcp, then give me the sign-in link/);
  assert.equal(ob.formatDay('2026-12-13T12:00:00Z'), 'December 13, 2026');
});

test('look note: says why the page shows Midnight when Auto Midnight is on', () => {
  assert.match(ob.lookNote('moss', { effective: 'midnight' }), /Turn off the switch to see Moss\./);
  assert.match(ob.lookNote('ivory', { effective: 'midnight' }), /Turn off the switch to see Ivory\./);
  assert.equal(ob.lookNote('moss', { effective: 'moss' }), '');
  assert.equal(ob.lookNote('midnight', { effective: 'midnight' }), '');
  assert.equal(ob.lookNote('night', { effective: 'night' }), '');
  assert.equal(ob.lookNote('graphite', { effective: 'graphite' }), '');
});

test('plan cards: Connect is recommended with a trial; Team shows a waitlist until it has a price', () => {
  const cards = ob.planCards(BILLING_ON);
  assert.deepEqual(cards.map((c) => c.name), ['Loop Local', 'Loop Connect', 'Loop Team']);
  assert.equal(cards[0].price, '$0');
  assert.ok(cards[0].features.includes('Unlimited local activity'));
  assert.ok(cards[0].features.includes('Open source (AGPL-3.0)'));
  assert.equal(cards[1].recommended, true);
  assert.equal(cards[1].note, '7-day free trial');
  assert.equal(cards[1].cta, 'Start 7-day free trial');
  assert.equal(cards[2].waitlist, true);
  assert.equal(cards[2].cta, 'Join waitlist');
  const withTeam = ob.planCards({ ...BILLING_ON, plans: [{ id: 'team', priceMonthly: 24, waitlistOnly: false }] });
  assert.equal(withTeam[2].waitlist, false);
  assert.equal(withTeam[2].cta, 'Start 7-day free trial');
  const used = ob.planCards({ ...BILLING_ON, trialEligible: false });
  assert.equal(used[1].note, '');
  assert.equal(used[1].cta, 'Continue to checkout');
});

test('local Loop: 3-step flow (Add your first tools → Choose your memory → Connect your agents), plus direct #welcome/look route', async () => {
  const { root, calls } = await mount({
    extra: {
      'GET /api/memory': { config: { mode: 'local' }, selectableConnections: [{ id: 'mem0', name: 'Mem0', detected: true }] },
      'PATCH /api/memory/config': (b) => ({ config: b }),
    },
  });
  assert.equal(stepOf(root), 'tools');
  assert.match(root.textContent, /Add your first tools/);
  assert.match(root.textContent, /Step 1 of 3 · Add your first tools/);
  assert.ok(root.querySelector('[data-ob-import-form]'));
  assert.ok(root.querySelector('[data-ob-url-form]'));

  click(root.querySelector('[data-ob-next]'));
  assert.equal(stepOf(root), 'memory');
  assert.match(root.textContent, /Step 2 of 3 · Choose your memory/);
  assert.equal(root.querySelector('[data-ob-memory="local"]').getAttribute('aria-checked'), 'true');
  click(root.querySelector('[data-ob-memory="off"]'));
  assert.equal(root.querySelector('[data-ob-memory="off"]').getAttribute('aria-checked'), 'true');
  click(root.querySelector('[data-ob-memory-next]'));
  await tick();
  await tick();
  assert.ok(calls.some((c) => c.method === 'PATCH' && c.path === '/api/memory/config' && c.body.mode === 'off'));

  assert.equal(stepOf(root), 'agent');
  assert.match(root.textContent, /Step 3 of 3 · Connect your agents/);
  assert.match(root.textContent, /Connect your agents/);
  assert.match(root.textContent, /loop add/);
  assert.equal(root.querySelector('[title="https://useloop.sh/mcp"]')?.textContent, 'useloop.sh/mcp');
  assert.match(root.textContent, /Waiting for your agent/);
  await tick();
  const steps = calls.filter((c) => c.method === 'PATCH' && c.path === '/api/onboarding').map((c) => c.body.step).filter(Boolean);
  assert.ok(steps.includes('agent'));

  click(root.querySelector('[data-ob-back]'));
  assert.equal(stepOf(root), 'memory');
  click(root.querySelector('[data-ob-back]'));
  assert.equal(stepOf(root), 'tools');
  ob.destroyOnboarding();

  // Direct #welcome/look route stays functional.
  const lookMount = await mount({ subSeg: 'look' });
  assert.equal(stepOf(lookMount.root), 'look');
  const looks = [...lookMount.root.querySelectorAll('[data-ob-look]')];
  assert.deepEqual(looks.map((b) => b.dataset.obLook), ['midnight', 'ivory', 'paper', 'night', 'moss', 'tide', 'graphite']);
  assert.equal(lookMount.root.querySelector('[data-ob-look="midnight"]').getAttribute('aria-checked'), 'true');
  assert.equal(lookMount.root.querySelector('.ob-preview, .ob-grey'), null, 'no grey preview box');
  assert.match(lookMount.root.textContent, /Use Midnight when my computer is in dark mode/);
  click(lookMount.root.querySelector('[data-ob-look="moss"]'));
  assert.deepEqual(themeCalls.at(-1), ['set', 'moss', undefined]);
  assert.equal(lookMount.root.querySelector('[data-ob-look="moss"]').getAttribute('aria-checked'), 'true');
  assert.ok(lookMount.calls.some((c) => c.method === 'PATCH' && c.body.look === 'moss'));
  ob.destroyOnboarding();
});

// Hosted /mcp answers 402 to an account with no plan. The plan step was lost one time (17d5d9d), and every new
// account then connected an agent that could not work.
test('hosted Loop that sells plans: the plan comes before the agents; an invited account has no plan step', async () => {
  const { root } = await mount({ billing: BILLING_ON, extra: { 'PATCH /api/memory/config': (b) => ({ config: b }) } });
  assert.match(root.textContent, /Step 1 of 4 · Add your first tools/);
  click(root.querySelector('[data-ob-next]'));
  click(root.querySelector('[data-ob-memory-next]'));
  await tick();
  await tick();
  assert.equal(stepOf(root), 'plan');
  assert.match(root.textContent, /Step 3 of 4 · Your plan/);
  ob.destroyOnboarding();

  const direct = await mount({ billing: BILLING_ON, subSeg: 'agent', data: onboardingData({ step: 'agent' }) });
  assert.equal(stepOf(direct.root), 'plan');
  ob.destroyOnboarding();

  const local = await mount({ billing: BILLING_ON, subSeg: 'agent', data: onboardingData({ step: 'agent', planChoice: 'free' }) });
  assert.equal(stepOf(local.root), 'agent');
  assert.match(local.root.textContent, /loop start/);
  ob.destroyOnboarding();

  const invited = await mount({ billing: { ...BILLING_ON, invited: true, loopConnectActive: true }, subSeg: 'agent', data: onboardingData({ step: 'agent' }) });
  assert.equal(stepOf(invited.root), 'agent');
  assert.match(invited.root.textContent, /Step 3 of 3 · Connect your agents/);
  ob.destroyOnboarding();
});

test('hosted Loop: direct #welcome/plan has three cards; Team waitlist is honest; Loop Local continues without Stripe', async () => {
  const { root, calls } = await mount({ billing: BILLING_ON, subSeg: 'plan', data: onboardingData({ step: 'plan' }) });
  assert.equal(stepOf(root), 'plan');
  assert.match(root.textContent, /Both paid plans start with a 7-day free trial\./);
  assert.equal(root.querySelectorAll('[data-ob-plan]').length, 3);
  assert.equal(root.querySelector('[data-ob-plan="pro"]').getAttribute('aria-checked'), 'true');
  assert.match(root.querySelector('[data-ob-plan="pro"]').textContent, /Recommended/);
  assert.equal(root.querySelector('.ob-cta-l').textContent, 'Start 7-day free trial');

  click(root.querySelector('[data-ob-plan="team"]'));
  assert.equal(root.querySelector('.ob-cta-l').textContent, 'Join waitlist');
  assert.equal(root.querySelector('[data-ob-waitlist]').hidden, false);

  click(root.querySelector('[data-ob-plan="free"]'));
  assert.equal(root.querySelector('.ob-cta-l').textContent, 'Continue');
  click(root.querySelector('[data-ob-plan-go]'));
  await tick();
  await tick();
  assert.equal(stepOf(root), 'agent');
  assert.ok(calls.some((c) => c.method === 'PATCH' && c.body.planChoice === 'free'));
  assert.equal(calls.some((c) => c.path === '/api/billing/checkout'), false);
  ob.destroyOnboarding();
});

test('hosted Loop: a paid plan opens Stripe with returnTo onboarding', async () => {
  const { root, calls } = await mount({
    billing: BILLING_ON,
    subSeg: 'plan',
    data: onboardingData({ step: 'plan' }),
    extra: { 'POST /api/billing/checkout': { url: 'https://checkout.stripe.com/c/pay/cs_test_x' } },
  });
  click(root.querySelector('[data-ob-plan-go]'));
  for (let i = 0; i < 4; i += 1) await tick();
  const checkout = calls.find((c) => c.path === '/api/billing/checkout');
  assert.deepEqual(checkout.body, { plan: 'pro', returnTo: 'onboarding' });
  assert.equal(location.assigned, 'https://checkout.stripe.com/c/pay/cs_test_x');
  ob.destroyOnboarding();
});

test('Stripe cancel returns to Plan with the earlier choice; success shows "Your free trial has started."', async () => {
  const cancel = await mount({ billing: BILLING_ON, data: onboardingData({ step: 'plan', planChoice: 'team' }), subSeg: 'plan', params: 'checkout=cancel' });
  assert.equal(stepOf(cancel.root), 'plan');
  assert.equal(cancel.root.querySelector('[data-ob-plan="team"]').getAttribute('aria-checked'), 'true');
  assert.match(cancel.toasts[0], /Checkout canceled\. Nothing was charged\./);
  ob.destroyOnboarding();

  const synced = { ...BILLING_ON, plan: 'pro', planName: 'Loop Connect', trialing: true, trialEndsAt: '2026-12-13T12:00:00.000Z', loopConnectActive: true, synced: true, entitlements: { limits: { maxDevices: 2, maxStorageBytes: 1024 ** 3 } } };
  const ok = await mount({
    billing: BILLING_ON,
    data: onboardingData({ step: 'plan', planChoice: 'pro' }),
    subSeg: 'trial',
    params: 'checkout=success&session_id=cs_test_trial1234',
    extra: { 'POST /api/billing/checkout/sync': synced },
  });
  for (let i = 0; i < 4; i += 1) await tick();
  assert.equal(stepOf(ok.root), 'trial');
  assert.match(ok.root.textContent, /Your plan/);
  assert.match(ok.root.textContent, /Your free trial has started\./);
  assert.match(ok.root.textContent, /You pay nothing until December 13\./);
  const rows = Object.fromEntries([...ok.root.querySelectorAll('.ob-row')].map((r) => [r.querySelector('dt').textContent, r.querySelector('dd').textContent]));
  assert.deepEqual(rows, { Plan: 'Loop Connect', 'Free until': 'December 13, 2026', Then: '$12 a month', Devices: '2 included', 'Cloud storage': '1 GB' });
  assert.deepEqual(ok.calls.find((c) => c.path === '/api/billing/checkout/sync').body, { sessionId: 'cs_test_trial1234' });
  click(ok.root.querySelector('[data-ob-next]'));
  assert.equal(stepOf(ok.root), 'agent');
  ob.destroyOnboarding();
});

test('Step 2 shows a connected agent, copies the prompt, and Open Home finishes the setup', async () => {
  const waiting = await mount({ data: onboardingData({ step: 'agent' }) });
  assert.equal(stepOf(waiting.root), 'agent');
  click(waiting.root.querySelector('[data-ob-copy]'));
  assert.match(waiting.copies[0][0], /^Connect to my Loop\. Add the MCP server https:\/\/useloop\.sh\/mcp/);
  ob.destroyOnboarding();

  const data = onboardingData({ step: 'agent' });
  data.setup = { agents: [{ id: 'a1', name: 'Claude Code', kind: 'claude-code', lastSeenAt: '2026-12-06T00:00:00Z' }], connections: 0 };
  const { root, calls, done } = await mount({ data });
  assert.equal(stepOf(root), 'agent');
  assert.match(root.textContent, /Claude Code is connected/);
  assert.match(root.textContent, /Connected/);
  click(root.querySelector('[data-ob-finish]'));
  for (let i = 0; i < 4; i += 1) await tick();
  assert.ok(calls.some((c) => c.method === 'PATCH' && c.body.complete === true));
  assert.equal(done(), 1);
  ob.destroyOnboarding();
});

test('Connect a second agent: full-screen popup, Connect copies the prompt and says so', async () => {
  const copies = [];
  const el = ob.openSecondAgent({
    api: async () => ({ agents: [] }),
    copyText: (t) => copies.push(t),
    firstAgent: { name: 'Claude Code', kind: 'claude-code' },
    mcpUrl: 'https://useloop.sh/mcp',
  });
  assert.equal(el.getAttribute('role'), 'dialog');
  assert.equal(el.getAttribute('aria-modal'), 'true');
  assert.match(el.textContent, /Connect a second agent\./);
  assert.match(el.textContent, /Claude Code/);
  assert.match(el.textContent, /Your next agent/);
  assert.match(el.textContent, /Copy the link instead/);
  click(el.querySelector('[data-ob-second-copy]'));
  assert.match(copies[0], /https:\/\/useloop\.sh\/mcp/);
  assert.match(el.textContent, /Prompt copied\. Paste it in your next agent\./);
  click(el.querySelector('[data-ob-second-close]'));
  assert.equal(document.querySelector('.ob-second'), null);
});

test('For you: four steps, per-account local copy, never shown for a closed list', () => {
  const fy = { show: true, done: 1, total: 4, firstAgent: { name: 'Claude Code' }, steps: [{ id: 'agent', done: true }, { id: 'app', done: false }, { id: 'add', done: false }, { id: 'second', done: false }] };
  const host = document.createElement('div');
  host.innerHTML = ob.forYouHtml(fy);
  assert.equal(host.querySelector('.fy-title').textContent, 'For you');
  assert.equal(host.querySelector('.fy-count').textContent, '1 of 4 done');
  assert.equal(host.querySelectorAll('.fy-step').length, 4);
  assert.match(host.textContent, /Claude Code is connected\./);
  assert.match(host.textContent, /Have your agent add something to your Loop/);
  assert.match(host.textContent, new RegExp(ob.FOR_YOU_PROMPT.replace(/[.]/g, '\\.')));
  assert.equal(/Get started/.test(host.textContent), false);

  ob.writeForYouCache('accountA', fy);
  ob.writeForYouCache('accountB', { ...fy, show: false });
  assert.equal(ob.readForYouCache('accountA').show, true);
  assert.equal(ob.readForYouCache('accountB').show, false);
  assert.equal(ob.forYouOpen(), false, 'the last account on this browser (B) has no open list');
});

function homeDeps(api, extra = {}) {
  const uiState = { homeSearch: '', skillCache: new Map(), expandedSkills: new Set(), activeProfile: 'all', homeCat: '' };
  const base = {
    api,
    toast() {}, copyText() {}, render() {},
    renderLoading() {}, renderErrorState(root, err) { throw err; },
    getRenderSeq: () => 1,
    uiState,
    PAGES: { home: 'Home' },
    LN_CHEV: '',
    SIDE_MQ: { matches: true, addEventListener() {} },
    phoneHome: { matches: false, addEventListener() {} },
    reducedMotion: { matches: true },
    canImportFromMac: () => false,
    parseRoute: () => ({ params: new URLSearchParams() }),
    syncTopChrome() {},
    normalizeActiveProfile: () => 'all',
    getHomeProfileRows: () => [],
    getLentBy: () => new Map(),
    getPendingApprovals: () => [],
    inFlightApprovals: new Set(),
    getPendingApprovalsFocus: () => false,
    holdApprovalDialog: () => () => null,
    isPanelOpenOnPage: () => false,
    agentPopupCtx: () => ({}),
    connectionPopupCtx: () => ({}),
    getShownSection: () => 'home',
    ...extra,
  };
  return new Proxy(base, { get: (t, k) => (k in t ? t[k] : () => undefined) });
}

const NEW_ACCOUNT_OVERVIEW = {
  mcps: [],
  agents: [],
  agentKeys: [],
  categories: [{ id: 'agents-ops', label: 'Agents & Ops', skills: [{ id: 'sk1', name: 'triage' }, { id: 'sk2', name: 'deploy' }] }],
};

test('Home: empty workspace shows clean onboarding actions without legacy Get started list', async () => {
  const { api } = fakeApi({
    '/api/overview': NEW_ACCOUNT_OVERVIEW,
  });
  const root = document.createElement('div');
  document.body.appendChild(root);
  await renderHome(root, 1, homeDeps(api));
  assert.equal(root.querySelector('.gs'), null, 'the old Get started list is gone');
  assert.match(root.textContent, /No connections yet/);
  assert.ok(root.querySelector('[data-hm-add]'), 'Home shows Add connection action');
  assert.ok(root.querySelector('[data-hm-catalog]'), 'Home shows Browse catalog action');
  root.remove();
});

test('Home: an account that was set up before (legacy) gets no For you list', async () => {
  const { api } = fakeApi({
    '/api/overview': { ...NEW_ACCOUNT_OVERVIEW, mcps: [{ id: 'gh', name: 'GitHub', transport: 'http', enabled: true, readiness: { ready: true }, tools: [] }] },
    '/api/onboarding': { ...onboardingData({ step: 'done', legacy: true, completedAt: 'x' }), needsOnboarding: false, forYou: { show: false, steps: [], done: 2, total: 4 } },
    '/api/team/mine': { teams: [] },
  });
  const root = document.createElement('div');
  document.body.appendChild(root);
  await renderHome(root, 1, homeDeps(api));
  assert.equal(root.querySelector('.fy'), null);
  assert.equal(/Get started|For you/.test(root.textContent), false);
  root.remove();
});
