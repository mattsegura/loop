// The first steps of a person in Loop (public/ui/getin-welcome.js) in a real DOM (linkedom): the agent and the first
// app, the plan before the agents where Loop sells plans, and the way back from Stripe. Also what the first steps had
// before and Settings has now (the Look, and the waitlist of Team), and Home in an empty Loop.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { welcome } from '../public/ui/getin-welcome.js';
import { day } from '../public/ui/kit.js';
import { planRow } from '../public/ui/settings-plan.js';
import { lookRow } from '../public/ui/settings-you.js';
import { openBrowser, openPage, visibleText } from './audit/probes/G7/live-app-fns.mjs';

const BILLING_OFF = { billingEnabled: false, selfHosted: true, plan: 'free' };
const BILLING_ON = {
  billingEnabled: true, plan: 'free', trialEligible: true, loopConnectActive: false, extraDevicePriceMonthly: 5,
  plans: [{ id: 'free', priceMonthly: 0 }, { id: 'pro', priceMonthly: 12 }, { id: 'team', priceMonthly: 24, waitlistOnly: true }],
};
const GITHUB = { id: 'gh', name: 'GitHub', transport: 'http', enabled: true, profiles: ['all'], readiness: { ready: true }, tools: [{ name: 'list_repos' }] };

function onboardingData(over = {}, more = {}) {
  return {
    onboarding: { step: 'holds', look: null, autoNight: null, planChoice: null, completedAt: null, dismissedAt: null, ...over },
    needsOnboarding: true,
    hosted: true,
    mcpUrl: 'https://useloop.sh/mcp',
    setup: { agents: [], connections: 0 },
    ...more,
  };
}

/** Opens the first steps at an address, as public/app.js does: mount(t, { at: 'plan?checkout=cancel' }). */
async function mount(t, { at = '', billing = BILLING_OFF, data = onboardingData(), mcps = [], answers = {} } = {}) {
  const routeOf = (hash) => {
    const [address, params] = hash.split('?');
    const path = address.split('/').slice(1);
    return { section: 'welcome', sub: path[0] || '', path, params: new URLSearchParams(params) };
  };
  return openPage(t, async (root, ctx, page) => {
    let opened = null;
    const ui = {
      ...ctx,
      send: (method, url, body) => ctx.api(url, { method, ...(body ? { body: JSON.stringify(body) } : {}) }),
      fresh: (url) => ctx.api(url),
      go(hash) { page.location.hash = hash; opened.route(routeOf(hash)); },
      signIn() {}, lastSignIn: () => null, onThisMac: () => false, isCurrent: () => true, onLeave() {},
    };
    page.location.hash = `#welcome${at ? `/${at}` : ''}`;
    opened = await welcome(root, ui, routeOf(page.location.hash));
  }, {
    'GET /api/onboarding': data,
    'PATCH /api/onboarding': (body) => {
      const { complete, ...patch } = body;
      Object.assign(data.onboarding, patch, complete ? { completedAt: '2026-12-09T00:00:00Z' } : {});
      return data;
    },
    '/api/billing': billing,
    '/api/sms-agent': { enabled: false },
    '/api/agents': { agents: [] },
    '/api/agents/installable': { agents: [] },
    '/api/catalog': { items: [{ id: 'notion', name: 'Notion', available: true }] },
    '/api/overview': { mcps, agentKeys: [] },
    ...answers,
  });
}
/** What the page saved of the first steps: the values of one field. */
const saved = (page, field) => page.sent('PATCH', '/api/onboarding').map((body) => body[field]).filter((value) => value !== undefined);

test('a Loop on one computer: first the agent, then the apps, and no plan', async (t) => {
  const page = await mount(t, {
    data: onboardingData({}, { hosted: false, mcpUrl: 'http://127.0.0.1:8799/mcp' }),
    answers: {
      '/api/agents/installable': { agents: [{ id: 'claude-code', name: 'Claude Code', installed: true, connected: false }] },
      'POST /api/agents/install': { results: [{ ok: true, agentId: 'claude_code', name: 'Claude Code' }] },
    },
  });
  assert.equal(page.title(), 'Which agent do you use?');
  assert.equal(page.location.hash, '#welcome/agent');
  assert.match(page.text(), /Loop found one on (?:This Mac|this computer)\./);
  assert.doesNotMatch(page.text(), /\$|plan/);
  assert.deepEqual(saved(page, 'step'), ['look', 'agent']);

  await page.click('[data-act=connect][data-kind="claude-code"]');
  assert.deepEqual(page.sent('POST', '/api/agents/install'), [{ targets: ['claude-code'] }]);
  assert.equal(page.title(), 'What should Claude Code use?');
  assert.equal(page.location.hash, '#welcome/tools');
  assert.equal(page.find('[data-act=app]').dataset.id, 'notion');
  assert.deepEqual(saved(page, 'step'), ['look', 'agent', 'ready']);
});

// Hosted /mcp answers 402 to an account with no plan. The plan step was lost one time (17d5d9d), and every new
// account then connected an agent that could not work.
test('hosted Loop is free: no plan step, straight to the first agent', async (t) => {
  const free = { ...BILLING_ON, loopConnectActive: true }; // what GET /api/billing says on hosted Loop since 2026-12-10
  for (const at of ['', 'agent']) {
    const page = await mount(t, { billing: free, at, data: onboardingData({ step: at ? 'agent' : 'holds' }) });
    assert.equal(page.title(), 'Which agent do you use?', at);
    assert.notEqual(page.location.hash, '#welcome/plan');
  }
});

test('a Loop that still asks for a plan (no hosted access): the plan comes before the agents; an invited account has no plan step', async (t) => {
  for (const at of ['', 'agent', 'agent/claude-code']) {
    const page = await mount(t, { billing: BILLING_ON, at, data: onboardingData({ step: at ? 'agent' : 'holds' }) });
    assert.equal(page.title(), 'Start your free week', at);
    assert.equal(page.location.hash, '#welcome/plan');
  }

  const local = await mount(t, { billing: BILLING_ON, at: 'agent', data: onboardingData({ step: 'agent', planChoice: 'free' }) });
  assert.match(local.title(), /^Loop on (?:This Mac|this computer)$/);
  assert.match(local.text(), /loop start/);

  const invited = await mount(t, { billing: { ...BILLING_ON, invited: true, loopConnectActive: true }, at: 'agent', data: onboardingData({ step: 'agent' }) });
  assert.equal(invited.title(), 'Which agent do you use?');
});

test('hosted Loop: the plan page says what it costs; Loop on one computer goes on without Stripe', async (t) => {
  const used = await mount(t, { billing: { ...BILLING_ON, trialEligible: false }, at: 'plan', data: onboardingData({ step: 'plan' }) });
  assert.equal(used.title(), 'Choose a plan');
  assert.equal(used.find('[data-act=pay]').textContent, 'Start the plan');
  assert.match(used.text(), /Each month \$12/);

  const page = await mount(t, { billing: BILLING_ON, at: 'plan', data: onboardingData({ step: 'plan' }) });
  assert.match(page.text(), /Today \$0 From \w+ \d+(?:, \d+)? \$12 a month/);
  assert.equal(page.find('[data-act=pay]').textContent, 'Start the free week');

  await page.click('[data-act=mac]');
  assert.match(page.title(), /^Loop on (?:This Mac|this computer)$/);
  assert.deepEqual(saved(page, 'planChoice'), ['free']);
  assert.deepEqual(page.calls.filter((call) => call.url.startsWith('/api/billing/')), []);
});

test('hosted Loop: a paid plan opens Stripe with returnTo onboarding', async (t) => {
  const page = await mount(t, {
    billing: BILLING_ON,
    at: 'plan',
    data: onboardingData({ step: 'plan' }),
    answers: { 'POST /api/billing/checkout': { url: 'https://checkout.stripe.com/c/pay/cs_test_x' } },
  });
  await page.click('[data-act=pay]');
  assert.deepEqual(page.sent('POST', '/api/billing/checkout'), [{ plan: 'pro', returnTo: 'onboarding' }]);
  assert.deepEqual(page.location.assigned, ['https://checkout.stripe.com/c/pay/cs_test_x']);
});

test('Stripe cancel goes back to the plan; success says until when the week is free; a bad session id goes nowhere', async (t) => {
  const cancel = await mount(t, { billing: BILLING_ON, at: 'plan?checkout=cancel', data: onboardingData({ step: 'plan', planChoice: 'pro' }) });
  assert.equal(cancel.title(), 'Start your free week');
  assert.deepEqual(cancel.toasts, ['The card page closed. You paid nothing.']);

  const trialEndsAt = '2026-12-13T12:00:00.000Z';
  const paid = { ...BILLING_ON, plan: 'pro', planName: 'Loop Connect', trialing: true, trialEndsAt, loopConnectActive: true, synced: true };
  let billing = BILLING_ON;
  const ok = await mount(t, {
    at: 'trial?checkout=success&session_id=cs_test_trial1234',
    data: onboardingData({ step: 'plan', planChoice: 'pro' }),
    answers: { '/api/billing': () => billing, 'POST /api/billing/checkout/sync': () => { billing = paid; return paid; } },
  });
  assert.deepEqual(ok.sent('POST', '/api/billing/checkout/sync'), [{ sessionId: 'cs_test_trial1234' }]);
  assert.deepEqual(ok.toasts, [`Your free week started. You pay nothing until ${day(trialEndsAt)}.`]);
  assert.equal(ok.title(), 'Which agent do you use?');

  const bad = await mount(t, { billing: BILLING_ON, at: 'trial?checkout=success&session_id=../../evil', data: onboardingData({ step: 'plan' }) });
  assert.equal(bad.title(), 'One moment');
  assert.deepEqual(bad.calls.filter((call) => call.method === 'POST'), []);
});

test('the first steps copy a line for the agent, show a connected agent, and end when it can use an app', async (t) => {
  const line = 'Connect to my Loop: https://useloop.sh/a/abcd567890#fixture';
  const waiting = await mount(t, {
    at: 'agent/codex',
    data: onboardingData({ step: 'agent' }),
    answers: {
      'POST /api/agents': { agent: { id: 'codex' } },
      'POST /api/agents/codex/link': { url: 'https://useloop.sh/a/abcd567890#fixture', command: 'curl fixture' },
    },
  });
  assert.equal(waiting.title(), 'Connect Codex');
  assert.match(waiting.text(), /Loop waits for Codex/);
  await waiting.click('[data-act=copy]');
  assert.deepEqual(waiting.copies, [line]);

  const agents = [{ id: 'a1', name: 'Claude Code', kind: 'claude-code', lastSeenAt: '2026-12-06T00:00:00Z' }];
  const connected = await mount(t, { at: 'agent', data: onboardingData({ step: 'agent' }, { setup: { agents, connections: 0 } }) });
  assert.match(connected.text(), /Claude Code Connected Go on/);
  await connected.click('[data-act=next]');
  assert.equal(connected.title(), 'What should Claude Code use?');
  assert.deepEqual(saved(connected, 'complete'), []);

  const done = await mount(t, { data: onboardingData({ step: 'agent' }, { setup: { agents, connections: 1 } }), mcps: [GITHUB], answers: { '/api/agents': { agents } } });
  assert.equal(done.title(), 'Claude Code can use GitHub now');
  assert.deepEqual(saved(done, 'complete'), [true]);
  assert.equal(done.all('a[href="#home"]').length, 1);
});

test('Settings, Look: seven Looks; a pick is saved and shows at once, also when the night would hide it', async (t) => {
  t.after(openBrowser().close);
  const DARK = ['midnight', 'night', 'graphite'];
  const now = { look: 'ivory', autoNight: true, effective: 'midnight' }; // the computer is dark, so Midnight shows
  globalThis.matchMedia = () => ({ matches: true });
  globalThis.loopTheme = { get: () => now, isDark: (look) => DARK.includes(look), set: (look, { autoNight }) => Object.assign(now, { look, autoNight }) };
  t.after(() => { delete globalThis.loopTheme; });
  const sent = [];
  const row = lookRow({ ui: { onLeave() {}, send: async (...call) => { sent.push(call); }, toast() {} }, draw() {} });

  assert.equal(row.row().value, 'Ivory and Midnight', 'the row says why the page is dark');
  const looks = [...String(row.panel()).matchAll(/data-act="look" data-value="(\w+)" aria-checked="(\w+)"/g)].map(([, id, on]) => (on === 'true' ? `${id}*` : id));
  assert.deepEqual(looks.sort(), ['graphite', 'ivory*', 'midnight', 'moss', 'night', 'paper', 'tide']);
  row.acts.look({ dataset: { value: 'moss' } });
  assert.equal(row.row().value, 'Moss');
  assert.deepEqual(sent, [['PATCH', '/api/onboarding', { look: 'moss', autoNight: false }]]);
});

test('Settings, Plan: hosted Loop is free; Loop Cloud has a waitlist; a subscriber can still manage Loop Connect', () => {
  const planOf = (billing) => {
    const row = planRow({ ui: { auth: { email: 'owner@example.com' } }, get: (name) => (name === 'billing' ? billing : undefined), draw() {} });
    const before = visibleText(row.panel());
    row.acts['plan-cloud']();
    return [row, before, visibleText(row.panel()).slice(before.length)];
  };
  const free = { ...BILLING_ON, loopConnectActive: true };
  const [row, cards, waitlist] = planOf(free);
  assert.deepEqual([row.row().title, row.row().value], ['Loop', 'Free']);
  assert.match(cards, /^Loop \$0 .* You have this Loop Cloud Soon .* Join the waitlist$/);
  assert.doesNotMatch(cards, /Loop Connect|7 days|\$12/);
  assert.match(waitlist, /Loop Cloud is not ready yet\. .* Join the waitlist/);
  const [, onList] = planOf({ ...free, waitlistPlans: ['cloud'] });
  assert.match(onList, /Loop Cloud Soon .* You are on the list$/);
  const [paidRow, paid] = planOf({ ...free, plan: 'pro', planName: 'Loop Connect', canManageBilling: true });
  assert.equal(paidRow.row().title, 'Loop Connect');
  assert.match(paid, /Loop \$0 .* Loop Connect \$12 a month .* Manage or stop Loop Cloud Soon/);
});

test('Home: an empty Loop offers the first app and the first agent, without the old Get started list', async (t) => {
  openBrowser(); // the modules of Home need a window when they load
  const { default: home } = await import('../public/ui/home.js');
  const page = await openPage(t, (root, ctx) => home(root, {
    ...ctx, peek: () => undefined, fresh: (url) => ctx.api(url), load: (url) => ctx.api(url),
    lastSignIn: () => null, inAccount: () => false, isCurrent: () => true, onLeave() {}, go() {},
  }, { section: 'home', params: new URLSearchParams() }), {
    '/api/overview': { mcps: [], agentKeys: [], categories: [{ id: 'agents-ops', label: 'Agents & Ops', skills: [{ id: 'sk1', name: 'triage' }] }] },
    '/api/approvals': { pending: [] },
    '/api/catalog': { items: [] },
  });
  assert.equal(page.title(), 'What should your agents use?');
  assert.equal(page.all('[data-ask]').length, 1, 'the field that adds an app');
  assert.ok(page.all('[data-act=popular]').length > 3, 'popular apps, one click each');
  assert.equal(page.find('a[href="#agents/add"]').getAttribute('aria-label'), 'Add an agent');
  assert.doesNotMatch(page.text(), /Get started|For you/);
});
