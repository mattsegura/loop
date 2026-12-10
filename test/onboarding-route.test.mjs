// GET/PATCH /api/onboarding (Onboarding v3): state that persists for each workspace, step rules,
// and no setup or For you list for a workspace that was in use before.
import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  applyOnboardingPatch,
  accountKeyOf,
  canMoveStep,
  forYouOf,
  freshOnboarding,
  normalizeOnboarding,
} from '../lib/routes/onboarding.mjs';
import { startServer } from '../server.mjs';

const tmpDirs = [];
function makeTmpDir() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-onboarding-test-'));
  tmpDirs.push(dir);
  return dir;
}
after(() => {
  for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true });
});

async function boot(dataDir, extra = {}) {
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', ...extra });
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'test-password-1234' }),
  });
  let cookie = setup.headers.get('set-cookie')?.split(';')[0];
  if (setup.status !== 200) {
    const login = await fetch(`${base}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'test-password-1234' }),
    });
    assert.equal(login.status, 200);
    cookie = login.headers.get('set-cookie').split(';')[0];
  }
  const call = async (method, p, body) => {
    const res = await fetch(`${base}${p}`, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, json: await res.json().catch(() => null) };
  };
  return { srv, base, call };
}

describe('onboarding state rules (unit)', () => {
  it('moves forward one step at a time, skips only plan and trial, and always allows back', () => {
    assert.equal(canMoveStep('holds', 'look'), true);
    assert.equal(canMoveStep('holds', 'plan'), false);
    assert.equal(canMoveStep('look', 'plan'), true);
    assert.equal(canMoveStep('look', 'agent'), true, 'a Loop with no billing skips the plan step');
    assert.equal(canMoveStep('plan', 'agent'), true, 'the free plan skips the trial step');
    assert.equal(canMoveStep('plan', 'trial', { planChoice: 'free' }), false);
    assert.equal(canMoveStep('plan', 'trial', { planChoice: 'pro' }), true);
    assert.equal(canMoveStep('agent', 'done'), false);
    assert.equal(canMoveStep('ready', 'done'), true);
    assert.equal(canMoveStep('agent', 'holds'), true);
    assert.equal(canMoveStep('agent', 'nope'), false);
  });

  it('normalizes stored state and drops unknown values', () => {
    const s = normalizeOnboarding({ step: 'hack', look: 'neon', planChoice: 'gold', agentId: '../x', extra: 1 });
    assert.equal(s.step, 'holds');
    assert.equal(normalizeOnboarding({ step: 'welcome' }).step, 'holds');
    assert.equal(s.look, null);
    assert.equal(s.planChoice, null);
    assert.equal(s.agentId, null);
    assert.equal('extra' in s, false);
  });

  it('validates PATCH values', () => {
    const base = freshOnboarding('2026-12-06T00:00:00.000Z');
    assert.throws(() => applyOnboardingPatch(base, { look: 'neon' }), (e) => e.code === 'INVALID_LOOK');
    for (const look of ['midnight', 'ivory', 'paper', 'night', 'moss', 'tide', 'graphite']) {
      assert.equal(applyOnboardingPatch(base, { look }).look, look);
    }
    assert.throws(() => applyOnboardingPatch(base, { autoNight: 'yes' }), (e) => e.code === 'INVALID_AUTO_NIGHT');
    assert.throws(() => applyOnboardingPatch(base, { step: 'ready' }), (e) => e.code === 'INVALID_TRANSITION');
    assert.throws(() => applyOnboardingPatch(base, { complete: true }), (e) => e.code === 'INVALID_TRANSITION');
    assert.throws(() => applyOnboardingPatch(base, 'x'), (e) => e.code === 'ONBOARDING_INVALID');
    const done = applyOnboardingPatch(base, { dismiss: true });
    assert.equal(done.step, 'done');
    assert.ok(done.dismissedAt);
    assert.throws(() => applyOnboardingPatch(done, { step: 'holds' }), (e) => e.code === 'ONBOARDING_DONE');
    const replay = applyOnboardingPatch(done, { replay: true, step: 'holds' });
    assert.equal(replay.step, 'holds');
    assert.equal(replay.dismissedAt, null);
  });

  it('ticks For you from real data and never shows it to an old workspace', () => {
    const finished = { ...freshOnboarding(), completedAt: '2026-12-06T00:00:00.000Z' };
    const snap = { agents: [{ id: 'a1', name: 'Claude Code', kind: 'claude', lastSeenAt: '2026-12-06T00:00:00.000Z' }], connections: 0, firstCall: false };
    const fy = forYouOf(finished, snap);
    assert.equal(fy.show, true);
    assert.deepEqual(fy.steps.map((s) => s.done), [true, false, false, false]);
    assert.equal(fy.firstAgent.name, 'Claude Code');
    assert.equal(forYouOf({ ...finished, legacy: true }, snap).show, false);
    assert.equal(forYouOf({ ...finished, forYou: { hiddenAt: 'x' } }, snap).show, false);
    assert.equal(forYouOf(freshOnboarding(), snap).show, false, 'not before the setup ends');
    const all = forYouOf({ ...finished, forYou: { addedAt: 'x' } }, {
      agents: [{ id: 'a1', lastSeenAt: 'x' }, { id: 'a2', lastSeenAt: 'y' }], connections: 2, firstCall: false,
    });
    assert.equal(all.done, 4);
    assert.equal(all.show, false, 'the list closes when all four are done');
  });

  it('gives each account its own short key', () => {
    assert.match(accountKeyOf('local'), /^[0-9a-f]{16}$/);
    assert.notEqual(accountKeyOf('ws_a'), accountKeyOf('ws_b'));
  });
});

describe('GET/PATCH /api/onboarding over HTTP', () => {
  it('starts a new workspace at holds, walks the steps, and keeps the state after a restart', async () => {
    const dataDir = makeTmpDir();
    let { srv, call } = await boot(dataDir);
    try {
      const first = await call('GET', '/api/onboarding');
      assert.equal(first.status, 200);
      assert.equal(first.json.needsOnboarding, true);
      assert.equal(first.json.onboarding.step, 'holds');
      assert.equal(first.json.onboarding.legacy, false);
      assert.match(first.json.account, /^[0-9a-f]{16}$/);
      assert.match(first.json.mcpUrl, /\/mcp$/);
      assert.equal(first.json.forYou.show, false);

      assert.equal((await call('POST', '/api/onboarding', {})).status, 405);
      assert.equal((await call('PATCH', '/api/onboarding', { step: 'ready' })).status, 409);
      assert.equal((await call('PATCH', '/api/onboarding', { look: 'neon' })).status, 400);

      for (const step of ['look']) {
        const r = await call('PATCH', '/api/onboarding', { step });
        assert.equal(r.status, 200, step);
        assert.equal(r.json.onboarding.step, step);
      }
      for (const lookId of ['midnight', 'ivory', 'paper', 'night']) {
        const res = await call('PATCH', '/api/onboarding', { look: lookId });
        assert.equal(res.status, 200, lookId);
        assert.equal(res.json.onboarding.look, lookId);
      }
      const look = await call('PATCH', '/api/onboarding', { look: 'moss', autoNight: false });
      assert.equal(look.json.onboarding.look, 'moss');
      assert.equal(look.json.onboarding.autoNight, false);

      assert.equal((await call('PATCH', '/api/onboarding', { step: 'plan', planChoice: 'free' })).status, 200);
      assert.equal((await call('PATCH', '/api/onboarding', { step: 'trial' })).status, 409, 'no trial screen for the free plan');
      assert.equal((await call('PATCH', '/api/onboarding', { planChoice: 'pro', step: 'trial' })).status, 200);
      assert.equal((await call('PATCH', '/api/onboarding', { step: 'agent' })).status, 200);
    } finally {
      await srv.close();
    }

    ({ srv, call } = await boot(dataDir));
    try {
      const again = await call('GET', '/api/onboarding');
      assert.equal(again.json.onboarding.step, 'agent', 'the step survives a restart (a second device resumes here)');
      assert.equal(again.json.onboarding.look, 'moss');
      assert.equal(again.json.onboarding.planChoice, 'pro');
      assert.equal((await call('PATCH', '/api/onboarding', { step: 'ready', agentConnected: true, agentName: 'Codex' })).status, 200);
      const done = await call('PATCH', '/api/onboarding', { complete: true });
      assert.equal(done.status, 200);
      assert.equal(done.json.needsOnboarding, false);
      assert.equal(done.json.onboarding.step, 'done');
      assert.ok(done.json.onboarding.completedAt);
      assert.equal(done.json.forYou.show, true);
      assert.equal(done.json.forYou.total, 4);
      assert.equal((await call('PATCH', '/api/onboarding', { step: 'holds' })).status, 409);
      const hide = await call('PATCH', '/api/onboarding', { forYou: { hidden: true } });
      assert.equal(hide.json.forYou.show, false);
    } finally {
      await srv.close();
    }
  });

  it('marks a workspace that already has an agent as done, with no setup and no For you list', async () => {
    const dataDir = makeTmpDir();
    const { srv, call } = await boot(dataDir);
    try {
      const made = await call('POST', '/api/agents', { name: 'Codex', kind: 'codex', key: false });
      assert.equal(made.status, 201);
      const got = await call('GET', '/api/onboarding');
      assert.equal(got.status, 200);
      assert.equal(got.json.needsOnboarding, false);
      assert.equal(got.json.onboarding.legacy, true);
      assert.equal(got.json.onboarding.step, 'done');
      assert.equal(got.json.forYou.show, false);
      // Making a new agent later does not change it, and neither does a second read.
      assert.equal((await call('GET', '/api/onboarding')).json.onboarding.legacy, true);
    } finally {
      await srv.close();
    }
  });

  it('keeps a new workspace in setup after it makes its first agent in Step 5', async () => {
    const dataDir = makeTmpDir();
    const { srv, call } = await boot(dataDir);
    try {
      assert.equal((await call('GET', '/api/onboarding')).json.needsOnboarding, true);
      await call('POST', '/api/agents', { name: 'My agent', kind: 'other', key: false });
      const got = await call('GET', '/api/onboarding');
      assert.equal(got.json.needsOnboarding, true);
      assert.equal(got.json.onboarding.legacy, false);
      assert.equal(got.json.setup.agents.length, 1);
      const skip = await call('PATCH', '/api/onboarding', { dismiss: true });
      assert.equal(skip.json.needsOnboarding, false);
      assert.ok(skip.json.onboarding.dismissedAt);
    } finally {
      await srv.close();
    }
  });

  it('refuses a checkout returnTo that is not on the allowlist (HTTP)', { skip: !HAS_CLOUD_EXTENSION && 'requires cloud/ hosted billing' }, async () => {
    const dataDir = makeTmpDir();
    const calls = [];
    const billingFetch = async (url, init) => {
      calls.push({ url, body: String(init.body || '') });
      return Response.json({ id: 'cs_test_route1', url: 'https://checkout.stripe.com/c/pay/cs_test_route1' });
    };
    const { srv, call } = await boot(dataDir, {
      hosted: true,
      vaultKek: Buffer.alloc(32, 0x41),
      billingEnv: { STRIPE_SECRET_KEY: 'sk_test_route_123456', STRIPE_PRO_PRICE_ID: 'price_pro_route' },
      billingFetch,
    });
    try {
      const bad = await call('POST', '/api/billing/checkout', { plan: 'pro', returnTo: 'https://evil.example/' });
      assert.equal(bad.status, 400);
      assert.equal(calls.length, 0);
      const ok = await call('POST', '/api/billing/checkout', { plan: 'pro', returnTo: 'onboarding' });
      assert.equal(ok.status, 200);
      assert.equal(ok.json.trialDays, 7);
      const sent = new URLSearchParams(calls[0].body);
      assert.match(sent.get('success_url'), /\/#welcome\/trial\?checkout=success&session_id=\{CHECKOUT_SESSION_ID\}$/);
      assert.match(sent.get('cancel_url'), /\/#welcome\/plan\?checkout=cancel$/);
      const status = await call('GET', '/api/billing');
      assert.equal(status.json.trialEligible, true);
      assert.equal(status.json.plans.find((p) => p.id === 'team').waitlistOnly, true);
    } finally {
      await srv.close();
    }
  });
});
