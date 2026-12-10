// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DeviceAuthServer } from '../lib/device-auth.mjs';
import { ownActionRule, PolicyStore } from '../lib/policies.mjs';
import { MemoryCoordinator } from '../lib/runtime/memory-coord.mjs';

async function policyFixture(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-policy-recovery-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return new PolicyStore(dir);
}

for (const damage of ['corrupt', 'missing']) {
  test(`${damage} primary uses backup rules with an approval floor until owner save`, async (t) => {
    const store = await policyFixture(t);
    const run = (toolName, toolAnnotations) => store.evaluateRun({ conn: 'app', toolName, toolAnnotations });
    assert.equal((await run('edit')).decision, 'auto');
    await store.update({ tools: { app__other: 'guard' } });
    await store.update({ tools: { app__edit: 'guard' } });
    const backup = await readFile(store.file + '.bak', 'utf8');
    if (damage === 'corrupt') await writeFile(store.file, '{');
    else await rm(store.file);

    assert.equal((await store.get()).recovered, true);
    for (const annotations of [undefined, { destructiveHint: false }, { destructiveHint: true }]) {
      assert.equal((await run('edit', annotations)).decision, 'always_ask');
    }
    assert.equal((await run('other')).guard, true);
    // Recovery floor applies unconditionally, including tools claiming readOnlyHint:true.
    const readOnly = await run('list', { readOnlyHint: true });
    assert.equal(readOnly.decision, 'always_ask');
    assert.equal(readOnly.source, 'policyRecovery');
    await assert.rejects(store.deleteConnection('app'), /Save the recovered policy/);
    if (damage === 'corrupt') assert.equal(await readFile(store.file, 'utf8'), '{');
    else await assert.rejects(readFile(store.file), { code: 'ENOENT' });

    // ownerConfirmed alone (e.g. automated rollback) does NOT clear recovery; only explicit clearRecovery:true does.
    assert.equal((await store.update({}, { ownerConfirmed: true })).recovered, true);
    assert.equal((await store.get()).recovered, true);
    assert.equal((await store.update({}, { clearRecovery: true })).recovered, undefined);
    assert.equal((await store.get()).recovered, undefined);
    assert.equal((await run('edit')).decision, 'auto');
    assert.equal(await readFile(store.file + '.bak', 'utf8'), backup);
  });
}

test('corrupt backup cannot activate defaults when the primary is missing or corrupt', async (t) => {
  const store = await policyFixture(t);
  await writeFile(store.file + '.bak', '{');
  await assert.rejects(store.evaluateRun(), SyntaxError);
  await writeFile(store.file, '[');
  await assert.rejects(store.evaluateRun(), SyntaxError);
});

test('recovery survives routine updates and floors save and Vault decisions until confirmed', async (t) => {
  const store = await policyFixture(t);
  await store.update({ actions: { save: 'auto' }, vaultTypes: { note: 'auto', payment: 'guard' } });
  await store.update({ actions: { save: 'guard' } });
  const backup = await readFile(store.file + '.bak', 'utf8');
  await writeFile(store.file, '{');

  const updated = await store.update({ connections: { app: 'always_ask' } });
  assert.equal(updated.recovered, true);
  const reopened = new PolicyStore(store.dir);
  const policies = await reopened.get();
  assert.equal(policies.connections.app, 'always_ask');
  assert.equal((await reopened.update({}, { ownerConfirmed: true })).recovered, true);
  assert.equal((await reopened.update({}, { ownerConfirmed: 'true' })).recovered, true);
  assert.equal((await reopened.update({}, { clearRecovery: 'true' })).recovered, true);
  for (const options of [{}, { vaultType: 'note' }, { vaultType: 'note', itemApproval: 'auto' }]) {
    const result = await reopened.evaluateAction({ action: 'save', ...options });
    assert.equal(result.decision, 'always_ask');
    assert.equal(result.source, 'policyRecovery');
  }
  assert.equal(ownActionRule(policies, 'save').decision, 'always_ask');
  assert.equal((await reopened.evaluateAction({ action: 'save', vaultType: 'payment' })).guard, true);
  assert.equal((await reopened.evaluateRun({
    toolAnnotations: { readOnlyHint: true }, referencedSecrets: [{ key: 'demo', type: 'note' }],
  })).source, 'policyRecovery');
  await reopened.update({}, { clearRecovery: true });
  assert.equal((await store.evaluateAction({ action: 'save' })).decision, 'auto');
  assert.equal(await readFile(store.file + '.bak', 'utf8'), backup);
});

for (const coordinated of [false, true]) {
  test(`wrong workspace leaves approved grant redeemable (coordinated=${coordinated})`, async (t) => {
    const coordinator = coordinated ? new MemoryCoordinator() : null;
    t.after(() => coordinator?.close());
    const server = new DeviceAuthServer({ hostedRoot: true, coordinator });
    const { device_code, user_code } = await server.startDeviceAuth({}, 'https://loop.example');
    const workspaceId = 'a'.repeat(64);
    await server.approveByUserCode(user_code, { workspaceId });
    const poll = async (expectedWorkspaceId) => server.pollDeviceToken(
      { device_code, grant_type: 'urn:ietf:params:oauth:grant-type:device_code' }, { expectedWorkspaceId },
    );
    await assert.rejects(poll('b'.repeat(64)), { oauthError: 'invalid_grant' });
    assert.equal((await poll(workspaceId)).workspaceId, workspaceId);
    await assert.rejects(poll(workspaceId), { oauthError: 'expired_token' });
  });
}

test('setJsonIf preserves the original expiry even if the deciding replica requests longer', async (t) => {
  let now = 1000;
  const coordinator = new MemoryCoordinator({ now: () => now });
  t.after(() => coordinator.close());
  await coordinator.set('grant', { status: 'pending' }, { ttlMs: 100 });
  now = 1099;
  const approved = { status: 'approved' };
  assert.equal(await coordinator.setJsonIf('grant', 'status', 'pending', approved, { ttlMs: 5000 }), true);
  assert.deepEqual(await coordinator.get('grant'), approved);
  now = 1100;
  assert.equal(await coordinator.get('grant'), null);
  // Non-object JSON values never satisfy setJsonIf (matching Redis Lua type(current) ~= 'table').
  await coordinator.set('scalar', 'pending');
  assert.equal(await coordinator.setJsonIf('scalar', '0', 'p', { status: 'ok' }), false);
  assert.equal(await coordinator.setJsonIf('scalar', 'length', 7, { status: 'ok' }), false);
  await coordinator.set('arr', ['pending']);
  assert.equal(await coordinator.setJsonIf('arr', '0', 'pending', { status: 'ok' }), false);
});

async function deviceFixture(t) {
  const coordinator = new MemoryCoordinator();
  t.after(() => coordinator.close());
  const a = new DeviceAuthServer({ coordinator });
  const b = new DeviceAuthServer({ coordinator });
  const { device_code, user_code } = await a.startDeviceAuth({}, 'https://loop.example');
  const approve = (server, profile) => server.approveByUserCode(user_code, { profile });
  const deny = () => b.denyByUserCode(user_code);
  const poll = () => a.pollDeviceToken({ device_code, grant_type: 'urn:ietf:params:oauth:grant-type:device_code' });
  return { coordinator, a, b, approve, deny, poll };
}

for (const second of ['approve', 'deny']) {
  test(`concurrent approve and ${second} have one winner whose decision controls redemption`, async (t) => {
    const { a, b, approve, deny, poll } = await deviceFixture(t);
    const outcomes = await Promise.allSettled([
      approve(a, 'work'), second === 'approve' ? approve(b, 'personal') : deny(),
    ]);
    const losers = outcomes.filter((outcome) => outcome.status === 'rejected');
    assert.equal(losers.length, 1);
    assert.equal(losers[0].reason.status, 409);
    if (second === 'deny' && outcomes[1].status === 'fulfilled') {
      await assert.rejects(poll(), { oauthError: 'access_denied' });
    } else {
      assert.equal((await poll()).profile, outcomes[0].status === 'fulfilled' ? 'work' : 'personal');
    }
  });
}

test('an approval waiting to commit cannot recreate a consumed device grant', { timeout: 5000 }, async (t) => {
  const { coordinator, a, b, approve, poll } = await deviceFixture(t);
  const waiting = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const commit = coordinator.setJsonIf.bind(coordinator);
  coordinator.setJsonIf = async (...args) => {
    if (args[3].approvedProfile === 'late') {
      waiting.resolve();
      await resume.promise;
    }
    return commit(...args);
  };
  const late = approve(b, 'late');
  await waiting.promise;
  try {
    await approve(a, 'work');
    assert.equal((await poll()).profile, 'work');
  } finally {
    resume.resolve();
  }
  await assert.rejects(late, { status: 409 });
  await assert.rejects(poll(), { oauthError: 'expired_token' });
});

test('a coordinator without atomic decisions refuses both decisions', async (t) => {
  const { coordinator, a, approve, deny, poll } = await deviceFixture(t);
  coordinator.setJsonIf = undefined;
  await assert.rejects(approve(a, 'work'), { status: 503 });
  await assert.rejects(deny(), { status: 503 });
  await assert.rejects(poll(), { oauthError: 'authorization_pending' });
});
