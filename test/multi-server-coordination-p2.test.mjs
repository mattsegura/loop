import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { ShutdownOrder } from '../lib/app/shutdown.mjs';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { DeviceAuthServer } from '../lib/device-auth.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { listRegisteredCaches } from '../lib/runtime/cache-registry.mjs';
import { MemoryCoordinator, createMemoryBus } from '../lib/runtime/memory-coord.mjs';
import { startServer } from '../server.mjs';

function makeTmpDir(t, prefix) {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function setupOwner(port, password = 'p2-test-owner-password') {
  const res = await fetch(`http://127.0.0.1:${port}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });
  assert.equal(res.status, 200);
  return String(res.headers.get('set-cookie') || '').split(';')[0];
}

async function loginOwner(port, password = 'p2-test-owner-password') {
  const res = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });
  assert.equal(res.status, 200);
  return String(res.headers.get('set-cookie') || '').split(';')[0];
}

test('Part A: LOOP_SERVICES selective boot skips disabled roles and defaults to all 4 services', async (t) => {
  // 1. Default (unset / all) boots all 4 services and registers process-local caches.
  const dirAll = makeTmpDir(t, 'loop-p2-svc-all-');
  const srvAll = await startServer({
    port: 0,
    dataDir: dirAll,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
  });
  t.after(async () => { await srvAll.close(); });

  assert.deepEqual([...srvAll.services], ['gateway', 'web', 'worker', 'cron']);
  assert.equal(srvAll.capabilities.hosted, false);
  assert.equal(srvAll.capabilities.services.has('cron'), true);
  assert.equal(srvAll.capabilities.services.has('gateway'), true);
  assert.equal(srvAll.capabilities.services.has('web'), true);
  assert.equal(srvAll.capabilities.services.has('worker'), true);

  const cachesBeforeClose = listRegisteredCaches();
  assert.ok(cachesBeforeClose.some((name) => name.includes('inviteLookupHits')), 'server registers inviteLookupHits cache');
  if (HAS_CLOUD_EXTENSION) assert.ok(cachesBeforeClose.includes('routes:inviteClaimHits'), 'billing-and-invites registers inviteClaimHits cache');

  // 2. LOOP_SERVICES=gateway,web disables cron & worker while serving web and gateway routes.
  const dirGwWeb = makeTmpDir(t, 'loop-p2-svc-gw-web-');
  const srvGwWeb = await startServer({
    port: 0,
    dataDir: dirGwWeb,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
    services: 'gateway,web',
  });
  t.after(async () => { await srvGwWeb.close(); });

  assert.deepEqual([...srvGwWeb.services], ['gateway', 'web']);
  assert.equal(srvGwWeb.capabilities.services.has('cron'), false);
  assert.equal(srvGwWeb.capabilities.services.has('worker'), false);
  assert.equal((await fetch(`http://127.0.0.1:${srvGwWeb.port}/api/auth/status`)).status, 200);

  // 3. LOOP_SERVICES=web disables gateway transports (/mcp, /sse, /messages, /api/v1/tools -> 404).
  const dirWebOnly = makeTmpDir(t, 'loop-p2-svc-web-');
  const srvWebOnly = await startServer({
    port: 0,
    dataDir: dirWebOnly,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
    services: 'web',
  });
  t.after(async () => { await srvWebOnly.close(); });

  assert.equal((await fetch(`http://127.0.0.1:${srvWebOnly.port}/api/auth/status`)).status, 200);
  assert.equal(
    (await fetch(`http://127.0.0.1:${srvWebOnly.port}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    })).status,
    404,
  );
  assert.equal((await fetch(`http://127.0.0.1:${srvWebOnly.port}/sse`)).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${srvWebOnly.port}/messages`, { method: 'POST' })).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${srvWebOnly.port}/api/v1/tools`)).status, 404);
});

test('Part A: ShutdownCoordinator runs first -> normal -> last with error isolation and idempotency', async (t) => {
  const dir = makeTmpDir(t, 'loop-p2-shutdown-');
  const srv = await startServer({
    port: 0,
    dataDir: dir,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
  });

  const planned = srv.shutdown.list();
  const idxDrain = planned.findIndex((e) => e.key === 'http:drain');
  const idxWorkspaces = planned.findIndex((e) => e.key === 'workspaces:close');
  const idxDbs = planned.findIndex((e) => e.key === 'db:workspace-dbs');
  const idxHttpClose = planned.findIndex((e) => e.key === 'http:server-close');
  assert.ok(idxDrain >= 0 && idxWorkspaces > idxDrain && idxDbs > idxWorkspaces && idxHttpClose > idxDbs);

  const trace = [];
  srv.shutdown.add('test:first-hook', () => { trace.push('first'); }, ShutdownOrder.first);
  srv.shutdown.add('test:normal-failing-hook', () => {
    trace.push('normal-fail');
    throw new Error('simulated shutdown failure');
  }, ShutdownOrder.normal);
  srv.shutdown.add('test:normal-after-fail', () => { trace.push('normal-after-fail'); }, ShutdownOrder.normal);
  srv.shutdown.add('test:last-hook', () => { trace.push('last'); }, ShutdownOrder.last);

  const result1 = await srv.close();
  assert.equal(result1.ok, false);
  assert.equal(result1.errors.length, 1);
  assert.equal(result1.errors[0].key, 'test:normal-failing-hook');
  assert.deepEqual(trace, ['first', 'normal-fail', 'normal-after-fail', 'last']);
  assert.ok(result1.completed.includes('http:drain'));
  assert.ok(result1.completed.includes('workspaces:close'));
  assert.ok(result1.completed.includes('db:workspace-dbs'));
  assert.ok(result1.completed.includes('http:server-close'));

  // Calling close() again is idempotent and does not re-run handlers.
  const result2 = await srv.close();
  assert.strictEqual(result2, result1);
  assert.deepEqual(trace, ['first', 'normal-fail', 'normal-after-fail', 'last']);
});

test('Part B.2: distributed rate limiting via coordinator.incrWindow shares quotas across 2 instances', { skip: !HAS_CLOUD_EXTENSION && 'needs the routes of cloud/' }, async (t) => {
  const dirA = makeTmpDir(t, 'loop-p2-rl-a-');
  const dirB = makeTmpDir(t, 'loop-p2-rl-b-');
  const coord = new MemoryCoordinator({ instanceId: 'rl-shared' });
  t.after(async () => { await coord.close(); });

  const srvA = await startServer({
    port: 0,
    dataDir: dirA,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
    coordinator: coord,
  });
  const srvB = await startServer({
    port: 0,
    dataDir: dirB,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
    coordinator: coord,
  });
  t.after(async () => {
    await srvA.close();
    await srvB.close();
  });

  // 1. /api/invites/lookup (60 req/min shared across srvA and srvB)
  for (let i = 0; i < 30; i += 1) {
    const rA = await fetch(`http://127.0.0.1:${srvA.port}/api/invites/lookup?t=nonexistent`);
    assert.equal(rA.status, 200);
    const rB = await fetch(`http://127.0.0.1:${srvB.port}/api/invites/lookup?t=nonexistent`);
    assert.equal(rB.status, 200);
  }
  const overLookupA = await fetch(`http://127.0.0.1:${srvA.port}/api/invites/lookup?t=nonexistent`);
  assert.equal(overLookupA.status, 429);
  const overLookupB = await fetch(`http://127.0.0.1:${srvB.port}/api/invites/lookup?t=nonexistent`);
  assert.equal(overLookupB.status, 429);

  // 2. /api/invites/claim (20 req/min shared across srvA and srvB)
  const cookieA = await setupOwner(srvA.port);
  const cookieB = await setupOwner(srvB.port);
  for (let i = 0; i < 10; i += 1) {
    const rA = await fetch(`http://127.0.0.1:${srvA.port}/api/invites/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({ t: 'missing-slug' }),
    });
    assert.notEqual(rA.status, 429);
    const rB = await fetch(`http://127.0.0.1:${srvB.port}/api/invites/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieB },
      body: JSON.stringify({ t: 'missing-slug' }),
    });
    assert.notEqual(rB.status, 429);
  }
  const overClaimB = await fetch(`http://127.0.0.1:${srvB.port}/api/invites/claim`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookieB },
    body: JSON.stringify({ t: 'missing-slug' }),
  });
  assert.equal(overClaimB.status, 429);
});

test('Part B.3: cross-replica ApprovalQueue wakes waiter on Replica A when resolved on Replica B', async (t) => {
  const bus = createMemoryBus();
  const coordA = new MemoryCoordinator({ bus, instanceId: 'replica-a' });
  const coordB = new MemoryCoordinator({ bus, instanceId: 'replica-b' });
  t.after(async () => {
    await coordA.close();
    await coordB.close();
  });

  const wsId = 'ws-cross-replica-approval';
  const qA = new ApprovalQueue({ coordinator: coordA, workspaceId: wsId });
  const qB = new ApprovalQueue({ coordinator: coordB, workspaceId: wsId });

  // 1. Create on Replica A, wait on Replica A, approve on Replica B -> wakes Replica A immediately!
  const apr1 = qA.create({
    kind: 'run',
    target: 'stripe__charge',
    title: 'Charge invoice',
    fingerprint: 'fp_cross_1',
    agentId: 'agent_1',
  });

  const startedAt = Date.now();
  const waitApproveP = qA.waitForDecision(apr1.id, { agentId: 'agent_1', timeoutMs: 3000 });
  setTimeout(() => {
    const decided = qB.approve(apr1.id, { note: 'approved-by-replica-b' });
    assert.equal(decided.ok, true);
  }, 30);

  const waitApproveRes = await waitApproveP;
  assert.equal(waitApproveRes.decided, true);
  assert.equal(waitApproveRes.status, 'approved');
  assert.equal(waitApproveRes.approval.id, apr1.id);
  assert.deepEqual(waitApproveRes.approval.resolution, { note: 'approved-by-replica-b' });
  assert.ok(Date.now() - startedAt < 1000, 'waiter on Replica A should resolve immediately upon Replica B decision');

  // Consuming on Replica A propagates consumed status to Replica B (prevents double consumption).
  const consumedA = qA.consume(apr1.id, 'fp_cross_1', { agentId: 'agent_1' });
  assert.equal(consumedA.ok, true);
  const consumedB = qB.consume(apr1.id, 'fp_cross_1', { agentId: 'agent_1' });
  assert.equal(consumedB.ok, false);
  assert.equal(consumedB.status, 'consumed');

  // 2. Create on Replica A, wait on Replica A, deny on Replica B -> wakes Replica A with denied.
  const apr2 = qA.create({
    kind: 'run',
    target: 'github__delete_repo',
    title: 'Delete repository',
    fingerprint: 'fp_cross_2',
    agentId: 'agent_1',
  });
  const waitDenyP = qA.waitForDecision(apr2.id, { agentId: 'agent_1', timeoutMs: 3000 });
  setTimeout(() => {
    const denied = qB.deny(apr2.id);
    assert.equal(denied.ok, true);
  }, 20);
  const waitDenyRes = await waitDenyP;
  assert.equal(waitDenyRes.decided, true);
  assert.equal(waitDenyRes.status, 'denied');

  // 3. Closing both queues cleans up their coordinator Pub/Sub subscriptions cleanly.
  await qA.close();
  await qB.close();
  assert.equal(bus.listenerCount(`loop:ws:${wsId}:approvals`), 0);
});

test('Part B.4: cross-replica DeviceAuthServer creates on A, approves on B, polls token on A (unit + HTTP)', async (t) => {
  // 1. Unit test with two DeviceAuthServer instances sharing a coordinator.
  const coord = new MemoryCoordinator({ instanceId: 'dev-auth-shared' });
  t.after(async () => { await coord.close(); });

  const devA = new DeviceAuthServer({ coordinator: coord, minPollSpacingMs: 0 });
  const devB = new DeviceAuthServer({ coordinator: coord, minPollSpacingMs: 0 });

  const started = await devA.startDeviceAuth(
    { client_name: 'Replica CLI', agents: [{ id: 'claude', name: 'Claude Code' }] },
    'https://loop.example',
  );
  assert.ok(started.device_code);
  assert.ok(started.user_code);

  // Replica B sees the pending user code created on Replica A.
  const pendingOnB = await devB.getPendingByUserCode(started.user_code, { workspaceId: null });
  assert.ok(pendingOnB);
  assert.equal(pendingOnB.clientName, 'Replica CLI');

  // Replica A sees authorization_pending before approval.
  await assert.rejects(
    () => devA.pollDeviceToken({
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: started.device_code,
    }),
    (err) => err?.oauthError === 'authorization_pending',
  );

  // Replica B approves the user code.
  const approvedOnB = await devB.approveByUserCode(started.user_code, {
    workspaceId: null,
    userId: 'owner-1',
    profile: 'work',
    access: { canManage: false, memoryAccess: 'read' },
  });
  assert.equal(approvedOnB.approved, true);

  // User code cannot be looked up or double-approved again on either replica.
  assert.equal(await devA.getPendingByUserCode(started.user_code, { workspaceId: null }), null);

  // Replica A polls and consumes the device token atomically.
  const grantOnA = await devA.pollDeviceToken({
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    device_code: started.device_code,
  });
  assert.equal(grantOnA.clientName, 'Replica CLI');
  assert.equal(grantOnA.profile, 'work');
  assert.deepEqual(grantOnA.access, { canManage: false, memoryAccess: 'read' });

  // Single-use: polling again on Replica B or A fails with expired_token.
  await assert.rejects(
    () => devB.pollDeviceToken({
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: started.device_code,
    }),
    (err) => err?.oauthError === 'expired_token',
  );

  // 2. End-to-end HTTP flow across two startServer replicas sharing a coordinator!
  const sharedDir = makeTmpDir(t, 'loop-p2-devauth-http-');
  const httpCoord = new MemoryCoordinator({ instanceId: 'dev-http-shared' });
  t.after(async () => { await httpCoord.close(); });

  const srvA = await startServer({
    port: 0,
    dataDir: sharedDir,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
    coordinator: httpCoord,
    devicePollSpacingMs: 0,
  });
  const srvB = await startServer({
    port: 0,
    dataDir: sharedDir,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
    coordinator: httpCoord,
    devicePollSpacingMs: 0,
  });
  t.after(async () => {
    await srvA.close();
    await srvB.close();
  });

  await setupOwner(srvA.port, 'dev-http-pass-123');
  const cookieB = await loginOwner(srvB.port, 'dev-http-pass-123');

  // Step 1: CLI starts device auth on Replica A.
  const codeRes = await fetch(`http://127.0.0.1:${srvA.port}/oauth/device/code`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Cross-Replica CLI',
      agents: [{ id: 'codex', name: 'Codex' }],
    }),
  });
  assert.equal(codeRes.status, 200);
  const codeBody = await codeRes.json();
  assert.ok(codeBody.device_code && codeBody.user_code);

  // Step 2: Owner inspects & approves on Replica B!
  const lookupB = await fetch(
    `http://127.0.0.1:${srvB.port}/api/oauth/device/${encodeURIComponent(codeBody.user_code)}`,
    { headers: { Cookie: cookieB } },
  );
  assert.equal(lookupB.status, 200);
  const lookupBody = await lookupB.json();
  assert.equal(lookupBody.request.clientName, 'Cross-Replica CLI');

  const approveB = await fetch(
    `http://127.0.0.1:${srvB.port}/api/oauth/device/${encodeURIComponent(codeBody.user_code)}/approve`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieB },
      body: JSON.stringify({ profile: 'all', agents: ['codex'] }),
    },
  );
  assert.equal(approveB.status, 200);
  assert.equal((await approveB.json()).approved, true);

  // Step 3: CLI polls token on Replica A and receives minted agent token!
  const tokRes = await fetch(`http://127.0.0.1:${srvA.port}/oauth/device/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: codeBody.device_code,
    }),
  });
  assert.equal(tokRes.status, 200);
  const tokBody = await tokRes.json();
  assert.equal(tokBody.token_type, 'Bearer');
  assert.ok(tokBody.access_token.startsWith('loop_'));
  assert.equal(tokBody.agents.length, 1);
  assert.equal(tokBody.agents[0].id, 'codex');
});
