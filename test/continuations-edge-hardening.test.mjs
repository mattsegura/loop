// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { Worker } from 'node:worker_threads';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ContinuationStore, needsFreshWriteInput } from '../lib/mcp/continuations.mjs';
import { handleResume } from '../lib/mcp/handlers/resume.mjs';
import { createJsonRpcDispatcher } from '../lib/mcp/handlers/jsonrpc.mjs';
import { textResult } from '../lib/mcp/tool-naming.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { ApprovalQueue, PolicyStore } from '../lib/policies.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';

const body = (res) => JSON.parse(res.content[0].text);
async function fixture(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-cont-edge-'));
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const approvalQueue = new ApprovalQueue(dir);
  const policyStore = new PolicyStore(dir);
  const pool = { async callTool() { return textResult({ status: 'pending' }); } };
  const rpc = createJsonRpcDispatcher();
  const call = async (name, args, agent) => (await rpc.handleMcpRequest(store, vault, pool, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
  }, { ownerSession: !agent, agent, approvalQueue, policyStore })).result;
  t.after(async () => {
    approvalQueue.close();
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return { dir, store, vault, pool, approvalQueue, policyStore, call };
}

for (const sqlite of [false, true]) {
  test(`list filters before LIMIT and dedupe keeps arguments immutable (sqlite=${sqlite})`, (t) => {
    let now = 100;
    const db = sqlite ? new DatabaseSync(':memory:') : null;
    t.after(() => db?.close());
    const store = new ContinuationStore({ db, now: () => ++now });
    const create = (arg, op) => store.create({ connectionId: 'fixture', operationId: op, payload: { args: arg } });
    const first = create({ a: 1, b: 2 });
    assert.equal(create({ b: 2, a: 1 }).id, first.id);
    const second = create({ a: 2 }, 'op');
    assert.throws(() => create({ a: 3 }, 'op'), /conflict/);
    store.setStatus(second.id, 'completed');
    for (let i = 0; i < 50; i++) {
      const rec = create({ i });
      assert.notEqual(rec.id, first.id);
      store.setStatus(rec.id, 'completed');
    }
    assert.deepEqual(store.list('owner').map((r) => r.id), [first.id]);
    assert.deepEqual(store.get(first.id, 'owner').payload.args, { a: 1, b: 2 });
  });
}

test('concurrent resume claims once and an uncertain dispatch survives reopening', async (t) => {
  const { dir } = await fixture(t);
  const continuations = new ContinuationStore({ dir });
  const rec = continuations.create({ kind: 'sign_in' });
  let calls = 0;
  const started = Promise.withResolvers();
  const release = Promise.withResolvers();
  const resume = (action = 'resume') => handleResume({
    args: { continuationId: rec.id, action }, continuations: new ContinuationStore({ dir }),
    dispatch: async (_, runStep) => runStep(0, async () => {
      calls++;
      started.resolve();
      await release.promise;
      throw new Error('Synthetic lost acknowledgement');
    }),
  });
  const first = resume();
  await started.promise;
  assert.equal(body(await resume()).status, 'running');
  assert.equal(body(await resume('cancel')).status, 'running');
  release.resolve();
  assert.equal(body(await first).status, 'uncertain');
  assert.deepEqual(body(await resume()).steps, [{ slot: 0, status: 'uncertain' }]);
  assert.equal(calls, 1);
});

test('paused write batch requires fresh Vault input and leaves no plaintext in SQLite or its journal', async (t) => {
  const { dir, vault, call } = await fixture(t);
  new ContinuationStore({ dir }).list('owner');
  await vault.set('OLD_KEY', 'synthetic-old-value');
  const sentinel = 'synthetic-secret-never-freeze';
  for (const type of ['api_key', 'login', 'payment', 'note']) {
    const res = body(await call('loop__write', { items: [
      { type: 'api_key', id: 'OLD_KEY', action: 'delete' },
      { type, data: { key: 'NEW_KEY', value: sentinel, description: 'fixture' } },
    ] }));
    assert.equal(res.paused, 1);
    assert.equal(res.continuationId, undefined);
    assert.match(res.nextStep, /index 0 with fresh Vault input/);
  }
  const files = (await readdir(dir)).filter((name) => name.startsWith('workspace.db'));
  assert.ok(files.includes('workspace.db'));
  for (const name of files) assert.ok(!(await readFile(path.join(dir, name))).includes(sentinel), name);
});

test('owner resume enforces both original and live child connection grants', async (t) => {
  const { store, call, policyStore, approvalQueue, pool } = await fixture(t);
  const conn = await store.add({ name: 'Fixture', transport: 'http', url: 'https://fixture.example.test/mcp' });
  await store.update(conn.id, { tools: [{ name: 'write', annotations: { readOnlyHint: false, destructiveHint: false }, inputSchema: { type: 'object' } }] });
  await policyStore.update({ toolKinds: { write: 'always_ask' } });
  const agent = await store.addAgent({ name: 'Child', kind: 'other', allowedConnections: [conn.id] });
  const paused = body(await call('loop__run', { tool: conn.id + '__write', arguments: {} }, agent));
  assert.ok(paused.continuationId, JSON.stringify(paused));
  assert.ok(approvalQueue.approve(paused.approvalId).ok, JSON.stringify(paused));
  await store.updateAgent(agent.id, { allowedConnections: [] });
  let calls = 0;
  pool.callTool = async () => { calls++; return textResult({ saved: true }); };
  const resumed = await call('loop__resume', { continuationId: paused.continuationId });
  assert.equal(resumed.isError, true);
  assert.equal(calls, 0);
});

test('provider pending result completes a resumed operation without creating a pause', async (t) => {
  const { store, call, policyStore, approvalQueue } = await fixture(t);
  const conn = await store.add({ name: 'Fixture', transport: 'http', url: 'https://fixture.example.test/mcp' });
  await store.update(conn.id, { tools: [{ name: 'order', annotations: { readOnlyHint: false, destructiveHint: false }, inputSchema: { type: 'object' } }] });
  await policyStore.update({ toolKinds: { write: 'always_ask' } });
  const paused = body(await call('loop__run', { tool: conn.id + '__order' }));
  assert.ok(paused.continuationId, JSON.stringify(paused));
  assert.ok(approvalQueue.approve(paused.approvalId).ok, JSON.stringify(paused));
  assert.deepEqual(body(await call('loop__resume', { continuationId: paused.continuationId })), { status: 'pending' });
  assert.equal(body(await call('loop__resume', { continuationId: paused.continuationId })).alreadyCompleted, true);
  assert.equal(body(await call('loop__resume', {})).total, 0);
});

test('failed reference in a resumed batch preserves the successful prefix slot', async (t) => {
  const { store, call, policyStore, approvalQueue, pool } = await fixture(t);
  const conn = await store.add({ name: 'Fixture', transport: 'http', url: 'https://fixture.example.test/mcp' });
  await store.update(conn.id, { tools: ['read', 'write'].map((name) => ({
    name, annotations: { readOnlyHint: name === 'read', destructiveHint: false }, inputSchema: { type: 'object' },
  })) });
  await policyStore.update({ toolKinds: { write: 'always_ask' } });
  pool.callTool = async (_, name, args) => textResult({ value: args.value || 'prefix' });
  const read = conn.id + '__read';
  const paused = body(await call('loop__run', { calls: [
    { tool: read }, { tool: conn.id + '__write' },
    { tool: read, arguments: { value: { $from: 'calls[0].output.missing' } } },
    { tool: read, arguments: { value: { $from: 'calls[0].output.value' } } },
  ] }));
  assert.ok(approvalQueue.approve(paused.approvalId).ok);
  const resumed = body(await call('loop__resume', { continuationId: paused.continuationId }));
  assert.deepEqual(resumed.results.map((r) => [r.index, r.ok]), [[1, true], [2, false], [3, true]]);
  assert.equal(resumed.results[2].output.value, 'prefix');
});

test('independent SQLite writers issue one handle for the same operation', { timeout: 10_000 }, async (t) => {
  const { dir } = await fixture(t);
  const store = new ContinuationStore({ dir });
  store.list('owner');
  const moduleUrl = new URL('../lib/mcp/continuations.mjs', import.meta.url).href;
  const workerCode = `
    const { workerData, parentPort } = require('node:worker_threads');
    (async () => {
      const { ContinuationStore } = await import(workerData.moduleUrl);
      const store = new ContinuationStore({ dir: workerData.dir });
      store.list('owner');
      parentPort.once('message', () => {
        parentPort.postMessage(store.create({ operationId: 'fixture', payload: { args: { n: 1 } } }).id);
      });
      parentPort.postMessage('ready');
    })();
  `;
  const workers = await Promise.all(Array.from({ length: 4 }, async () => {
    const worker = new Worker(workerCode, { eval: true, workerData: { dir, moduleUrl } });
    t.after(() => worker.terminate());
    await once(worker, 'message');
    return worker;
  }));
  const ids = await Promise.all(workers.map(async (worker) => {
    const id = once(worker, 'message');
    worker.postMessage('create');
    return (await id)[0];
  }));
  assert.equal(new Set(ids).size, 1);
  assert.equal(store.list('owner').length, 1);
});

test('a recorded successful step reconciles a lost final acknowledgement', async (t) => {
  const { dir } = await fixture(t);
  const store = new ContinuationStore({ dir });
  const rec = store.create();
  assert.ok(store.setStatus(rec.id, 'running'));
  await store.runStep(rec.id, 0, () => textResult({ saved: true }));
  const res = await handleResume({
    args: { continuationId: rec.id }, continuations: new ContinuationStore({ dir }),
    dispatch: () => assert.fail('already acknowledged by the step'),
  });
  assert.equal(body(res).status, 'completed');
  assert.equal(store.get(rec.id, 'owner').status, 'completed');
});

test('owner can resume an authorized child step while newly granted connections stay outside the frozen scope', async (t) => {
  const { store, call, policyStore, approvalQueue, pool } = await fixture(t);
  const ids = [];
  for (const name of ['Original', 'New']) {
    const conn = await store.add({ name, transport: 'http', url: `https://${name.toLowerCase()}.example.test/mcp` });
    await store.update(conn.id, { tools: [{ name: 'write', annotations: { readOnlyHint: false, destructiveHint: false }, inputSchema: { type: 'object' } }] });
    ids.push(conn.id);
  }
  const agent = await store.addAgent({ name: 'Child', kind: 'other', allowedConnections: [ids[0]] });
  await policyStore.update({ toolKinds: { write: 'always_ask' } });
  const paused = body(await call('loop__run', { calls: ids.map((id) => ({ tool: id + '__write' })) }, agent));
  assert.ok(approvalQueue.approve(paused.approvalId).ok);
  await store.updateAgent(agent.id, { allowedConnections: ids });
  const calls = [];
  pool.callTool = async (id, name, args, opts) => {
    calls.push([id, opts.agent.id]);
    return textResult({ saved: true });
  };
  const resumed = body(await call('loop__resume', { continuationId: paused.continuationId }));
  assert.deepEqual(calls, [[ids[0], agent.id]]);
  assert.equal(resumed.results[1].ok, false);
  assert.equal(resumed.results[1].paused, undefined);
});

test('P0-6: checkApprovalReadiness passes options object to waitForDecision and handles not_found without spinning', async (t) => {
  const { dir, approvalQueue } = await fixture(t);
  const store = new ContinuationStore({ dir });
  const agent = { id: 'agt_wait_1', profile: 'all' };
  const created = approvalQueue.create({
    kind: 'run',
    target: 'crm__write',
    title: 'Write record',
    agentId: agent.id,
  });
  const aprId = created.id;
  const rec = store.create({
    caller: `agent:${agent.id}`,
    kind: 'approval',
    approvalIds: [aprId],
    access: { agent, profile: 'all' },
    payload: { args: { tool: 'crm__write' } },
  });

  // 1. Verify waitForDecision receives an options object with matching agentId and wakes promptly on approval.
  const calls = [];
  const wrappedQueue = {
    get: (id) => approvalQueue.get(id),
    waitForDecision: (id, opts) => {
      calls.push({ id, opts });
      return approvalQueue.waitForDecision(id, opts);
    },
  };
  setTimeout(() => { approvalQueue.approve(aprId); }, 40);
  const res = await handleResume({
    args: { continuationId: rec.id, waitSeconds: 2 },
    approvalQueue: wrappedQueue,
    access: { agent, profile: 'all' },
    continuations: store,
    dispatch: async () => textResult({ ok: true }),
  });
  assert.deepEqual(body(res), { ok: true });
  assert.equal(calls.length, 1);
  assert.equal(typeof calls[0].opts, 'object');
  assert.equal(calls[0].opts.agentId, agent.id);
  assert.ok(calls[0].opts.timeoutMs > 0 && calls[0].opts.timeoutMs <= 5_000);

  // 2. If waitForDecision returns not_found while approval is still pending, it falls back to bounded polling (no busy spin).
  const apr2 = approvalQueue.create({ kind: 'run', target: 'crm__write2', title: 'Write 2', agentId: agent.id }).id;
  const rec2 = store.create({
    caller: `agent:${agent.id}`,
    kind: 'approval',
    approvalIds: [apr2],
    access: { agent, profile: 'all' },
    payload: { args: { tool: 'crm__write2' } },
  });
  let notFoundCalls = 0;
  const spinGuardQueue = {
    get: (id) => approvalQueue.get(id),
    waitForDecision: async () => {
      notFoundCalls += 1;
      return { decided: false, status: 'not_found', approval: null };
    },
  };
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 120);
  const stillPending = await handleResume({
    args: { continuationId: rec2.id, waitSeconds: 2 },
    approvalQueue: spinGuardQueue,
    access: { agent, profile: 'all' },
    signal: ac.signal,
    continuations: store,
    dispatch: async () => assert.fail('should not dispatch while pending'),
  });
  assert.equal(body(stillPending).stillPending, true);
  assert.ok(notFoundCalls <= 3, `Expected bounded polling on not_found, got ${notFoundCalls} calls`);
});

test('P1-13 & P1-18: 3-hop operationId chains do not cycle, terminal non-success records do not collide, and sealed open happens before running', async (t) => {
  const { dir, vault } = await fixture(t);
  const store = new ContinuationStore({ dir });

  // 3-hop chain with identical operationId: cont1 -> cont2 -> cont3 must never cycle back to cont1.
  const c1 = store.create({ operationId: 'op-3hop', kind: 'sign_in', payload: { args: { n: 1 } } });
  const c2 = store.create({ operationId: 'op-3hop', kind: 'approval', replacing: c1.id, payload: { args: { n: 1 } } });
  assert.ok(store.setStatus(c1.id, 'running'));
  assert.ok(store.setStatus(c1.id, 'completed', 'running', c2.id));
  const c3 = store.create({ operationId: 'op-3hop', kind: 'key_capture', replacing: c2.id, payload: { args: { n: 1 } } });
  assert.notEqual(c3.id, c1.id);
  assert.notEqual(c3.id, c2.id);
  assert.ok(store.setStatus(c2.id, 'running'));
  assert.ok(store.setStatus(c2.id, 'completed', 'running', c3.id));
  assert.equal(store.latest(c1.id, 'owner').id, c3.id);

  // Cancelled/denied records do not block a fresh continuation with the same operationId.
  assert.ok(store.setStatus(c3.id, 'cancelled'));
  const c4 = store.create({ operationId: 'op-3hop', kind: 'approval', payload: { args: { n: 2 } } });
  assert.notEqual(c4.id, c3.id);

  // Sealed continuation decryption failure leaves status pending (retryable) instead of uncertain.
  const sealed = await vault.sealContinuation(JSON.stringify({ batch: false, args: { tool: 'crm__save' } }), JSON.stringify(['owner', store.get(c4.id, 'owner').payload.authority.fingerprint]));
  assert.equal(sealed.envelope.aadVersion, 3);
  const sealedRec = store.create({
    kind: 'sign_in',
    payload: { sealed, stepCount: 1 },
  });
  const lockedRes = await handleResume({
    args: { continuationId: sealedRec.id },
    vault: { openContinuation: async () => { throw new Error('Vault locked'); } },
    continuations: store,
    dispatch: async () => assert.fail('must not dispatch when vault open fails'),
  });
  assert.equal(lockedRes.isError, true);
  assert.equal(body(lockedRes).retryable, true);
  assert.equal(store.get(sealedRec.id, 'owner').status, 'pending');

  // needsFreshWriteInput catches inline URL and CLI secrets.
  assert.equal(needsFreshWriteInput({ type: 'connection', data: { url: 'https://user:pass@api.example.test/mcp' } }), true);
  assert.equal(needsFreshWriteInput({ type: 'connection', data: { args: ['--api-key', 'sk_live_abcdef1234567890'] } }), true);
  assert.equal(needsFreshWriteInput({ type: 'connection', data: { url: 'https://api.example.test/mcp' } }), false);
});
