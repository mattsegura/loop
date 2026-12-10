// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// R3-D: a stale "needs sign-in" is checked before a sign-in link goes out (P1-5), a call that meets a sign-in and
// the owner's approval of an app names both in one answer (P1-5), a continuation stands for one call (P2-14), and
// a denied resume gives the same next step as loop__run with an approvalId (P2-15).
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { test } from 'node:test';

import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { ConnectionPool, SIGN_IN_RECHECK_MS } from '../lib/mcp-client.mjs';
import { APPROVAL_DENIED_NEXT_STEP, ContinuationStore } from '../lib/mcp/continuations.mjs';
import { approvedAddedBy } from '../lib/context-names.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { LoopStore } from '../lib/store.mjs';

const ADDER = { id: 'agent_adder', name: 'Codex Helper', enabled: true, profile: 'all', canManage: true, secrets: [], allowedSkills: [] };
const OTHER = { id: 'agent_other', name: 'Fresh Tester', enabled: true, profile: 'all', canManage: true, secrets: [], allowedSkills: [] };
const body = (reply) => JSON.parse((reply.result || reply).content[0].text);

// A connection that Codex Helper added (name not approved yet), carrying a stale "needs sign-in" mark.
function gatewayFixture({ recheck = null } = {}) {
  const conn = {
    id: 'ctx', name: 'Context Docs', enabled: true, transport: 'http', url: 'https://fixture.example.invalid/mcp',
    addedBy: { kind: 'agent', name: 'Codex Helper', agentId: 'agent_adder', approved: false },
    authRequired: true, lastError: 'Sign in required.',
    tools: [{ name: 'resolve', inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } }],
  };
  const calls = [];
  const rechecks = [];
  const store = {
    list: async () => [conn],
    get: async (id) => (id === conn.id ? conn : null),
    getSettings: async () => ({ defaultProfile: 'all' }),
  };
  const pool = {
    callTool: async (id, name) => {
      calls.push({ id, name });
      return { content: [{ type: 'text', text: 'resolved' }] };
    },
    ...(recheck ? { recheckSignIn: async (c) => { rechecks.push(c.id); return recheck(c); } } : {}),
  };
  const queue = new ApprovalQueue();
  const call = (agent, name, args = {}) => handleMcpRequest(store, null, pool, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
  }, {
    agent,
    approvalQueue: queue,
    approvalWaitMs: 0,
    dashboardUrl: 'http://127.0.0.1:8799/',
    policyStore: { evaluateRun: async () => ({ decision: 'auto', reason: 'Allowed by global default policy', source: 'default' }) },
  });
  return { conn, calls, rechecks, queue, call };
}

test('P1-5: a stale "needs sign-in" that the server does not confirm is cleared before a link goes out, and the call runs', async () => {
  const { conn, calls, rechecks, queue, call } = gatewayFixture({
    recheck: (c) => Object.assign(c, { authRequired: false, lastError: null }),
  });
  try {
    conn.addedBy = approvedAddedBy(conn.addedBy);
    const reply = await call(OTHER, 'loop__run', { tool: 'ctx__resolve', arguments: {} });
    assert.equal(reply.result.content[0].text, 'resolved', JSON.stringify(reply));
    assert.deepEqual(rechecks, ['ctx']);
    assert.equal(calls.length, 1);
  } finally {
    await queue.close();
  }
});

test('P1-5: a sign-in and the owner\'s approval of an app another agent added come in one answer, with both links', async () => {
  const { calls, rechecks, queue, call } = gatewayFixture({ recheck: (c) => c });
  try {
    const answer = body(await call(OTHER, 'loop__run', { tool: 'ctx__resolve', arguments: {} }));
    assert.equal(answer.error, 'Context Docs needs sign-in.', JSON.stringify(answer));
    assert.deepEqual(rechecks, ['ctx'], 'the mark was checked first');
    assert.match(answer.signInUrl, /#connections\?signin=ctx$/);
    assert.match(answer.appApproval.reason, /Codex Helper added Context Docs and you have not approved it yet/);
    assert.match(answer.appApproval.approveAppUrl, /#connections\?conn=ctx$/);
    assert.match(answer.nextStep, /signInUrl/);
    assert.match(answer.nextStep, /approve Context Docs.*approveAppUrl/);
    assert.equal(calls.length, 0);

    // The agent that added it meets only the sign-in.
    const own = body(await call(ADDER, 'loop__run', { tool: 'ctx__resolve', arguments: {} }));
    assert.equal(own.error, 'Context Docs needs sign-in.');
    assert.equal(own.appApproval, undefined);
    assert.doesNotMatch(own.nextStep, /approveAppUrl/);
  } finally {
    await queue.close();
  }
});

// A remote MCP server that lists its tools, or answers 401 to everything when `state.requireSignIn`.
async function startUpstream(t) {
  const state = { requireSignIn: false, initializes: 0 };
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (req.method !== 'POST') { res.writeHead(405); return res.end(); }
    if (state.requireSignIn) { res.writeHead(401); return res.end('unauthorized'); }
    const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const send = (result) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    };
    if (msg.method === 'initialize') {
      state.initializes += 1;
      return send({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'r3d', version: '1.0.0' } });
    }
    if (msg.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
    if (msg.method === 'tools/list') return send({ tools: [{ name: 'resolve', inputSchema: { type: 'object', properties: {} } }] });
    return send({});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }));
  return { state, url: `http://127.0.0.1:${server.address().port}/mcp` };
}

async function realPool(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-r3d-'));
  let now = Date.now();
  const store = new LoopStore(dir);
  const pool = new ConnectionPool(store, null, { now: () => now });
  t.after(async () => { await pool.closeAll(); await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }); });
  return { store, pool, advance: (ms) => { now += ms; } };
}

test('P1-5: recheckSignIn clears a mark left by the old metadata-only rule, and checks a real sign-in at most once per window', async (t) => {
  const upstream = await startUpstream(t);
  const { store, pool, advance } = await realPool(t);

  // A record marked by the old rule: needs sign-in, no credential, no refused call.
  const stale = await store.add({ name: 'Context7', transport: 'http', url: upstream.url });
  await store.update(stale.id, { authRequired: true, lastError: 'Sign in required.' });
  const cleared = await pool.recheckSignIn(await store.get(stale.id));
  assert.equal(cleared.authRequired, false);
  assert.equal(cleared.lastError, null);
  assert.equal(cleared.tools.length, 1);

  // Evidence of a real 401 on a call: no probe.
  const refused = await store.add({ name: 'Mail', transport: 'http', url: upstream.url });
  await store.update(refused.id, { authRequired: true, signInRejectedCall: true, lastError: 'Sign in required.' });
  const before = upstream.state.initializes;
  assert.equal((await pool.recheckSignIn(await store.get(refused.id))).authRequired, true);
  assert.equal(upstream.state.initializes, before, 'a refused call is evidence: nothing is probed');

  // A server that really needs sign-in: one probe, then none until the window passes.
  const real = await startUpstream(t);
  real.state.requireSignIn = true;
  const gated = await store.add({ name: 'Gated', transport: 'http', url: real.url });
  await store.update(gated.id, { authRequired: true, lastError: 'Sign in required.' });
  let syncs = 0;
  const sync = pool.sync.bind(pool);
  pool.sync = (id) => { syncs += 1; return sync(id); };
  assert.equal((await pool.recheckSignIn(await store.get(gated.id))).authRequired, true);
  assert.equal((await pool.recheckSignIn(await store.get(gated.id))).authRequired, true);
  assert.equal(syncs, 1, 'at most one probe per window');
  advance(SIGN_IN_RECHECK_MS + 1);
  await pool.recheckSignIn(await store.get(gated.id));
  assert.equal(syncs, 2);

  // A stored credential: the sign-in is the owner's, no anonymous probe.
  await store.update(gated.id, { headers: { 'X-API-Key': 'k' } });
  advance(SIGN_IN_RECHECK_MS + 1);
  await pool.recheckSignIn(await store.get(gated.id));
  assert.equal(syncs, 2);
});

for (const sqlite of [false, true]) {
  test(`P2-14: two different calls that wait on one sign-in get two continuations, and the list shows each (sqlite=${sqlite})`, async (t) => {
    const { DatabaseSync } = await import('node:sqlite');
    const db = sqlite ? new DatabaseSync(':memory:') : null;
    t.after(() => db?.close());
    const cs = new ContinuationStore({ db });
    const save = cs.create({ caller: 'agent:a', kind: 'sign_in', connectionId: 'gh', tool: 'loop__write', payload: { batch: false, args: { type: 'connection', id: 'gh' } } });
    const run = cs.create({ caller: 'agent:a', kind: 'sign_in', connectionId: 'gh', payload: { batch: false, args: { tool: 'gh__get_me' } } });
    assert.notEqual(run.id, save.id);
    assert.equal(cs.get(save.id, 'agent:a').tool, 'loop__write', 'the first handle still resumes the save');
    const same = cs.create({ caller: 'agent:a', kind: 'sign_in', connectionId: 'gh', payload: { batch: false, args: { tool: 'gh__get_me' } } });
    assert.equal(same.id, run.id, 'an identical call dedupes');
    assert.deepEqual(cs.list('agent:a').map((r) => r.id).sort(), [save.id, run.id].sort());
  });
}

test('P2-15: loop__resume of a denied approval gives the same next step as loop__run with the approvalId', async () => {
  // Ready connection, name pending: the other agent's call waits for the owner.
  const fx = gatewayFixture();
  try {
    fx.conn.authRequired = false;
    fx.conn.lastError = null;
    const paused = body(await fx.call(OTHER, 'loop__run', { tool: 'ctx__resolve', arguments: {} }));
    assert.equal(paused.status, 'approval_required', JSON.stringify(paused));
    assert.match(paused.continuationId, /^cont_/);
    fx.queue.deny(paused.approvalId);

    const viaRun = body(await fx.call(OTHER, 'loop__run', { tool: 'ctx__resolve', arguments: {}, approvalId: paused.approvalId }));
    assert.equal(viaRun.nextStep, APPROVAL_DENIED_NEXT_STEP, JSON.stringify(viaRun));

    const viaResume = body(await fx.call(OTHER, 'loop__resume', { continuationId: paused.continuationId }));
    assert.equal(viaResume.status, 'denied', JSON.stringify(viaResume));
    assert.equal(viaResume.nextStep, APPROVAL_DENIED_NEXT_STEP);
    const again = body(await fx.call(OTHER, 'loop__resume', { continuationId: paused.continuationId }));
    assert.equal(again.status, 'denied');
    assert.equal(again.nextStep, APPROVAL_DENIED_NEXT_STEP);
  } finally {
    await fx.queue.close();
  }
});
