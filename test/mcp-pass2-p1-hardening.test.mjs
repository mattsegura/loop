// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { ContinuationStore, createRunContinuation } from '../lib/mcp/continuations.mjs';
import { McpTaskRegistry } from '../lib/mcp/mcp-tasks.mjs';
import { InspectorTraceStore } from '../lib/mcp-inspector.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';
import { aLoop } from './fixtures/card-loop.mjs';

const body = result => JSON.parse(result.content[0].text);

for (const first of ['task', 'resume']) {
  test(`A1: ${first} wins the sign-in claim and the adapter writes once`, async t => {
    const dir = await mkdtemp(path.join(tmpdir(), 'loop-task-claim-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const db = new DatabaseSync(':memory:');
    t.after(() => db.close());
    const continuations = new ContinuationStore({ db });
    const vault = new Vault(dir);
    const conn = { id: 'crm', name: 'CRM', enabled: true, transport: 'http', url: 'https://crm.example.invalid/mcp',
      authRequired: true, tools: [{ name: 'save', annotations: { readOnlyHint: false, destructiveHint: false } }] };
    const agent = { id: 'worker', profile: 'all', enabled: true, memoryAccess: 'none' };
    const store = { list: async () => [conn], get: async () => conn, getAgent: async () => agent,
      getSettings: async () => ({ defaultProfile: 'all' }), update: async () => conn };
    const adapterStarted = Promise.withResolvers();
    const releaseAdapter = Promise.withResolvers();
    let calls = 0;
    const pool = { callTool: async (_id, _name, args) => {
      calls++;
      assert.equal(args.api_key, 'synthetic-adapter-credential');
      adapterStarted.resolve();
      await releaseAdapter.promise;
      return { content: [{ type: 'text', text: 'saved' }] };
    } };
    const mcpTasks = new McpTaskRegistry({ signInPollMs: 10 });
    t.after(() => mcpTasks.close());
    const policyStore = { evaluateRun: async () => ({ decision: 'auto' }) };
    const call = async (name, args, extra = {}) => (await handleMcpRequest(store, vault, pool, {
      jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args, ...extra },
    }, { agent, policyStore, mcpTasks, continuations, dashboardUrl: 'http://localhost/' })).result;
    const task = (await call('loop__run', { tool: 'crm__save', arguments: { api_key: 'synthetic-adapter-credential' } }, { task: {} })).task;
    assert.ok(task?.taskId);
    const [pending] = body(await call('loop__resume', {})).continuations;
    const resume = () => call('loop__resume', { continuationId: pending.continuationId });
    assert.doesNotMatch(db.prepare('SELECT payload_json FROM mcp_continuations').get().payload_json, /synthetic-adapter-credential/);
    conn.authRequired = false;
    const manual = first === 'resume' ? resume() : null;
    const waitAc = new AbortController();
    try {
      await Promise.race([adapterStarted.promise, delay(1000, null, { signal: waitAc.signal }).catch(() => null)]);
    } finally {
      waitAc.abort();
    }
    assert.equal(calls, 1);
    assert.equal(body(await resume()).status, 'running');
    await delay(25);
    assert.notEqual(mcpTasks.get(task.taskId, 'agent:worker').status, 'completed');
    releaseAdapter.resolve();
    if (manual) assert.equal((await manual).content[0].text, 'saved');
    const record = mcpTasks.get(task.taskId, 'agent:worker');
    for (let i = 0; i < 200 && record.status !== 'completed'; i++) await delay(10);
    assert.equal(record.status, 'completed');
    assert.ok(!record.result.isError, JSON.stringify(record.result));
    if (first === 'task') assert.equal(record.result.content[0].text, 'saved');
    else assert.equal(body(record.result).status, 'completed');
    assert.equal(body(await resume()).status, 'completed');
    assert.equal(calls, 1);
  });
}

test('B1: a charge followed by a generic provider error retains keyed and unkeyed debits', async t => {
  for (const operationId of [undefined, 'one-charge']) {
    const loop = await aLoop(t);
    loop.service.next = () => ({ isError: true, content: [{ type: 'text', text: 'Failed to generate receipt' }] });
    assert.equal((await loop.pay('$40', { operationId })).isError, true);
    assert.equal(loop.paid(), 40);
    assert.equal((await loop.pay('$40')).structuredContent.code, 'CARD_LIMIT');
    assert.equal(loop.service.calls.length, 1);
  }
});

test('C1: SQLite stores sealed replay input and expires earlier plaintext records', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-sealed-run-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const vault = new Vault(dir);
  const store = new ContinuationStore({ db });
  const marker = 'synthetic-run-literal';
  const payload = { remainingCalls: [{ arguments: { private_key: marker, cookie: marker } }],
    priorRefSlots: [{ ok: true, output: { privateField: 'synthetic-prefix-literal' } }] };
  const options = { caller: 'owner', payload };
  const rec = await createRunContinuation(store, vault, options);
  assert.equal((await createRunContinuation(store, vault, options)).id, rec.id);
  const raw = db.prepare('SELECT payload_json FROM mcp_continuations').get().payload_json;
  assert.doesNotMatch(raw, /synthetic-(run|prefix)-literal/);
  assert.ok(JSON.parse(raw).sealed);
  db.prepare('UPDATE mcp_continuations SET payload_json = ?').run(JSON.stringify(payload));
  assert.equal(new ContinuationStore({ db }).get(rec.id, 'owner').status, 'expired');
  assert.equal(db.prepare('SELECT payload_json FROM mcp_continuations').get().payload_json, '{}');
});

test('D1: rejected mixed write batches cannot leak fresh input through stored or broadcast trace entries', async () => {
  const marker = 'synthetic-inspector-literal';
  for (const name of ['loop__write', 'loop__save']) {
    const inspector = new InspectorTraceStore();
    const request = { method: 'tools/call', params: { name, arguments: { items: [
      { type: 'api_key', data: { value: marker } }, { type: 'memory', data: { password: marker } },
      { type: marker, data: marker }, marker,
    ] } } };
    const event = await inspector.record({ request, response: { error: { message: marker } } });
    assert.doesNotMatch(JSON.stringify([event, inspector.list()]), /synthetic-inspector-literal/);
    assert.equal(event.request.params.arguments.items[0].type, 'api_key');
    assert.equal(event.ok, false);
  }
});

test('E1: a stale HTTP session requires an explicit scope before dispatch', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-recovery-guard-'));
  const server = await startServer({ port: 0, dataDir: dir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => { await server.close(); await rm(dir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${server.port}`;
  const post = (url, body, headers = {}) => fetch(base + url, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Connection: 'close', ...headers }, body: JSON.stringify(body),
  });
  const setup = await post('/api/auth/setup', { password: 'synthetic-fixture-password' });
  const cookie = setup.headers.get('set-cookie').split(';')[0];
  await setup.text();
  const { token } = await (await post('/api/agents', { name: 'Recovery fixture', kind: 'openbot' }, { cookie })).json();
  const stub = await startStubTools(t);
  const connection = await addStubConnection(base, { cookie }, { name: 'Fixture notes', url: stub.url });
  let session = 'synthetic-stale-session';
  const call = (name, args, id = 1) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });
  const rpc = async (message, query = '') => {
    const res = await post('/mcp' + query, message, { Authorization: `Bearer ${token}`, 'Mcp-Session-Id': session });
    session = res.headers.get('mcp-session-id') || session;
    return res.json();
  };
  const item = { type: 'memory', data: { key: 'scope-fixture', content: 'synthetic memory' } };
  const blocked = await rpc(call('loop__write', item));
  assert.equal(blocked.result.isError, true);
  assert.match(blocked.result.content[0].text, /previous profile/);
  assert.notEqual(session, 'synthetic-stale-session');
  const batch = await rpc([call('loop__save', { items: [item] }), call('loop__resume', { continuationId: 'cont_' + '0'.repeat(20) }, 2)]);
  for (const part of batch) assert.match(part.result.content[0].text, /previous profile/);
  assert.ok((await rpc({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).result.tools.length);
  const target = connection + '__send_note';
  for (const msg of [call(target, { message: 'test' }), call('loop__run', { tool: target, arguments: { message: 'test' } })]) {
    assert.match((await rpc(msg)).result.content[0].text, /previous profile/);
  }
  assert.equal(stub.notes.length, 0);
  assert.ok(!(await rpc(call(connection + '__list_notes', {}))).result.isError);
  const selected = await rpc(call('loop__write', item), '?profile=all');
  assert.ok(!selected.result.isError, JSON.stringify(selected));
});

test('P0-7: single-profile and restricted-role agents recover stale sessions without deadlocking, and workspace-wide agents can confirm via exit', async t => {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-p07-recovery-'));
  const server = await startServer({ port: 0, dataDir: dir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => { await server.close(); await rm(dir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${server.port}`;
  const post = (url, bodyObj, headers = {}) => fetch(base + url, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Connection: 'close', ...headers }, body: JSON.stringify(bodyObj),
  });
  const setup = await post('/api/auth/setup', { password: 'synthetic-fixture-password' });
  const cookie = setup.headers.get('set-cookie').split(';')[0];
  await setup.text();

  const workAgent = await (await post('/api/agents', { name: 'Work Scoped', kind: 'openbot', profile: 'work', memoryAccess: 'read_write' }, { cookie })).json();
  const readOnlyAgent = await (await post('/api/agents', { name: 'ReadOnly Bot', kind: 'openbot', accessSet: 'read-only' }, { cookie })).json();
  const wideAgent = await (await post('/api/agents', { name: 'Wide Bot', kind: 'openbot', memoryAccess: 'read_write' }, { cookie })).json();

  const call = (name, args, id = 1) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });

  // Single-profile agent recovers cleanly without scopeRecoveryError deadlock.
  const workRes = await (await post('/mcp', call('loop__write', { type: 'memory', data: { key: 'work-note', content: 'saved in work' } }), {
    Authorization: `Bearer ${workAgent.token}`,
    'Mcp-Session-Id': 'synthetic-stale-work-session',
  })).json();
  assert.equal(Boolean(workRes.result?.isError), false, JSON.stringify(workRes));

  // Restricted-role agent recovers cleanly without scopeRecoveryError deadlock.
  const roHttp = await post('/mcp', call('loop__resume', { continuationId: 'cont_' + '0'.repeat(20) }), {
    Authorization: `Bearer ${readOnlyAgent.token}`,
    'Mcp-Session-Id': 'synthetic-stale-ro-session',
  });
  assert.equal(roHttp.headers.get('x-loop-profile-reset'), null);
  const roRes = await roHttp.json();
  assert.doesNotMatch(roRes.result.content[0].text, /previous profile/);
  assert.equal(body(roRes.result).status, 'not_found');

  // Workspace-wide agent is prompted to choose profile and can confirm workspace-wide scope via action "exit".
  const firstWide = await post('/mcp', call('loop__write', { type: 'memory', data: { key: 'wide-note', content: 'blocked first' } }), {
    Authorization: `Bearer ${wideAgent.token}`,
    'Mcp-Session-Id': 'synthetic-stale-wide-session',
  });
  const recoveredId = firstWide.headers.get('mcp-session-id');
  const firstBody = await firstWide.json();
  assert.equal(firstBody.result.isError, true);
  assert.match(firstBody.result.content[0].text, /action "exit"/);
  const exitRes = await (await post('/mcp', call('loop__write', { type: 'profile', action: 'exit' }), {
    Authorization: `Bearer ${wideAgent.token}`,
    'Mcp-Session-Id': recoveredId,
  })).json();
  assert.equal(Boolean(exitRes.result?.isError), false, JSON.stringify(exitRes));
  const afterExit = await (await post('/mcp', call('loop__write', { type: 'memory', data: { key: 'wide-note', content: 'allowed after exit' } }), {
    Authorization: `Bearer ${wideAgent.token}`,
    'Mcp-Session-Id': recoveredId,
  })).json();
  assert.equal(Boolean(afterExit.result?.isError), false, JSON.stringify(afterExit));
});

test('P1-17: toolGrants allows loop__resume, Direct Mode restricts loop__save, and Direct Mode keeps spill inspect when workspace memory is off', async () => {
  const conn = {
    id: 'crm', name: 'CRM', enabled: true, transport: 'http', url: 'https://crm.example.invalid/mcp',
    tools: [{ name: 'read', inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } }],
  };
  const store = { list: async () => [conn], get: async (id) => (id === 'crm' ? conn : null), getSettings: async () => ({ defaultProfile: 'all' }) };
  const memoryStore = { getConfig: async () => ({ mode: 'off' }) };

  // 1. toolGrants caller can invoke loop__resume.
  const grantedAgent = {
    id: 'agt_grants', name: 'Granted', enabled: true, profile: 'all',
    allowedConnections: ['crm'], allowedSkills: [], secrets: [], canManage: false, memoryAccess: 'none',
    toolGrants: { crm: ['read'] },
  };
  const resumeReply = await handleMcpRequest(store, null, {}, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__resume', arguments: {} },
  }, { agent: grantedAgent });
  assert.equal(Boolean(resumeReply.result?.isError), false, JSON.stringify(resumeReply));
  assert.equal(body(resumeReply.result).total, 0);

  // 2. Direct Mode caller with workspaceMemoryOff keeps loop__inspect({ type: ['result'] }) for spills,
  // and a read-only caller cannot bypass via loop__save.
  const directAgent = {
    id: 'agt_direct', name: 'Direct', enabled: true, profile: 'all',
    allowedSkills: [], secrets: [], canManage: true, memoryAccess: 'read_write', toolMode: 'direct',
  };
  const directList = await handleMcpRequest(store, null, {}, {
    jsonrpc: '2.0', id: 2, method: 'tools/list', params: {},
  }, { agent: directAgent, memoryStore });
  const inspectTool = directList.result.tools.find((tool) => tool.name === 'loop__inspect');
  assert.ok(inspectTool, 'Direct Mode keeps loop__inspect for spills when workspace memory is off');
  assert.deepEqual(inspectTool.inputSchema.properties.type.enum, ['result']);

  const readOnlyAgent = {
    id: 'agt_ro_save', name: 'ReadOnly', enabled: true, profile: 'all',
    allowedSkills: [], secrets: [], canManage: false, memoryAccess: 'none', accessSet: 'read-only', toolMode: 'direct',
  };
  const readOnlySave = await handleMcpRequest(store, null, {}, {
    jsonrpc: '2.0', id: 3, method: 'tools/call',
    params: { name: 'loop__save', arguments: { type: 'connection', data: { name: 'X', url: 'https://x.example/mcp' } } },
  }, { agent: readOnlyAgent, memoryStore });
  assert.equal(readOnlySave.result.isError, true);
  assert.match(readOnlySave.result.content[0].text, /not allowed to change Loop items/i);

  const guestDirectAgent = {
    id: 'agt_guest_save', name: 'GuestDirect', enabled: true, profile: 'all',
    allowedSkills: [], secrets: [], canManage: false, memoryAccess: 'none', toolMode: 'direct',
  };
  const guestSave = await handleMcpRequest(store, null, {}, {
    jsonrpc: '2.0', id: 4, method: 'tools/call',
    params: { name: 'loop__save', arguments: { type: 'connection', data: { name: 'X', url: 'https://x.example/mcp' } } },
  }, { agent: guestDirectAgent, memberAgent: true, memoryStore });
  assert.equal(guestSave.result.isError, true);
  assert.match(guestSave.result.content[0].text, /unavailable/i);
});
