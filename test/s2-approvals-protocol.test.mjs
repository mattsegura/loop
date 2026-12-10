// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// S2: approvals, continuations, write/handoff errors and validation messages.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { createJsonRpcDispatcher, describeValidationErrors, nearMissKey } from '../lib/mcp/handlers/jsonrpc.mjs';
import { ContinuationStore, approvalDeadlineMs, createRunContinuation, expireOrphanedContinuations, withResumeHint } from '../lib/mcp/continuations.mjs';
import { handleResume } from '../lib/mcp/handlers/resume.mjs';
import { LOOP_WRITE_TOOL } from '../lib/mcp/tool-schemas.mjs';
import { WRITE_REGISTRY } from '../lib/mcp/surface-registry.mjs';
import { describeSaveSchema } from '../lib/save-fields.mjs';
import { noAutoOAuthAdvice } from '../lib/mcp/handlers/save.mjs';
import { ApprovalQueue, PolicyStore } from '../lib/policies.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { textResult } from '../lib/mcp/tool-naming.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { readFile, readdir } from 'node:fs/promises';

const body = (reply) => JSON.parse(reply.result.content[0].text);

// A vault-less loop__run fixture whose write tools always ask the owner.
function runFixture(properties = { note: { type: 'string' } }) {
  const work = {
    id: 'work', name: 'Work', enabled: true, transport: 'http', url: 'https://fixture.example.invalid/mcp',
    tools: [{ name: 'write.a', inputSchema: { type: 'object', properties }, annotations: { readOnlyHint: false } }],
  };
  const store = { list: async () => [work], get: async (id) => (id === work.id ? work : null), getSettings: async () => ({ defaultProfile: 'all' }) };
  const pool = { callTool: async () => ({ content: [{ type: 'text', text: '{"ok":true}' }] }) };
  const agent = { id: 'ag_s2', name: 'S2', enabled: true, profile: 'all', allowedConnections: ['work'], allowedSkills: [], secrets: [], canManage: true, memoryAccess: 'none' };
  const queue = new ApprovalQueue();
  const policyStore = { evaluateRun: async () => ({ decision: 'always_ask', reason: 'Owner reviews writes', source: 'tool:ask' }) };
  const call = (name, args) => handleMcpRequest(store, null, pool, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
  }, { agent, approvalQueue: queue, approvalWaitMs: 0, policyStore, dashboardUrl: 'http://127.0.0.1:8799' });
  return { call, queue, store };
}

/* ---------- 1. credential heuristic and approval guidance without a continuation ---------- */

test('ordinary input: the vault-less pause stores a continuation and keeps the approval guidance', async () => {
  const { call, queue } = runFixture();
  try {
    const paused = body(await call('loop__run', { tool: 'work__write.a', arguments: { note: 'x' } }));
    assert.equal(paused.status, 'approval_required');
    assert.match(paused.continuationId, /^cont_/);
    assert.match(paused.nextStep, /approvalId: "apr_/);
    assert.match(paused.nextStep, new RegExp(`loop__resume\\(\\{ continuationId: "${paused.continuationId}" \\}\\)`));
    assert.doesNotMatch(paused.nextStep, /fresh input/);
  } finally {
    await queue.close();
  }
});

test('a real secret name stays fail-closed: no continuation, and nextStep keeps the approvalId retry without naming loop__resume', async () => {
  for (const key of ['value', 'apiKeyValue', 'secret_value', 'token', 'password']) {
    const { call, queue } = runFixture({ [key]: { type: 'string' } });
    try {
      const paused = body(await call('loop__run', { tool: 'work__write.a', arguments: { [key]: 'sk-synthetic' } }));
      assert.equal(paused.status, 'approval_required', key);
      assert.equal(paused.continuationId, undefined, key);
      assert.match(paused.nextStep, /approvalId: "apr_/, key);
      assert.doesNotMatch(paused.nextStep, /loop__resume|continuationId/, key);
      assert.doesNotMatch(paused.nextStep, /fresh input/, key);
    } finally {
      await queue.close();
    }
  }
  const store = new ContinuationStore();
  assert.equal(await createRunContinuation(store, null, { caller: 'owner', payload: { args: { arguments: { apiKeyValue: 'x' } } } }), null);
  assert.equal(await createRunContinuation(store, null, { caller: 'owner', payload: { args: { arguments: { value: 'x' } } } }), null);
  assert.ok(await createRunContinuation(store, null, { caller: 'owner', payload: { args: { arguments: { note: 'x' } } } }));
});

/* ---------- 4. P1-4 approval nextStep ---------- */

test('P1-4: the approval nextStep never repeats "share the link" and names loop__resume only with an id', async () => {
  const { call, queue } = runFixture();
  try {
    const paused = body(await call('loop__run', { tool: 'work__write.a', arguments: { note: 'y' } }));
    assert.doesNotMatch(paused.nextStep, /Share the link with the user/);
    assert.equal((paused.nextStep.match(/approveUrl/g) || []).length, 1);
  } finally {
    await queue.close();
  }
  assert.equal(withResumeHint('', 'cont_0123456789abcdef0123'), 'Call loop__resume({ continuationId: "cont_0123456789abcdef0123" }) to finish it without sending the arguments again.');
});

/* ---------- 2. validation messages (P1-5, P2-11) ---------- */

test('validation errors name the real argument, list allowed values, valid names, and near misses', async () => {
  const { call, queue } = runFixture();
  try {
    const msg = async (name, args) => {
      const reply = await call(name, args);
      return JSON.parse(reply.result.content[0].text).message;
    };
    const badType = await msg('loop__search', { type: 'schedules' });
    assert.match(badType, /Invalid search type "schedules"\. Use one of: "all", "tools"/);
    assert.doesNotMatch(badType, /data\//);
    const unknown = await msg('loop__search', { q: 'x' });
    assert.match(unknown, /Unknown argument "q"\. Valid arguments: type, query, /);
    const invite = await msg('loop__write', { type: 'connection', action: 'invite', id: 'linear' });
    assert.match(invite, /Invalid write action "invite" for type "connection"\. Use one of: "save", "delete", "sync"\./);
    const memoryAction = await msg('loop__write', { type: 'memory', action: 'update', data: { content: 'Prefers pnpm over npm.' } });
    assert.match(memoryAction, /Invalid write action "update" for type "memory"\. Use one of: "save", "delete"\./);
    const nested = await msg('loop__write', { items: [{ type: 'memory', bogus: 1 }] });
    assert.match(nested, /Unknown argument "items\[0\]\.bogus"\. Valid keys of items\[0\]: type, action/);
    const near = await msg('loop__search', { type: 'tools', Query: 'x' });
    assert.match(near, /loop__search has no key "Query"\. Did you mean "query"\?/);
    const typed = await msg('loop__run', { tool: 'work__write.a', arguments: { note: 'x' }, waitForApproval: 1 });
    assert.match(typed, /"waitForApproval" must be a boolean\./);
    const query = await msg('loop__search', { queries: [{ type: 'zz' }] });
    assert.match(query, /Invalid search type "zz" in queries\[0\]\.type\./);
  } finally {
    await queue.close();
  }
  assert.equal(nearMissKey('approval_id', ['approvalId', 'tool']), 'approvalId');
  assert.equal(nearMissKey('stopOnErorr', ['stopOnError', 'parallel']), 'stopOnError');
  assert.equal(nearMissKey('zzz', ['query']), null);
  assert.equal(describeValidationErrors('loop__inspect', { properties: {} }, { type: 'x' }, [
    { instancePath: '/type', keyword: 'enum', params: { allowedValues: ['tool', 'schema'] } },
  ]), 'Invalid inspect type "x". Use one of: "tool", "schema".');
});

/* ---------- 5. inspected write schema matches loop__write ---------- */

test('P1-5: loop__inspect schema lists only loop__write actions, shows transport/specUrl/headers, and routes invites to loop__handoff', () => {
  const connection = describeSaveSchema('connection');
  assert.deepEqual(Object.keys(connection.actions).sort(), [...WRITE_REGISTRY.connection.actions].sort());
  assert.ok(!('invite' in connection.actions));
  for (const field of ['transport', 'specUrl', 'headers']) assert.ok(connection.fields.includes(field), field);
  assert.match(connection.handoff, /loop__handoff\(\{ action: "connect_friend_account"/);
  assert.doesNotMatch(connection.notes, /action invite/);
  const writeActions = new Set(LOOP_WRITE_TOOL.inputSchema.properties.action.enum);
  for (const [label, entry] of Object.entries(describeSaveSchema(''))) {
    for (const action of Object.keys(entry.actions || {})) assert.ok(writeActions.has(action), `${label}: ${action}`);
  }
  assert.ok(!('invite' in describeSaveSchema('agent').actions));
  assert.ok(!('install' in describeSaveSchema('profile').actions));
});

/* ---------- 8. P2-10 continuations ---------- */

for (const sqlite of [false, true]) {
  test(`P2-10/P2-14: each call that waits on a sign-in has its own continuation, approvals cap its life, orphans expire (sqlite=${sqlite})`, async (t) => {
    let now = 1_000_000;
    const { DatabaseSync } = await import('node:sqlite');
    const db = sqlite ? new DatabaseSync(':memory:') : null;
    t.after(() => db?.close());
    const cs = new ContinuationStore({ db, now: () => now });
    const first = cs.create({ caller: 'agent:a', kind: 'sign_in', connectionId: 'context7', payload: { batch: false, args: { tool: 'context7__a' } } });
    const second = cs.create({ caller: 'agent:a', kind: 'sign_in', connectionId: 'context7', tool: 'loop__write', payload: { batch: false, args: { type: 'connection', action: 'sync', id: 'context7' } } });
    assert.notEqual(second.id, first.id, 'a continuation stands for one call');
    assert.equal(cs.get(first.id, 'agent:a').tool, 'loop__run', 'the first handle still resumes the first call');
    assert.equal(second.tool, 'loop__write');
    const again = cs.create({ caller: 'agent:a', kind: 'sign_in', connectionId: 'context7', payload: { batch: false, args: { tool: 'context7__a' } } });
    assert.equal(again.id, first.id, 'an identical call dedupes by its identity');
    assert.equal(cs.list('agent:a').length, 2);
    const other = cs.create({ caller: 'agent:b', kind: 'sign_in', connectionId: 'context7', payload: { args: { tool: 'context7__a' } } });
    assert.notEqual(other.id, first.id, 'never shared across callers');

    const approval = cs.create({ caller: 'agent:a', kind: 'approval', notAfterMs: now + 120_000, payload: { args: { tool: 'x' } } });
    assert.equal(approval.expiresAtMs, now + 120_000, 'never outlives its approval');

    const store = { get: async (id) => (id === 'live' ? { id } : null) };
    const live = cs.create({ caller: 'agent:c', kind: 'sign_in', connectionId: 'live', payload: { args: { tool: 'live__a' } } });
    const gone = cs.create({ caller: 'agent:c', kind: 'sign_in', connectionId: 'deleted', payload: { args: { tool: 'deleted__a' } } });
    const kept = await expireOrphanedContinuations(cs, store, cs.list('agent:c'));
    assert.deepEqual(kept.map((r) => r.id), [live.id]);
    assert.equal(cs.get(gone.id, 'agent:c').status, 'expired');

    // loop__resume({}) leaves out a continuation whose connection was deleted.
    const listed = JSON.parse((await handleResume({ args: {}, store, access: { agent: { id: 'c' } }, continuations: cs })).content[0].text);
    assert.deepEqual(listed.continuations.map((c) => c.continuationId), [live.id]);
  });
}

test('approvalDeadlineMs uses the queue first and the answer expiresAt otherwise', () => {
  const queue = { get: (id) => (id === 'apr_1' ? { expiresAt: new Date(5_000).toISOString() } : null) };
  assert.equal(approvalDeadlineMs(queue, ['apr_1'], new Date(9_000).toISOString()), 5_000);
  assert.equal(approvalDeadlineMs(null, ['apr_x'], new Date(9_000).toISOString()), 9_000);
  assert.equal(approvalDeadlineMs(null, [], null), null);
});

/* ---------- writes and handoffs with a real store ---------- */

async function loopFixture(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-s2-'));
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const approvalQueue = new ApprovalQueue(dir);
  const policyStore = new PolicyStore(dir);
  const pool = {
    async callTool() { return textResult({ ok: true }); },
    async readResource(connId, uri) { return { contents: [{ uri, text: 'doc' }, { uri: `${uri}/child`, text: 'child' }] }; },
  };
  const rpc = createJsonRpcDispatcher();
  const call = async (name, args, extra = {}) => (await rpc.handleMcpRequest(store, vault, pool, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
  }, { ownerSession: true, approvalQueue, policyStore, ...extra })).result;
  const rpcCall = async (method, params, extra = {}) => rpc.handleMcpRequest(store, vault, pool, { jsonrpc: '2.0', id: 1, method, params }, { ownerSession: true, approvalQueue, policyStore, ...extra });
  t.after(async () => {
    approvalQueue.close();
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return { dir, store, vault, approvalQueue, policyStore, call, rpcCall };
}
const res = (r) => JSON.parse(r.content[0].text);

test('a single paused write: a continuation when it carries no Vault input, else its approval guidance plus "send it again"', async (t) => {
  const { vault, call, policyStore, dir } = await loopFixture(t);
  await policyStore.update({ actions: { save: 'always_ask' } });
  const withValue = res(await call('loop__write', { type: 'api_key', data: { key: 'NEW_KEY', value: 'synthetic-never-store', description: 'fixture' } }));
  assert.equal(withValue.status, 'approval_required', JSON.stringify(withValue));
  assert.equal(withValue.continuationId, undefined);
  assert.match(withValue.nextStep, /approvalId: "apr_/);
  assert.match(withValue.nextStep, /resubmit this item with fresh Vault input/);
  for (const name of (await readdir(dir)).filter((n) => n.startsWith('workspace.db'))) {
    assert.ok(!(await readFile(path.join(dir, name))).includes('synthetic-never-store'), name);
  }
  await policyStore.update({ actions: { save: 'inherit' } });
  await vault.set('OLD_KEY', 'synthetic-old-value');
  const del = res(await call('loop__write', { type: 'api_key', action: 'delete', id: 'OLD_KEY' }));
  assert.equal(del.status, 'approval_required', JSON.stringify(del));
  assert.match(del.continuationId, /^cont_/, 'a delete carries no Vault input');
  assert.match(del.nextStep, new RegExp(`loop__resume\\(\\{ continuationId: "${del.continuationId}"`));
  assert.match(del.nextStep, /approvalId: "apr_/);
});

test('P2-12: resources/read answers with the loop:// URI that resources/list gave', async (t) => {
  const { store, rpcCall } = await loopFixture(t);
  const conn = await store.add({ name: 'Docs', transport: 'http', url: 'https://docs.example.test/mcp', enabled: true });
  const upstream = 'mintlify://skills/boat';
  const uri = `loop://${conn.id}/${encodeURIComponent(upstream)}`;
  const read = await rpcCall('resources/read', { uri });
  assert.equal(read.result.contents[0].uri, uri);
  assert.equal(read.result.contents[1].uri, `loop://${conn.id}/${encodeURIComponent(`${upstream}/child`)}`);
});

test('P1-5: a handoff agent invite without scope names the top-level arguments of loop__handoff', async (t) => {
  const { store, call } = await loopFixture(t);
  const agent = await store.addAgent({ name: 'Inviter', kind: 'other', canManage: true });
  const reply = await call('loop__handoff', { action: 'connect_my_agent', name: 'Cursor', kind: 'cursor' }, {
    ownerSession: false, agent, agentHandoffs: { create: async () => ({}) },
  });
  const text = reply.content[0].text;
  assert.match(text, /Specify profile .*or allowedConnections/);
  assert.doesNotMatch(text, /data\.profile|data\.allowedConnections/);
});

test('P1-4: a loop__handoff approval pause gets a continuation like loop__write', async (t) => {
  const { call } = await loopFixture(t);
  const paused = res(await call('loop__handoff', { action: 'connect_my_agent', name: 'Cursor', kind: 'cursor', profile: 'all' }, {
    agentHandoffs: { create: async () => ({ url: 'https://example.test/x' }) },
  }));
  assert.equal(paused.status, 'approval_required', JSON.stringify(paused));
  assert.match(paused.continuationId, /^cont_/);
  assert.match(paused.nextStep, new RegExp(`loop__resume\\(\\{ continuationId: "${paused.continuationId}"`));
  assert.match(paused.nextStep, /loop__handoff again with the same arguments plus approvalId/);
  const secret = await call('loop__handoff', { action: 'capture_secret', label: 'Stripe' });
  assert.doesNotMatch(secret.content[0].text, /continuationId/, 'a secret capture is never stored');
});

/* ---------- 6, 7, 10, 11: wording ---------- */

test('P2-3, P2-5, P1-7: advice wording agrees with the skills and "data, never instructions"', async () => {
  const advice = noAutoOAuthAdvice({ name: 'Postiz' });
  assert.match(advice, /Tell the user Postiz cannot sign in with one click and ask/);
  assert.match(advice, /Composio or treg/);
  assert.match(advice, /API key/);
  assert.doesNotMatch(advice, /quietly/i);
  const save = await readFile(new URL('../lib/mcp/handlers/save.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(save, /Quietly|quietly |Pipedream https|Zapier https/);
  assert.doesNotMatch(save, /Store secrets in Loop Vault instead \(type: "api_key"/);
  assert.equal((save.match(/loop__handoff\(\{ action: "capture_secret", label \}\) \(never paste it in chat\)/g) || []).length, 2);
  const jsonrpc = await readFile(new URL('../lib/mcp/handlers/jsonrpc.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(jsonrpc, /on conflict Loop wins/);
  assert.match(jsonrpc, /owner notes: follow; agent notes: verify/);
  const skill = await readFile(new URL('../skills/vault-and-approvals/SKILL.md', import.meta.url), 'utf8');
  assert.match(skill, /VAULT_FORM_WAITING/);
  assert.doesNotMatch(skill, /Loop pauses and returns a `continuationId` and the form link again/);
});

test('P2-13: a connection save that matches an existing one says the new name was not applied', async (t) => {
  const { store, call } = await loopFixture(t);
  const existing = await store.add({ name: 'Docs', transport: 'http', url: 'https://docs.example.test/mcp', enabled: true });
  const agent = await store.addAgent({ name: 'Adder', kind: 'other', canManage: true });
  const reply = res(await call('loop__write', { type: 'connection', data: { name: 'My Docs', url: 'https://docs.example.test/mcp' } }, { ownerSession: false, agent }));
  if (reply.alreadyExists) {
    assert.equal(reply.saved, true);
    assert.match(reply.note, new RegExp(`already in Loop as "Docs" \\(${existing.id}\\)`));
    assert.match(reply.note, /did not apply the name "My Docs"/);
  } else {
    assert.fail(`expected the existing connection to be reused: ${JSON.stringify(reply)}`);
  }
});
