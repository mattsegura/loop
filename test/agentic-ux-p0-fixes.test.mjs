// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { Undo } from '../lib/undo.mjs';
import { ApprovalQueue, PolicyStore } from '../lib/policies.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { createJsonRpcDispatcher } from '../lib/mcp/handlers/jsonrpc.mjs';
import { handleHostTool } from '../lib/mcp/host-tools.mjs';

async function workspace(t, deps = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-p0-'));
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const policyStore = new PolicyStore(dir);
  const approvalQueue = new ApprovalQueue(dir);
  const options = { ownerSession: true, home: dir, policyStore, approvalQueue };
  const rpc = createJsonRpcDispatcher(deps);
  const call = async (name, args) => {
    const reply = await rpc.handleMcpRequest(store, vault, {}, {
      jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
    }, options);
    return reply.result;
  };
  t.after(async () => {
    approvalQueue.close();
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return { store, vault, call, options };
}

const body = (result) => JSON.parse(result.content[0].text);

for (const disappeared of [false, true]) {
  test(`approved Vault deletion reports the remover outcome (disappeared=${disappeared})`, async (t) => {
    const { store, vault, call, options } = await workspace(t);
    store.undo = new Undo({ store, vault, shareLinkGone() {} });
    const id = 'FIXTURE_KEY';
    await vault.set(id, 'synthetic-value');
    const args = { type: 'api_key', action: 'delete', id };
    const pending = body(await call('loop__write', args));
    assert.ok(options.approvalQueue.approve(pending.approvalId).ok);
    if (disappeared) {
      const remove = vault.delete.bind(vault);
      vault.delete = async (key) => {
        await remove(key); // Another caller won after the metadata check.
        return remove(key);
      };
    }
    const result = body(await call('loop__write', { ...args, approvalId: pending.approvalId }));
    assert.equal(result.deleted, !disappeared);
    assert.equal(result.removed, !disappeared);
    assert.equal(result.undoAvailable, !disappeared);
    if (disappeared) assert.equal(result.undo, null);
    else {
      assert.ok((await store.undo.restore(result.undo, { allow() {} })).ok);
      assert.ok(await vault.getMeta(id));
    }
  });
}

test('paused batch gives only its durable resume instruction', async (t) => {
  const { call, store, options } = await workspace(t);
  const conn = await store.add({ name: 'Fixture', transport: 'http', url: 'https://fixture.example.test/mcp' });
  await store.update(conn.id, { tools: [{ name: 'write_record', annotations: { readOnlyHint: false, destructiveHint: false }, inputSchema: { type: 'object' } }] });
  await options.policyStore.update({ toolKinds: { write: 'always_ask' } });
  const tool = conn.id + '__write_record';
  const paused = body(await call('loop__run', { calls: [
    { tool }, { tool, arguments: { id: { $from: 'calls[0].output.id' } } },
  ] }));
  assert.deepEqual(paused.skippedIndexes, [1], JSON.stringify(paused));
  assert.match(paused.continuationId, /^cont_/);
  assert.ok(paused.nextStep.includes(paused.continuationId));
  assert.match(paused.nextStep, /loop__resume/);
  assert.doesNotMatch(JSON.stringify(paused), /new loop__run|re-call loop__run|call loop__run again/i);
});

test('invalid built-in arguments never fall through, and unexpected exceptions have safe references', async (t) => {
  let calls = 0;
  const { call, options } = await workspace(t, { handleSearch() { calls++; throw new Error('internal-fixture-detail'); } });
  const records = [];
  options.activity = { record(entry) { records.push(entry); } };
  for (const args of [{ q: 'typo' }, { type: 'typo' }, { queries: [{ type: 'typo' }] }]) {
    const response = await call('loop__search', args);
    assert.ok(response.isError);
    assert.equal(body(response).code, 'INVALID_INPUT');
  }
  assert.equal(calls, 0);
  const result = await call('loop__search', { type: 'connection' });
  assert.equal(calls, 1);
  assert.equal(body(result).code, 'INTERNAL_ERROR');
  assert.ok(records.some((entry) => entry.callId === body(result).reference));
  assert.doesNotMatch(JSON.stringify(result), /internal-fixture-detail/);
});

test('host import accounts for missing selection keys', async (t) => {
  const { store, vault } = await workspace(t);
  const result = body(await handleHostTool({
    store, vault, toolName: 'loop_host__import', hostArgs: { scope: 'connections', keys: ['missing'] },
    hostCtx: { sources: [] }, access: { profile: 'all', canManage: true },
  }));
  assert.deepEqual(result.requested, ['missing']);
  assert.deepEqual(result.unmatched, ['missing']);
  assert.deepEqual(result.imported, []);
  assert.deepEqual(result.skipped, []);
  assert.equal(result.status, 'no_op');
  assert.match(result.nextStep, /nothing was imported/i);
});

test('filtered connection search counts and suggests only caller-visible connections', async (t) => {
  const { call, store, options } = await workspace(t);
  const connections = [];
  for (const name of ['Fixture Mail', 'Fixture Calendar', 'Hidden Fixture']) {
    connections.push(await store.add({ name, transport: 'http', url: `https://${connections.length}.example.test/mcp` }));
  }
  options.ownerSession = false;
  options.agent = await store.addAgent({ name: 'Reader', allowedConnections: connections.slice(0, 2).map((c) => c.id) });
  const result = body(await call('loop__search', { type: 'connections', connection: 'Fixture missing' }));
  assert.equal(result.total, 0);
  assert.equal(result.workspaceTotal, 2);
  assert.deepEqual(new Set(result.suggestions), new Set(['Fixture Mail', 'Fixture Calendar']));
});

test('legacy profile invites create a missing profile only on explicit opt-in', async (t) => {
  const { call, store } = await workspace(t);
  const args = { type: 'project', action: 'invite', id: 'fixture-team' };
  for (const data of [{}, { createIfMissing: 'true' }, { createIfMissing: false }]) {
    assert.ok((await call('loop__save', { ...args, data })).isError);
    assert.ok(!await store.getProfile(args.id));
  }
  assert.ok(body(await call('loop__save', { ...args, data: { createIfMissing: true } })).createdProfile);
  assert.ok(await store.getProfile(args.id));
});

test('multi-query search preserves scoped failures and external memory recovery', async (t) => {
  const { call, store, options } = await workspace(t);
  options.memoryStore = {
    async getConfig() { return { mode: 'external', externalConnectionId: 'fixture-backend' }; },
    async list() { return []; },
  };
  const memory = body(await call('loop__search', { type: 'memory', queries: ['alpha', 'beta'] }));
  for (const need of memory.needs) {
    assert.equal(need.mode, 'external');
    assert.equal(need.externalMemory.state, 'unavailable');
    assert.match(need.nextStep, /fixture-backend/);
  }
  options.ownerSession = false;
  options.agent = await store.addAgent({ name: 'Scoped', profile: 'here' });
  const skills = body(await call('loop__search', { type: 'skills', profile: 'elsewhere', queries: ['alpha', 'beta'] }));
  assert.deepEqual(skills.needs.map((row) => row.query), ['alpha', 'beta']);
  for (const need of skills.needs) {
    assert.equal(need.ok, false);
    assert.match(need.error, /another project/);
    assert.ok(!Object.hasOwn(need, 'matchMode'));
  }
});

test('invalid second write is rejected before the first item changes the workspace', async (t) => {
  const { call, store } = await workspace(t);
  const result = await call('loop__write', { items: [
    { type: 'profile', id: 'first-fixture', data: { name: 'First Fixture' } },
    { type: 'skill', action: 'sync', id: 'second-fixture' },
  ] });
  assert.ok(result.isError);
  assert.ok(!await store.getProfile('first-fixture'));
});

test('validation leaves upstream argument keys and values opaque', async (t) => {
  const upstream = { q: 'query', action: 'UPPER', type: 'projects', nested: { custom: true } };
  const { call } = await workspace(t, {
    handleRun({ args }) {
      assert.deepEqual(args.arguments, upstream);
      return { content: [{ type: 'text', text: 'ok' }] };
    },
  });
  const result = await call('loop__run', { tool: 'fixture__lookup', arguments: upstream });
  assert.equal(result.content[0].text, 'ok');
});
