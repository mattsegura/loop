// Removing an Agent ends it at once (arch-v2 step 2.3). One function of the workspace (endAgentsNow in
// server.mjs) does it whenever the owner removes an Agent. Within a second the running calls of the Agent end,
// its open streams close, the approvals that wait for the owner end, and its key stops working.
// An Agent that the owner turns off stops what it runs now and stays in the list.
import test from 'node:test';
import assert from 'node:assert/strict';

import { localLoop, mcpClient, rpcMessage, within } from './fixtures/loop-test-server.mjs';

// The promise of step 2.3. The work takes a few milliseconds; the rest is room for a busy test machine.
const AT_ONCE_MS = 1000;

// The owner's rule: ask before each Vault save, so that a save of an Agent can wait.
async function askBeforeSaves(owner) {
  const rule = await owner('/api/policies', { method: 'PATCH', body: { actions: { save: 'always_ask' } } });
  assert.equal(rule.status, 200, rule.text);
}

async function addAgent(owner, name) {
  const made = await owner('/api/agents', {
    method: 'POST',
    body: { name, kind: 'other', profile: 'all', canManage: true, memoryAccess: 'read_write' },
  });
  assert.equal(made.status, 201, made.text);
  return { id: made.json.agent.id, token: made.json.token };
}

// An Agent with an MCP session and an open event stream.
async function connected(t, port, token, headers) {
  const mcp = mcpClient(port, token, headers);
  await mcp.start();
  const stream = await mcp.stream();
  t.after(() => stream.stop());
  assert.equal(stream.status, 200);
  return { mcp, stream };
}

// A save that waits up to 50 s for the owner. It returns when its approval is in the owner's list.
async function startWaitingSave(owner, mcp, agentId, key) {
  const call = mcp.call('loop__save', { type: 'api_key', action: 'save', data: { key, value: 'waits-for-owner-secret' }, waitForApproval: true, waitForApprovalSeconds: 50 }, 7);
  let approval = null;
  for (let i = 0; i < 250 && !approval; i += 1) {
    const list = await owner('/api/approvals');
    approval = (list.json?.pending || []).find((a) => a.agentId === agentId) || null;
    if (!approval) await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.ok(approval, 'the save waits for the owner');
  return { call, approval };
}

async function assertEndsAtOnce(promise, t0, what) {
  const value = await within(promise, 5000);
  assert.ok(value, `${what} ends`);
  const at = typeof value === 'number' ? value : value.at;
  assert.ok(at - t0 < AT_ONCE_MS, `${what} ended after ${at - t0} ms`);
  return value;
}

test('removing an Agent ends its calls, its streams and its approvals at once, and its key stops working', { timeout: 60_000 }, async (t) => {
  const { port, owner } = await localLoop(t);
  await askBeforeSaves(owner);
  const agent = await addAgent(owner, 'Leaving bot');
  const { mcp, stream } = await connected(t, port, agent.token);
  const { call, approval } = await startWaitingSave(owner, mcp, agent.id, 'WAITS_FOR_OWNER_KEY');

  const t0 = Date.now();
  const removed = await owner(`/api/agents/${agent.id}`, { method: 'DELETE' });
  assert.equal(removed.status, 200, removed.text);

  const reply = await assertEndsAtOnce(call, t0, 'the waiting call');
  assert.match(rpcMessage(reply)?.error?.message || '', /owner removed this agent/, 'the reply says why the call ended');
  await assertEndsAtOnce(stream.ended, t0, 'the stream');

  const decided = await owner(`/api/approvals/${approval.id}`);
  assert.equal(decided.json?.approval?.status ?? decided.json?.status, 'denied', decided.text);
  assert.equal((await owner('/api/approvals')).json.pending.some((a) => a.agentId === agent.id), false);
  const secrets = (await owner('/api/vault')).json.secrets;
  assert.equal(secrets.some((item) => item.key === 'WAITS_FOR_OWNER_KEY'), false);
  assert.equal((await mcpClient(port, agent.token).rpc('tools/list', {})).status, 401, 'the key stops working');
  assert.equal((await owner(`/api/agents/${agent.id}`, { method: 'DELETE' })).status, 404);
});

test('turning an Agent off stops what it runs now, and keeps the Agent', { timeout: 60_000 }, async (t) => {
  const { port, owner } = await localLoop(t);
  await askBeforeSaves(owner);
  const agent = await addAgent(owner, 'Paused bot');
  const { mcp, stream } = await connected(t, port, agent.token);
  const { call } = await startWaitingSave(owner, mcp, agent.id, 'WAITS_WHILE_ON_KEY');

  const t0 = Date.now();
  const off = await owner(`/api/agents/${agent.id}`, { method: 'PATCH', body: { enabled: false } });
  assert.equal(off.status, 200, off.text);

  const reply = await assertEndsAtOnce(call, t0, 'the waiting call');
  assert.match(rpcMessage(reply)?.error?.message || '', /turned this agent off/, 'the reply says why the call ended');
  await assertEndsAtOnce(stream.ended, t0, 'the stream');

  const listed = (await owner('/api/agents')).json.agents.find((a) => a.id === agent.id);
  assert.ok(listed, 'the Agent stays');
  assert.equal(listed.enabled, false);
  assert.equal((await mcpClient(port, agent.token).rpc('tools/list', {})).status, 403, 'a turned-off Agent cannot call');
});
