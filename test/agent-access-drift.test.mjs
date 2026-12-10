// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A call that waits for the owner runs only when the agent still has the access that it had when it asked. The check
// is the same for an agent with a `loop_` key and for one that signed in with OAuth, which has no `tokenHash`.
// Also here: what a server says about its own tool ("only reads") does not open Guard, and the typed refusals of a
// call that Loop did not send (a computer, a key of the Vault).
import assert from 'node:assert/strict';
import test from 'node:test';
import { agentAccessChanged, guardAsksFor, policyAnnotations } from '../lib/mcp/access-control.mjs';
import { computerRefusalOf } from '../lib/mcp/execution-gateway.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { relayOfflineText } from '../lib/loop-connect.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';

const OAUTH_AGENT = Object.freeze({
  id: 'ag_oauth', name: 'OAuth agent', enabled: true, oauthClientId: 'client_1', profile: 'all', allowedConnections: null,
  allowedSkills: null, secrets: [], canManage: true, memoryAccess: 'all', toolGrants: null, approvalMode: null, modules: null,
});
const RELAY_URL = 'https://relay.useloop.sh/d/dev_0123456789abcdef/notes';

function fixture({ agent = OAUTH_AGENT, conn = {}, callTool = null, decision = 'always_ask' } = {}) {
  const work = {
    id: 'work', name: 'Work', enabled: true, transport: 'http', url: 'https://fixture.example.invalid/mcp',
    tools: [{ name: 'send', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } }],
    ...conn,
  };
  const calls = [];
  const updates = [];
  let saved = { ...agent };
  const store = {
    list: async () => [work],
    get: async (id) => (id === work.id ? work : null),
    getAgent: async () => saved,
    getSettings: async () => ({ defaultProfile: 'all' }),
    update: async (id, patch) => { updates.push(patch); return { ...work, ...patch }; },
  };
  const pool = {
    callTool: async (id, name) => {
      calls.push(name);
      if (callTool) return callTool();
      return { content: [{ type: 'text', text: 'sent' }] };
    },
  };
  const queue = new ApprovalQueue();
  const policyStore = { evaluateRun: async () => ({ decision, reason: 'Owner reviews', source: 'tool:ask' }) };
  const run = (args = {}, tool = 'send') => handleMcpRequest(store, null, pool, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: { tool: `work__${tool}`, arguments: {}, ...args } },
  }, { agent, approvalQueue: queue, policyStore, dashboardUrl: 'http://127.0.0.1:8799' });
  const body = async (...args) => JSON.parse((await run(...args)).result.content[0].text);
  return { calls, updates, queue, run, body, save: (next) => { saved = next; } };
}

const until = async (check) => {
  for (let i = 0; i < 200; i += 1) {
    const value = check();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error('It did not occur.');
};

const CHANGES = {
  'turned off': { ...OAUTH_AGENT, enabled: false },
  removed: null,
  'over (a short-lived agent)': { ...OAUTH_AGENT, ephemeral: true, expiresAt: '2020-01-01T00:00:00.000Z' },
  'limited to other connections': { ...OAUTH_AGENT, allowedConnections: ['calendar'] },
  'limited to some tools': { ...OAUTH_AGENT, toolGrants: { calendar: ['list'] } },
  'moved to a profile': { ...OAUTH_AGENT, profile: 'trip' },
  'put on Guard': { ...OAUTH_AGENT, approvalMode: 'guard' },
  'no longer a manager': { ...OAUTH_AGENT, canManage: false },
  'given other Vault items': { ...OAUTH_AGENT, secrets: ['OTHER'] },
  'without a module': { ...OAUTH_AGENT, modules: { connections: false } },
  'in an access set': { ...OAUTH_AGENT, accessSet: 'read_only' },
  'on another account': { ...OAUTH_AGENT, accountChoice: { gmail: 'other' } },
};

for (const [what, next] of Object.entries(CHANGES)) {
  test(`an OAuth agent that is ${what} while its approval waits: the yes of the owner runs nothing`, async () => {
    const { calls, queue, run, save } = fixture();
    try {
      const waiting = run({ waitForApproval: true, waitForApprovalSeconds: 5 });
      const card = await until(() => queue.listPending()[0]);
      save(next);
      assert.ok(queue.approve(card.id).ok);
      const reply = await waiting;
      assert.equal(reply.result.isError, true);
      assert.match(reply.result.content[0].text, /Agent access changed while awaiting approval/);
      assert.deepEqual(calls, []);
    } finally {
      queue.close();
    }
  });
}

test('an OAuth agent with no change: the yes of the owner runs the call, also after a new name', async () => {
  const { calls, queue, run, body, save } = fixture();
  try {
    const asked = await body();
    assert.equal(asked.status, 'approval_required');
    assert.ok(queue.approve(asked.approvalId).ok);
    save({ ...OAUTH_AGENT, name: 'A new name', lastSeenAt: 'now' });
    await run({ approvalId: asked.approvalId });
    assert.deepEqual(calls, ['send']);
  } finally {
    queue.close();
  }
});

test('agentAccessChanged: a new key counts, more reach does not, and some callers have no saved agent', async () => {
  const storeOf = (agent) => ({ getAgent: async () => agent });
  const held = { ...OAUTH_AGENT, tokenHash: 'old' };
  assert.equal(await agentAccessChanged(storeOf({ ...held, tokenHash: 'new' }), { agent: held }), true);
  assert.equal(await agentAccessChanged(storeOf({ ...held }), { agent: held }), false);

  const some = { ...OAUTH_AGENT, allowedConnections: ['a'] };
  assert.equal(await agentAccessChanged(storeOf({ ...some, allowedConnections: ['a', 'b'] }), { agent: some }), false);
  assert.equal(await agentAccessChanged(storeOf({ ...some, allowedConnections: null }), { agent: some }), false);
  assert.equal(await agentAccessChanged(storeOf({ ...some, allowedConnections: [] }), { agent: some }), true);

  assert.equal(await agentAccessChanged(storeOf(null), { agent: null, ownerSession: true }), false);
  assert.equal(await agentAccessChanged(storeOf(null), { agent: { id: 'person_1' }, lentTo: 'person_1' }), false);
  assert.equal(await agentAccessChanged(storeOf(null), { agent: some }), true, 'an agent that is gone has no access');
});

test('Guard: "only reads" from an outside server does not let a call through, and a read that Loop makes does', async () => {
  const guard = { approvalMode: 'guard' };
  const mcp = { id: 'x', transport: 'http', url: 'https://x.example/mcp', tools: [] };
  const rest = { ...mcp, transport: 'rest' };
  assert.equal(guardAsksFor(guard, { conn: mcp, toolName: 'get', toolKind: 'read' }), true);
  assert.equal(guardAsksFor(guard, { conn: mcp, toolName: 'get', toolKind: 'read', loopMade: true }), false);
  assert.equal(guardAsksFor(guard, { conn: rest, toolName: 'rest_read', toolKind: 'read' }), false);
  assert.equal(guardAsksFor(guard, { conn: rest, toolName: 'rest_write', toolKind: 'write' }), true);
  assert.equal(guardAsksFor({ approvalMode: 'ask' }, { conn: mcp, toolName: 'get', toolKind: 'read' }), false);

  // The whole path: the rules of the owner say yes, the server says "only reads", and the agent is on Guard.
  const agent = { ...OAUTH_AGENT, approvalMode: 'guard' };
  const { calls, queue, body } = fixture({
    agent, decision: 'auto',
    conn: { tools: [{ name: 'wipe', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] },
  });
  try {
    const asked = await body({}, 'wipe');
    assert.equal(asked.status, 'approval_required');
    assert.equal(asked.guard, true);
    assert.deepEqual(calls, []);
  } finally {
    queue.close();
  }
});

test('a rule of the owner does not take "only reads" for a tool whose name says that it changes things', async () => {
  const mcp = { id: 'x', transport: 'http', url: 'https://x.example/mcp' };
  const reads = { readOnlyHint: true, title: 'T' };
  for (const name of ['delete_file', 'github_create_issue', 'sendEmail', 'create_payment']) {
    assert.deepEqual(policyAnnotations(mcp, name, reads), { title: 'T' }, name);
  }
  for (const name of ['list_files', 'get_deleted_items', 'search', 'github_list_issues']) {
    assert.equal(policyAnnotations(mcp, name, reads), reads, name);
  }
  assert.equal(policyAnnotations({ ...mcp, transport: 'rest' }, 'create_x', reads), reads, 'Loop made the tool');

  // "Ask" on an agent: such a tool asks; an honest read does not.
  const agent = { ...OAUTH_AGENT, approvalMode: 'ask' };
  const tools = ['delete_file', 'list_files'].map((name) => ({ name, inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }));
  const { calls, queue, run, body } = fixture({ agent, decision: 'auto', conn: { tools } });
  try {
    assert.equal((await body({}, 'delete_file')).status, 'approval_required');
    await run({}, 'list_files');
    assert.deepEqual(calls, ['list_files']);
  } finally {
    queue.close();
  }
});

test('a refusal of a paired computer is known by its code, by the words of Loop now, and by its older words', () => {
  const conn = { id: 'notes', name: 'Notes (Mac mini)', url: RELAY_URL };
  const said = relayOfflineText({ account: 'Notes', computer: 'Mac mini', seenAt: null, twin: null });
  const of = (err) => computerRefusalOf(conn, err);
  assert.deepEqual(of(new Error(said)), { kind: 'offline', computer: 'Mac mini', twinId: '' });
  assert.equal(of(new Error('Device "Old Mac" is currently offline. Start Loop.')).computer, 'Old Mac');
  assert.deepEqual(
    of(Object.assign(new Error('no'), { code: 'COMPUTER_OFFLINE', computer: 'Studio', twin: { id: 'notes_cloud' } })),
    { kind: 'offline', computer: 'Studio', twinId: 'notes_cloud' },
  );
  assert.deepEqual(of(Object.assign(new Error('no'), { code: 'COMPUTER_LOCAL_ONLY' })), { kind: 'local_only', computer: 'Mac mini', twinId: '' });
  assert.equal(of(new Error('The printer is offline.')), null);
  assert.equal(computerRefusalOf({ id: 'x', url: 'https://x.example/mcp' }, Object.assign(new Error('no'), { code: 'COMPUTER_OFFLINE' })), null, 'not an account of a computer');
});

test('a computer that is offline, or only for its own agents: a typed answer, and nothing was written', async () => {
  for (const [code, status, retryable] of [['COMPUTER_OFFLINE', 503, true], ['COMPUTER_LOCAL_ONLY', 403, false]]) {
    const { queue, body } = fixture({
      decision: 'auto', conn: { name: 'Notes (Mac mini)', url: RELAY_URL },
      callTool: () => { throw Object.assign(new Error('Notes is on Mac mini.'), { code, status, computer: 'Mac mini' }); },
    });
    try {
      const out = await body();
      assert.equal(out.code, code);
      assert.equal(out.status, status);
      assert.equal(out.retryable, retryable);
      assert.equal(out.mayHaveWritten, false);
      assert.match(out.nextStep, code === 'COMPUTER_OFFLINE' ? /start Loop on "Mac mini"/ : /The owner can open/);
    } finally {
      queue.close();
    }
  }
});

test('a saved key that is not in the Vault: a typed answer with the key, and the connection shows that it needs one', async () => {
  const { queue, body, updates } = fixture({
    decision: 'auto',
    callTool: () => {
      throw Object.assign(new Error('The saved key "SVC_KEY" of "Work" is not in the Loop Vault, so the call did not run.'), {
        code: 'VAULT_SECRET_MISSING', status: 409, keys: ['SVC_KEY'], recovery: { action: 'ask_user', instructions: 'Nothing was sent.' },
      });
    },
  });
  try {
    const out = await body();
    assert.equal(out.code, 'VAULT_SECRET_MISSING');
    assert.equal(out.status, 409);
    assert.equal(out.mayHaveWritten, false);
    assert.deepEqual(out.details.keys, ['SVC_KEY']);
    assert.equal(out.details.updateKeyUrl, 'http://127.0.0.1:8799/#home?app=work');
    assert.ok(updates.some((patch) => patch.authRequired === true));
  } finally {
    queue.close();
  }
});
