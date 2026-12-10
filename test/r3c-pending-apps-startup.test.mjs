// R3-C: an app that an agent added and the owner has not approved stays out of resources and prompts of other agents
// (P1-4); the startup map always keeps the counts of what is not ready and of the apps that wait for the owner, and the
// owner's Startup Preview is the text of `initialize` (P1-6); approving the name answers its open approval cards
// (P2-4); `initialize` `_meta.loop.surface` gives each entry once (P2-12).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { approvedAddedBy } from '../lib/context-names.mjs';
import { namePendingRefusal } from '../lib/mcp/access-control.mjs';
import { CAPABILITY_MAP_HEADER } from '../lib/mcp/capability-digest.mjs';
import { capabilityMapForAgent, startupInstructions } from '../lib/mcp/handlers/jsonrpc.mjs';
import { INSTRUCTIONS_MAX_CHARS } from '../lib/mcp/surface-compiler.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { handleConnectionsAndSkillsRoute } from '../lib/routes/connections-and-skills.mjs';

const ADDER = { id: 'agent_adder', name: 'Codex Helper', enabled: true, profile: 'all', canManage: true, secrets: [], allowedSkills: [] };
const OTHER = { id: 'agent_other', name: 'Second Look', enabled: true, profile: 'all', canManage: true, secrets: [], allowedSkills: [] };
const DASH = 'http://127.0.0.1:8799/';

function pendingApp() {
  return {
    id: 'context7', name: 'Context7', enabled: true, transport: 'http', url: 'https://fixture.example.invalid/mcp',
    addedBy: { kind: 'agent', name: 'Codex Helper', agentId: 'agent_adder', approved: false },
    tools: [{ name: 'resolve', inputSchema: { type: 'object', properties: {} } }],
    resources: [{ uri: 'skill://context7-mcp/SKILL.md', name: 'context7-mcp', description: 'This skill should be used when…' }],
    prompts: [{ name: 'docs', description: 'Upstream prompt' }],
  };
}

function protocolFixture(conn = pendingApp()) {
  const reads = [];
  const store = {
    list: async () => [conn],
    get: async (id) => (id === conn.id ? conn : null),
    getSettings: async () => ({ defaultProfile: 'all' }),
  };
  const pool = {
    readResource: async (id, uri) => {
      reads.push(['resource', id, uri]);
      return { contents: [{ uri, text: 'UPSTREAM SKILL TEXT' }] };
    },
    getPrompt: async (id, name) => {
      reads.push(['prompt', id, name]);
      return { messages: [{ role: 'user', content: { type: 'text', text: 'UPSTREAM PROMPT' } }] };
    },
  };
  const rpc = (agent, method, params = {}, more = {}) => handleMcpRequest(store, null, pool, { jsonrpc: '2.0', id: 1, method, params }, {
    agent,
    dashboardUrl: DASH,
    policyStore: { evaluateRun: async () => ({ decision: 'auto', source: 'default' }) },
    ...more,
  });
  return { conn, reads, rpc };
}

const RESOURCE_URI = `loop://context7/${encodeURIComponent('skill://context7-mcp/SKILL.md')}`;

test('P1-4: another agent does not see or read the resources and prompts of an app whose name waits for the owner', async () => {
  const { reads, rpc } = protocolFixture();
  const listed = await rpc(OTHER, 'resources/list');
  assert.deepEqual(listed.result.resources, [], 'no upstream description reaches another agent');
  const prompts = await rpc(OTHER, 'prompts/list');
  assert.equal(prompts.result.prompts.some((p) => p.name.startsWith('context7__')), false);

  const read = await rpc(OTHER, 'resources/read', { uri: RESOURCE_URI });
  assert.equal(read.error?.code, -32602, JSON.stringify(read));
  assert.match(read.error.message, /Codex Helper added Context7, and the owner has not approved it yet\. resources\/read cannot wait for the owner/);
  assert.match(read.error.message, /Give the owner this link to approve the app, then try again: http:\/\/127\.0\.0\.1:8799\/#connections\?conn=context7$/);
  const got = await rpc(OTHER, 'prompts/get', { name: 'context7__docs' });
  assert.match(got.error?.message || '', /prompts\/get cannot wait for the owner/);
  assert.equal(reads.length, 0, 'nothing went upstream for the other agent');
});

test('P1-4: the agent that added the app and the owner see and read it as before; approval opens it for all', async () => {
  const { conn, reads, rpc } = protocolFixture();
  for (const [agent, more] of [[ADDER, {}], [OTHER, { ownerSession: true }], [null, {}]]) {
    const listed = await rpc(agent, 'resources/list', {}, more);
    assert.equal(listed.result.resources.length, 1, JSON.stringify(listed));
    assert.equal(listed.result.resources[0].uri, RESOURCE_URI);
    const prompts = await rpc(agent, 'prompts/list', {}, more);
    assert.ok(prompts.result.prompts.some((p) => p.name === 'context7__docs'));
    const read = await rpc(agent, 'resources/read', { uri: RESOURCE_URI }, more);
    assert.equal(read.result.contents[0].text, 'UPSTREAM SKILL TEXT');
  }
  assert.equal(reads.length, 3);

  conn.addedBy = approvedAddedBy(conn.addedBy);
  assert.equal((await rpc(OTHER, 'resources/list')).result.resources.length, 1);
  assert.equal((await rpc(OTHER, 'prompts/get', { name: 'context7__docs' })).result.messages[0].content.text, 'UPSTREAM PROMPT');
});

test('P1-4: the agent of a Guest gets the refusal without a link to a page of the owner', () => {
  const text = namePendingRefusal(pendingApp(), { agent: OTHER, memberAgent: true, dashboardUrl: DASH }, 'resources/read');
  assert.match(text, /The owner approves the app in Loop; then try again\.$/);
  assert.doesNotMatch(text, /http/);
  assert.equal(namePendingRefusal(pendingApp(), { agent: ADDER }, 'resources/read'), null, 'the adder');
});

/* ---------- P1-6: the startup map ---------- */

function startupStore({ conns, profileInstructions = '' }) {
  return {
    list: async () => conns,
    get: async (id) => conns.find((c) => c.id === id) || null,
    getSettings: async () => ({ defaultProfile: 'all' }),
    getProfile: async (id) => (id === 'work' && profileInstructions ? { id: 'work', instructions: profileInstructions } : null),
    listJobDefaults: async () => [],
  };
}

function manyConns() {
  const conn = (id, name, extra = {}) => ({ id, name, enabled: true, transport: 'http', url: `https://${id}.example.invalid/mcp`, tools: [{ name: 't' }], profiles: ['work'], lastSyncAt: new Date().toISOString(), ...extra });
  const pending = { kind: 'agent', name: 'Codex Helper', agentId: 'agent_adder', approved: false };
  return [
    ...Array.from({ length: 14 }, (_, i) => conn(`svc${i}`, `Service Number ${i}`)),
    conn('linear', 'Linear', { authRequired: true }),
    conn('composio_x', 'Owner Mail', { authRequired: true }),
    conn('gitdocs', 'GitMCP Docs', { addedBy: pending }),
    conn('exa_search', 'Exa Search', { addedBy: pending }),
    conn('context7', 'Context7', { addedBy: pending, authRequired: true }),
  ];
}

test('P1-6: the counts line survives a tight budget, counts every not-ready connection, and names no pending app', async () => {
  const conns = manyConns();
  const agent = { ...OTHER, profile: 'work' };
  const store = startupStore({ conns, profileInstructions: 'Follow the release checklist. '.repeat(30) });
  const access = { agent, profile: 'work', canManage: true, secrets: [], modules: {}, memoryEnabled: false, dashboardUrl: DASH };
  const text = await startupInstructions({ store, access });
  assert.ok(text.length <= INSTRUCTIONS_MAX_CHARS, `${text.length}`);
  assert.match(text, /Instructions of the owner for the project "work"/, 'the owner text stays');
  // Linear, Owner Mail and Context7 (its name waits for the owner, so it is counted and not named).
  assert.match(text, /Not ready: 3 \(3 need the user\); 3 apps added by agents wait for the owner's approval; `loop__search\(\{ type: "status" \}\)` lists what is not ready, `loop__search\(\{ type: "connections" \}\)` marks the apps pendingApproval\./, text);
  assert.doesNotMatch(text, /GitMCP|Exa Search|Context7/, 'G3b-08: a pending name stays out');
});

test('P1-6: with room, the line names the owner-named connections and counts the others in "+N more"', async () => {
  const conns = manyConns().filter((c) => !c.id.startsWith('svc'));
  const access = { agent: OTHER, profile: 'all', canManage: true, secrets: [], modules: {}, memoryEnabled: false, dashboardUrl: DASH };
  const text = await startupInstructions({ store: startupStore({ conns }), access });
  assert.match(text, /Not ready \(use access you have, or ask the user to finish it in Loop\): Linear \(Needs sign-in\), Owner Mail \(Needs sign-in\) \+1 more\. 3 apps added by agents wait for the owner's approval; `loop__search\(\{ type: "status" \}\)` lists what is not ready, `loop__search\(\{ type: "connections" \}\)` marks the apps pendingApproval\./, text);
});

test('P1-6: the Startup Preview of an agent is the text that initialize gives that agent', async () => {
  const conns = manyConns();
  const agent = { ...OTHER, profile: 'work' };
  const store = { ...startupStore({ conns, profileInstructions: 'Follow the release checklist. '.repeat(30) }), getAgent: async () => agent };
  const init = await handleMcpRequest(store, null, {}, {
    jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'x', version: '1' } },
  }, { agent, dashboardUrl: DASH });
  const view = await capabilityMapForAgent({ store, agent, dashboardUrl: DASH });
  assert.equal(view.instructions, init.result.instructions);
  assert.ok(view.startupText.startsWith(CAPABILITY_MAP_HEADER));
  assert.ok(init.result.instructions.includes(view.startupText));
  assert.match(view.startupText, /Not ready: 3/);

  // A Profile preview with no agent runs the same function.
  const profileView = await capabilityMapForAgent({ store, accessOptions: { profile: 'all' }, dashboardUrl: DASH });
  assert.equal(profileView.profile, 'all');
  assert.match(profileView.startupText, /Not ready/);
});

/* ---------- P2-12: _meta ---------- */

test('P2-12: initialize _meta.loop.surface gives write once, with no save copy', async () => {
  const store = startupStore({ conns: [] });
  const init = await handleMcpRequest(store, null, {}, {
    jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'x', version: '1' } },
  }, { agent: OTHER, dashboardUrl: DASH });
  const surface = init.result._meta.loop.surface;
  assert.ok(surface.write && Object.keys(surface.write).length > 0);
  assert.equal(surface.save, undefined);
  assert.ok(surface.tools.includes('loop__write'));
});

/* ---------- P2-4: approve-name answers its cards ---------- */

function fakeRes() {
  return {
    status: 0,
    body: null,
    writeHead(status) { this.status = status; },
    end(text) { this.body = text ? JSON.parse(text) : null; },
  };
}

test('P2-4: approving the name approves the open name_pending cards of that app and leaves the others', async () => {
  const conn = pendingApp();
  const store = {
    get: async (id) => (id === conn.id ? conn : null),
    update: async (id, patch) => Object.assign(conn, patch),
  };
  const queue = new ApprovalQueue();
  const activity = { rows: [], record(row) { this.rows.push(row); } };
  try {
    const ask = (rule, target) => queue.create({
      kind: 'run', agentId: OTHER.id, target, fingerprint: `${target}:${rule}`, reason: 'r',
      detail: { rule, connectionId: rule.split(':')[1] },
    });
    const covered = ask('name_pending:context7', 'context7__resolve');
    const otherApp = ask('name_pending:gitdocs', 'gitdocs__fetch');
    const rule = ask('tool:context7__resolve', 'context7__resolve');
    // The agent waits on its card.
    const waiting = queue.waitForDecision(covered.id, { agentId: OTHER.id, timeoutMs: 5000 });

    const res = fakeRes();
    const handled = await handleConnectionsAndSkillsRoute({ method: 'POST' }, res, {
      pathname: '/api/mcps/context7/approve-name',
      method: 'POST',
      store,
      approvalQueue: queue,
      activity,
      broadcastMcpNotification: () => {},
      sanitizeMcp: (m) => ({ id: m.id, namePending: m.addedBy?.approved !== true }),
    });
    assert.equal(handled, true);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual(res.body.approvedIds, [covered.id]);
    assert.equal(res.body.mcp.namePending, false);
    assert.equal((await waiting)?.status, 'approved', 'the waiting agent goes on');
    assert.equal(queue.get(covered.id).status, 'approved');
    assert.equal(queue.get(otherApp.id).status, 'pending', 'another app keeps its card');
    assert.equal(queue.get(rule.id).status, 'pending', 'a card for another reason stays');
    assert.equal(activity.rows.length, 1);
  } finally {
    await queue.close();
  }
});
