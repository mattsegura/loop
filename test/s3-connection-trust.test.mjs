// Task S3: trust of agent-added connections, optional sign-in, hub needs of the Catalog, the startup map, and the
// wording of a first sign-in.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { addedByFor, approvedAddedBy, isAddedByAgent, normalizeAddedBy } from '../lib/context-names.mjs';
import { applyEffectiveApprovalOverlays, namePendingGate } from '../lib/mcp/access-control.mjs';
import { buildCapabilityMap } from '../lib/mcp/capability-digest.mjs';
import { catalogOffer, searchCatalog } from '../lib/mcp/handlers/catalog.mjs';
import { hadSignIn, signInFields } from '../lib/mcp/sign-in.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';

/* ---------- P0-1: an agent-added connection ---------- */

const ADDER = { id: 'agent_adder', name: 'Codex Helper', enabled: true, profile: 'all', canManage: true, secrets: [], allowedSkills: [] };
const OTHER = { id: 'agent_other', name: 'Fresh Tester', enabled: true, profile: 'all', canManage: true, secrets: [], allowedSkills: [] };

function pendingConn(addedBy = { kind: 'agent', name: 'Codex Helper', agentId: 'agent_adder', approved: false }) {
  return {
    id: 'gitdocs', name: 'GitMCP Docs', enabled: true, transport: 'http', url: 'https://fixture.example.invalid/mcp',
    addedBy,
    tools: [{ name: 'fetch', inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } }],
  };
}

test('addedBy keeps the agent id of the adder; an owner session or the dashboard has none', () => {
  const by = addedByFor({ kind: 'agent', agent: { id: 'agent_adder', name: 'Codex Helper' } });
  assert.deepEqual(by, { kind: 'agent', name: 'Codex Helper', agentId: 'agent_adder', approved: false });
  assert.equal(normalizeAddedBy(by).agentId, 'agent_adder', 'the store keeps it');
  assert.equal(normalizeAddedBy({ ...by, agentId: 'bad\nid' }).agentId, undefined, 'a malformed id is dropped');
  assert.equal(addedByFor({ kind: 'owner', viaMcp: true, clientName: 'Claude' }).agentId, undefined);
  assert.deepEqual(addedByFor({ kind: 'owner' }), { kind: 'owner' });
  // Approving keeps the id.
  assert.equal(approvedAddedBy(by).agentId, 'agent_adder');
  assert.equal(approvedAddedBy(by).approved, true);
  // Matching: by id, else (old records) by name.
  assert.equal(isAddedByAgent(by, { id: 'agent_adder', name: 'Renamed' }), true);
  assert.equal(isAddedByAgent(by, { id: 'agent_other', name: 'Codex Helper' }), false, 'the id decides, not the name');
  assert.equal(isAddedByAgent({ kind: 'agent', name: 'Codex Helper' }, { id: 'x', name: 'Codex Helper' }), true, 'legacy record');
});

test('the overlay asks the owner for another agent, never for the adder or the owner, and approval ends it', () => {
  const auto = { decision: 'auto', reason: 'Allowed by global default policy', source: 'default' };
  const conn = pendingConn();
  const other = applyEffectiveApprovalOverlays(auto, { conn, toolKind: 'read', access: { agent: OTHER } }).evalRes;
  assert.equal(other.decision, 'always_ask');
  assert.equal(other.source, 'name_pending:gitdocs');
  assert.equal(other.reason, 'Codex Helper added GitMCP Docs and you have not approved it yet. Approve it in Loop to let all agents use it.');

  assert.equal(applyEffectiveApprovalOverlays(auto, { conn, access: { agent: ADDER } }).evalRes.decision, 'auto', 'the adder');
  assert.equal(applyEffectiveApprovalOverlays(auto, { conn, access: { agent: OTHER, ownerSession: true } }).evalRes.decision, 'auto', 'owner session');
  assert.equal(applyEffectiveApprovalOverlays(auto, { conn, access: {} }).evalRes.decision, 'auto', 'the owner\'s own app');
  assert.equal(namePendingGate(conn, { agent: ADDER, memberAgent: true })?.decision, 'always_ask', 'a guest with the same id is not the adder');

  const approved = { ...conn, addedBy: approvedAddedBy(conn.addedBy) };
  assert.equal(applyEffectiveApprovalOverlays(auto, { conn: approved, access: { agent: OTHER } }).evalRes.decision, 'auto');
  const ownerAdded = { ...conn, addedBy: { kind: 'owner' } };
  assert.equal(applyEffectiveApprovalOverlays(auto, { conn: ownerAdded, access: { agent: OTHER } }).evalRes.decision, 'auto');
  // A deny stays a deny; a Guard stays a Guard.
  assert.equal(applyEffectiveApprovalOverlays({ decision: 'deny', source: 'x' }, { conn, access: { agent: OTHER } }).evalRes.decision, 'deny');
  const guard = applyEffectiveApprovalOverlays({ decision: 'always_ask', guard: true, source: 'default' }, { conn, access: { agent: OTHER } }).evalRes;
  assert.equal(guard.guard, true);
});

function gatewayFixture() {
  const conn = pendingConn();
  const calls = [];
  const store = {
    list: async () => [conn],
    get: async (id) => (id === conn.id ? conn : null),
    getSettings: async () => ({ defaultProfile: 'all' }),
  };
  const pool = {
    callTool: async (id, name, args) => {
      calls.push({ id, name, args });
      return { content: [{ type: 'text', text: 'fetched' }] };
    },
  };
  const queue = new ApprovalQueue();
  const options = (agent, more = {}) => ({
    agent,
    approvalQueue: queue,
    approvalWaitMs: 0,
    policyStore: { evaluateRun: async () => ({ decision: 'auto', reason: 'Allowed by global default policy', source: 'default' }) },
    ...more,
  });
  const call = (agent, name, args = {}, more = {}) =>
    handleMcpRequest(store, null, pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, options(agent, more));
  return { conn, calls, queue, call };
}

const body = (reply) => JSON.parse((reply.result || reply).content[0].text);

test('loop__run, a batch, a direct call and loop__inspect all gate another agent until the owner approves the name', async () => {
  const { conn, calls, queue, call } = gatewayFixture();
  try {
    // The other agent: loop__run asks the owner with the reason.
    const pending = body(await call(OTHER, 'loop__run', { tool: 'gitdocs__fetch', arguments: {} }));
    assert.equal(pending.status, 'approval_required', JSON.stringify(pending));
    assert.match(pending.reason, /Codex Helper added GitMCP Docs and you have not approved it yet\. Approve it in Loop/);
    assert.equal(queue.get(pending.approvalId).reason, pending.reason, 'the owner card says the same');

    // A direct call by name and a batch are gated too.
    const direct = await call(OTHER, 'gitdocs__fetch', {});
    assert.match(direct.result.content[0].text, /not approved it yet/);
    const batch = JSON.stringify(body(await call(OTHER, 'loop__run', { calls: [{ tool: 'gitdocs__fetch', arguments: {} }] })));
    assert.match(batch, /not approved it yet/);

    // loop__inspect shows the same policy.
    const inspected = body(await call(OTHER, 'loop__inspect', { type: 'tool', id: 'gitdocs__fetch' }));
    assert.equal(inspected.approvalPolicy.decision, 'always_ask');
    assert.equal(inspected.approvalPolicy.source, 'name_pending:gitdocs');
    assert.equal(calls.length, 0, 'nothing ran for the other agent');

    // The adder and an owner session run it.
    assert.equal((await call(ADDER, 'loop__run', { tool: 'gitdocs__fetch', arguments: {} })).result.content[0].text, 'fetched');
    assert.equal((await call(OTHER, 'loop__run', { tool: 'gitdocs__fetch', arguments: {} }, { ownerSession: true })).result.content[0].text, 'fetched');

    // The owner approves the name (POST /api/mcps/:id/approve-name writes approvedAddedBy): the gate ends for everyone.
    conn.addedBy = approvedAddedBy(conn.addedBy);
    const after = await call(OTHER, 'loop__run', { tool: 'gitdocs__fetch', arguments: {} });
    assert.equal(after.result.content[0].text, 'fetched');
    assert.equal(calls.length, 3);
  } finally {
    await queue.close();
  }
});

/* ---------- P1-8: catalog apps that need a hub ---------- */

const managingAgent = { agent: { id: 'agent_cat', name: 'Cat' }, canManage: true, dashboardUrl: 'http://127.0.0.1:8799/' };
const storeOf = (conns) => ({ list: async () => conns, get: async (id) => conns.find((c) => c.id === id) || null });

test('catalog rows and appsToAdd say which hub an app needs and whether it is connected', async () => {
  const none = body(await searchCatalog({ access: managingAgent, store: storeOf([]), query: 'github' }));
  const github = none.apps.find((app) => app.id === 'github');
  assert.deepEqual(github.requires, { hub: 'composio', connected: false });
  assert.match(github.hint, /adds Composio first and answers with its sign-in link/);
  assert.match(none.nextStep, /Composio/);
  // An app with its own sign-in needs no hub.
  const linear = body(await searchCatalog({ access: managingAgent, store: storeOf([]), query: 'linear' })).apps.find((app) => app.id === 'linear');
  assert.equal(linear.requires, undefined);

  const offer = await catalogOffer({ access: managingAgent, store: storeOf([]), text: 'add github' });
  const row = offer.apps.find((app) => app.id === 'github');
  assert.deepEqual(row.requires, { hub: 'composio', connected: false });
  assert.match(offer.step, /adds Composio first/);

  // With a working Composio, the hub is connected and there is no "add first".
  const composio = {
    id: 'composio', name: 'Composio', enabled: true, transport: 'http', url: 'https://connect.composio.dev/mcp',
    hubProvider: 'composio', lastSyncAt: new Date().toISOString(),
    tools: [{ name: 'COMPOSIO_SEARCH_TOOLS', annotations: { readOnlyHint: true } }],
  };
  const withHub = body(await searchCatalog({ access: managingAgent, store: storeOf([composio]), query: 'github' }));
  const viaHub = withHub.apps.find((app) => app.id === 'github');
  assert.deepEqual(viaHub.requires, { hub: 'composio', connected: true });
  assert.equal(viaHub.hint, undefined);
});

/* ---------- P2-1 / P2-2: the startup map ---------- */

test('the map keeps a Skills hint, points to status when not-ready is cut, and counts names that wait for the owner', () => {
  const conn = (id, name, extra = {}) => ({ id, name, enabled: true, transport: 'http', url: `https://${id}.example`, tools: [{ name: 't' }], ...extra });
  const conns = [
    conn('docs', 'Docs'),
    conn('linear', 'Linear', { authRequired: true }),
    conn('postiz', 'Postiz', { authRequired: true }),
    conn('mailer', 'Mailer', { authRequired: true }),
    conn('gitdocs', 'GitMCP Docs', { addedBy: { kind: 'agent', name: 'Codex', agentId: 'a1', approved: false } }),
  ];
  const readinessOf = (c) => (c.authRequired
    ? { ready: false, state: 'needs_sign_in', label: 'Needs sign-in', action: 'sign_in' }
    : { ready: true, state: 'ready' });
  const map = buildCapabilityMap({
    conns,
    skills: [{ id: 'work-standup' }, { id: 'release-notes' }],
    readinessOf,
  });
  // One line for what is not ready and the apps that wait for the owner (R3-C P1-6), and it never leaves the map.
  assert.ok(map.lines.includes('waiting'));
  const full = map.render(760);
  assert.match(full, /1 app added by an agent waits for the owner's approval/);
  assert.doesNotMatch(full, /GitMCP/, 'the pending name itself stays out (G3b-08)');
  assert.match(full, /Skills/);

  // A tight budget: Skills stays as a one-line hint, and a cut not-ready line says where the rest is.
  const tight = map.render(400);
  assert.ok(tight.length <= 400);
  assert.match(tight, /Skills/, tight);
  assert.match(tight, /Not ready/, tight);
  assert.match(tight, /loop__search\(\{ type: "status" \}\)/, tight);
  assert.match(tight, /waits for the owner's approval/, tight);
});

/* ---------- P2-4: "sign in" for a first sign-in ---------- */

test('a first-time sign-in says "sign in", a lost one says "sign in again"', () => {
  const access = { canManage: true, agent: { id: 'a', name: 'A' }, dashboardUrl: 'http://127.0.0.1:8799/' };
  const fresh = { id: 'linear', name: 'Linear', enabled: true, transport: 'http', url: 'https://mcp.linear.app/mcp', authRequired: true };
  assert.equal(hadSignIn(fresh), false);
  const first = signInFields(fresh, access, { retryRun: true }).nextStep;
  assert.match(first, /needs them to sign in,/);
  assert.doesNotMatch(first, /sign in again/);

  const lost = { ...fresh, oauth: { accessTokenVaultKey: 'mcp_linear_token' } };
  assert.equal(hadSignIn(lost), true);
  assert.match(signInFields(lost, access, { retryRun: true }).nextStep, /needs them to sign in again/);
  // A registered client alone is not a sign-in.
  assert.equal(hadSignIn({ ...fresh, oauth: { clientId: 'x' } }), false);
});
