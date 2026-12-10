// UX friction fixes for approvals and app sign-ins (P0-1, P0-2, P1-1, P1-4), and the security rules they keep.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { parseHTML } from 'linkedom';

import { AppSignIns } from '../lib/app-sign-ins.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { guardApprovalRefusalBody } from '../lib/routes/approvals-and-policies.mjs';
import { LoopStore } from '../lib/store.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { autoConfirmAppSignIns } from '../lib/mcp/sign-in.mjs';
import { vaultItemDisplayName } from '../lib/vault-labels.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

const WRITE_TOOLS = new Set(['write.a', 'write.b', 'write.c', 'guarded.write']);

// The tool argument is "note", not "value": since #84 a key ending in "value" counts as a credential, and with no Vault
// to seal it (vault is null here) a call keeps no continuation. That path has its own test below.
function fixture() {
  const work = {
    id: 'work',
    name: 'Work',
    enabled: true,
    transport: 'http',
    url: 'https://fixture.example.invalid/mcp',
    tools: ['read.record', 'write.a', 'write.b', 'write.c', 'guarded.write'].map((name) => ({
      name,
      inputSchema: { type: 'object', properties: { note: { type: 'string' } } },
      annotations: { readOnlyHint: name === 'read.record' },
    })),
  };
  const calls = [];
  const store = {
    list: async () => [work],
    get: async (id) => (id === work.id ? work : null),
    getSettings: async () => ({ defaultProfile: 'all' }),
  };
  const pool = {
    callTool: async (id, name, args) => {
      calls.push({ name, args });
      return { content: [{ type: 'text', text: JSON.stringify({ ran: name, note: args?.note ?? null }) }] };
    },
  };
  const agent = {
    id: 'ag_main', name: 'Main', enabled: true, profile: 'all', allowedConnections: [work.id],
    allowedSkills: [], secrets: [], canManage: true, memoryAccess: 'none',
  };
  const queue = new ApprovalQueue();
  const policyStore = {
    evaluateRun: async ({ toolName }) => {
      if (toolName === 'guarded.write') return { decision: 'always_ask', guard: true, reason: 'On Guard', source: 'tool:guard' };
      if (WRITE_TOOLS.has(toolName)) return { decision: 'always_ask', reason: 'Owner reviews writes', source: 'tool:ask' };
      return { decision: 'auto', reason: 'Read', source: 'toolKind:read' };
    },
  };
  const options = { approvalQueue: queue, approvalWaitMs: 0, policyStore, dashboardUrl: 'http://127.0.0.1:8799' };
  const run = (args, extra = {}) =>
    handleMcpRequest(store, null, pool, {
      jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: args },
    }, { agent, ...options, ...extra });
  return { work, calls, queue, run, agent };
}

const body = (reply) => JSON.parse(reply.result.content[0].text);

/* ---------- P0-1: resume an approval without copying its id ---------- */

test('ApprovalQueue.findActive matches only the same agent and fingerprint, prefers an approved record, and skips expired ones', async () => {
  let now = 1_700_000_000_000;
  const queue = new ApprovalQueue({ now: () => now, ttlMs: 60_000 });
  try {
    const a = queue.create({ kind: 'run', target: 'work__write.a', agentId: 'ag_1', fingerprint: 'fp_a' });
    assert.equal(queue.findActive({ agentId: 'ag_1', fingerprint: 'fp_a' }).id, a.id);
    assert.equal(queue.findActive({ agentId: 'ag_2', fingerprint: 'fp_a' }), null, 'another agent never attaches');
    assert.equal(queue.findActive({ agentId: 'ag_1', fingerprint: 'fp_b' }), null, 'other arguments never attach');
    assert.equal(queue.findActive({ agentId: 'ag_1', fingerprint: '' }), null);

    assert.ok(queue.approve(a.id).ok);
    const b = queue.create({ kind: 'run', target: 'work__write.a', agentId: 'ag_1', fingerprint: 'fp_a' });
    assert.notEqual(b.id, a.id);
    assert.equal(queue.findActive({ agentId: 'ag_1', fingerprint: 'fp_a' }).id, a.id, 'an approved yes comes first');

    assert.ok(queue.consume(a.id, 'fp_a', { agentId: 'ag_1' }).ok);
    assert.equal(queue.findActive({ agentId: 'ag_1', fingerprint: 'fp_a' }).id, b.id, 'a used yes is not found again');

    now += 120_000;
    assert.equal(queue.findActive({ agentId: 'ag_1', fingerprint: 'fp_a' }), null, 'expired records are not found');
  } finally {
    await queue.close();
  }
});

test('P0-1: the exact same call with waitForApproval and no approvalId attaches to the approved request and runs once', async () => {
  const { run, queue, calls } = fixture();
  try {
    const first = body(await run({ tool: 'work__write.a', arguments: { note: 'x' } }));
    assert.equal(first.status, 'approval_required');
    assert.ok(first.approveUrl.endsWith(`#approvals?id=${first.approvalId}`), 'the owner link still focuses the exact card');
    assert.match(first.nextStep, /approvalId: "apr_/, 'approvalId stays supported');
    assert.match(first.nextStep, /loop__resume/);

    // A repeat before the owner answers finds the same question, not a new one.
    const again = body(await run({ tool: 'work__write.a', arguments: { note: 'x' } }));
    assert.equal(again.approvalId, first.approvalId);
    assert.equal(queue.listPending().length, 1);

    assert.ok(queue.approve(first.approvalId).ok);
    const resumed = await run({ tool: 'work__write.a', arguments: { note: 'x' }, waitForApproval: true });
    assert.equal(Boolean(resumed.result.isError), false, JSON.stringify(resumed));
    assert.deepEqual(body(resumed), { ran: 'write.a', note: 'x' });
    assert.equal(queue.get(first.approvalId).status, 'consumed');
    assert.equal(queue.listPending().length, 0, 'no duplicate approval request');
    assert.equal(calls.length, 1);

    // One yes allows one call: a third identical call asks again.
    const third = body(await run({ tool: 'work__write.a', arguments: { note: 'x' } }));
    assert.equal(third.status, 'approval_required');
    assert.notEqual(third.approvalId, first.approvalId);
    assert.equal(calls.length, 1);
  } finally {
    await queue.close();
  }
});

test('P0-1: an approval never transfers to other arguments or another agent', async () => {
  const { run, queue, calls, agent } = fixture();
  try {
    const first = body(await run({ tool: 'work__write.a', arguments: { note: 'x' } }));
    assert.ok(queue.approve(first.approvalId).ok);

    const other = body(await run({ tool: 'work__write.a', arguments: { note: 'y' }, waitForApproval: true, waitForApprovalSeconds: 1 }));
    assert.equal(other.status, 'approval_required');
    assert.notEqual(other.approvalId, first.approvalId);

    const otherAgent = { ...agent, id: 'ag_other', name: 'Other' };
    const stranger = body(await run({ tool: 'work__write.a', arguments: { note: 'x' } }, { agent: otherAgent }));
    assert.equal(stranger.status, 'approval_required');
    assert.notEqual(stranger.approvalId, first.approvalId);
    assert.equal(queue.get(first.approvalId).status, 'approved', 'the yes of the first agent stays unused');
    assert.equal(calls.length, 0);

    // The old explicit approvalId path still works.
    const explicit = await run({ tool: 'work__write.a', arguments: { note: 'x' }, approvalId: first.approvalId });
    assert.deepEqual(body(explicit), { ran: 'write.a', note: 'x' });
    assert.equal(calls.length, 1);
  } finally {
    await queue.close();
  }
});

test('P0-1: a Guard request never takes a plain yes when Loop finds it by itself', async () => {
  const { run, queue, calls } = fixture();
  try {
    const first = body(await run({ tool: 'work__guarded.write', arguments: { note: 'g' } }));
    assert.equal(first.guard, true);
    const plain = queue.approve(first.approvalId);
    assert.equal(plain.ok, false);
    assert.equal(plain.reason, 'guard');
    const retry = body(await run({ tool: 'work__guarded.write', arguments: { note: 'g' }, waitForApproval: true, waitForApprovalSeconds: 1 }));
    assert.equal(retry.status, 'approval_required');
    assert.equal(calls.length, 0);
    assert.ok(queue.approve(first.approvalId, null, { ownerConfirmed: true }).ok);
    const ran = await run({ tool: 'work__guarded.write', arguments: { note: 'g' }, waitForApproval: true });
    assert.deepEqual(body(ran), { ran: 'guarded.write', note: 'g' });
    assert.equal(calls.length, 1);
  } finally {
    await queue.close();
  }
});

/* ---------- P1-4: one trip to Loop for a batch ---------- */

test('P1-4: a loop__run batch asks for every independent approval up front, runs nothing out of order, and gives one queue link', async () => {
  const { run, queue, calls } = fixture();
  try {
    const calls1 = [
      { tool: 'work__write.a', arguments: { note: '1' } },
      { tool: 'work__read.record', arguments: { note: '2' } },
      { tool: 'work__write.b', arguments: { note: '3' } },
      { tool: 'work__write.c', arguments: { note: { $from: 'calls[0].output.note' } } },
      { tool: 'work__guarded.write', arguments: { note: '5' } },
    ];
    const reply = await run({ calls: calls1 });
    const batch = body(reply);
    assert.equal(batch.status, 'approval_required');
    assert.equal(batch.stoppedAt, 0);
    assert.equal(calls.length, 0, 'nothing runs before the first approval, not even the read');

    assert.equal(batch.results[0].status, 'approval_required');
    assert.equal(batch.results[1].skipped, true, 'a call with no approval waits for the retry');
    assert.equal(batch.results[2].paused, true);
    assert.match(batch.results[2].approvalId, /^apr_/);
    assert.equal(batch.results[3].skipped, true);
    assert.match(batch.results[3].reason, /output of an earlier call/);
    assert.equal(batch.results[3].approvalId, undefined, 'a dependent call asks nothing yet');
    assert.equal(batch.results[4].guard, true, 'a Guard item keeps its own password check');

    assert.equal(batch.pendingApprovals, 3);
    assert.ok(batch.approveUrl.endsWith('#approvals'), batch.approveUrl);
    assert.equal(batch.approvalIds.length, 3);
    assert.match(batch.nextStep, /one page/);
    assert.match(batch.nextStep, /Guard item needs/);
    assert.match(batch.nextStep, /loop__resume\(\{ continuationId: "cont_/);
    assert.ok(batch.continuationId);
    assert.equal(queue.listPending().length, 3);

    // The owner answers everything in one trip; Guard needs the password (ownerConfirmed).
    for (const item of queue.listPending()) {
      assert.ok(queue.approve(item.id, null, { ownerConfirmed: item.guard === true }).ok);
    }
    const retried = body(await run({ calls: calls1, waitForApproval: true, waitForApprovalSeconds: 1 }));
    assert.equal(retried.ok, 3, JSON.stringify(retried));
    assert.equal(retried.status, 'approval_required', 'write.c with its $from value asks now');
    assert.equal(retried.stoppedAt, 3);
    assert.equal(retried.results[4].approvalStatus, 'approved', 'the approved Guard item waits its turn, unused');
    assert.deepEqual(calls.map((c) => c.name), ['write.a', 'read.record', 'write.b']);
  } finally {
    await queue.close();
  }
});

test('P1-4: the up-front check never uses up an approval, and two approvals already get the queue link', async () => {
  const { run, queue, calls } = fixture();
  try {
    const b = body(await run({ tool: 'work__write.b', arguments: { note: 'b' } }));
    assert.ok(queue.approve(b.approvalId).ok);

    const batch = body(await run({ calls: [
      { tool: 'work__write.a', arguments: { note: 'a' } },
      { tool: 'work__write.b', arguments: { note: 'b' } },
      { tool: 'work__write.c', arguments: { note: 'c' } },
    ] }));
    assert.equal(batch.results[1].approvalStatus, 'approved');
    assert.equal(batch.results[1].approvalId, b.approvalId);
    assert.equal(queue.get(b.approvalId).status, 'approved', 'the check did not use the yes');
    assert.equal(batch.pendingApprovals, 2);
    assert.ok(batch.approveUrl.endsWith('#approvals'));
    assert.equal(calls.length, 0);
  } finally {
    await queue.close();
  }
});

test('P1-4: a denied call still stops the batch with nothing asked for later calls', async () => {
  const { run, queue, calls } = fixture();
  try {
    const first = body(await run({ tool: 'work__write.a', arguments: { note: 'a' } }));
    assert.ok(queue.deny(first.approvalId).ok);
    const batch = body(await run({ calls: [
      { tool: 'work__write.a', arguments: { note: 'a' }, approvalId: first.approvalId },
      { tool: 'work__write.b', arguments: { note: 'b' } },
    ] }));
    assert.equal(batch.status, 'approval_denied');
    assert.equal(batch.results[1].skipped, true);
    assert.match(batch.results[1].reason, /denied/);
    assert.equal(queue.listPending().length, 0);
    assert.equal(calls.length, 0);
  } finally {
    await queue.close();
  }
});

test('P1-4: one approval in a batch keeps the per-card link and resumes through its continuation', async () => {
  const { run, queue } = fixture();
  try {
    const batch = body(await run({ calls: [
      { tool: 'work__write.a', arguments: { note: 'a' } },
      { tool: 'work__read.record', arguments: {} },
    ] }));
    assert.equal(batch.approveUrl, undefined);
    assert.match(batch.results[0].output.approveUrl, /#approvals\?id=apr_/);
    // Since the durable continuations (6d90164) a paused batch gives only its loop__resume instruction.
    assert.match(batch.continuationId, /^cont_/);
    assert.ok(batch.nextStep.includes(`loop__resume({ continuationId: "${batch.continuationId}" })`), batch.nextStep);
    assert.doesNotMatch(JSON.stringify(batch), /new loop__run|call loop__run again/i);
  } finally {
    await queue.close();
  }
});

test('P0-1: a credential-like argument with no Vault to seal it keeps no continuation but keeps the approval', async () => {
  const { run, queue, calls } = fixture();
  try {
    const first = body(await run({ tool: 'work__write.a', arguments: { apiKey: 'k-123' } }));
    assert.equal(first.status, 'approval_required');
    assert.equal(first.continuationId, undefined, 'no unsealed credential is stored in a continuation');
    assert.match(first.nextStep, new RegExp(`approvalId: "${first.approvalId}"`));
    assert.match(first.nextStep, /share approveUrl once/);
    assert.doesNotMatch(first.nextStep, /loop__resume|After setup/);
    const batch = body(await run({ calls: [
      { tool: 'work__write.b', arguments: { apiKey: 'k-456' } },
      { tool: 'work__read.record', arguments: {} },
    ] }));
    assert.equal(batch.continuationId, undefined);
    assert.match(batch.nextStep, /Share results\[0\]\.output\.approveUrl with the owner\. After they approve, resubmit the calls starting at index 0/);
    assert.match(batch.results[0].output.approveUrl, /#approvals\?id=apr_/);
    assert.ok(queue.approve(first.approvalId).ok);
    const ran = await run({ tool: 'work__write.a', arguments: { apiKey: 'k-123' }, approvalId: first.approvalId });
    assert.equal(Boolean(ran.result.isError), false, JSON.stringify(ran));
    assert.equal(calls.length, 1);
  } finally {
    await queue.close();
  }
});

/* ---------- P0-2: app sign-in finishes when the next call works ---------- */

async function signInFixture(t) {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-ux-signin-'));
  t.after(async () => {
    closeAllWorkspaceDbs();
    await rm(dir, { recursive: true, force: true });
  });
  let clock = 1_700_000_000_000;
  const signIns = new AppSignIns({ dir, now: () => clock });
  const store = new LoopStore(dir);
  const conn = await store.add({
    name: 'Composio',
    transport: 'http',
    url: 'https://composio.example.test/mcp',
    enabled: true,
    tools: [
      { name: 'MANAGE', inputSchema: { type: 'object', properties: { account: { type: 'string' } } } },
      { name: 'EXECUTE', inputSchema: { type: 'object', properties: { account: { type: 'string' } } } },
    ],
  });
  const pool = {
    signIns,
    callTool: async (_id, name, args) => {
      const acct = args?.account === 'work'
        ? { id: 'ca_work', label: 'Work', url: 'https://connect.composio.dev/link/work_mcp' }
        : { id: 'ca_personal', label: 'Personal', url: 'https://connect.composio.dev/link/personal_mcp' };
      if (name === 'MANAGE') {
        return { content: [{ type: 'text', text: JSON.stringify({ redirect_url: acct.url, connected_account_id: acct.id, account_label: acct.label }) }] };
      }
      return { content: [{ type: 'text', text: JSON.stringify({ ok: true, connected_account_id: acct.id }) }] };
    },
  };
  const agent = { id: 'ag_1', name: 'Assistant', enabled: true, profile: 'all', canManage: true, memoryAccess: 'none', secrets: [] };
  const run = (args, extra = {}) => handleMcpRequest(store, null, pool, {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: args },
  }, { agent, dashboardUrl: 'http://127.0.0.1:8799', ...extra });
  const tick = () => { clock += 1000; };
  return { signIns, conn, run, tick, agent };
}

test('P0-2: a working call after the owner opened the sign-in marks it done with no fourth call', async (t) => {
  const { signIns, conn, run, tick } = await signInFixture(t);
  await run({ tool: `${conn.id}__MANAGE`, arguments: { account: 'work' } });
  const reported = body(await run({ tool: `${conn.id}__MANAGE`, signIn: { url: 'https://connect.composio.dev/link/work_mcp', app: 'Gmail' } }));
  assert.equal(reported.status, 'app_sign_in_required');
  assert.match(reported.signInUrl, /#connections\?conn=/, 'agents give only the Loop link');
  assert.doesNotMatch(JSON.stringify(reported), /connect\.composio\.dev\/link/, 'never the upstream link');
  assert.match(reported.nextStep, /Loop marks the sign-in as done by itself/);

  // Before the owner opens it, a working call changes nothing.
  tick();
  await run({ tool: `${conn.id}__EXECUTE`, arguments: { account: 'work' } });
  assert.equal(signIns.list(conn)[0].state, 'open');

  assert.ok(signIns.opened(conn, reported.signInId));
  tick();
  // The call that made the link gives a new one: it shows nothing.
  await run({ tool: `${conn.id}__MANAGE`, arguments: { account: 'work' } });
  assert.equal(signIns.list(conn)[0].state, 'open');

  tick();
  const worked = await run({ tool: `${conn.id}__EXECUTE`, arguments: { account: 'work' } });
  assert.equal(Boolean(worked.result.isError), false);
  const texts = worked.result.content.map((b) => b.text).join('\n');
  assert.match(texts, /Loop marked it as done; you do not need to confirm it/);
  assert.equal(signIns.list(conn)[0].state, 'ready');

  // The old explicit confirm still answers.
  const explicit = body(await run({ tool: `${conn.id}__EXECUTE`, signIn: { app: 'Gmail', signInId: reported.signInId, done: true } }));
  assert.equal(explicit.status, 'ready');
});

test('P0-2: a call for another provider account never finishes the sign-in, and a guest call never does', async (t) => {
  const { signIns, conn, run, tick, agent } = await signInFixture(t);
  await run({ tool: `${conn.id}__MANAGE`, arguments: { account: 'work' } });
  const work = body(await run({ tool: `${conn.id}__MANAGE`, signIn: { url: 'https://connect.composio.dev/link/work_mcp', app: 'Gmail' } }));
  signIns.opened(conn, work.signInId);
  tick();
  await run({ tool: `${conn.id}__EXECUTE`, arguments: { account: 'personal' } });
  assert.equal(signIns.list(conn).find((r) => r.id === work.signInId).state, 'open', 'Personal does not finish Work');

  tick();
  const guest = await run({ tool: `${conn.id}__EXECUTE`, arguments: { account: 'work' } }, { agent: { ...agent }, memberAgent: true });
  assert.equal(Boolean(guest.result?.isError), false);
  // A guest's call never finishes the owner's sign-in (checked directly: the guest flag lives on access).
  const res = autoConfirmAppSignIns({
    signIns, conn, caller: agent.id, toolName: 'EXECUTE', args: { account: 'work' },
    result: { content: [{ type: 'text', text: '{"connected_account_id":"ca_work"}' }] },
    access: { agent, memberAgent: { id: 'm_1' } },
  });
  assert.equal(res.confirmed.length, 0);
  assert.equal(signIns.list(conn).find((r) => r.id === work.signInId).state, 'open');

  // An error result never finishes it either.
  const failed = autoConfirmAppSignIns({
    signIns, conn, caller: agent.id, toolName: 'EXECUTE', args: { account: 'work' },
    result: { isError: true, content: [{ type: 'text', text: 'no' }] },
    access: { agent },
  });
  assert.equal(failed.confirmed.length, 0);
});

// The browser modules of the dashboard in a small DOM (linkedom).
async function withDom(fn) {
  const { window, document } = parseHTML('<!doctype html><html><body><main id="root"></main></body></html>');
  const globals = { window, document, Element: window.Element, HTMLElement: window.HTMLElement, MutationObserver: class { observe() {} disconnect() {} } };
  const before = Object.keys(globals).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  Object.assign(globalThis, globals);
  window.scrollTo = () => {};
  window.HTMLElement.prototype.focus = () => {};
  window.HTMLElement.prototype.scrollIntoView = () => {};
  try {
    return await fn({ window, document, root: document.getElementById('root') });
  } finally {
    for (const [name, descriptor] of before) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
}
const turns = () => new Promise((resolve) => setImmediate(resolve));

test('P0-2: a sign-in shows the host and one button, and the button opens only a safe address', () => withDom(async ({ window, root }) => {
  const { needRows, wireNeeds } = await import('../public/ui/asks.js');
  const { needsOf } = await import('../public/ui/needs.js');
  const { hubRows } = await import('../public/ui/app-hub.js');
  const { paint } = await import('../public/ui/kit.js');
  const signIn = { id: '0123456789abcdef', app: 'Gmail', accountLabel: 'Work', accountId: 'ca_work', host: 'connect.composio.dev', state: 'open', url: 'https://connect.composio.dev/link/work', askedBy: 'Codex', opened: false };
  const ended = { ...signIn, id: 'fedcba9876543210', app: 'Slack', url: null };
  const hub = { id: 'composio', name: 'Composio', enabled: true, isHubParent: true, hubProvider: 'composio', readiness: { ready: true }, appSignIns: [signIn, ended] };
  const overview = { mcps: [hub] };
  const needs = needsOf(overview, {});

  paint(root, needRows(needs, overview).join(''));
  assert.match(root.textContent, /Composio asks you to sign in to Gmail \(Work\)/);
  assert.match(root.textContent, /Opens connect\.composio\.dev, for Codex/);
  assert.doesNotMatch(root.textContent, /ca_work|Slack/, 'no account id, and no row for a link that ended');
  assert.equal(root.querySelectorAll('[data-act="need-sign-in"]').length, 1);

  // The same in the panel of the hub.
  paint(root, hubRows({ hubs: [hub], hubApps: {}, ov: overview, app: { name: 'Composio' } }).join(''));
  assert.match(root.textContent, /Work, opens connect\.composio\.dev/);

  paint(root, needRows(needs, overview).join(''));
  const said = [];
  const opened = [];
  let url = '';
  window.open = () => {
    const tab = { opener: window, closed: false, close() { tab.closed = true; }, location: { replace: (to) => opened.push({ to, opener: tab.opener }) } };
    opened.push(tab);
    return tab;
  };
  const ui = { toast: (text, { kind = '' } = {}) => said.push(kind), fresh: async () => ({}), send: async (method, route) => ({ method, route, url }) };
  wireNeeds(root, ui, { needs: () => needs, overview: () => overview });
  for (const bad of ['http://connect.composio.dev/link/work', 'javascript:alert(1)', '']) {
    url = bad;
    root.querySelector('[data-act="need-sign-in"]').click();
    await turns();
    assert.equal(opened.splice(0).map((tab) => tab.closed).join(), 'true', `"${bad}" opens nothing`);
    assert.deepEqual(said.splice(0), ['err']);
  }
  url = signIn.url;
  root.querySelector('[data-act="need-sign-in"]').click();
  await turns();
  assert.deepEqual(opened[1], { to: signIn.url, opener: null }, 'the page of the app cannot reach back into Loop');
}));

/* ---------- P1-1: Guard approval page ---------- */

test('P1-1: the Guard page names a secret in words, not by its generated key', async () => {
  const { readAsk } = await import('../public/ui/asks-read.js');
  const key = 'capture_0123456789abcdef0123456789abcdef';
  for (const [item, name] of [
    [{ key, type: 'payment', description: 'Company Visa' }, 'Company Visa'],
    [{ key, type: 'payment' }, 'a saved payment card'],
    [{ key, type: 'login' }, 'a saved login'],
    [{ key }, 'a saved key'],
    [{ key: 'STRIPE_KEY', type: 'api_key' }, 'STRIPE_KEY'],
  ]) {
    // The question as the gateway makes it.
    const ask = { id: 'apr_1', kind: 'run', guard: true, target: 'pay__charge', detail: { connection: 'Pay', tool: 'charge', arguments: { card: `{{vault:${item.key}}}` }, referencedSecrets: [{ key: item.key, label: vaultItemDisplayName(item, item.key), type: item.type }] } };
    const r = readAsk(ask);
    assert.deepEqual(r.secrets, [name]);
    const texts = [...r.lines, ...r.texts].map((line) => line.text);
    assert.ok(texts.includes(`${name} from your Vault`), texts.join(' / '));
    assert.equal(/capture_/.test(JSON.stringify([r.question, r.act, r.lines, r.texts, r.more])), false);
  }
});

test('P1-1: the Guard page asks for the Vault PIN in place, and makes one in place when there is none', () => withDom(async ({ window, root }) => {
  const { default: asks } = await import('../public/ui/asks.js');
  const ask = { id: 'apr_1', kind: 'run', guard: true, status: 'pending', agentId: 'ag_1', agentName: 'Codex', target: 'pay__charge', createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 600_000).toISOString(), detail: { connection: 'Pay', connectionId: 'pay', tool: 'charge', arguments: { order: 'Order 1042' } } };
  const overview = { mcps: [{ id: 'pay', name: 'Pay', enabled: true }], agentKeys: [{ id: 'ag_1', name: 'Codex' }] };
  const answers = { '/api/approvals': { pending: [ask] }, '/api/overview': overview };
  const sent = [];
  const leave = [];
  const ui = {
    auth: { vaultPinSet: false, vaultPinDigits: 4 },
    load: async (url, fn) => { fn(answers[url]); return answers[url]; },
    fresh: async (url) => answers[url],
    api: async () => ({ approval: { ...ask, status: 'approved' }, entries: [] }),
    async send(method, url, body) {
      sent.push({ method, url, body });
      if (url.endsWith('/approve') && body.password !== '2468') throw Object.assign(new Error('PIN'), { status: 403, data: { code: 'guard_password' } });
      return {};
    },
    isCurrent: () => true,
    peek: () => undefined,
    onLeave: (fn) => leave.push(fn),
    back() {},
    title() {},
    toast() {},
    go() {},
  };
  const type = async (box, pin) => {
    const input = box.querySelector('input');
    input.value = pin;
    input.dispatchEvent(new window.Event('input'));
    await turns();
  };
  const route = { section: 'approvals', params: new URLSearchParams('id=apr_1') };
  await asks(root, ui, route);
  try {
    // No PIN yet: no yes on the page, no link that leads away from the question.
    assert.match(root.textContent, /Guard needs a PIN/);
    assert.equal(root.querySelector('[data-act="yes"]'), null, 'a click is never the yes');
    assert.equal(root.querySelector('a[href^="#settings"]'), null);
    root.querySelector('[data-act="make-pin"]').click();
    await type(root.querySelector('.PS .pb'), '2468');
    assert.deepEqual(sent, [], 'a new PIN is typed two times');
    await type(root.querySelector('.PS .pb'), '2468');
    assert.deepEqual(sent.splice(0), [{ method: 'POST', url: '/api/auth/vault-pin', body: { next: '2468' } }]);

    // The PIN is the yes. A wrong one leaves the question on screen.
    assert.equal(root.querySelector('[data-act="yes"]'), null);
    await type(root.querySelector('.ak-pin .pb'), '1111');
    assert.deepEqual(sent.splice(0), [{ method: 'POST', url: '/api/approvals/apr_1/approve', body: { password: '1111' } }]);
    assert.match(root.textContent, /That is not your PIN/);
    answers['/api/approvals'] = { pending: [] };
    await type(root.querySelector('.ak-pin .pb'), '2468');
    assert.deepEqual(sent, [{ method: 'POST', url: '/api/approvals/apr_1/approve', body: { password: '2468' } }]);
    assert.match(root.textContent, /Codex can go on/);
  } finally {
    for (const fn of leave) fn();
  }

  const wrong = { code: 'guard_only', error: 'Confirm on the Loop page.' };
  assert.equal(guardApprovalRefusalBody(wrong), wrong);
  const noPin = guardApprovalRefusalBody({ code: 'guard_no_password', error: 'x' });
  assert.equal(noPin.setUpHere, true);
}));

/* ---------- Through the server: Guard and loop__save batches ---------- */

async function setupServer(t) {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'loop-ux-approvals-'));
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => {
    await srv.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;
  const setupRes = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'ux-owner-password' }),
  });
  assert.equal(setupRes.status, 200);
  const cookie = (setupRes.headers.get('set-cookie') || '').split(';')[0];
  const owner = async (url, opts = {}) => {
    const res = await fetch(`${base}${url}`, {
      method: opts.method || 'GET',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
    });
    return { status: res.status, json: await res.json().catch(() => ({})) };
  };
  return { base, owner, cookie };
}

async function mcp(base, token, name, args) {
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
  });
  const json = await res.json();
  return JSON.parse(json.result.content[0].text);
}

// A Guard yes needs the signed-in owner and the Vault PIN. A request with no owner session cannot say yes.
test('server: a Guard yes needs the signed-in owner and the Vault PIN, and the retry with no approvalId runs it', async (t) => {
  const { base, owner, cookie } = await setupServer(t);
  const stub = await startStubTools(t);
  const notesId = await addStubConnection(base, { Cookie: cookie }, { name: 'Notes', url: stub.url });
  const noteTool = `${notesId}__send_note`;
  const ag = await owner('/api/agents', { method: 'POST', body: { name: 'UxBot', kind: 'other', canManage: true } });
  assert.equal(ag.status, 201);
  const token = ag.json.token;
  assert.equal((await owner('/api/auth/vault-pin', { method: 'POST', body: { next: '2468' } })).status, 200);
  assert.equal((await owner('/api/policies', { method: 'PATCH', body: { tools: { [noteTool]: 'guard' } } })).status, 200);

  const asked = await mcp(base, token, 'loop__run', { tool: noteTool, arguments: { message: 'ux guard' } });
  assert.equal(asked.guard, true);
  assert.match(asked.confirmUrl, /#approvals/);

  const signedOut = await fetch(`${base}/api/approvals/${asked.approvalId}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: '2468' }),
  });
  assert.equal(signedOut.status, 401, 'no owner session, no yes');
  const byAgent = await fetch(`${base}/api/approvals/${asked.approvalId}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ password: '2468' }),
  });
  assert.equal(byAgent.status, 401, 'the key of an agent is no owner session');
  assert.equal((await owner(`/api/approvals/${asked.approvalId}`)).json.approval.status, 'pending');
  const noPin = await owner(`/api/approvals/${asked.approvalId}/approve`, { method: 'POST', body: {} });
  assert.equal(noPin.status, 403);
  assert.equal(noPin.json.code, 'guard_password');
  const ok = await owner(`/api/approvals/${asked.approvalId}/approve`, { method: 'POST', body: { password: '2468' } });
  assert.equal(ok.status, 200);

  const ran = await mcp(base, token, 'loop__run', { tool: noteTool, arguments: { message: 'ux guard' }, waitForApproval: true });
  assert.notEqual(ran.status, 'approval_required', JSON.stringify(ran));
  assert.equal((await owner(`/api/approvals/${asked.approvalId}`)).json.approval.status, 'consumed');
});

test('server: a loop__save batch stops at its first approval, resumes with no approvalId, and links the queue for 2 or more', async (t) => {
  const { base, owner } = await setupServer(t);
  for (const conn of [
    { name: 'ux-one', transport: 'http', url: 'https://api.ux-one.example.com/mcp' },
    { name: 'ux-two', transport: 'http', url: 'https://api.ux-two.example.com/mcp' },
    { name: 'ux-three', transport: 'http', url: 'https://api.ux-three.example.com/mcp' },
  ]) {
    assert.equal((await owner('/api/mcps', { method: 'POST', body: conn })).status, 201);
  }
  const ag = await owner('/api/agents', { method: 'POST', body: { name: 'SaveBot', kind: 'other', canManage: true } });
  const token = ag.json.token;
  const items = [
    { type: 'connection', action: 'delete', id: 'ux-one' },
    { type: 'connection', action: 'delete', id: 'ux-two' },
  ];

  const first = await mcp(base, token, 'loop__save', { items });
  assert.equal(first.stopReason, 'approval_required');
  assert.equal(first.stoppedAt, 0);
  assert.equal(first.skipped, 1, 'later items still wait: the documented order holds');
  assert.match(first.approveUrl, /#approvals\?id=apr_/, 'one open approval keeps its card link');
  assert.match(first.nextStep, /loop__resume\(\{ continuationId: "cont_/);
  assert.ok(first.continuationId);

  // A second open question of this agent: the batch answer links the whole queue.
  const single = await mcp(base, token, 'loop__save', { type: 'connection', action: 'delete', id: 'ux-three' });
  assert.equal(single.status, 'approval_required');
  const again = await mcp(base, token, 'loop__save', { items });
  assert.equal(again.approvalId, first.approvalId, 'the same question, not a duplicate');
  assert.equal(again.pendingApprovals, 2);
  assert.ok(again.approveUrl.endsWith('#approvals'), again.approveUrl);
  assert.match(again.nextStep, /one page/);

  assert.equal((await owner(`/api/approvals/${first.approvalId}/approve`, { method: 'POST', body: {} })).status, 200);
  const resumed = await mcp(base, token, 'loop__save', { items, waitForApproval: true, waitForApprovalSeconds: 1 });
  assert.equal(resumed.completed, 1, JSON.stringify(resumed));
  assert.equal(resumed.results[0].ok, true);
  assert.equal(resumed.stoppedAt, 1);
  assert.equal((await owner(`/api/approvals/${first.approvalId}`)).json.approval.status, 'consumed');
});
