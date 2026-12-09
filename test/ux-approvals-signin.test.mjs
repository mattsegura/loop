// UX friction fixes for approvals and app sign-ins (P0-1, P0-2, P1-1, P1-4), and the security rules they keep.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { AppSignIns } from '../lib/app-sign-ins.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { guardApprovalRefusalBody } from '../lib/routes/approvals-and-policies.mjs';
import { LoopStore } from '../lib/store.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { autoConfirmAppSignIns } from '../lib/mcp/sign-in.mjs';
import { friendlySecretName, isGeneratedSecretKey } from '../public/views/approval-dialog.js';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

const WRITE_TOOLS = new Set(['write.a', 'write.b', 'write.c', 'guarded.write']);

function fixture() {
  const work = {
    id: 'work',
    name: 'Work',
    enabled: true,
    transport: 'http',
    url: 'https://fixture.example.invalid/mcp',
    tools: ['read.record', 'write.a', 'write.b', 'write.c', 'guarded.write'].map((name) => ({
      name,
      inputSchema: { type: 'object', properties: { value: { type: 'string' } } },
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
      return { content: [{ type: 'text', text: JSON.stringify({ ran: name, value: args?.value ?? null }) }] };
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
    const first = body(await run({ tool: 'work__write.a', arguments: { value: 'x' } }));
    assert.equal(first.status, 'approval_required');
    assert.ok(first.approveUrl.endsWith(`#approvals?id=${first.approvalId}`), 'the owner link still focuses the exact card');
    assert.match(first.nextStep, /approvalId: "apr_/, 'approvalId stays supported');
    assert.match(first.nextStep, /approvalId is optional/);

    // A repeat before the owner answers finds the same question, not a new one.
    const again = body(await run({ tool: 'work__write.a', arguments: { value: 'x' } }));
    assert.equal(again.approvalId, first.approvalId);
    assert.equal(queue.listPending().length, 1);

    assert.ok(queue.approve(first.approvalId).ok);
    const resumed = await run({ tool: 'work__write.a', arguments: { value: 'x' }, waitForApproval: true });
    assert.equal(Boolean(resumed.result.isError), false, JSON.stringify(resumed));
    assert.deepEqual(body(resumed), { ran: 'write.a', value: 'x' });
    assert.equal(queue.get(first.approvalId).status, 'consumed');
    assert.equal(queue.listPending().length, 0, 'no duplicate approval request');
    assert.equal(calls.length, 1);

    // One yes allows one call: a third identical call asks again.
    const third = body(await run({ tool: 'work__write.a', arguments: { value: 'x' } }));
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
    const first = body(await run({ tool: 'work__write.a', arguments: { value: 'x' } }));
    assert.ok(queue.approve(first.approvalId).ok);

    const other = body(await run({ tool: 'work__write.a', arguments: { value: 'y' }, waitForApproval: 1 }));
    assert.equal(other.status, 'approval_required');
    assert.notEqual(other.approvalId, first.approvalId);

    const otherAgent = { ...agent, id: 'ag_other', name: 'Other' };
    const stranger = body(await run({ tool: 'work__write.a', arguments: { value: 'x' } }, { agent: otherAgent }));
    assert.equal(stranger.status, 'approval_required');
    assert.notEqual(stranger.approvalId, first.approvalId);
    assert.equal(queue.get(first.approvalId).status, 'approved', 'the yes of the first agent stays unused');
    assert.equal(calls.length, 0);

    // The old explicit approvalId path still works.
    const explicit = await run({ tool: 'work__write.a', arguments: { value: 'x' }, approvalId: first.approvalId });
    assert.deepEqual(body(explicit), { ran: 'write.a', value: 'x' });
    assert.equal(calls.length, 1);
  } finally {
    await queue.close();
  }
});

test('P0-1: a Guard request never takes a plain yes when Loop finds it by itself', async () => {
  const { run, queue, calls } = fixture();
  try {
    const first = body(await run({ tool: 'work__guarded.write', arguments: { value: 'g' } }));
    assert.equal(first.guard, true);
    const plain = queue.approve(first.approvalId);
    assert.equal(plain.ok, false);
    assert.equal(plain.reason, 'guard');
    const retry = body(await run({ tool: 'work__guarded.write', arguments: { value: 'g' }, waitForApproval: 1 }));
    assert.equal(retry.status, 'approval_required');
    assert.equal(calls.length, 0);
    assert.ok(queue.approve(first.approvalId, null, { ownerConfirmed: true }).ok);
    const ran = await run({ tool: 'work__guarded.write', arguments: { value: 'g' }, waitForApproval: true });
    assert.deepEqual(body(ran), { ran: 'guarded.write', value: 'g' });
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
      { tool: 'work__write.a', arguments: { value: '1' } },
      { tool: 'work__read.record', arguments: { value: '2' } },
      { tool: 'work__write.b', arguments: { value: '3' } },
      { tool: 'work__write.c', arguments: { value: { $from: 'calls[0].output.value' } } },
      { tool: 'work__guarded.write', arguments: { value: '5' } },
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
    assert.match(batch.nextStep, /waitForApproval: true/);
    assert.match(batch.nextStep, /no approvalId is needed/);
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
    const b = body(await run({ tool: 'work__write.b', arguments: { value: 'b' } }));
    assert.ok(queue.approve(b.approvalId).ok);

    const batch = body(await run({ calls: [
      { tool: 'work__write.a', arguments: { value: 'a' } },
      { tool: 'work__write.b', arguments: { value: 'b' } },
      { tool: 'work__write.c', arguments: { value: 'c' } },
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
    const first = body(await run({ tool: 'work__write.a', arguments: { value: 'a' } }));
    assert.ok(queue.deny(first.approvalId).ok);
    const batch = body(await run({ calls: [
      { tool: 'work__write.a', arguments: { value: 'a' }, approvalId: first.approvalId },
      { tool: 'work__write.b', arguments: { value: 'b' } },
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

test('P1-4: one approval in a batch keeps the per-card link and the old hint', async () => {
  const { run, queue } = fixture();
  try {
    const batch = body(await run({ calls: [
      { tool: 'work__write.a', arguments: { value: 'a' } },
      { tool: 'work__read.record', arguments: {} },
    ] }));
    assert.equal(batch.approveUrl, undefined);
    assert.match(batch.results[0].output.approveUrl, /#approvals\?id=apr_/);
    assert.match(batch.nextStep, /Complete the paused call at index 0/);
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

test('P0-2: the sign-in card shows the host and one Open button, and an ended link offers Ask again', async () => {
  const src = await readFile(new URL('../public/connection-popup.js', import.meta.url), 'utf8');
  const start = src.indexOf('function appSignInsHtml(p)');
  const card = src.slice(start, src.indexOf('/* ---------- Accounts:', start));
  assert.match(card, /Opens \$\{host\} \(secure\)/);
  assert.match(card, />\$\{s\.opened \? 'Open again' : 'Open'\}</);
  assert.match(card, /data-cp-app-ask-again/);
  assert.match(card, /<details class="cp-app-addr"><summary>Full address<\/summary>/, 'the full address stays one click away');
  assert.doesNotMatch(card, /Account ID:/);
  assert.match(card, /signInHost\(s\.url\)/, 'only an address that passes the https check gets an Open button');
  assert.match(src, /el\.querySelectorAll\('\[data-cp-app-ask-again\]'\)/);
});

/* ---------- P1-1: Guard approval page ---------- */

test('P1-1: the Guard page names a secret in words, not by its generated key', () => {
  assert.equal(isGeneratedSecretKey('capture_0123456789abcdef0123456789abcdef'), true);
  assert.equal(isGeneratedSecretKey('STRIPE_KEY'), false);
  assert.equal(friendlySecretName({ key: 'capture_0123456789abcdef0123456789abcdef', type: 'payment', label: 'Company Visa' }), 'Company Visa');
  assert.equal(friendlySecretName({ key: 'capture_0123456789abcdef0123456789abcdef', type: 'payment' }), 'a saved payment card');
  assert.equal(friendlySecretName({ key: 'capture_0123456789abcdef0123456789abcdef', type: 'login' }), 'a saved login');
  assert.equal(friendlySecretName({ key: 'capture_0123456789abcdef0123456789abcdef' }), 'a saved secret');
  assert.equal(friendlySecretName({ key: 'STRIPE_KEY', type: 'api_key' }), 'STRIPE_KEY');
});

test('P1-1: the Guard dialog asks for the Vault PIN on this page, and makes one in place when there is none', async () => {
  const src = await readFile(new URL('../public/views/approval-dialog.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /href="#settings\?tab=vault"/, 'no link that drops the approval');
  assert.match(src, /Allow once/);
  assert.match(src, /Create PIN &amp; allow once/);
  assert.match(src, /\/api\/auth\/vault-pin/, 'a new PIN is made without leaving the request');

  const wrong = { code: 'guard_only', error: 'Confirm on the Loop page.' };
  assert.equal(guardApprovalRefusalBody(wrong), wrong);
  const noPin = guardApprovalRefusalBody({ code: 'guard_no_password', error: 'x' });
  assert.equal(noPin.setUpHere, true);
});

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
  assert.equal((await owner('/api/auth/vault-pin', { method: 'POST', body: { next: '246810' } })).status, 200);
  assert.equal((await owner('/api/policies', { method: 'PATCH', body: { tools: { [noteTool]: 'guard' } } })).status, 200);

  const asked = await mcp(base, token, 'loop__run', { tool: noteTool, arguments: { message: 'ux guard' } });
  assert.equal(asked.guard, true);
  assert.match(asked.confirmUrl, /#approvals/);

  const signedOut = await fetch(`${base}/api/approvals/${asked.approvalId}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: '246810' }),
  });
  assert.equal(signedOut.status, 401, 'no owner session, no yes');
  const byAgent = await fetch(`${base}/api/approvals/${asked.approvalId}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ password: '246810' }),
  });
  assert.equal(byAgent.status, 401, 'the key of an agent is no owner session');
  assert.equal((await owner(`/api/approvals/${asked.approvalId}`)).json.approval.status, 'pending');
  const noPin = await owner(`/api/approvals/${asked.approvalId}/approve`, { method: 'POST', body: {} });
  assert.equal(noPin.status, 403);
  assert.equal(noPin.json.code, 'guard_password');
  const ok = await owner(`/api/approvals/${asked.approvalId}/approve`, { method: 'POST', body: { password: '246810' } });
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
  assert.match(first.nextStep, /no approvalId is needed/);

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
