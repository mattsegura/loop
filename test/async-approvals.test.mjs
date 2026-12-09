import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { ApprovalQueue, canAlwaysAllowAction } from '../lib/policies.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

async function setupServer(t, extraOpts = {}) {
  const dataDir = await mkdtemp(path.join(tmpdir(), 'loop-phase5-'));
  const srv = await startServer({
    port: 0,
    dataDir,
    authMode: 'local-test',
    detectLocalAgents: false,
    ...extraOpts,
  });
  t.after(async () => {
    await srv.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;
  const setupRes = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'phase5-password' }),
  });
  assert.equal(setupRes.status, 200);
  const cookie = (setupRes.headers.get('set-cookie') || '').split(';')[0];
  // Guard needs a Vault PIN of the owner.
  const pinRes = await fetch(`${base}/api/auth/vault-pin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ next: '246810' }),
  });
  assert.equal(pinRes.status, 200);
  // A Connection with a write tool (send_note) that works offline.
  const notes = await startStubTools(t, { tools: ['list_notes', 'send_note'] });
  const notesId = await addStubConnection(base, { Cookie: cookie }, { name: 'Notes', url: notes.url });
  return { dataDir, base, cookie, srv, notesId, sendNote: `${notesId}__send_note` };
}

async function mcpPost(url, token, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

test('Phase 5: ApprovalQueue supports up to 24-hour per-approval TTL and persists across reload', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-apr24h-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const now = 1_700_000_000_000;
  const q1 = new ApprovalQueue({ dir, now: () => now });
  const twentyFourHoursMs = 24 * 60 * 60 * 1000;
  const apr = q1.create({
    kind: 'run',
    target: 'stripe__charge',
    title: 'Charge customer',
    fingerprint: 'fp_24h',
    agentId: 'bot_1',
    ttlMs: twentyFourHoursMs,
  });
  assert.equal(Date.parse(apr.expiresAt) - Date.parse(apr.createdAt), twentyFourHoursMs);
  await q1.close();

  // Reload 12 hours later: still pending and valid!
  const q2 = new ApprovalQueue({ dir, now: () => now + 12 * 60 * 60 * 1000 });
  const reloaded = q2.get(apr.id);
  assert.ok(reloaded);
  assert.equal(reloaded.status, 'pending');
  assert.equal(reloaded.expiresAt, apr.expiresAt);
  await q2.close();
});

test('Phase 5: waitMode: "async" returns approval_required immediately with 24h TTL and resumes after owner approval', async (t) => {
  const { base, cookie, sendNote } = await setupServer(t);
  const ownerHeaders = { 'Content-Type': 'application/json', Cookie: cookie };

  // Set the send_note tool to always_ask
  const polRes = await fetch(`${base}/api/policies`, {
    method: 'PATCH',
    headers: ownerHeaders,
    body: JSON.stringify({ tools: { [sendNote]: 'always_ask' } }),
  });
  assert.equal(polRes.status, 200);

  // Create an autonomous bot with 24-hour approval TTL
  const agentRes = await fetch(`${base}/api/agents`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({ name: 'Async Bot', kind: 'openmausbot', approvalTtlSeconds: 86400 }),
  });
  assert.equal(agentRes.status, 201);
  const { token } = await agentRes.json();

  // Call with waitMode: "async" -> returns immediately with approvalId, approveUrl, expiresAt
  const startMs = Date.now();
  const call1 = await mcpPost(`${base}/mcp`, token, {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: 'loop__run',
      arguments: {
        tool: sendNote,
        arguments: { message: 'Overnight report ready' },
        waitMode: 'async',
      },
    },
  });
  assert.ok(Date.now() - startMs < 5000, 'async waitMode returns immediately');
  const payload1 = JSON.parse(call1.json.result.content[0].text);
  assert.equal(payload1.status, 'approval_required');
  assert.equal(payload1.waitMode, 'async');
  assert.ok(payload1.approvalId);
  assert.ok(payload1.approveUrl);
  assert.ok(Date.parse(payload1.expiresAt) > Date.now() + 23 * 60 * 60 * 1000);

  // Owner approves -> lets bot resume cleanly
  const approveRes = await fetch(`${base}/api/approvals/${payload1.approvalId}/approve`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({}),
  });
  assert.equal(approveRes.status, 200);

  const call2 = await mcpPost(`${base}/mcp`, token, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'loop__run',
      arguments: {
        tool: sendNote,
        arguments: { message: 'Overnight report ready' },
        approvalId: payload1.approvalId,
      },
    },
  });
  assert.equal(call2.json.result.isError, false);
});

test('Phase 5: hostApprovalDelegation: "low_risk_ask" delegates generic write asks but NEVER bypasses Guard, explicit tool rules, or Vault secrets', async (t) => {
  const { base, cookie, sendNote } = await setupServer(t);
  const ownerHeaders = { 'Content-Type': 'application/json', Cookie: cookie };

  // Enable global toolKind.write = always_ask
  await fetch(`${base}/api/policies`, {
    method: 'PATCH',
    headers: ownerHeaders,
    body: JSON.stringify({ toolKinds: { write: 'always_ask' } }),
  });

  // Create a Vault payment secret and share it with the agent
  await fetch(`${base}/api/vault`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({ key: 'CORP_CARD', value: '4242-secret-card', type: 'payment' }),
  });

  // Create an agent with hostApprovalDelegation: 'low_risk_ask'
  const agentRes = await fetch(`${base}/api/agents`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({
      name: 'Sentinel Host',
      kind: 'meta-muse',
      hostApprovalDelegation: 'low_risk_ask',
      secrets: ['CORP_CARD'],
    }),
  });
  assert.equal(agentRes.status, 201);
  const { token } = await agentRes.json();

  // 1. Generic toolKind:write ask on a non-secret tool (send_note) IS delegated and succeeds
  const delegatedCall = await mcpPost(`${base}/mcp`, token, {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: 'loop__run',
      arguments: { tool: sendNote, arguments: { message: 'Low-risk delegated note' } },
    },
  });
  assert.equal(delegatedCall.json.result.isError, false, 'generic low-risk write ask delegated to host');

  // 2. Passing a Vault payment secret STILL requires approval (NEVER delegated!)
  const secretCall = await mcpPost(`${base}/mcp`, token, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'loop__run',
      arguments: { tool: sendNote, arguments: { message: 'Card {{vault:CORP_CARD}}' } },
    },
  });
  const secretPayload = JSON.parse(secretCall.json.result.content[0].text);
  assert.equal(secretPayload.status, 'approval_required', 'Vault secret call is NEVER delegated');

  // 3. Explicit tool rule or Guard STILL requires approval (NEVER delegated!)
  await fetch(`${base}/api/policies`, {
    method: 'PATCH',
    headers: ownerHeaders,
    body: JSON.stringify({ tools: { [sendNote]: 'guard' } }),
  });
  const guardCall = await mcpPost(`${base}/mcp`, token, {
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'loop__run',
      arguments: { tool: sendNote, arguments: { message: 'Guarded action' } },
    },
  });
  const guardPayload = JSON.parse(guardCall.json.result.content[0].text);
  assert.equal(guardPayload.status, 'approval_required', 'Guard is NEVER delegated');
  assert.equal(guardPayload.guard, true);
});

test('approval queue collapses to one link when >2 approvals are pending, cleans delete destinations, supports decide-all (skipping Guard), and always-allows delete action', async (t) => {
  const { base, cookie, sendNote } = await setupServer(t);
  const ownerHeaders = { 'Content-Type': 'application/json', Cookie: cookie };

  // Unit check: canAlwaysAllowAction strictly allowlists non-Guard delete only.
  assert.equal(canAlwaysAllowAction({ kind: 'save', detail: { rule: 'action:delete' } }), true);
  assert.equal(canAlwaysAllowAction({ kind: 'save', detail: { rule: 'action:organize' } }), false);
  assert.equal(canAlwaysAllowAction({ kind: 'save', detail: { rule: 'action:cleanup' } }), false);
  assert.equal(canAlwaysAllowAction({ kind: 'save', guard: true, detail: { rule: 'action:delete' } }), false);
  assert.equal(canAlwaysAllowAction({ kind: 'save', detail: { rule: 'action:add_local' } }), false);
  assert.equal(canAlwaysAllowAction({ kind: 'save', detail: { rule: 'action:repoint' } }), false);
  assert.equal(canAlwaysAllowAction({ kind: 'save', detail: { rule: 'action:schedule_tool' } }), false);
  assert.equal(canAlwaysAllowAction({ kind: 'run', detail: { rule: 'vaultType:payment' } }), false);

  // Add 3 cloud connections + 1 local stdio connection so we can test delete approval formatting & >2 link collapsing.
  for (const conn of [
    { name: 'mobbin', transport: 'http', url: 'https://api.mobbin.com/mcp' },
    { name: 'LangSmith', transport: 'http', url: 'https://api.smith.langchain.com/mcp' },
    { name: 'aws-mcp', transport: 'stdio', command: '/Users/devuser/.local/bin/uvx', args: ['mcp-proxy-for-aws@1.6.4', 'https://aws-mcp.us-east-1.api.aws/mcp'] },
    { name: 'extra-conn', transport: 'http', url: 'https://api.example.com/mcp' },
  ]) {
    const addRes = await fetch(`${base}/api/mcps`, {
      method: 'POST',
      headers: ownerHeaders,
      body: JSON.stringify(conn),
    });
    assert.equal(addRes.status, 201);
  }

  const agRes = await fetch(`${base}/api/agents`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({ name: 'MausBot', kind: 'openmausbot', canManage: true }),
  });
  assert.equal(agRes.status, 201);
  const { token } = await agRes.json();

  const deleteConn = async (rpcId, connName) => {
    const res = await mcpPost(`${base}/mcp`, token, {
      jsonrpc: '2.0',
      id: rpcId,
      method: 'tools/call',
      params: { name: 'loop__save', arguments: { type: 'connection', action: 'delete', id: connName } },
    });
    return JSON.parse(res.json.result.content[0].text);
  };

  // 1st and 2nd pending approvals keep their specific per-approval link and clean destination.
  const del1 = await deleteConn(1, 'mobbin');
  assert.equal(del1.status, 'approval_required');
  assert.equal(del1.destination, 'api.mobbin.com');
  assert.ok(del1.approveUrl.endsWith(`#approvals?id=${del1.approvalId}`));
  assert.equal(del1.pendingCount, undefined);

  const del2 = await deleteConn(2, 'LangSmith');
  assert.equal(del2.status, 'approval_required');
  assert.equal(del2.destination, 'api.smith.langchain.com');
  assert.ok(del2.approveUrl.endsWith(`#approvals?id=${del2.approvalId}`));

  // 3rd pending approval (> 2) switches to ONE single #approvals link and never leaks /Users/... local command lines.
  const del3 = await deleteConn(3, 'aws-mcp');
  assert.equal(del3.status, 'approval_required');
  assert.equal(del3.destination, 'Local tool on this computer');
  assert.doesNotMatch(del3.destination, /\/Users\//);
  assert.equal(del3.pendingCount, 3);
  assert.ok(del3.approveUrl.endsWith('#approvals'), `expected single queue URL, got ${del3.approveUrl}`);
  assert.match(del3.nextStep, /one page|do not send separate links/i);
  assert.match(del3.nextStep, /ids: \[\.\.\.\]/);

  // Add a Guarded tool approval so we verify decide-all skips Guard items!
  await fetch(`${base}/api/policies`, {
    method: 'PATCH',
    headers: ownerHeaders,
    body: JSON.stringify({ tools: { [sendNote]: 'guard' } }),
  });
  const guardRes = await mcpPost(`${base}/mcp`, token, {
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'loop__run', arguments: { tool: sendNote, arguments: { message: 'guarded' } } },
  });
  const guardApr = JSON.parse(guardRes.json.result.content[0].text);
  assert.equal(guardApr.guard, true);

  // decide-all approves only the non-Guard items and skips Guard.
  const bulkRes = await fetch(`${base}/api/approvals/decide-all`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({ decision: 'approve', ids: [del1.approvalId, del2.approvalId, guardApr.approvalId] }),
  });
  assert.equal(bulkRes.status, 200);
  const bulkJson = await bulkRes.json();
  assert.equal(bulkJson.count, 2);
  assert.equal(bulkJson.skippedGuard, 1);
  assert.deepEqual(bulkJson.decidedIds.sort(), [del1.approvalId, del2.approvalId].sort());

  // Re-open 2 pending deletes (del3 is still pending, plus extra-conn), then click "Always allow deletes" (alwaysAllow: 'action').
  const del4 = await deleteConn(5, 'extra-conn');
  assert.equal(del4.status, 'approval_required');
  const alwaysRes = await fetch(`${base}/api/approvals/${encodeURIComponent(del3.approvalId)}/approve`, {
    method: 'POST',
    headers: ownerHeaders,
    body: JSON.stringify({ alwaysAllow: 'action' }),
  });
  assert.equal(alwaysRes.status, 200);
  const alwaysJson = await alwaysRes.json();
  assert.equal(alwaysJson.alwaysAllowed, true);
  assert.equal(alwaysJson.scope, 'action');
  assert.equal(alwaysJson.action, 'delete');
  assert.equal(alwaysJson.alsoApproved, 1, 'other pending action:delete approval should auto-approve too');
  assert.deepEqual(alwaysJson.alsoApprovedIds, [del4.approvalId]);

  // Guard item must STILL be pending after alwaysAllow:'action'!
  const afterPending = await (await fetch(`${base}/api/approvals`, { headers: ownerHeaders })).json();
  assert.deepEqual(afterPending.pending.map((p) => p.id), [guardApr.approvalId]);

  // Next delete now runs immediately in Auto mode without asking!
  const autoDelete = await deleteConn(6, 'extra-conn');
  assert.equal(autoDelete.deleted, true);
});
