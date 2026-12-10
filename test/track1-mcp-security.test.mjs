// Track 1 of the audit fixes: names of Vault items (A3, A4, A5, A12), one contract for credential forms, typed answers
// about an approval (A7), the owner-session allow list (A1), a parallel batch that can ask (A8), keys of loop__run
// (A9, A10) and a batch of saves that stops (A10).

import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startServer } from '../server.mjs';
import { Vault } from '../lib/vault.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import {
  describeSecretRefs,
  normalizeVaultLabel,
  savedKeysPhrase,
  secretNamesText,
  vaultItemDisplayName,
} from '../lib/vault-labels.mjs';
import { clientAnswerIsOwners, enforceApproval, ownerSessionMaySkipAsk } from '../lib/mcp/execution-gateway.mjs';
import { approvalStateOf, detectBatchPause, APPROVAL_STATE } from '../lib/mcp/tool-naming.mjs';
import { runKeyTypo } from '../lib/mcp/handlers/run.mjs';
import { isModelActor, mcpActor } from '../lib/mcp/access-control.mjs';

/* ---------------- names of Vault items ---------------- */

test('A12: a label is kept in the characters of a label, and Loop says when it changed it', () => {
  assert.deepEqual(normalizeVaultLabel('Boat.dev API key'), { label: 'Boat.dev API key', adjusted: false });
  assert.deepEqual(normalizeVaultLabel('Boat: dev key (prod/staging)'), { label: 'Boat dev key (prod staging)', adjusted: true });
  assert.deepEqual(normalizeVaultLabel('Clé de Matt’s compte'), { label: 'Cle de Matts compte', adjusted: true });
  assert.deepEqual(normalizeVaultLabel('  -- GitHub token  '), { label: 'GitHub token', adjusted: true });
  assert.deepEqual(normalizeVaultLabel(''), { label: 'Credential', adjusted: false });
  assert.equal(normalizeVaultLabel('x'.repeat(200)).label.length, 64);
  // A label that is the secret never becomes a label.
  assert.deepEqual(normalizeVaultLabel('sk-live-abcdefghijklmnopqrstuvwxyz0123456789'), { label: 'Credential', adjusted: true });
  assert.deepEqual(normalizeVaultLabel('key for hunter2hunter2', { value: 'hunter2hunter2' }), { label: 'Credential', adjusted: true });
});

test('A3: a person reads the label of an item, never a capture key', async (t) => {
  const capture = 'capture_0123456789abcdef0123456789abcdef';
  assert.equal(vaultItemDisplayName({ description: 'Boat.dev API key', type: 'api_key' }, capture), 'Boat.dev API key');
  assert.equal(vaultItemDisplayName({ description: 'Credential', type: 'api_key' }, capture), 'a saved API key');
  assert.equal(vaultItemDisplayName({ type: 'login' }, capture), 'a saved login');
  assert.equal(vaultItemDisplayName(null, 'GITHUB_TOKEN'), 'GITHUB_TOKEN');
  assert.equal(vaultItemDisplayName(null, capture), 'a saved key');
  assert.equal(secretNamesText([{ label: 'A' }, { label: 'B' }, { label: 'a saved key' }]), '"A", "B" and a saved key');
  assert.equal(savedKeysPhrase([{ label: 'Boat.dev API key' }]), 'The saved key "Boat.dev API key"');
  assert.equal(savedKeysPhrase(['a saved API key']), 'A saved API key');

  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-labels-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  const vault = new Vault(dir);
  const receipt = await vault.capture('synthetic-label-value-123', { label: 'Boat.dev API key', type: 'api_key', profile: 'all' });
  const described = await describeSecretRefs(vault, [receipt.key, 'NOT_THERE']);
  assert.deepEqual(described, [
    { key: receipt.key, label: 'Boat.dev API key', type: 'api_key' },
    { key: 'NOT_THERE', label: 'NOT_THERE' },
  ]);
});

/* ---------------- approvals: typed answers and the owner-session allow list ---------------- */

test('A7: each answer about an approval has its own state; only a request that waits has a link', async () => {
  const cases = [
    ['expired', 'approval_expired', false],
    ['not_found', 'approval_expired', false],
    ['consumed', 'approval_used', false],
    ['mismatch', 'approval_mismatch', false],
    ['forbidden', 'approval_mismatch', false],
    ['guard', 'approval_mismatch', false],
    ['unavailable', 'approval_retry', true],
    ['denied', 'approval_denied', false],
  ];
  for (const [code, state, retryable] of cases) {
    const queue = {
      listPending: () => [],
      consume: () => ({ ok: false, status: code, error: `code ${code}` }),
    };
    const res = await enforceApproval({
      approvalQueue: queue,
      evalRes: { decision: 'always_ask', reason: 'Asks.', source: 'connection:x' },
      kind: 'tool',
      target: 'x__send',
      title: 'Send',
      detail: {},
      fingerprint: 'fp',
      approvalId: 'apr_123',
      access: { agent: { id: 'a1', name: 'Agent' }, dashboardUrl: 'http://127.0.0.1:1' },
      record: () => {},
    });
    const body = JSON.parse(res.content[0].text);
    assert.equal(body.state, state, code);
    assert.equal(body.status, state, code);
    assert.equal(body.retryable, retryable, code);
    assert.equal(body.approveUrl, undefined, `${code}: no link for a request that is over`);
    assert.equal(res.isError, true, code);
    assert.equal(res[APPROVAL_STATE].status, code);
    assert.equal(detectBatchPause(res, true).status, state);
    if (state === 'approval_retry') assert.match(body.nextStep, /again with the exact same arguments plus approvalId: "apr_123"/);
    else if (state === 'approval_denied') assert.match(body.nextStep, /Stop; do not retry/);
    else assert.match(body.nextStep, /Do not reuse its ID|exact approved arguments/);
  }
  assert.deepEqual(approvalStateOf('pending'), { status: 'approval_required', state: 'approval_pending', retryable: true });
});

test('A1: only routine Library saves of the Loop Specialist skip the card; every new or sensitive kind asks', () => {
  const access = { ownerSession: true };
  const ask = (source, extra = {}) => ({ decision: 'always_ask', reason: 'r', source, ...extra });
  assert.equal(ownerSessionMaySkipAsk({ access, evalRes: ask('default'), kind: 'save', target: 'memory:save' }), true);
  assert.equal(ownerSessionMaySkipAsk({ access, evalRes: ask('action:delete'), kind: 'save', target: 'memory:delete:m1', detail: { type: 'memory' } }), true);
  for (const [source, target, detail] of [
    ['action:secret_destination', 'connection:secret_destination', { type: 'connection' }],
    ['action:repoint', 'connection:repoint:c1', { type: 'connection' }],
    ['action:add_local', 'connection:add_local', { type: 'connection' }],
    ['default', 'connection:save', { type: 'connection' }],
    ['default', 'agent:invite', { type: 'agent' }],
    ['vaultType:payment', 'api_key:save', { type: 'api_key' }],
    ['action:share', 'memory:share', { type: 'memory' }],
    ['action:something_new', 'memory:save', { type: 'memory' }],
    ['default', 'memory:save', { type: 'login' }],
  ]) {
    assert.equal(ownerSessionMaySkipAsk({ access, evalRes: ask(source), kind: 'save', target, detail }), false, `${source} ${target}`);
  }
  assert.equal(ownerSessionMaySkipAsk({ access, evalRes: ask('default', { guard: true }), kind: 'save', target: 'memory:save' }), false, 'Guard always asks');
  assert.equal(ownerSessionMaySkipAsk({ access, evalRes: ask('default'), kind: 'tool', target: 'x__send' }), false, 'a tool call always asks');
  assert.equal(ownerSessionMaySkipAsk({ access: { ownerSession: false }, evalRes: ask('default'), kind: 'save', target: 'memory:save' }), false);

  // The Specialist and an agent are models; the dashboard and a keyless local app are not.
  assert.equal(isModelActor(mcpActor({ ownerSession: true, agent: { id: 'loop_specialist', name: 'Loop Specialist' } })), true);
  assert.equal(isModelActor(mcpActor({ agent: { id: 'a1', name: 'A' }, secrets: [], profile: 'all' })), true);
  assert.equal(isModelActor(mcpActor({})), false);
  assert.equal(isModelActor({ kind: 'owner' }), false);
});

test('A2: a form answer in an app counts as the owner\'s only for an app that the owner trusts', () => {
  assert.equal(clientAnswerIsOwners({ agent: { id: 'a1' } }), false);
  assert.equal(clientAnswerIsOwners({ agent: { id: 'a1', hostApprovalDelegation: 'none' } }), false);
  assert.equal(clientAnswerIsOwners({ agent: { id: 'a1', hostApprovalDelegation: 'low_risk_ask' } }), true);
  assert.equal(clientAnswerIsOwners({ ownerSession: true, agent: { id: 'loop_specialist' } }), false, 'the Specialist never approves for the owner');
  assert.equal(clientAnswerIsOwners({ agent: null }), true, 'the owner\'s own keyless app');
  assert.equal(clientAnswerIsOwners({ agent: { id: 'a1' }, elicitAnswerTrusted: true }), true, 'the dashboard inspector');
});

test('A9: a key of loop__run in other letters is a typo', () => {
  assert.deepEqual(runKeyTypo({ tool: 'x', operationID: 'op' }), { key: 'operationID', runKey: 'operationId' });
  assert.deepEqual(runKeyTypo({ tool: 'x', approval_id: 'apr' }), { key: 'approval_id', runKey: 'approvalId' });
  assert.deepEqual(runKeyTypo({ tool: 'x', WaitForApproval: true }), { key: 'WaitForApproval', runKey: 'waitForApproval' });
  assert.equal(runKeyTypo({ tool: 'x', actor: 'Scout', approvalId: 'a' }), null);
  assert.equal(runKeyTypo({ tool: 'x', path: '/a' }), null);
});

/* ---------------- end to end ---------------- */

function request(port, route, { method, headers = {}, body } = {}) {
  const payload = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: route,
      method: method || (payload === null ? 'GET' : 'POST'),
      headers: { ...(payload === null ? {} : { 'Content-Type': 'application/json' }), Accept: 'application/json', ...headers },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function loopWithApi(t) {
  const hits = [];
  const upstream = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { upstream.closeAllConnections?.(); upstream.close(r); }));

  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-track1-'));
  const srv = await startServer({ port: 0, dataDir: dir, home: dir, authMode: 'local-test', autoSync: false, detectLocalAgents: false });
  t.after(async () => {
    await srv.close();
    await rm(dir, { recursive: true, force: true });
  });
  const setup = await request(srv.port, '/api/auth/setup', { body: { password: 'track1-test-password' } });
  const cookie = String([].concat(setup.headers['set-cookie'])[0] || '').split(';')[0];
  const owner = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...opts.headers } });

  const added = await owner('/api/mcps', { body: { name: 'Boat', transport: 'rest', url: `http://127.0.0.1:${upstream.address().port}/api` } });
  assert.equal(added.status, 201, added.text);
  const connId = added.json.mcp.id;
  hits.length = 0;

  const agent = async (name) => {
    const made = await owner('/api/agents', { body: { name, kind: 'other', profile: 'all', canManage: true } });
    assert.equal(made.status, 201, made.text);
    return made.json;
  };
  const call = async (token, name, args) => {
    const res = await request(srv.port, '/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
    });
    assert.equal(res.status, 200, res.text);
    const result = res.json.result;
    let body = result.content?.[0]?.text || '';
    try { body = JSON.parse(body); } catch { /* text */ }
    return { result, body, isError: result.isError === true };
  };
  return { srv, owner, connId, hits, agent, call };
}

test('A4, A5: capture without a value gives a form receipt; a key whose form waits gives the link again', async (t) => {
  const { owner, connId, hits, agent, call } = await loopWithApi(t);
  const a = await agent('Asker');
  const b = await agent('Other');

  // Legacy loop__request_credential points cleanly to loop__handoff capture_secret.
  const retired = await call(a.token, 'loop__request_credential', { kind: 'api_key', purpose: 'Boat.dev API key (work)' });
  assert.equal(retired.isError, true);
  assert.match(retired.body, /loop__handoff/);

  const viaRequest = await call(a.token, 'loop__save', { type: 'api_key', action: 'capture', id: 'Boat.dev API key (work)' });
  const viaCapture = await call(a.token, 'loop__save', { type: 'api_key', action: 'capture', id: 'Boat: staging key' });
  for (const { result, body } of [viaRequest, viaCapture]) {
    assert.equal(result.isError, false, JSON.stringify(body));
    assert.equal(body.saved, false);
    assert.equal(body.status, 'input_required');
    // A labelled form gets a Loop-made key that reads as its label (R3-E P2-11).
    assert.match(body.key, /^capture_boat_[a-z0-9_]*_[0-9a-f]{16}$/);
    assert.equal(body.use, `{{vault:${body.key}}}`);
    assert.match(body.formUrl, /#vault\?capture=[a-f0-9]{48}$/);
    assert.ok(Date.parse(body.expiresAt) > Date.now() + 23 * 3_600_000);
    assert.equal(body.expiresInHours, 24);
  }
  assert.equal(viaRequest.body.label, 'Boat.dev API key (work)');
  assert.equal(viaRequest.body.labelAdjusted, undefined);
  assert.equal(viaCapture.body.label, 'Boat staging key');
  assert.equal(viaCapture.body.labelAdjusted, true);

  // The agent uses the key before the user filled in the form: the call stops, and the link comes again.
  const early = await call(a.token, 'loop__run', {
    tool: `${connId}__rest_read`,
    arguments: { path: '/me', headers: { 'X-Api-Key': viaRequest.body.use } },
  });
  assert.equal(early.isError, true);
  assert.equal(early.body.code, 'VAULT_FORM_WAITING');
  assert.equal(early.body.retryable, true);
  assert.equal(early.body.details.formUrl, viaRequest.body.formUrl);
  assert.deepEqual(early.body.details.keys, [viaRequest.body.key]);
  assert.match(early.body.message, /has not filled in the Loop form for "Boat\.dev API key \(work\)" yet/);
  assert.doesNotMatch(early.body.message, /capture_/);
  assert.deepEqual(hits, [], 'nothing went to the API');
  // The same for a connection that names the key.
  const earlyConn = await call(a.token, 'loop__save', {
    type: 'connection',
    data: { name: 'Boat keyed', transport: 'rest', url: 'https://boat.example.com/v1', headers: { 'X-Api-Key': viaRequest.body.use } },
  });
  assert.equal(earlyConn.isError, true);
  assert.equal(earlyConn.body.code, 'VAULT_FORM_WAITING', JSON.stringify(earlyConn.body));
  assert.equal(earlyConn.body.details.formUrl, viaRequest.body.formUrl);

  // Another agent learns nothing about the form of the first one.
  const other = await call(b.token, 'loop__run', {
    tool: `${connId}__rest_read`,
    arguments: { path: '/me', headers: { 'X-Api-Key': viaRequest.body.use } },
  });
  assert.equal(other.isError, true);
  assert.equal(other.body.code, 'SECRET_NOT_SHARED');
  assert.equal(other.body.details?.formUrl, undefined);
  assert.doesNotMatch(JSON.stringify(other.body), /#vault\?capture=/);

  // A3: a key that the owner did not share is named by its label; the key stays in the machine fields.
  assert.equal((await owner('/api/vault', { body: { key: 'STRIPE_LIVE', value: 'synthetic-stripe-value-123456', type: 'api_key', description: 'Stripe live key' } })).status, 201);
  const notShared = await call(a.token, 'loop__run', {
    tool: `${connId}__rest_read`,
    arguments: { path: '/me', headers: { 'X-Api-Key': '{{vault:STRIPE_LIVE}}' } },
  });
  assert.equal(notShared.body.code, 'SECRET_NOT_SHARED');
  assert.match(notShared.body.message, /The saved key "Stripe live key" has not been shared with this agent/);
  assert.deepEqual(notShared.body.details.keys, ['STRIPE_LIVE']);
  assert.deepEqual(notShared.body.details.items, [{ key: 'STRIPE_LIVE', label: 'Stripe live key' }]);
});

test('A8, A9, A10: a parallel batch that can ask runs in order and opens one request; loop__run refuses typos and unknown keys', async (t) => {
  const { owner, connId, hits, agent, call } = await loopWithApi(t);
  const a = await agent('Runner');

  // Only reads: they run in parallel.
  const reads = await call(a.token, 'loop__run', {
    parallel: true,
    calls: [
      { tool: `${connId}__rest_read`, arguments: { path: '/a' } },
      { tool: `${connId}__rest_read`, arguments: { path: '/b' } },
    ],
  });
  assert.equal(reads.body.ok, 2, JSON.stringify(reads.body));
  assert.equal(reads.body.ranInOrder, undefined);

  // One call asks the owner: the batch runs in order, stops there, and opens one request.
  assert.equal((await owner('/api/policies', { method: 'PATCH', body: { tools: { [`${connId}__rest_write`]: 'always_ask' } } })).status, 200);
  hits.length = 0;
  const mixed = await call(a.token, 'loop__run', {
    parallel: true,
    calls: [
      { tool: `${connId}__rest_read`, arguments: { path: '/first' } },
      { tool: `${connId}__rest_write`, arguments: { method: 'POST', path: '/charge', body: { amount: 1 } } },
      { tool: `${connId}__rest_write`, arguments: { method: 'POST', path: '/charge', body: { amount: 2 } } },
      { tool: `${connId}__rest_read`, arguments: { path: '/last' } },
    ],
  });
  const batch = mixed.body;
  assert.equal(batch.ranInOrder, true, JSON.stringify(batch));
  assert.match(batch.note, /one at a time, not in parallel, because call 1 needs the owner's approval/);
  assert.equal(batch.status, 'approval_required');
  assert.equal(batch.stoppedAt, 1);
  assert.deepEqual(batch.skippedIndexes, [3]);
  assert.equal(batch.pendingApprovals, 2);
  assert.match(batch.nextStep, /2 approvals for this batch wait in Loop/);
  assert.deepEqual(hits, ['GET /api/first'], 'the calls after the paused call did not run');
  const queue = await owner('/api/approvals');
  assert.equal(queue.json.pending.length, 2, 'batch collected both approval requests up front without running later writes');

  // The owner denies it: the same call with the approval is a typed "denied", and a batch says not to retry it.
  const approvalId = batch.results[1].output.approvalId;
  assert.ok(approvalId, JSON.stringify(batch.results[1]));
  assert.equal((await owner(`/api/approvals/${approvalId}/deny`, { method: 'POST' })).status, 200);
  const denied = await call(a.token, 'loop__run', {
    calls: [
      { tool: `${connId}__rest_write`, arguments: { method: 'POST', path: '/charge', body: { amount: 1 } }, approvalId },
      { tool: `${connId}__rest_read`, arguments: { path: '/after' } },
    ],
  });
  assert.equal(denied.body.status, 'approval_denied', JSON.stringify(denied.body));
  assert.equal(denied.body.results[0].output.state, 'approval_denied');
  assert.equal(denied.body.results[0].output.approveUrl, undefined);
  assert.match(denied.body.nextStep, /The owner denied call 0\. Do not retry it/);
  assert.equal(denied.body.results[1].reason, 'Skipped because the owner denied an earlier call.');

  // A9: typos of the keys of loop__run.
  const typo = await call(a.token, 'loop__run', { tool: `${connId}__rest_read`, arguments: { path: '/x' }, approvalID: 'apr_1' });
  assert.equal(typo.isError, true);
  // Since the built-in argument validator (6d90164), a typo is a structured INVALID_INPUT that keeps the suggestion.
  assert.equal(typo.body.code, 'INVALID_INPUT');
  assert.match(typo.body.message, /loop__run has no key "approvalID"\. Did you mean "approvalId"\?/);
  const flatTypo = await call(a.token, 'loop__run', { tool: `${connId}__rest_read`, path: '/x', operationID: 'op-1' });
  assert.equal(flatTypo.isError, true);
  assert.match(flatTypo.body, /Did you mean "operationId"\?/);
  const batchTypo = await call(a.token, 'loop__run', { calls: [{ tool: `${connId}__rest_read`, arguments: { path: '/x' } }], stopOnErorr: true, StopOnError: true });
  assert.equal(batchTypo.isError, true);
  assert.equal(batchTypo.body.code, 'INVALID_INPUT');
  assert.match(batchTypo.body.message, /Did you mean "stopOnError"\?/);
  // A10: a key that is neither a key of loop__run nor an argument of the tool.
  hits.length = 0;
  const unknown = await call(a.token, 'loop__run', { tool: `${connId}__rest_read`, path: '/x', bogus: 1 });
  assert.equal(unknown.isError, true);
  assert.match(unknown.body, /does not know the key "bogus"/);
  assert.deepEqual(hits, []);
  // actor is a key of loop__run: it is not sent to the tool.
  const withActor = await call(a.token, 'loop__run', { tool: `${connId}__rest_read`, path: '/flat', actor: 'Scout' });
  assert.equal(withActor.isError, false, JSON.stringify(withActor.body));
  assert.deepEqual(hits, ['GET /api/flat']);
});

test('A10: a batch of saves that waits for the owner gives skippedIndexes and a nextStep', async (t) => {
  const { owner, agent, call } = await loopWithApi(t);
  const a = await agent('Saver');
  assert.equal((await owner('/api/policies', { method: 'PATCH', body: { actions: { save: 'always_ask' } } })).status, 200);
  const res = await call(a.token, 'loop__save', {
    items: [
      { type: 'api_key', action: 'save', data: { key: 'BATCH_KEY_1', value: 'batch-val-1' } },
      { type: 'api_key', action: 'save', data: { key: 'BATCH_KEY_2', value: 'batch-val-2' } },
      { type: 'api_key', action: 'save', data: { key: 'BATCH_KEY_3', value: 'batch-val-3' } },
    ],
  });
  const body = res.body;
  assert.equal(body.stoppedAt, 0, JSON.stringify(body));
  assert.equal(body.stopReason, 'approval_required');
  assert.equal(body.paused, 1);
  assert.deepEqual(body.skippedIndexes, [1, 2]);
  assert.equal(body.results[0].status, 'approval_required');
  // Vault values are never kept in a continuation (needsFreshWriteInput, 4c9d05b): no continuationId, and the
  // agent shares the owner's link, then sends the items from the paused one again with the values.
  assert.equal(body.continuationId, undefined);
  assert.match(body.nextStep, /share approveUrl once/);
  assert.match(body.nextStep, /resubmit items starting at index 0 with fresh Vault input/);
  assert.doesNotMatch(JSON.stringify(body), /batch-val-/, 'the batch answer never echoes a Vault value');
  assert.ok(body.approveUrl);
  assert.equal(body.approvalId, body.results[0].result.approvalId);

  // The owner denies it: the same item with the approval is a typed "denied", not a pause.
  const approvalId = body.results[0].result.approvalId;
  assert.equal((await owner(`/api/approvals/${approvalId}/deny`, { method: 'POST' })).status, 200);
  const again = await call(a.token, 'loop__save', {
    items: [
      { type: 'api_key', action: 'save', data: { key: 'BATCH_KEY_1', value: 'batch-val-1' }, approvalId },
      { type: 'api_key', action: 'save', data: { key: 'BATCH_KEY_2', value: 'batch-val-2' } },
    ],
  });
  assert.equal(again.body.stopReason, 'approval_denied', JSON.stringify(again.body));
  assert.equal(again.body.paused, 0);
  assert.equal(again.body.failed, 1);
  assert.deepEqual(again.body.skippedIndexes, [1]);
  assert.match(again.body.nextStep, /The owner denied item 0\. Do not retry it/);
});
