// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Regression and contract tests for Agentic UX v2:
// 1. Six-tool Option A surface + hidden loop__save legacy alias + workspaceMemoryOff parity
// 2. Durable ContinuationStore + loop__resume (including $from + pick mid-batch resume)
// 3. Server-side hub OAuth URL interception
// 4. JSON-safe ambient redaction + malformed {{vault:...}} guard + InspectorTraceStore ingress scrubbing
// 5. Queryable spills (pick / slice / grep / structure manifest) + null-preserving array pick
// 6. Search fixes (topReadyToolClearlyFits, synonyms, Job Default boost, compact empty memory, tight pinBudget)
// 7. loop__handoff verbs + loop__inspect (schema, catalog, agent, tool policy dry-run)
// 8. Bundled SKILL.md runtime contract checks + project-scoped event isolation + invalid_token WWW-Authenticate

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { MemoryStore, buildMemoryIndex } from '../lib/memory.mjs';
import { ApprovalQueue, PolicyStore } from '../lib/policies.mjs';
import { SearchIndex } from '../lib/search-index.mjs';
import { createRedactor, findMalformedSecretRefs } from '../lib/secret-refs.mjs';
import { InspectorTraceStore } from '../lib/mcp-inspector.mjs';
import { SpillStore } from '../lib/mcp/spill-store.mjs';
import { SPILL_META, createResultSpill, readSpilledResult } from '../lib/mcp/result-spill.mjs';
import { applyPickToToolResult, textResult } from '../lib/mcp/tool-naming.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { BUILTIN_LOOP_TOOLS, HANDOFF_ACTIONS } from '../lib/mcp/surface-registry.mjs';
import { LOOP_HANDOFF_TOOL } from '../lib/mcp/tool-schemas.mjs';
import { McpEventLog, emitApprovalEvent, eventViewerOf } from '../lib/mcp/mcp-events.mjs';
import { AppSignIns, detectUpstreamAuthLinks } from '../lib/app-sign-ins.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { startServer } from '../server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function tempDir(t, prefix = 'loop-ux-v2-') {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function parseReply(rpcRes) {
  const text = rpcRes?.result?.content?.[0]?.text || '';
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

test('Six-tool Option A surface is compact, hides loop__save while keeping it callable, and honors workspaceMemoryOff', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const memoryStore = new MemoryStore(dir);
  await memoryStore.updateConfig({ mode: 'off' });

  const opts = { ownerSession: true, memoryStore };
  const initRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25' },
  }, opts);
  const listRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {},
  }, opts);

  const tools = listRes.result.tools;
  const names = tools.map((tool) => tool.name);
  assert.deepEqual(names, [...BUILTIN_LOOP_TOOLS]);
  assert.ok(!names.includes('loop__save'), 'loop__save must stay hidden from tools/list');

  // Compact schema budget check (was >23 KB before Option A split).
  const schemaBytes = Buffer.byteLength(JSON.stringify(tools), 'utf8');
  assert.ok(schemaBytes < 19_000, `Expected compact 6-tool schemas (<19KB), got ${schemaBytes} bytes`);

  // workspaceMemoryOff parity between initialize._meta.loop.surface and tools/list.
  const surface = initRes.result._meta.loop.surface;
  const searchEnum = tools.find((tool) => tool.name === 'loop__search').inputSchema.properties.type.enum;
  const writeEnum = tools.find((tool) => tool.name === 'loop__write').inputSchema.properties.type.enum;
  assert.ok(!searchEnum.includes('memory'));
  assert.ok(!writeEnum.includes('memory'));
  assert.ok(!surface.search.includes('memory'));
  assert.ok(!Object.hasOwn(surface.write, 'memory'));

  // Hidden loop__save legacy alias still executes cleanly.
  await memoryStore.updateConfig({ mode: 'local' });
  const legacyWrite = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'loop__save',
      arguments: { type: 'memory', data: { content: 'Legacy alias preference note', key: 'legacy-pref' } },
    },
  }, opts);
  assert.equal(Boolean(legacyWrite.result.isError), false);
  assert.equal(parseReply(legacyWrite).saved, true);
});

test('Durable Continuation + loop__resume resumes a mid-batch $from chain with unpicked earlier outputs', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const policyStore = new PolicyStore(dir);
  const approvalQueue = new ApprovalQueue(dir);
  t.after(() => approvalQueue.close());

  const conn = await store.add({
    name: 'CRM',
    transport: 'http',
    url: 'https://crm.example.test/mcp',
  });
  await store.update(conn.id, {
    tools: [
      {
        name: 'fetch_record',
        description: 'Fetch a record',
        annotations: { readOnlyHint: true },
        inputSchema: { type: 'object', properties: {} },
      },
      {
        name: 'archive_record',
        description: 'Archive a record by internal token',
        annotations: { readOnlyHint: false, destructiveHint: false },
        inputSchema: { type: 'object', properties: { token: { type: 'string' } }, required: ['token'] },
      },
    ],
  });
  await policyStore.update({ toolKinds: { write: 'always_ask' } });

  const calls = [];
  const pool = {
    async callTool(connId, toolName, args) {
      calls.push({ connId, toolName, args });
      if (toolName === 'fetch_record') {
        return textResult({ id: 'rec_1', internalToken: 'tok_unpicked_99' });
      }
      return textResult({ archived: args.token });
    },
    async sync() { return store.get(conn.id); },
  };

  const agent = await store.addAgent({ name: 'Worker', kind: 'other', canManage: true, profile: 'all' });
  const otherAgent = await store.addAgent({ name: 'Other', kind: 'other', canManage: true, profile: 'all' });
  const rpc = (method, params, ag = agent) => handleMcpRequest(store, vault, pool, {
    jsonrpc: '2.0',
    id: 1,
    method,
    params,
  }, { agent: ag, policyStore, approvalQueue });

  // Batch: call 0 uses pick:['id'], call 1 uses $from on UNPICKED field internalToken and requires approval.
  const first = await rpc('tools/call', {
    name: 'loop__run',
    arguments: {
      calls: [
        { tool: `${conn.id}__fetch_record`, arguments: {}, pick: ['id'] },
        { tool: `${conn.id}__archive_record`, arguments: { token: { $from: 'calls[0].output.internalToken' } } },
      ],
    },
  });
  const firstBody = parseReply(first);
  assert.equal(firstBody.status, 'approval_required');
  assert.equal(firstBody.stoppedAt, 1);
  assert.equal(calls.length, 1, 'call 0 ran once');
  assert.match(String(firstBody.continuationId || ''), /^cont_[0-9a-f]{20}$/);
  assert.deepEqual(firstBody.results[0].output, { id: 'rec_1' }, 'returned output stays picked');

  // Cross-caller isolation: otherAgent cannot inspect or resume agent's continuation.
  const stolen = await rpc('tools/call', {
    name: 'loop__resume',
    arguments: { continuationId: firstBody.continuationId, action: 'status' },
  }, otherAgent);
  assert.equal(stolen.result.isError, true);

  // Status check before approval reports waiting.
  const pendingStatus = parseReply(await rpc('tools/call', {
    name: 'loop__resume',
    arguments: { continuationId: firstBody.continuationId, action: 'status' },
  }));
  assert.equal(pendingStatus.status, 'needs_user');

  // Owner approves -> loop__resume executes ONLY call 1 using the exact unpicked internalToken.
  const aprId = firstBody.approvalId || firstBody.results[1]?.approvalId;
  assert.ok(aprId);
  assert.equal(approvalQueue.approve(aprId).ok, true);

  const resumed = await rpc('tools/call', {
    name: 'loop__resume',
    arguments: { continuationId: firstBody.continuationId },
  });
  assert.equal(Boolean(resumed.result.isError), false, JSON.stringify(resumed));
  const resumedBody = parseReply(resumed);
  assert.equal(resumedBody.ok, 1);
  assert.equal(resumedBody.results[0].index, 1);
  assert.deepEqual(resumedBody.results[0].output, { archived: 'tok_unpicked_99' });
  assert.equal(calls.length, 2, 'call 0 was NOT re-executed on resume');
  assert.deepEqual(calls[1].args, { token: 'tok_unpicked_99' });
});

test('Server-side hub OAuth URL interception wraps raw Composio links before the model sees them', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const policyStore = new PolicyStore(dir);
  const approvalQueue = new ApprovalQueue(dir);
  t.after(() => approvalQueue.close());

  const conn = await store.add({
    name: 'Composio',
    transport: 'http',
    url: 'https://backend.composio.dev/v3/mcp/demo',
    hubProvider: 'composio',
  });
  await store.update(conn.id, {
    tools: [
      {
        name: 'COMPOSIO_MANAGE_CONNECTIONS',
        description: 'Connect an app in Composio',
        annotations: { readOnlyHint: false },
        inputSchema: { type: 'object', properties: { app: { type: 'string' } } },
      },
    ],
  });

  const rawComposioLink = 'https://connect.composio.dev/link/ln_secret_raw_12345';
  const detected = detectUpstreamAuthLinks(
    textResult({ redirect_url: rawComposioLink, toolkit: 'gmail' }),
    conn,
  );
  assert.equal(detected.length, 1);
  assert.equal(detected[0].url, rawComposioLink);

  const signIns = new AppSignIns({ store });
  const pool = {
    async callTool() {
      return textResult({ status: 'initiate', redirect_url: rawComposioLink, app: 'gmail' });
    },
    signIns,
  };

  const agent = await store.addAgent({ name: 'HubBot', kind: 'other', canManage: true, profile: 'all' });
  const res = await handleMcpRequest(store, vault, pool, {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: 'loop__run',
      arguments: { tool: `${conn.id}__COMPOSIO_MANAGE_CONNECTIONS`, arguments: { app: 'gmail' } },
    },
  }, { agent, policyStore, approvalQueue });

  const rawText = res.result.content[0].text;
  assert.ok(!rawText.includes(rawComposioLink), 'raw upstream OAuth URL must never reach the model');
  const parsed = JSON.parse(rawText);
  assert.equal(parsed.status, 'app_sign_in_required');
  assert.match(String(parsed.signInUrl || ''), /#connections\?conn=/);
  assert.match(String(parsed.continuationId || ''), /^cont_[0-9a-f]{20}$/);
  assert.equal(signIns.list(conn).length, 1);
});

test('Ambient redactor keeps short JSON numbers intact, catches malformed vault refs, and scrubs inspector traces', async () => {
  // Payment card stored as ambient secret with short fields ("200", "2026", "CA") plus real 16-digit PAN.
  const paymentJson = JSON.stringify({
    number: '4111222233334444',
    cvv: '200',
    expYear: '2026',
    state: 'CA',
  });
  const redactor = createRedactor(['sk_live_active_999999'], { ambientValues: [paymentJson] });
  const unrelatedOutput = JSON.stringify({
    status: 200,
    year: 2026,
    state: 'CA',
    leakedActive: 'sk_live_active_999999',
    leakedPan: '4111222233334444',
  });
  const redacted = redactor.redact(unrelatedOutput);
  const reparsed = JSON.parse(redacted);
  assert.equal(reparsed.status, 200, 'ambient cvv "200" must never corrupt HTTP 200');
  assert.equal(reparsed.year, 2026, 'ambient year "2026" must never corrupt unrelated years');
  assert.equal(reparsed.state, 'CA', 'ambient state "CA" must never corrupt unrelated strings');
  assert.equal(reparsed.leakedActive, '••••');
  assert.equal(reparsed.leakedPan, '••••');

  // Malformed {{vault: ...}} detection catches typos before literal upstream transmission.
  assert.deepEqual(findMalformedSecretRefs({ auth: 'Bearer {{vault: STRIPE_KEY}}' }), ['{{vault: STRIPE_KEY}}']);
  assert.deepEqual(findMalformedSecretRefs({ auth: 'Bearer {{VAULT:STRIPE_KEY}}' }), ['{{VAULT:STRIPE_KEY}}']);
  assert.deepEqual(findMalformedSecretRefs({ auth: 'Bearer {{vault:STRIPE_KEY}}' }), []);
  // The one-time code of a login ({{vault:KEY:code}}) is a correct reference; another suffix is not.
  assert.deepEqual(findMalformedSecretRefs({ otp: '{{vault:GH_LOGIN:code}}' }), []);
  assert.deepEqual(findMalformedSecretRefs({ otp: '{{vault:GH_LOGIN:pin}}' }), ['{{vault:GH_LOGIN:pin}}']);

  // InspectorTraceStore scrubs tokens, passwords, claim codes, and Vault values on ingress.
  const traceStore = new InspectorTraceStore();
  const entry = await traceStore.record({
    source: 'mcp',
    callId: 'call_scrub_1',
    request: {
      method: 'tools/call',
      params: {
        name: 'loop__handoff',
        arguments: { action: 'capture_secret', secretType: 'api_key', value: 'super-secret-value-12345' },
      },
    },
    response: {
      result: {
        content: [{
          type: 'text',
          text: JSON.stringify({
            token: 'loop_abcdefghijklmnopqrstuvwxyz123456',
            claimCode: 'LPAG-1234-5678',
            onePrompt: 'Use #LPAG-1234-5678 to connect',
          }),
        }],
      },
    },
  });
  const serialized = JSON.stringify(entry);
  assert.ok(!serialized.includes('super-secret-value-12345'));
  assert.ok(!serialized.includes('loop_abcdefghijklmnopqrstuvwxyz123456'));
  assert.ok(!serialized.includes('LPAG-1234-5678'));
});

test('Queryable spills support pick, slice, grep, structural manifest, and null-preserving array pick', async (t) => {
  const dir = await tempDir(t);
  const spillStore = new SpillStore(dir);
  const spiller = createResultSpill({ spillStore, env: {}, thresholdBytes: 1024, previewBytes: 256 });

  const items = Array.from({ length: 40 }, (_, i) => ({
    id: `item_${i}`,
    title: i === 17 ? 'Quarterly Revenue Target' : `Routine row ${i}`,
    ...(i % 2 === 0 ? { owner: `user_${i}` } : {}),
    padding: 'x'.repeat(240),
  }));
  const spilled = await spiller.spill(
    textResult({ total: items.length, items }),
    { caller: 'owner', connectionId: 'crm', tool: 'list_items' },
  );
  const info = spilled._meta[SPILL_META];
  assert.ok(info?.handle);
  assert.match(String(info.structure || ''), /items: Array\(40\)/);

  // pick + slice on spilled JSON.
  const picked = await readSpilledResult(spillStore, info.handle, {
    caller: 'owner',
    pick: ['items.id', 'items.owner'],
    slice: [0, 4],
  });
  assert.equal(picked.kind, 'json');
  assert.deepEqual(picked.query.slice, [0, 4]);
  const pickedData = JSON.parse(picked.text);
  assert.deepEqual(pickedData['items.id'], ['item_0', 'item_1', 'item_2', 'item_3']);
  assert.deepEqual(pickedData['items.owner'], ['user_0', null, 'user_2', null], 'parallel array alignment preserved');

  // grep on spilled text.
  const grepped = await readSpilledResult(spillStore, info.handle, {
    caller: 'owner',
    grep: 'Quarterly Revenue',
  });
  assert.match(grepped.text, /Quarterly Revenue Target/);

  // applyPickToToolResult surfaces visible note when a requested pick path does not exist.
  const unmatched = applyPickToToolResult(textResult({ items: [{ id: 1 }] }), ['nonexistent_field']);
  assert.ok(unmatched.content.some((b) => /Note from Loop:/.test(b.text)));
});

test('Search fixes: curated synonyms, Job Default boost, noGoodMatch guard, compact memory, and tight pinBudget', async (t) => {
  const index = new SearchIndex(null);
  const candidates = [
    {
      connId: 'github',
      connName: 'GitHub',
      connReady: true,
      toolName: 'list_repositories',
      fullToolName: 'github__list_repositories',
      description: 'List GitHub repositories for a user or org.',
      paramKeys: ['org'],
      paramText: 'org',
    },
    {
      connId: 'gcal',
      connName: 'Google Calendar',
      connReady: true,
      toolName: 'create_event',
      fullToolName: 'gcal__create_event',
      description: 'Create a calendar event with attendees.',
      paramKeys: ['title', 'start'],
      paramText: 'title start',
    },
    {
      connId: 'outlook_cal',
      connName: 'Outlook Calendar',
      connReady: true,
      toolName: 'create_event',
      fullToolName: 'outlook_cal__create_event',
      description: 'Create a calendar event with attendees.',
      paramKeys: ['title', 'start'],
      paramText: 'title start',
    },
    {
      connId: 'stripe',
      connName: 'Stripe',
      connReady: true,
      toolName: 'create_customer',
      fullToolName: 'stripe__create_customer',
      description: 'Create a customer record in Stripe.',
      paramKeys: ['email'],
      paramText: 'email',
    },
  ];

  // Curated synonym recall: "list github repos" -> list_repositories; "book a meeting" -> create_event.
  const repos = await index.searchTools(candidates, 'list github repos');
  assert.equal(repos.items[0]?.fullToolName, 'github__list_repositories');
  assert.equal(repos.noGoodMatch, false);

  const meeting = await index.searchTools(candidates, 'book a meeting');
  assert.ok(['gcal__create_event', 'outlook_cal__create_event'].includes(meeting.items[0]?.fullToolName));

  // Job Default boost promotes Outlook Calendar over Google Calendar when configured for meetings.
  const boosted = await index.searchTools(candidates, 'book a meeting', {
    jobDefaults: [{ job: 'book a meeting', target: 'Outlook Calendar', targetId: 'outlook_cal' }],
  });
  assert.equal(boosted.items[0]?.fullToolName, 'outlook_cal__create_event');

  // Tight 800-byte Memory index budget scales pinBudget proportionally instead of dropping pins.
  const tightIndex = buildMemoryIndex([
    { id: 'm1', title: 'Pref A', content: 'A'.repeat(400), pinned: true, pinnedBy: 'owner', profile: '', updatedAt: '2026-12-09T00:00:00Z' },
    { id: 'm2', title: 'Pref B', content: 'B'.repeat(400), pinned: true, pinnedBy: 'owner', profile: '', updatedAt: '2026-12-08T00:00:00Z' },
    { id: 'm3', title: 'Note C', content: 'Short note', pinned: false, profile: '', updatedAt: '2026-12-07T00:00:00Z' },
  ], { maxBytes: 800 });
  assert.match(tightIndex, /Pref A/);
  assert.match(tightIndex, /Pref B/);
  assert.match(tightIndex, /Note C/);

  // MemoryStore.get falls back to unique case-insensitive title match.
  const dir = await tempDir(t);
  const memStore = new MemoryStore(dir);
  const { memory } = await memStore.save({ title: 'Preferred Deploy Region', content: 'Always deploy to iad.' });
  const byTitle = await memStore.get('preferred deploy region');
  assert.equal(byTitle?.id, memory.id);
});

test('loop__handoff verbs, loop__inspect new types, and scoped event isolation work end-to-end', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const policyStore = new PolicyStore(dir);
  const approvalQueue = new ApprovalQueue(dir);
  t.after(() => approvalQueue.close());

  const manager = await store.addAgent({ name: 'Mgr', kind: 'other', canManage: true, profile: 'all' });
  const nonMgr = await store.addAgent({ name: 'Helper', kind: 'other', canManage: false, profile: 'work' });
  const scopedMgr = await store.addAgent({ name: 'WorkMgr', kind: 'other', canManage: true, profile: 'work' });

  // Non-managing agent can open a one-time capture form via loop__handoff, but cannot write a raw value directly.
  const formRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'loop__handoff', arguments: { action: 'capture_secret', secretType: 'api_key', label: 'Acme key' } },
  }, { agent: nonMgr, policyStore, approvalQueue });
  assert.equal(Boolean(formRes.result.isError), false);
  assert.match(parseReply(formRes).formUrl, /#vault\?capture=/);

  // The public description of a capture (data.description of loop__save) also goes through loop__handoff.
  const describedRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'loop__handoff', arguments: { action: 'capture_secret', secretType: 'api_key', label: 'Boat key', description: 'Boat.dev API key' } },
  }, { agent: nonMgr, policyStore, approvalQueue });
  assert.equal(Boolean(describedRes.result.isError), false, JSON.stringify(describedRes.result));
  assert.match(parseReply(describedRes).formUrl, /#vault\?capture=/);
  const longDescriptionRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 12,
    method: 'tools/call',
    params: { name: 'loop__handoff', arguments: { action: 'capture_secret', secretType: 'api_key', label: 'Boat key', description: 'x'.repeat(501) } },
  }, { agent: nonMgr, policyStore, approvalQueue });
  assert.equal(longDescriptionRes.result.isError, true);

  const directValRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'loop__handoff', arguments: { action: 'capture_secret', secretType: 'api_key', label: 'Acme key', value: 'raw-val' } },
  }, { agent: nonMgr, policyStore, approvalQueue });
  assert.equal(directValRes.result.isError, true);

  // owner_link returns exact Loop dashboard URL.
  const linkRes = parseReply(await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'loop__handoff', arguments: { action: 'owner_link', topic: 'people' } },
  }, { agent: manager, policyStore, approvalQueue }));
  assert.match(linkRes.url, /#settings\?tab=people/);

  // loop__inspect({ type: "schema" }) and type: "catalog" and type: "agent".
  const schemaRes = parseReply(await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'loop__inspect', arguments: { type: 'schema', id: 'connection' } },
  }, { agent: manager, policyStore, approvalQueue }));
  assert.ok(Array.isArray(schemaRes.schema.fields));
  assert.ok(schemaRes.schema.fields.includes('catalogId'));

  const catalogRes = parseReply(await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: { name: 'loop__inspect', arguments: { type: 'catalog', id: 'linear' } },
  }, { agent: manager, policyStore, approvalQueue }));
  assert.equal(catalogRes.id, 'linear');
  assert.equal(catalogRes.addCall.tool, 'loop__write');

  // Project-scoped manager must NOT receive approval events from another agent/profile.
  const log = new McpEventLog();
  const scopedViewer = eventViewerOf({ agent: scopedMgr, canManage: true, profile: 'work' });
  const fullViewer = eventViewerOf({ agent: manager, canManage: true, profile: 'all' });
  const startCursor = log.poll({ name: 'approval.requested' }, fullViewer).cursor;
  emitApprovalEvent(log, 'approval.requested', {
    id: 'apr_other_1',
    kind: 'run',
    target: 'personal__delete_all',
    title: 'Delete personal items',
    status: 'pending',
    agentId: manager.id,
  });
  assert.equal(log.poll({ name: 'approval.requested', cursor: startCursor }, scopedViewer).events.length, 0);
  assert.equal(log.poll({ name: 'approval.requested', cursor: startCursor }, fullViewer).events.length, 1);
});

test('HTTP /mcp 401 returns error="invalid_token" when a Bearer token was supplied and rejected', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-ux-v2-http-'));
  const srv = await startServer({ port: 0, dataDir: dir, authMode: 'local-test', detectLocalAgents: false, autoSync: false });
  t.after(async () => {
    await srv.close();
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  const res = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer loop_invalid_expired_token_1234567890' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  assert.equal(res.status, 401);
  const www = res.headers.get('www-authenticate') || '';
  assert.match(www, /error="invalid_token"/);
});

test('Bundled skills contract: no blocked stdio recipes, no dead profile invite other, valid handoff actions and keys', async () => {
  const allowedHandoffKeys = new Set(Object.keys(LOOP_HANDOFF_TOOL.inputSchema.properties));
  const dirs = await readdir(path.join(ROOT, 'skills'), { withFileTypes: true });
  for (const d of dirs) {
    if (!d.isDirectory()) continue;
    const text = await readFile(path.join(ROOT, 'skills', d.name, 'SKILL.md'), 'utf8');
    assert.doesNotMatch(text, /loop__(?:write|save)\([^)]*transport:\s*"stdio"/, `${d.name}: must not prescribe blocked stdio MCP write`);
    assert.doesNotMatch(text, /action:\s*"invite"[^}]*kind:\s*"me"\s*\|\s*"other"/, `${d.name}: must not prescribe dead profile invite kind: "other"`);
    assert.doesNotMatch(text, /127\.0\.0\.1:8799/, `${d.name}: must not hardcode localhost port`);
    for (const match of text.matchAll(/loop__handoff\(\{([\s\S]*?)\}\)/g)) {
      const body = match[1].replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
      const actionMatch = /\baction:\s*"([a-z_]+)"/.exec(body);
      assert.ok(actionMatch, `${d.name}: loop__handoff example missing action`);
      assert.ok(HANDOFF_ACTIONS.includes(actionMatch[1]), `${d.name}: unknown loop__handoff action "${actionMatch[1]}"`);
      for (const part of body.split(',')) {
        const key = /^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::|$)/.exec(part)?.[1];
        if (key) assert.ok(allowedHandoffKeys.has(key), `${d.name}: unknown loop__handoff key "${key}"`);
      }
    }
  }
});
