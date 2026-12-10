// R3-E: a memory search with no hit, connection rows of an app that waits for the owner, counts that add up, the Vault
// link of a search, and the `profiles` key of skill rows.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { ActivityLog } from '../lib/activity.mjs';
import { resolveAccess } from '../lib/mcp/access-control.mjs';
import { handleSearch, vaultKeyAsked } from '../lib/mcp/handlers/search.mjs';
import { searchStatus } from '../lib/mcp/handlers/status.mjs';
import { MemoryStore } from '../lib/memory.mjs';
import { connectionRow, memoryMissIndex, overviewConnectionRow, skillRow } from '../lib/search-rows.mjs';
import { LoopStore } from '../lib/store.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { CAPTURE_KEY_RE } from '../lib/vault-intake.mjs';
import { Vault, captureKeySlug } from '../lib/vault.mjs';
import { openCredentialForm } from '../lib/mcp/credential-form.mjs';

const DASH = 'https://useloop.sh/';
const parse = (res) => JSON.parse(res.content[0].text);

function tempDir(t, name) {
  const dir = mkdtempSync(path.join(os.tmpdir(), `loop-r3e-${name}-`));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('P1-8: a memory search with no hit lists a small Memory whole and says no note used these words', async (t) => {
  const dir = tempDir(t, 'mem');
  const store = new LoopStore(dir);
  t.after(() => store.close?.());
  const memoryStore = new MemoryStore(dir);
  await memoryStore.save({ content: 'Prefers pnpm over npm.' });
  await memoryStore.save({ content: 'Docs site deploys go through Vercel.', writtenBy: 'Codex Helper', writerId: 'agt_x' });
  const agent = await store.addAgent({ name: 'Second Look', kind: 'codex', canManage: true, profile: 'all', memoryAccess: 'read_write' });
  const access = resolveAccess({}, { agent });

  const body = parse(await handleSearch({ store, memoryStore, access, args: { type: 'memory', query: 'package manager' }, record() {} }));
  assert.equal(body.total, 0);
  assert.match(body.hint, /No note used these words\. The index below lists all 2 notes/);
  assert.doesNotMatch(body.hint, /No saved memory matched/);
  assert.match(body.index, /Prefers pnpm over npm\./);
  assert.match(body.index, /^- Prefers pnpm over npm\. \(id: mem_[0-9a-f]+\)$/m, 'an owner note names no writer');
  assert.match(body.index, /Docs site deploys go through Vercel\. \(by Codex Helper\)/);
});

test('P1-8: a large Memory with no hit points at other words and the index, without listing it', async (t) => {
  const dir = tempDir(t, 'memlarge');
  const store = new LoopStore(dir);
  t.after(() => store.close?.());
  const memoryStore = new MemoryStore(dir);
  for (let i = 0; i < 51; i += 1) await memoryStore.save({ content: `Project fact number ${i} about widget ${i * 7919} colors.` });
  const agent = await store.addAgent({ name: 'Second Look', kind: 'codex', canManage: true, profile: 'all', memoryAccess: 'read_write' });
  const access = resolveAccess({}, { agent });
  const body = parse(await handleSearch({ store, memoryStore, access, args: { type: 'memory', query: 'package manager' }, record() {} }));
  assert.equal(body.total, 0);
  assert.equal(body.index, undefined);
  assert.match(body.hint, /No note used these words\. Try other words, or get the index with loop__search\(\{ type: "memory" \}\)/);
});

test('P1-8: the miss index stays under about 1.5 KB and counts the notes left out', () => {
  const notes = Array.from({ length: 50 }, (_, i) => ({
    id: `mem_${String(i).padStart(8, '0')}`,
    title: `A fairly long note title that keeps going on and on, number ${i}`,
    content: 'x',
    writtenBy: 'Owner',
    updatedAt: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(),
  }));
  const text = memoryMissIndex(notes);
  assert.ok(Buffer.byteLength(text) <= 1600, `${Buffer.byteLength(text)} bytes`);
  assert.match(text, /^- … \d+ more: loop__search\(\{ type: "memory" \}\)$/m);
  assert.match(text.split('\n')[0], /mem_00000049/, 'the newest note comes first');
});

test('P2-5: a row of an app that waits for the owner says that its calls ask the owner', () => {
  const summary = { id: 'exa', name: 'Exa', statusLabel: 'Ready', connected: true, toolCount: 2, profiles: ['all'], pinnedTools: [], resourceCount: 0, promptCount: 0, tools: [] };
  const row = connectionRow(summary, { pendingApproval: true });
  assert.equal(row.pendingApproval, true);
  assert.equal(row.statusLabel, 'Ready (asks the owner until approved)');
  assert.equal(connectionRow(summary).pendingApproval, undefined);
  assert.equal(connectionRow(summary).statusLabel, 'Ready');
  const overview = overviewConnectionRow(summary, 0, { pendingApproval: true });
  assert.equal(overview.statusLabel, 'Ready (asks the owner until approved)');
  assert.equal(overview.pendingApproval, true);
});

test('P2-5, P2-6: connection search marks pending apps for other agents and counts every connection', async (t) => {
  const dir = tempDir(t, 'conns');
  const store = new LoopStore(dir);
  t.after(() => store.close?.());
  const tools = [{ name: 'search', description: 'Search', inputSchema: { type: 'object' } }];
  const adder = await store.addAgent({ name: 'Codex Helper', kind: 'codex', canManage: true, profile: 'all' });
  const other = await store.addAgent({ name: 'Second Look', kind: 'claude-code', canManage: true, profile: 'all' });
  const exa = await store.add({ name: 'Exa Search', transport: 'http', url: 'https://mcp.exa.example.invalid/mcp' });
  await store.update(exa.id, { tools, lastSyncAt: new Date().toISOString(), addedBy: { kind: 'agent', name: adder.name, agentId: adder.id, approved: false } });
  const linear = await store.add({ name: 'Linear', transport: 'http', url: 'https://mcp.linear.example.invalid/mcp' });
  await store.update(linear.id, { tools, lastSyncAt: new Date().toISOString() });
  const broken = await store.add({ name: 'Postiz', transport: 'http', url: 'https://mcp.postiz.example.invalid/mcp' });
  await store.update(broken.id, { authRequired: true, signInBroken: 'This server does not support Dynamic Client Registration.' });
  const off = await store.add({ name: 'Old Tool', transport: 'http', url: 'https://mcp.old.example.invalid/mcp' });
  await store.update(off.id, { enabled: false });

  const run = async (agent, args) => parse(await handleSearch({ store, access: { ...resolveAccess({}, { agent }), dashboardUrl: DASH }, args, record() {} }));

  const seen = await run(other, { type: 'connections' });
  const row = seen.connections.find((c) => c.id === exa.id);
  assert.equal(row.pendingApproval, true, JSON.stringify(row));
  assert.match(row.statusLabel, /\(asks the owner until approved\)$/);
  assert.match(seen.hint, /pendingApproval/);
  assert.equal(seen.connections.find((c) => c.id === linear.id).pendingApproval, undefined);
  // 2 listed + 1 unavailable + 1 off: as many as the owner's connectionsTotal.
  assert.equal(seen.unavailableCount, 1);
  assert.equal(seen.offCount, 1);
  assert.equal(seen.total, 4);
  assert.equal(seen.workspaceTotal, 4);
  assert.equal(seen.summary.total, 4);
  assert.equal(seen.summary.unavailable, 1);
  assert.equal(seen.returned + seen.unavailableCount + seen.offCount, seen.total);
  assert.equal(seen.notShown, undefined);

  // The agent that added it is never asked: its row is plain.
  const own = await run(adder, { type: 'connections' });
  assert.equal(own.connections.find((c) => c.id === exa.id).pendingApproval, undefined);

  // A query search counts the same workspace.
  const filtered = await run(other, { type: 'connections', query: 'linear' });
  assert.equal(filtered.workspaceTotal, 4);

  // The overview of type "all" marks the row and counts the connection that cannot sign in.
  const all = await run(other, { type: 'all' });
  assert.equal(all.connections.find((c) => c.id === exa.id).pendingApproval, true);
  assert.equal(all.summary.unavailable, 1);
  assert.equal(all.summary.total, 3);
});

test('P2-6: type "status" totals describe its payload', async (t) => {
  const dir = tempDir(t, 'status');
  const store = new LoopStore(dir);
  const activity = new ActivityLog(dir);
  t.after(() => {
    activity.close?.();
    store.close?.();
  });
  const linear = await store.add({ name: 'Linear', transport: 'http', url: 'https://mcp.linear.example.invalid/mcp' });
  const postiz = await store.add({ name: 'Postiz', transport: 'http', url: 'https://mcp.postiz.example.invalid/mcp' });
  await store.update(postiz.id, { authRequired: true, signInBroken: 'This server does not support Dynamic Client Registration.' });
  const claude = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all' });
  activity.record({ agentId: claude.id, agentName: claude.name, method: 'tools/call', target: `${linear.id}__list_issues`, connectionId: linear.id, ok: true });

  const access = { ...resolveAccess({}, { agent: claude }), dashboardUrl: DASH };
  const out = parse(await searchStatus({ access, store, sources: { activity }, workspaceId: 'ws_1' }));
  assert.equal(out.counts.waiting, 0);
  assert.equal(out.counts.connectionsNeedingAuth, out.connectionsNeedingAuth.length);
  assert.equal(out.counts.calls, out.calls.length);
  const listed = out.waiting.length + out.connectionsNeedingAuth.length + out.calls.length + (out.agents || []).length + (out.continuations || []).length + (out.computers || []).length;
  assert.equal(out.total, listed);
  assert.equal(out.returned, listed);
  assert.ok(out.total > 0);
});

test('P2-9: the Vault link of a search never puts search words where a key belongs', () => {
  assert.equal(vaultKeyAsked('acme', []), '', 'one word is a search, not a key');
  assert.equal(vaultKeyAsked('Acme', []), '');
  assert.equal(vaultKeyAsked('acme_api', []), 'acme_api');
  assert.equal(vaultKeyAsked('OPENAI_KEY', []), 'OPENAI_KEY');
});

test('P2-9: a Vault search for words links to the access page without &secret=', async (t) => {
  const dir = tempDir(t, 'vault');
  const store = new LoopStore(dir);
  t.after(() => store.close?.());
  const agent = await store.addAgent({ name: 'Second Look', kind: 'codex', canManage: true, profile: 'all' });
  const vault = { list: async () => [], listMeta: async () => [] };
  const res = await handleSearch({ store, vault, access: { ...resolveAccess({}, { agent }), dashboardUrl: DASH }, args: { type: 'vault', query: 'acme' }, record() {} });
  const body = parse(res);
  assert.doesNotMatch(body.note || '', /secret=/, body.note);
  assert.match(body.note || '', /#agents\/[\w-]+\/more/);
});

test('P2-13: skill rows say profiles', () => {
  const row = skillRow({ id: 's', name: 's', description: 'd', namespace: 'user', profiles: ['work', 'all'] });
  assert.deepEqual(row.profiles, ['work']);
  assert.equal(row.projects, undefined);
});

test('P2-11: a capture form with a label gets a Loop-made key that reads as the label', async (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-r3e-capture-'));
  t.after(() => {
    closeWorkspaceDbsInDir(dir);
    rmSync(dir, { recursive: true, force: true });
  });
  const vault = new Vault(dir);
  const access = { agent: { id: 'agt_1', name: 'Second Look' }, profile: 'all', dashboardUrl: DASH };

  const labelled = openCredentialForm({ access, vault, kind: 'api_key', label: 'Acme API' });
  assert.match(labelled.key, /^capture_acme_api_[0-9a-f]{16}$/);
  assert.equal(labelled.use, `{{vault:${labelled.key}}}`);
  const plain = openCredentialForm({ access, vault, kind: 'api_key', label: 'Credential' });
  assert.match(plain.key, /^capture_[0-9a-f]{32}$/, 'the default label keeps the key of today');
  assert.match(vault.newCaptureKey(), /^capture_[0-9a-f]{32}$/);
  assert.match(vault.newCaptureKey('日本'), /^capture_[0-9a-f]{32}$/, 'a label with no Latin letters keeps the key of today');
  assert.equal(captureKeySlug('  --My Very Long Service Name For Keys!!  '), 'my_very_long_service_nam');
  assert.match(vault.newCaptureKey('  --My Very Long Service Name For Keys!!  '), CAPTURE_KEY_RE);

  // The intake takes only Loop-made keys: never a key that an owner or agent could name, nor one an open form holds.
  assert.equal(CAPTURE_KEY_RE.test('acme_api'), false);
  assert.equal(CAPTURE_KEY_RE.test('capture_acme_api'), false);
  assert.equal(CAPTURE_KEY_RE.test('capture__acme_0123456789abcdef'), false);
  assert.throws(() => vault.openCaptureForm({ label: 'Acme', type: 'api_key', profile: 'all', key: 'acme_api' }), /Invalid capture key/);
  assert.throws(() => vault.openCaptureForm({ label: 'Acme', type: 'api_key', profile: 'all', key: labelled.key }), /held by an open form/);

  // The form saves under its key; a key that exists already is never written again.
  const formId = labelled.formUrl.match(/capture=([0-9a-f]+)/)?.[1];
  assert.ok(formId, labelled.formUrl);
  const saved = await vault.submitCaptureForm(formId, 'acme-secret-value-123456');
  assert.equal(saved.key, labelled.key);
  await assert.rejects(
    vault.capture('other-secret-value-7890', { label: 'Acme API', type: 'api_key', profile: 'all', key: labelled.key }),
    /capture key unavailable/i,
  );
  assert.equal(await vault.get(labelled.key), 'acme-secret-value-123456');
});
