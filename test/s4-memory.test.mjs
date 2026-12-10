// Task S4: Memory duplicates and provenance, memory/vault search details, search row noise.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { resolveAccess } from '../lib/mcp/access-control.mjs';
import { handleSearch } from '../lib/mcp/handlers/search.mjs';
import { buildMemoryIndex, MemoryStore, sharesQueryTerms, tooShortForNote } from '../lib/memory.mjs';
import { LoopStore } from '../lib/store.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(tmpdir(), `loop-s4-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function setupLoop(t) {
  const dir = await tempDir(t, 'srv');
  const srv = await startServer({
    dataDir: dir, home: dir, port: 0, authMode: 'local-test', hosted: false, autoSync: false,
    detectLocalAgents: false, searchEnv: { LOOP_EMBEDDING_PROVIDER: 'off' },
  });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setupRes = await fetch(`${base}/api/auth/setup`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'test-password-1234' }),
  });
  const cookie = (setupRes.headers.get('set-cookie') || '').split(';')[0];
  const utils = await startStubTools(t, { tools: ['calc', 'time_now'] });
  const utilsId = await addStubConnection(base, { Cookie: cookie }, { name: 'Utils', url: utils.url });
  const agentRes = await fetch(`${base}/api/agents`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ name: 'Eval Agent', profile: 'all', memoryAccess: 'read_write', canManage: true }),
  });
  const { token } = await agentRes.json();
  const call = async (name, args) => {
    const r = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    const j = await r.json();
    const text = j.result?.content?.[0]?.text || '';
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { isError: Boolean(j.result?.isError), text, json };
  };
  return { dir, base, cookie, call, utilsId };
}

test('fix 1: with memory mode off, a memory search answers disabled with total 0 and a plain message', async (t) => {
  const dir = await tempDir(t, 'off');
  const store = new LoopStore(dir);
  t.after(() => store.close?.());
  const memoryStore = new MemoryStore(dir);
  await memoryStore.save({ content: 'Always lead with the conclusion.' });
  await memoryStore.updateConfig({ mode: 'off' });
  const agent = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all', memoryAccess: 'read_write' });
  const access = resolveAccess({}, { agent });
  const res = await handleSearch({ store, memoryStore, access, args: { type: 'memory', query: 'conclusion' }, record() {} });
  const body = JSON.parse(res.content[0].text);
  assert.notEqual(res.isError, true);
  assert.equal(body.disabled, true);
  assert.equal(body.total, 0);
  assert.deepEqual(body.memories, []);
  assert.match(body.message, /turned off/);
});

test('fix 2: an exact duplicate returns the note that holds it; a near copy is saved and names it', async (t) => {
  const store = new MemoryStore(await tempDir(t, 'dup'));
  const first = await store.save({ content: 'Prefers pnpm over npm.', writtenBy: 'Codex Helper', writerId: 'agt_1' });
  assert.equal(first.created, true);

  // Case, spacing and punctuation do not make a new fact.
  const again = await store.save({ content: '  prefers PNPM over npm ', writtenBy: 'Claude', writerId: 'agt_2' });
  assert.equal(again.created, false);
  assert.equal(again.deduplicated, true);
  assert.equal(again.memory.id, first.memory.id);
  assert.match(again.hint, /exists already/);
  assert.equal((await store.list()).length, 1);
  assert.ok(!(await store.list()).some((n) => n.key.endsWith('-2')));

  // Another place is another scope: the same text there is its own note.
  const elsewhere = await store.save({ content: 'Prefers pnpm over npm.', profile: 'work' });
  assert.equal(elsewhere.created, true);

  const near = await store.save({ content: 'The user prefers pnpm over npm for installs.' });
  assert.equal(near.created, true);
  assert.deepEqual(near.similar, [{ id: first.memory.id, title: first.memory.title, excerpt: 'Prefers pnpm over npm.', writtenBy: 'Codex Helper' }]);
  assert.match(near.hint, /update one by id, or add to it with data\.append: true/);

  const unrelated = await store.save({ content: 'Invoices go out on the first Monday of each month.' });
  assert.equal(unrelated.created, true);
  assert.equal(unrelated.similar, undefined);
});

test('fix 3: the Memory index names the writer of a note that the owner did not write', async (t) => {
  const store = new MemoryStore(await tempDir(t, 'by'));
  await store.save({ content: 'Staging is read-only on weekends.', writtenBy: 'Codex Helper', writerId: 'agt_codex' });
  await store.save({ content: 'Always answer in short sentences.', writtenBy: 'Owner' });
  await store.save({ content: 'Deploys need a green build first.', writtenBy: 'Owner session' });
  const index = buildMemoryIndex(await store.list());
  assert.match(index, /^- Staging is read-only on weekends\. \(by Codex Helper\) \(id: mem_/m);
  assert.match(index, /^- Always answer in short sentences\. \(id: mem_/m);
  assert.match(index, /^- Deploys need a green build first\. \(id: mem_/m);

  // The writer of an owner-pinned note is named too, and the budget still holds.
  const pinned = await store.save({ content: 'Never deploy on Fridays.', writtenBy: 'Codex Helper', pinned: true, pinnedBy: 'owner' });
  const withPin = buildMemoryIndex(await store.list());
  assert.match(withPin, new RegExp(`Never deploy on Fridays\\. \\(by Codex Helper\\) \\(id: ${pinned.memory.id}\\)`));
  const tight = buildMemoryIndex(await store.list(), { maxBytes: 300 });
  assert.ok(Buffer.byteLength(tight, 'utf8') <= 300);

  // At startup a reader sees its own note with its name; notes of other agents stay counted, not titled.
  const startup = buildMemoryIndex(await store.list(), { reader: 'agt_codex' });
  assert.match(startup, /Staging is read-only on weekends\. \(by Codex Helper\)/);
  assert.doesNotMatch(buildMemoryIndex(await store.list(), { reader: 'agt_other' }), /Staging/);
});

test('fix 5: a note of a model too short to be a fact is refused with a clear error; the owner writes freely', async (t) => {
  const store = new MemoryStore(await tempDir(t, 'short'));
  const asModel = { requireFact: true };
  for (const text of ['x', 'ok', 'x y', 'deadline']) {
    await assert.rejects(store.save({ content: text }, asModel), (err) => err.code === 'NOTE_TOO_SHORT' && /at least 2 words/.test(err.message));
    assert.ok(tooShortForNote(text));
  }
  assert.equal(tooShortForNote('Prefers pnpm'), '');
  assert.equal(tooShortForNote('東京のオフィスは金曜日に閉まる'), '');
  const saved = await store.save({ content: 'Prefers pnpm over npm.' }, asModel);
  await assert.rejects(store.save({ id: saved.memory.id, content: 'x', append: true }, asModel), /at least 2 words/);
  assert.equal((await store.list()).length, 1);
  // The owner (the dashboard, an import) is not held to it: "Vegetarian" is the whole fact.
  assert.equal((await store.save({ content: 'Vegetarian' })).created, true);
});

test('fix 8: only a note that shares enough words with a query comes along', () => {
  const note = { title: 'Staging database', content: 'The staging database is read-only on weekends.' };
  assert.equal(sharesQueryTerms(note, 'github docs'), false);
  assert.equal(sharesQueryTerms(note, 'read the docs of github for the staging api'), false);
  assert.equal(sharesQueryTerms(note, 'staging database'), true);
  assert.equal(sharesQueryTerms(note, 'is staging read-only'), true);
});

test('MCP: memory hint names includeNotes, saves report duplicates, rows give a route once, weak matches stay out', async (t) => {
  const { call, utilsId } = await setupLoop(t);

  const saved = await call('loop__write', { type: 'memory', data: { content: 'The staging database is read-only on weekends.' } });
  assert.equal(saved.isError, false, saved.text);
  const dup = await call('loop__write', { type: 'memory', data: { content: 'The staging database is read-only on weekends.' } });
  assert.equal(dup.isError, false, dup.text);
  assert.equal(dup.json.memory.id, saved.json.memory.id);
  assert.equal(dup.json.created, false);
  const short = await call('loop__write', { type: 'memory', data: { content: 'x' } });
  assert.equal(short.isError, true);
  assert.match(short.text, /at least 2 words/);

  // P2-6: the compact listing names the argument that memory takes.
  const listing = await call('loop__search', { type: 'memory' });
  assert.match(listing.json.hint, /includeNotes: true/);
  assert.doesNotMatch(listing.json.hint, /includeContent/);
  const full = await call('loop__search', { type: 'memory', includeNotes: true });
  assert.equal(full.json.memories[0].content, 'The staging database is read-only on weekends.');

  // P2-9: one route for each connection, none on its tool rows.
  const tools = await call('loop__search', { type: 'tools', query: 'calculate numbers' });
  assert.ok(tools.json.tools.length > 0, tools.text);
  for (const row of tools.json.tools) assert.equal(row.route, undefined);
  assert.equal(tools.json.connections[utilsId].route.state, 'ready');
  const md = await call('loop__search', { type: 'tools', query: 'calculate numbers', format: 'markdown' });
  assert.match(md.text, new RegExp(`${utilsId}__calc`));

  const all = await call('loop__search', { type: 'all', query: 'calculate numbers' });
  for (const row of all.json.tools || []) assert.equal(row.route, undefined);
  if ((all.json.tools || []).length) assert.equal(all.json.toolRoutes[utilsId].state, 'ready');

  const batch = await call('loop__search', { queries: ['calculate numbers', 'current time'] });
  for (const need of batch.json.needs) {
    for (const row of need.tools || []) assert.equal(row.route, undefined);
    if ((need.tools || []).length) assert.equal(need.toolRoutes[utilsId].state, 'ready');
  }

  // P2-9: a query with no good Skill or Memory match attaches neither.
  const weak = await call('loop__search', { type: 'all', query: 'read the github docs' });
  assert.deepEqual(weak.json.skills, []);
  assert.deepEqual(weak.json.memories, []);
  const weakTools = await call('loop__search', { type: 'tools', query: 'read the github docs' });
  assert.equal(weakTools.json.relevantMemories, undefined);
  // A query that names the note still brings it.
  const named = await call('loop__search', { type: 'all', query: 'staging database' });
  assert.equal(named.json.memories.length, 1);

});

test('fix 6: a Vault row gives the owner\'s description of the item, never its value', async (t) => {
  const dir = await tempDir(t, 'vault');
  const store = new LoopStore(dir);
  t.after(() => store.close?.());
  const vault = {
    list: async () => [
      { key: 'BOAT_KEY', type: 'api_key', description: 'For boat sandbox API calls', value: 'sk-boat-secret-value-123456' },
      { key: 'PLAIN_KEY', type: 'api_key' },
    ],
  };
  const res = await handleSearch({ store, vault, access: resolveAccess({}, {}), args: { type: 'vault' }, record() {} });
  const body = JSON.parse(res.content[0].text);
  assert.equal(body.secrets.find((s) => s.key === 'BOAT_KEY').description, 'For boat sandbox API calls');
  assert.doesNotMatch(res.content[0].text, /sk-boat-secret-value/);
});

test('MCP: an agent-written note shows its writer in the Memory index of a search', async (t) => {
  const { call } = await setupLoop(t);
  await call('loop__write', { type: 'memory', data: { content: 'Staging is read-only on weekends.' } });
  const listing = await call('loop__search', { type: 'memory' });
  assert.match(listing.json.index, /- Staging is read-only on weekends\. \(by Eval Agent\) \(id: mem_/);
});
