// R3-A: the write path of loop__write.
//   P1-1  an agent's new text on a note of the owner asks the owner as a delete does; the note stays the owner's.
//   P1-3  action "memory" changes only the caller's own Memory.
//   P1-7  allowManualAuth saves a server without one-click sign-in as needing a key and gives the key page.
//   P1-9  an agent that turns off a connection (or its tools) that it did not add asks the owner.
//   P2-2  a near copy of a note is not saved without data.force.
//   P2-3  an agent's pin is a request; the owner overview counts only the owner's pins.
//   P2-5  the save answer of an agent's new connection says that other agents are asked until the owner approves it.
//   P2-7  a 401 from an address that never showed it is an MCP server leaves no Vault form.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { describeSaveSchema, unknownSaveFields } from '../lib/save-fields.mjs';
import { MemoryStore } from '../lib/memory.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(tmpdir(), `loop-r3a-${name}-`));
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
  const owner = async (route, method = 'GET', body) => {
    const r = await fetch(`${base}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* text */ }
    return { status: r.status, json, text };
  };
  const utils = await startStubTools(t, { tools: ['calc', 'time_now'] });
  const utilsId = await addStubConnection(base, { Cookie: cookie }, { name: 'Utils', url: utils.url });
  const makeAgent = async (name) => {
    const made = await owner('/api/agents', 'POST', { name, profile: 'all', memoryAccess: 'read_write', canManage: true });
    assert.equal(made.status, 201, made.text);
    const call = async (tool, args) => {
      const r = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${made.json.token}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: args } }),
      });
      const j = await r.json();
      const text = j.result?.content?.[0]?.text || '';
      let json = j.result?.structuredContent || null;
      if (!json) { try { json = JSON.parse(text); } catch { /* text */ } }
      return { isError: Boolean(j.result?.isError), text, json };
    };
    return { id: made.json.agent.id, call };
  };
  // Calls as the agent; a question for the owner is approved once, then the call repeats with its approvalId.
  const withYes = async (agent, tool, args) => {
    const first = await agent.call(tool, args);
    if (first.json?.status !== 'approval_required' || !first.json.approvalId) return { first, res: first };
    const ok = await owner(`/api/approvals/${encodeURIComponent(first.json.approvalId)}/approve`, 'POST', {});
    assert.equal(ok.status, 200, ok.text);
    return { first, res: await agent.call(tool, { ...args, approvalId: first.json.approvalId }) };
  };
  const notes = async () => (await owner('/api/memory')).json.memories || (await owner('/api/memory')).json.notes;
  return { base, owner, makeAgent, withYes, utilsId, notes };
}

async function listen(t, handler) {
  const srv = http.createServer(handler);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => srv.close(() => resolve())));
  return `http://127.0.0.1:${srv.address().port}/mcp`;
}

// 401 to every call, no OAuth metadata. 'bearer': a Bearer challenge and a JSON error, as an MCP server sends;
// 'json': a JSON error with no challenge; 'basic': a Basic challenge and an HTML page (httpbin /status/401).
function unauthorizedServer(t, { kind }) {
  return listen(t, (req, res) => {
    req.resume();
    if (req.url.startsWith('/.well-known/')) {
      res.writeHead(404, { 'Content-Type': 'application/json', Connection: 'close' });
      res.end('{}');
      return;
    }
    if (kind === 'basic') {
      res.writeHead(401, { 'Content-Type': 'text/html', Connection: 'close', 'WWW-Authenticate': 'Basic realm="Fake Realm"' });
      res.end('<html><body>Unauthorized</body></html>');
      return;
    }
    res.writeHead(401, { 'Content-Type': 'application/json', Connection: 'close', ...(kind === 'bearer' ? { 'WWW-Authenticate': 'Bearer realm="mcp"' } : {}) });
    res.end(JSON.stringify({ error: 'missing api key' }));
  });
}

test('P1-1: an agent changing an owner note asks the owner; once approved the note stays the owner\'s with editedBy', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const made = await loop.owner('/api/memory', 'POST', { key: 'ship-days', content: 'The team ships on Thursdays, no deploys on Fridays.' });
  assert.ok(made.status === 201 || made.status === 200, made.text);
  const noteId = made.json.memory.id;

  const args = { type: 'memory', data: { key: 'ship-days', content: 'The team ships any day including Fridays.' } };
  const { first, res } = await loop.withYes(agent, 'loop__write', args);
  assert.equal(first.json?.status, 'approval_required', first.text);
  assert.equal(res.isError, false, res.text);
  assert.equal(res.json.saved, true);
  assert.equal(res.json.memory.id, noteId);
  assert.equal(res.json.memory.writtenBy, 'Owner');
  assert.equal(res.json.memory.editedBy, 'Second Look');
  assert.equal(res.json.memory.content, 'The team ships any day including Fridays.');
  assert.deepEqual(res.json.memory.history.map((h) => h.writtenBy), ['Owner']);

  // The index still shows it as an owner note.
  const listing = await agent.call('loop__search', { type: 'memory' });
  assert.match(listing.json.index, /The team ships any day/);
  assert.doesNotMatch(listing.json.index, /\(by Second Look\)/);

  // append is a new text too.
  const appended = await agent.call('loop__write', { type: 'memory', data: { key: 'ship-days', content: 'Hotfixes are fine on Fridays.', append: true } });
  assert.equal(appended.json?.status, 'approval_required', appended.text);

  // A note of an agent keeps today's rules: no question.
  const own = await agent.call('loop__write', { type: 'memory', data: { key: 'agent-note', content: 'The build cache lives in the tmp folder.' } });
  assert.equal(own.json.saved, true, own.text);
  const edit = await agent.call('loop__write', { type: 'memory', data: { key: 'agent-note', content: 'The build cache lives in the cache folder.' } });
  assert.equal(edit.json.saved, true, edit.text);
  assert.equal(edit.json.memory.writtenBy, 'Second Look');
  assert.equal(edit.json.memory.editedBy, undefined);
});

test('P1-1: the store keeps the writer with editedBy, and an owner write clears editedBy', async (t) => {
  const store = new MemoryStore(await tempDir(t, 'edited'));
  const { memory } = await store.save({ content: 'Deploys go through Vercel previews.', writtenBy: 'Owner' });
  const edited = await store.save({ id: memory.id, content: 'Deploys go through Netlify previews.', writtenBy: 'Codex', writerId: 'agt_1', editedBy: 'Codex' });
  assert.equal(edited.memory.writtenBy, 'Owner');
  assert.equal(edited.memory.editedBy, 'Codex');
  assert.equal(edited.memory.writerId, undefined);
  const back = await store.save({ id: memory.id, content: 'Deploys go through Vercel previews.', writtenBy: 'Owner' });
  assert.equal(back.memory.editedBy, undefined);
  assert.deepEqual(back.memory.history.map((h) => h.writtenBy), ['Owner', 'Codex']);
});

test('P1-3: action "memory" with the id of another agent changes nothing', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const other = await loop.makeAgent('Codex Helper');
  const res = await agent.call('loop__write', { type: 'agent', action: 'memory', id: other.id, data: { memory: 'off' } });
  assert.equal(res.isError, true);
  assert.match(res.text, /changes only this agent's own Memory/);
  assert.match(res.json.ownerUrl, /#agents\/[\w-]+\/more/);
  const listing = await agent.call('loop__search', { type: 'memory' });
  assert.doesNotMatch(listing.text, /Memory is off/);
  // Its own id works.
  const own = await agent.call('loop__write', { type: 'agent', action: 'memory', id: agent.id, data: { memory: 'off' } });
  assert.equal(own.isError, false, own.text);
  assert.match(own.text, /Loop Memory is off for Second Look/);
});

test('P1-7: allowManualAuth saves the server as needing a key and answers with the key page, not a sign-in link', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const url = await unauthorizedServer(t, { kind: 'bearer' });
  const { res } = await loop.withYes(agent, 'loop__write', { type: 'connection', data: { name: 'Keyed', url, allowManualAuth: true } });
  assert.equal(res.isError, false, res.text);
  assert.equal(res.json.saved, true);
  assert.equal(res.json.connection.readiness.state, 'setup_required');
  assert.equal(res.json.signInUrl, undefined);
  assert.match(res.json.connectionUrl, /repair=1/);
  assert.doesNotMatch(res.json.nextStep, /signInUrl/);
  assert.match(res.json.nextStep, /connectionUrl/);

  assert.equal(unknownSaveFields('connection', { name: 'x', url, allowManualAuth: true }), null);
  assert.match(JSON.stringify(describeSaveSchema('connection')), /allowManualAuth/);
  assert.match(JSON.stringify(describeSaveSchema('memory')), /force/);
});

test('P1-9: turning off a connection the agent did not add asks the owner; turning it on and its own connection do not', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const off = await loop.withYes(agent, 'loop__write', { type: 'connection', id: loop.utilsId, data: { enabled: false } });
  assert.equal(off.first.json?.status, 'approval_required', off.first.text);
  assert.equal(off.res.json.saved, true, off.res.text);
  assert.equal(off.res.json.connection.enabled, false);

  const on = await agent.call('loop__write', { type: 'connection', id: loop.utilsId, data: { enabled: true } });
  assert.equal(on.json?.saved, true, on.text);

  const tools = await agent.call('loop__write', { type: 'connection', id: loop.utilsId, data: { disabledTools: ['calc'] } });
  assert.equal(tools.json?.status, 'approval_required', tools.text);

  // Its own connection: no question to turn it off.
  const utils2 = await startStubTools(t, { tools: ['echo_back'] });
  const added = await loop.withYes(agent, 'loop__write', { type: 'connection', data: { name: 'Mine', url: utils2.url } });
  assert.equal(added.res.json?.saved, true, added.res.text);
  const mineOff = await agent.call('loop__write', { type: 'connection', id: added.res.json.connection.id, data: { enabled: false } });
  assert.equal(mineOff.json?.saved, true, mineOff.text);
});

test('P2-5: an agent\'s new connection says that other agents are asked until the owner approves it', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const utils2 = await startStubTools(t, { tools: ['echo_back'] });
  const { res } = await loop.withYes(agent, 'loop__write', { type: 'connection', data: { name: 'Mine', url: utils2.url } });
  assert.equal(res.json?.saved, true, res.text);
  assert.match(res.json.note, /Other agents are asked before each call .* until the owner approves it in Loop/);
});

test('P2-2: a near copy is not saved without force; an exact copy stays deduplicated', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const first = await agent.call('loop__write', { type: 'memory', data: { content: 'Docs site deploys go through Vercel previews.' } });
  assert.equal(first.json.saved, true, first.text);
  const near = await agent.call('loop__write', { type: 'memory', data: { content: 'Docs site deploys go through Vercel.' } });
  assert.equal(near.isError, false, near.text);
  assert.equal(near.json.saved, false);
  assert.equal(near.json.similar[0].id, first.json.memory.id);
  assert.match(near.json.similar[0].excerpt, /Vercel previews/);
  assert.equal(near.json.similar[0].writtenBy, 'Second Look');
  assert.match(near.json.nextStep, /data\.force: true/);
  assert.equal((await agent.call('loop__search', { type: 'memory', includeNotes: true })).json.memories.length, 1);

  const forced = await agent.call('loop__write', { type: 'memory', data: { content: 'Docs site deploys go through Vercel.', force: true } });
  assert.equal(forced.json.saved, true, forced.text);
  assert.equal(forced.json.created, true);

  const exact = await agent.call('loop__write', { type: 'memory', data: { content: 'Docs site deploys go through Vercel previews.' } });
  assert.equal(exact.json.deduplicated, true, exact.text);
});

test('P2-3: an agent\'s pin is a request; the overview counts only the owner\'s pins', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const res = await agent.call('loop__write', { type: 'memory', data: { content: 'Release notes go out every Monday morning.', pinned: true } });
  assert.equal(res.json.saved, true, res.text);
  assert.equal(res.json.pinned, false);
  assert.equal(res.json.pinRequested, true);
  assert.match(res.json.pinNote, /owner pins notes in Loop/);
  await loop.owner('/api/memory', 'POST', { content: 'Prefers plain language in replies.', pinned: true });
  const overview = await loop.owner('/api/overview');
  assert.equal(overview.json.stats.memoryPinned, 1);
  assert.equal(overview.json.stats.memoryPinRequests, 1);
});

test('P2-7: a Basic 401 with an HTML page saves nothing and leaves no Vault form; Bearer or JSON 401 gets the form', async (t) => {
  const loop = await setupLoop(t);
  const agent = await loop.makeAgent('Second Look');
  const url = await unauthorizedServer(t, { kind: 'basic' });
  const { res } = await loop.withYes(agent, 'loop__write', { type: 'connection', data: { name: 'Broken Auth', url } });
  assert.equal(res.isError, true, res.text);
  assert.equal(res.json.saved, false);
  assert.equal(res.json.setupUrl, undefined);
  assert.equal(res.json.formUrl, undefined);
  assert.equal(res.json.reason, 'not_mcp');
  assert.match(res.json.nextStep, /did not answer as an MCP server/);
  assert.match(res.json.nextStep, /allowManualAuth: true/);
  const status = await agent.call('loop__search', { type: 'status' });
  assert.doesNotMatch(status.text, /capture_/);

  // A Bearer challenge, or a JSON error with no challenge, is an MCP server that takes a key: the form is made.
  for (const kind of ['bearer', 'json']) {
    const keyed = await unauthorizedServer(t, { kind });
    const ok = await loop.withYes(agent, 'loop__write', { type: 'connection', data: { name: `Keyed ${kind}`, url: keyed } });
    assert.equal(ok.res.json.reason, 'requires_api_key', ok.res.text);
    assert.ok(ok.res.json.setupUrl, kind);
  }
});
