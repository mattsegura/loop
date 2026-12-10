// What an agent hears from loop__save: a field that Loop does not keep is refused by name, the tool
// text and the check say the same thing, and a project takes a working folder that the owner confirms.

import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, realpath, rm } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';
import { profileNames } from '../lib/profiles.mjs';
import { checkedActions, saveDataText, shownFields, unknownSaveFields } from '../lib/save-fields.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SHOWN_TYPES = ['connection', 'skill', 'profile', 'agent', 'memory', 'api_key', 'invite', 'job_default'];

/* ---------------- the table ---------------- */

test('a field that Loop does not keep is named, with the fields that it takes', () => {
  assert.equal(unknownSaveFields('memory', { content: 'Use pnpm', title: 'Package manager', key: 'pkg', profile: 'work', pinned: true }), null);

  const refused = unknownSaveFields('memory', { content: 'Use pnpm', priority: 'high', dueDate: '2026-12-01' });
  assert.match(refused, /^Loop does not keep "priority", "dueDate" for a memory, so nothing was saved\./);
  assert.match(refused, /Put other details in content\.$/);

  // A wrong name in a tool entry must not turn into "the whole Connection".
  assert.match(
    unknownSaveFields('project', { tools: [{ connection: 'gmail', tool: 'send' }] }, 'add_tools'),
    /does not keep "connection", "tool" in data\.tools\[0\], so nothing was done\. It takes \{ connectionId, toolName\? \}\./,
  );
  // Action-specific fields are refused on the wrong action and name the right one.
  assert.match(
    unknownSaveFields('project', { name: 'Atlas', connections: ['gmail'] }, 'save'),
    /does not keep "connections" for a project, so nothing was saved\. Use action "add_tools" for "connections"\./,
  );
  assert.match(
    unknownSaveFields('project', { name: 'Atlas', kind: 'other' }, 'save'),
    /Use action "invite" for "kind"\./,
  );
  assert.match(
    unknownSaveFields('connection', { name: 'X', url: 'https://x.test', waitForSignIn: true }, 'save'),
    /Use action "sync" for "waitForSignIn"\./,
  );
  assert.equal(unknownSaveFields('connection', { waitForSignIn: true }, 'sync'), null);
  assert.equal(unknownSaveFields('profile', { link: 'https://example.com/p.json' }, 'install'), null);
  assert.equal(unknownSaveFields('invite', { inviterName: 'Matt', slug: 'matt' }, 'save'), null);
  assert.match(unknownSaveFields('memory', { content: 'x', reason: 'old' }, 'delete'), /so nothing was done\. Pass id or ids instead of data\./);
});

test('the old names still work, and an unknown type or non-object is left alone', () => {
  assert.equal(unknownSaveFields('profile', { name: 'Work', description: 'd' }), null);
  assert.equal(unknownSaveFields('project', { name: 'Work', description: 'd' }), null);
  assert.equal(unknownSaveFields('skill', { name: 'a', description: 'b', content: 'c', profiles: ['work'] }), null);
  assert.equal(unknownSaveFields('skill', { name: 'a', description: 'b', content: 'c', projects: ['work'] }), null);
  assert.equal(unknownSaveFields('login', { key: 'k', value: 'v', description: 'd', username: 'u' }), null);
  assert.match(unknownSaveFields('note', { key: 'k', value: 'v', colour: 'red' }), /for a Vault item/);
  assert.equal(unknownSaveFields('no-such-type', { anything: 1 }), null);
  assert.equal(unknownSaveFields('memory', 'not an object'), null);
});

test('every field in the tool text passes the check, so the text and the check cannot differ', () => {
  for (const type of SHOWN_TYPES) {
    const allShown = shownFields(type);
    assert.ok(allShown.length > 0, type);
    const payloadType = type === 'api_key' ? 'vault' : type === 'profile' ? 'project' : type;
    const text = saveDataText([payloadType]);
    for (const name of allShown) assert.ok(text.includes(name), `${type}.${name} is in the tool text`);
    for (const action of checkedActions(type)) {
      const fields = shownFields(type, action);
      if (fields.length === 0) continue;
      assert.equal(unknownSaveFields(type, Object.fromEntries(fields.map((name) => [name, 1])), action), null, `${type}.${action}`);
    }
  }
});

// The body of a function that starts at column 0, up to the brace that closes it.
function functionBody(source, start) {
  const from = source.indexOf(start);
  assert.notEqual(from, -1, `"${start}" exists`);
  const end = source.indexOf('\n}\n', from);
  return source.slice(from, end);
}

test('every data field that the save code reads is a field that the check lets through', async () => {
  const read = async (file) => readFile(path.join(ROOT, file), 'utf8');
  const saveSrc = await read('lib/mcp/handlers/save.mjs');
  const names = new Set();
  const code = saveSrc.replace(/\(data\.\w+\)/g, '');
  for (const found of code.matchAll(/\b(?:data|cleanData)\??\.([A-Za-z_]\w*)/g)) names.add(found[1]);
  assert.ok(names.size > 20, 'the scan found the reads');
  const checked = SHOWN_TYPES;
  const unknown = [...names].filter((name) =>
    checked.every((type) => checkedActions(type).every((action) => unknownSaveFields(type, { [name]: 1 }, action) !== null)));
  assert.deepEqual(unknown.filter((name) => name !== 'text' && name !== 'id'), [], 'add the field to lib/save-fields.mjs');
});

/* ---------------- the examples that agents copy ---------------- */

// The top-level names of an object literal as an example writes it: { a, "b": 1, c?: [..] }.
function exampleKeys(literal) {
  const keys = [];
  let depth = 0;
  let start = 0;
  const inner = literal.slice(1, -1);
  const parts = [];
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if ('{[('.includes(ch)) depth += 1;
    else if ('}])'.includes(ch)) depth -= 1;
    else if (ch === ',' && depth === 0) { parts.push(inner.slice(start, i)); start = i + 1; }
  }
  parts.push(inner.slice(start));
  for (const part of parts) {
    // `name: value` is one field. `a | b` and `a?|b?` with no value are fields that stand for each other.
    const named = /^\s*["']?([A-Za-z_]\w*)["']?\??\s*:/.exec(part);
    const names = named ? [named[1]] : part.split('|').map((name) => name.trim().replace(/^["']|["']$|\?$/g, ''));
    for (const name of names) if (/^[A-Za-z_]\w*$/.test(name)) keys.push(name);
  }
  return keys;
}

function balanced(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i += 1) {
    if (text[i] === '{') depth += 1;
    else if (text[i] === '}') { depth -= 1; if (depth === 0) return text.slice(open, i + 1); }
  }
  return null;
}

test('every loop__write/loop__save example in the skills and in the answers of Loop uses fields that Loop keeps', async () => {
  const files = [];
  for (const dir of await readdir(path.join(ROOT, 'skills'))) files.push(path.join('skills', dir, 'SKILL.md'));
  for (const name of await readdir(path.join(ROOT, 'lib'))) if (name.endsWith('.mjs')) files.push(path.join('lib', name));
  for (const name of await readdir(path.join(ROOT, 'lib', 'mcp'))) if (name.endsWith('.mjs')) files.push(path.join('lib', 'mcp', name));
  for (const name of await readdir(path.join(ROOT, 'lib', 'mcp', 'handlers'))) if (name.endsWith('.mjs')) files.push(path.join('lib', 'mcp', 'handlers', name));
  let seen = 0;
  for (const file of files) {
    const text = await readFile(path.join(ROOT, file), 'utf8').catch(() => '');
    for (const call of text.matchAll(/loop__(?:write|save)\(\{/g)) {
      const literal = balanced(text, call.index + call[0].length - 1);
      if (!literal) continue;
      const dataAt = literal.search(/["']?data["']?\s*:\s*\{/);
      const data = dataAt === -1 ? null : balanced(literal, literal.indexOf('{', dataAt));
      if (!data || data.includes('${')) continue;
      const outside = literal.replace(data, '{}');
      const type = /["']?type["']?\s*:\s*["'](\w+)["']/.exec(outside)?.[1];
      const action = /["']?action["']?\s*:\s*["'](\w+)["']/.exec(outside)?.[1] || 'save';
      if (!type || action === 'capture') continue;
      const keys = exampleKeys(data);
      seen += 1;
      assert.equal(unknownSaveFields(type, Object.fromEntries(keys.map((key) => [key, 1])), action), null, `${file}: ${literal.replace(/\s+/g, ' ').slice(0, 160)}`);
    }
  }
  assert.ok(seen >= 15, `the scan found the examples (${seen})`);
});

/* ---------------- through MCP ---------------- */

function request(port, route, { method, headers = {}, body } = {}) {
  const payload = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: route, method: method || (payload === null ? 'GET' : 'POST'),
      headers: { ...(payload === null ? {} : { 'Content-Type': 'application/json' }), Accept: 'application/json, text/event-stream', ...headers },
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

// withStub adds a Connection "Utils" with tools that work offline (test/fixtures/stub-tools.mjs).
async function localLoop(t, { withStub = false, ...options } = {}) {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-save-fields-test-'));
  const srv = await startServer({ port: 0, dataDir: path.join(home, 'data'), home, authMode: 'local-test', detectLocalAgents: false, autoSync: false, ...options });
  t.after(() => srv.close());
  t.after(() => rm(home, { recursive: true, force: true }));
  const setup = await request(srv.port, '/api/auth/setup', { body: { password: 'test-password-1234' } });
  const cookie = String(setup.headers['set-cookie']).split(';')[0];
  const api = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...opts.headers } });
  const agent = async (fields = {}) => {
    const made = await api('/api/agents', { body: { name: 'Agent', kind: 'other', profile: 'all', canManage: true, memoryAccess: 'read_write', ...fields } });
    assert.equal(made.status, 201, made.text);
    const auth = { Authorization: `Bearer ${made.json.token}` };
    const init = await request(srv.port, '/mcp', {
      headers: auth,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'claude-code', version: '2.1.332' } } },
    });
    const rpc = async (method, params, headers = {}) => (await request(srv.port, '/mcp', {
      headers: { ...auth, 'Mcp-Session-Id': init.headers['mcp-session-id'], ...headers }, body: { jsonrpc: '2.0', id: 2, method, params },
    })).json;
    const call = async (name, args, headers) => {
      const { result, error } = await rpc('tools/call', { name, arguments: args }, headers);
      const text = error ? error.message : result.content[0].text;
      let json = null;
      try { json = JSON.parse(text); } catch { /* a sentence */ }
      return { text, json, isError: Boolean(error || result.isError) };
    };
    return { call, tools: async () => (await rpc('tools/list')).result.tools };
  };
  let utilsId = null;
  if (withStub) {
    const utils = await startStubTools(t, { tools: ['calc', 'time_now'] });
    utilsId = await addStubConnection(`http://127.0.0.1:${srv.port}`, { Cookie: cookie }, { name: 'Utils', url: utils.url });
  }
  return { srv, home, api, agent, utilsId };
}

test('the tool says "profile" and exposes compact schemas with on-demand loop__inspect({ type: "schema" })', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();
  const tools = await agent.tools();
  const write = tools.find((tool) => tool.name === 'loop__write');
  const handoff = tools.find((tool) => tool.name === 'loop__handoff');
  const search = tools.find((tool) => tool.name === 'loop__search');
  assert.ok(write.inputSchema.properties.type.enum.includes('profile'));
  assert.ok(write.inputSchema.properties.items);
  assert.ok(handoff.inputSchema.properties.action.enum.includes('preview_profile_install'));
  assert.ok(search.inputSchema.properties.type.enum.includes('profiles'));

  const data = write.inputSchema.properties.data.description;
  for (const shape of [
    'memory { content, title?, key?, profile?, kind?, tags?, append? }',
    'skill { name, description, content, profiles? }',
    'profile { name, description? }',
    'loop__inspect({ type: "schema", id: "<type>" })',
  ]) assert.ok(data.includes(shape), shape);

  // Full nested field shapes are inspectable on demand via loop__inspect({ type: "schema" }).
  const profileSchema = await agent.call('loop__inspect', { type: 'schema', id: 'profile' });
  assert.equal(profileSchema.isError, false);
  assert.ok(profileSchema.json.schema.fields.includes('repositoryUrl'));

  // An agent that can only use memory gets the memory shape.
  const memoryOnly = await loop.agent({ name: 'Notes only', canManage: false });
  const memoryWrite = (await memoryOnly.tools()).find((tool) => tool.name === 'loop__write');
  assert.ok(memoryWrite.inputSchema.properties.data.description.includes('content'));
});

test('a refused save writes nothing, and the answer names what to change', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();

  for (const [type, data, searchType, rows] of [
    ['memory', { content: 'The brand colour is blue.', importance: 5 }, 'memory', 'memories'],
    ['skill', { name: 'deploy-site', description: 'Deploy', content: '# Deploy', extraField: true }, 'skills', 'skills'],
    ['profile', { name: 'Atlas', workingDirectory: '/tmp' }, 'profiles', 'profiles'],
  ]) {
    const refused = await agent.call('loop__save', { type, data });
    assert.equal(refused.isError, true, type);
    assert.match(refused.text, /^Loop does not keep "\w+" for a /, type);
    const found = await agent.call('loop__search', { type: searchType });
    if (type === 'skill') {
      assert.equal(found.json[rows].some((s) => s.id === 'deploy-site'), false, `${type}: ${found.text}`);
    } else {
      assert.equal(found.json[rows].length, 0, `${type}: ${found.text}`);
    }
  }
});

test('a memory that is too long is refused whole and not cut', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();
  const long = await agent.call('loop__save', { type: 'memory', data: { content: `Deploy notes. ${'The deploy runs after the check. '.repeat(140)}` } });
  assert.equal(long.isError, true);
  assert.match(long.text, /A memory holds at most 4000 characters and this one has \d+, so nothing was saved\./);
  assert.equal((await agent.call('loop__search', { type: 'memory' })).json.memories.length, 0);

  const fits = await agent.call('loop__save', { type: 'memory', data: { content: 'x'.repeat(4000) } });
  assert.equal(fits.isError, false, fits.text);
  assert.equal(fits.json.memory.content.length, 4000);
});

test('"projects" puts a skill and a memory in a profile, and add_tools says what it needs', async (t) => {
  const loop = await localLoop(t, { withStub: true });
  const { utilsId } = loop;
  const agent = await loop.agent();
  assert.equal((await agent.call('loop__save', { type: 'profile', data: { name: 'work' } })).json.saved, true);

  const skill = await agent.call('loop__save', { type: 'skill', data: { name: 'deploy-steps', description: 'How to deploy the site', content: '# Deploy\n\n1. Run the check.', projects: ['work'] } });
  assert.equal(skill.isError, false, skill.text);
  assert.deepEqual(skill.json.skill.profiles, ['work']);
  const memory = await agent.call('loop__save', { type: 'memory', data: { content: 'The work site deploys on Fridays.', profile: 'work' } });
  assert.equal(memory.isError, false, memory.text);
  assert.equal(memory.json.memory.profile, 'work');

  // Legacy "project" alias still targets that profile.
  const labelled = await agent.call('loop__save', { type: 'memory', data: { content: 'The work site uses a green theme.', project: 'Work' } });
  assert.equal(labelled.json.saved, true, labelled.text);
  assert.equal(labelled.json.memory.profile, 'work');
  assert.equal((await agent.call('loop__search', { type: 'memory', profile: 'work', query: 'green theme' })).json.total, 1);

  // Updating a global memory with an explicit "profile" moves it, and profile: "all" moves it back to global.
  const global = await agent.call('loop__save', { type: 'memory', data: { content: 'The office closes at six.', profile: 'all' } });
  assert.equal(global.json.memory.profile, '');
  const moved = await agent.call('loop__save', { type: 'memory', id: global.json.memory.id, data: { content: 'The office closes at six.', profile: 'work' } });
  assert.equal(moved.json.memory.profile, 'work');
  const backGlobal = await agent.call('loop__save', { type: 'memory', id: global.json.memory.id, data: { content: 'The office closes at six.', profile: 'all' } });
  assert.equal(backGlobal.json.memory.profile, '');

  const noProject = await agent.call('loop__save', { type: 'profile', action: 'add_tools', data: { connections: [utilsId] } });
  assert.equal(noProject.isError, true);
  assert.match(noProject.text, /add_tools needs a project: pass its id, or enter the project first/);

  const wrongKey = await agent.call('loop__save', { type: 'profile', action: 'add_tools', id: 'work', data: { tools: [{ connection: utilsId, tool: 'calc' }] } });
  assert.equal(wrongKey.isError, true);
  assert.match(wrongKey.text, /It takes \{ connectionId, toolName\? \}/);
  assert.deepEqual((await agent.call('loop__inspect', { type: 'profile', id: 'work' })).json.profile.connections, []);

  const whole = await agent.call('loop__save', { type: 'profile', action: 'add_tools', id: 'work', data: { connections: [utilsId] } });
  assert.equal(whole.isError, false, whole.text);
  assert.equal(whole.json.connectionsAdded, 1);
});

/* ---------------- an app that has no Connection ---------------- */

test('an item for an agent has the new names only', () => {
  // The old name moves to the new name.
  assert.deepEqual(profileNames({ id: 'm1', projects: ['work'] }), { id: 'm1', profiles: ['work'] });
  assert.deepEqual(Object.keys(profileNames({ id: 'a1', project: 'work', kind: 'other' })), ['id', 'profile', 'kind']);
  // A store that gives both names keeps the value of the new name.
  assert.deepEqual(profileNames({ id: 't1', project: 'all', profile: null }), { id: 't1', profile: null });
  assert.deepEqual(profileNames({ id: 's1', projects: ['work'], profiles: ['work'] }), { id: 's1', profiles: ['work'] });
  // The new names pass as they are.
  assert.deepEqual(profileNames({ id: 'm2', profile: 'site', profiles: ['work'] }), { id: 'm2', profile: 'site', profiles: ['work'] });
  // Only the item itself: what the user or another server wrote inside stays as it is.
  assert.deepEqual(profileNames({ id: 'c1', ui: { elements: { project: { type: 'Card' } } } }), { id: 'c1', ui: { elements: { project: { type: 'Card' } } } });
  for (const other of [null, undefined, 'text', 3, ['projects']]) assert.equal(profileNames(other), other);
  // A field with the name of a built-in property is a field like any other.
  const odd = profileNames(JSON.parse('{"constructor":1,"toString":2,"__proto__":3,"projects":["work"]}'));
  assert.deepEqual(Object.keys(odd), ['constructor', 'toString', '__proto__', 'profiles']);
  assert.equal(Object.getPrototypeOf(odd), Object.prototype);
});

test('profile save, enter, search, and inspect work across the 4-tool surface', async (t) => {
  const loop = await localLoop(t, { withStub: true });
  const { utilsId } = loop;
  const agent = await loop.agent();
  const call = async (name, args) => {
    let answer = await agent.call(name, args);
    if (answer.json?.status === 'approval_required') {
      const decided = await loop.api(`/api/approvals/${answer.json.approvalId}/decide`, { body: { decision: 'approve' } });
      assert.equal(decided.status, 200, decided.text);
      answer = await agent.call(name, { ...args, approvalId: answer.json.approvalId });
    }
    return answer;
  };
  const saved = async (label, args) => {
    const answer = await call('loop__save', args);
    assert.equal(answer.isError, false, `${label}: ${answer.text}`);
    return answer.json;
  };

  await saved('profile', { type: 'profile', data: { name: 'atlas', description: 'Atlas work' } });
  await saved('enter', { type: 'profile', action: 'enter', id: 'atlas' });
  await saved('add_tools', { type: 'profile', action: 'add_tools', data: { connections: [utilsId] } });
  const memory = await saved('memory', { type: 'memory', data: { content: 'Atlas deploys on Fridays.', key: 'atlas-deploy' } });
  assert.equal(memory.memory.profile, 'atlas');
  const skill = await saved('skill', { type: 'skill', data: { name: 'atlas-deploy', description: 'How to deploy Atlas safely', content: '# Deploy\n\n1. Check.\n2. Deploy.' } });
  assert.deepEqual(skill.skill.profiles, ['atlas']);
  const note = await saved('vault note', { type: 'note', data: { key: 'atlas-note', value: 'not a secret', description: 'Atlas note' } });
  assert.deepEqual(note.profiles, ['atlas']);
  const invited = await saved('agent invite', { type: 'agent', action: 'invite', data: { name: 'Helper', kind: 'other', project: 'atlas' } });
  assert.equal(invited.profile, 'atlas');
  const shared = await saved('profile invite', { type: 'profile', action: 'invite', id: 'atlas', data: { name: 'Helper two' } });
  assert.equal(shared.createdProfile, false);
  assert.equal(shared.profile.id, 'atlas');
  await saved('connection off', { type: 'connection', id: utilsId, data: { enabled: false } });
  await saved('connection on', { type: 'connection', id: utilsId, data: { enabled: true } });

  for (const type of ['all', 'tools', 'connections', 'catalog', 'skills', 'memory', 'vault', 'profiles', 'status']) {
    const plain = await call('loop__search', { type });
    assert.equal(plain.isError, false, `search ${type}: ${plain.text}`);
    const queried = await call('loop__search', { type, query: 'atlas deploy' });
    assert.equal(queried.isError, false, `search ${type} query: ${queried.text}`);
  }
  const found = (await agent.call('loop__search', { type: 'connections' })).json;
  assert.equal(found.profile, 'atlas');
  assert.ok(found.connections.find((row) => row.id === utilsId).profiles.includes('atlas'));

  for (const [type, id] of [['profile', undefined], ['profile', 'atlas'], ['connection', utilsId], ['skill', 'atlas-deploy'], ['memory', 'atlas-deploy']]) {
    const answer = await call('loop__inspect', { type, ...(id ? { id } : {}) });
    assert.equal(answer.isError, false, `inspect ${type}: ${answer.text}`);
  }
  await saved('profile delete', { type: 'profile', action: 'delete', id: 'atlas' });
});

test('profiles search and legacy projects alias both report active profile and profile rows', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();
  assert.equal((await agent.call('loop__save', { type: 'profile', data: { name: 'atlas' } })).json.saved, true);
  const before = (await agent.call('loop__search', { type: 'profiles', limit: 1 })).json;
  assert.equal(before.activeProfile, 'all');
  assert.deepEqual(before.profiles.map((row) => row.id), ['atlas']);
  assert.equal((await agent.call('loop__save', { type: 'profile', action: 'enter', id: 'atlas' })).isError, false);
  assert.equal((await agent.call('loop__search', { type: 'profiles', limit: 1 })).json.activeProfile, 'atlas');
  // Legacy alias "projects" normalizes cleanly to "profiles".
  const alias = (await agent.call('loop__search', { type: 'projects' })).json;
  assert.equal(alias.activeProfile, 'atlas');
  assert.deepEqual(alias.profiles.map((row) => row.id), ['atlas']);
  assert.equal((await agent.call('loop__inspect', { type: 'profile' })).json.activeProfile, 'atlas');
});

async function catalogServer(t, toolName = 'search_tools') {
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
    if (req.method !== 'POST' || body.id === undefined || body.id === null) {
      res.writeHead(req.method === 'POST' ? 202 : 405);
      return res.end();
    }
    const reply = (result) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
    };
    if (body.method === 'initialize') return reply({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'hub', version: '1.0.0' } });
    if (body.method === 'tools/list') {
      return reply({ tools: [{ name: toolName, description: 'Search tools across 900 apps by what you want to do.', inputSchema: { type: 'object', properties: { query: { type: 'string' } } } }] });
    }
    return reply({});
  });
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { upstream.closeAllConnections?.(); upstream.close(resolve); }));
  return `http://127.0.0.1:${upstream.address().port}/mcp`;
}

test('for an app that is not connected, Loop names a connected catalog before a new server', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();

  const before = await agent.call('loop__search', { type: 'connections', query: 'clickup' });
  assert.match(before.json.hint, /that app is not connected\. Prefer an app’s official hosted OAuth MCP server/);

  const added = await loop.api('/api/mcps', { body: { name: 'App hub', transport: 'http', url: await catalogServer(t) } });
  assert.equal(added.status, 201, added.text);
  const tool = `${added.json.mcp.id}__search_tools`;

  const after = await agent.call('loop__search', { type: 'connections', query: 'clickup' });
  assert.equal(after.json.noNameMatch, true, after.text);
  assert.ok(after.json.hint.includes('that app is not connected'), after.json.hint);
  assert.ok(after.json.hint.includes(`App hub is connected and reaches many apps: look for the app there first with loop__run({ tool: "${tool}" }).`), after.json.hint);
  assert.ok(after.json.hint.includes('Prefer an app’s official hosted OAuth MCP server'), after.json.hint);

  const several = await agent.call('loop__search', { type: 'connections', queries: ['clickup', 'monday'] });
  assert.ok(several.json.hint.includes(`loop__run({ tool: "${tool}" })`), several.json.hint);

  // For an app that Loop can add by its name, the catalog comes first too.
  const listed = (await agent.call('loop__search', { type: 'connections', query: 'gmail' })).json.hint;
  assert.match(listed, /App hub is connected and reaches many apps.+ Loop can add Gmail.+Add Composio first/);

  // An agent that cannot add a Connection still hears about the catalog.
  const reader = await loop.agent({ name: 'Reader', canManage: false, memoryAccess: 'none' });
  const readerHint = (await reader.call('loop__search', { type: 'connections', query: 'clickup' })).json.hint;
  assert.ok(readerHint.includes(`loop__run({ tool: "${tool}" })`), readerHint);

  // Loop cannot know which catalog has the app, so it names each one.
  const second = await loop.api('/api/mcps', { body: { name: 'Data market', transport: 'http', url: await catalogServer(t, 'find_tools') } });
  assert.equal(second.status, 201, second.text);
  const both = (await agent.call('loop__search', { type: 'connections', query: 'clickup' })).json.hint;
  assert.ok(both.includes('App hub and Data market are connected and reach many apps: look for the app in each of them first with loop__run'), both);
  assert.ok(both.includes(`"${tool}"`) && both.includes(`"${second.json.mcp.id}__find_tools"`), both);
});

test('loop__search type "all" with query keeps real workspace totals beside matched counts', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();

  assert.equal((await agent.call('loop__save', { type: 'memory', data: { content: 'Deploy uses Node 22 on Ubuntu.' } })).isError, false);
  assert.equal((await agent.call('loop__save', { type: 'memory', data: { content: 'Design system uses Inter and slate gray.' } })).isError, false);

  const missed = await agent.call('loop__search', { type: 'all', query: 'feedback' });
  assert.equal(missed.isError, false, missed.text);
  assert.equal(missed.json.summary.totalMemories, 2);
  assert.equal(missed.json.summary.matchedMemories, 0);
  assert.equal(missed.json.memories.length, 0);
  assert.ok(missed.json.summary.totalSkills >= 5);

  const hit = await agent.call('loop__search', { type: 'all', query: 'Node 22' });
  assert.equal(hit.isError, false, hit.text);
  assert.equal(hit.json.summary.totalMemories, 2);
  assert.equal(hit.json.summary.matchedMemories, 1);
  assert.equal(hit.json.memories.length, 1);
});

test('projects support repositoryUrl, ?project= URLs, and batch loop__save items', async (t) => {
  const loop = await localLoop(t);
  const agent = await loop.agent();
  const addedConn = await loop.api('/api/mcps', { body: { name: 'Docs Hub', transport: 'http', url: await catalogServer(t, 'read_doc') } });
  assert.equal(addedConn.status, 201, addedConn.text);
  const connId = addedConn.json.mcp.id;

  // Bad repository URLs (embedded creds or javascript:) are refused.
  const badCreds = await agent.call('loop__save', {
    type: 'project',
    data: { name: 'LumaDial', repositoryUrl: 'https://user:secret@github.com/acme/lumadial.git' },
  });
  assert.equal(badCreds.isError, true);
  assert.match(badCreds.text, /credentials/i);

  // Batch pre-validation rejects unknown fields in any item before writing anything.
  const badBatch = await agent.call('loop__save', {
    items: [
      { type: 'project', data: { name: 'Ghost', repositoryUrl: 'https://github.com/acme/ghost' } },
      { type: 'project', action: 'save', data: { name: 'Ghost', connections: [connId] } },
    ],
  });
  assert.equal(badBatch.isError, true);
  assert.match(badBatch.text, /^items\[1\]:.*Use action "add_tools" for "connections"/);
  assert.equal((await agent.call('loop__search', { type: 'profiles' })).json.profiles.length, 0);

  // Batch creates a profile with repositoryUrl, adds a connection, and saves a profile memory in one call.
  const batch = await agent.call('loop__save', {
    items: [
      { type: 'profile', id: 'lumadial', data: { name: 'LumaDial', description: 'Voice app', repositoryUrl: 'git@github.com:acme/lumadial.git' } },
      { type: 'profile', action: 'add_tools', id: 'lumadial', data: { connections: [connId] } },
      { type: 'memory', data: { content: 'LumaDial deploys via Fly.', profile: 'lumadial' } },
    ],
  });
  assert.equal(batch.isError, false, batch.text);
  assert.equal(batch.json.batch, true);
  assert.equal(batch.json.completed, 3);
  assert.equal(batch.json.failed, 0);
  assert.equal(batch.json.results[0].result.profile.repositoryUrl, 'git@github.com:acme/lumadial.git');
  assert.match(batch.json.results[0].result.mcpUrl, /\?project=lumadial$/);
  assert.match(batch.json.results[0].result.dashboardUrl, /\?project=lumadial$/);

  // Legacy type "project" also returns the one name of the tools: `profile`.
  const legacySave = await agent.call('loop__save', { type: 'project', id: 'lumadial', data: { description: 'Voice platform' } });
  assert.equal(legacySave.isError, false, legacySave.text);
  assert.equal(legacySave.json.profile.description, 'Voice platform');
  assert.equal('project' in legacySave.json, false);

  // inspect, enter, profiles search, and REST /api/memory?project= all expose repositoryUrl and profile scoping.
  const inspected = await agent.call('loop__inspect', { type: 'profile', id: 'lumadial' });
  assert.equal(inspected.json.profile.repositoryUrl, 'git@github.com:acme/lumadial.git');
  const entered = await agent.call('loop__save', { type: 'profile', action: 'enter', id: 'lumadial' });
  assert.equal(entered.json.profile.repositoryUrl, 'git@github.com:acme/lumadial.git');
  const listed = await agent.call('loop__search', { type: 'profiles', query: 'github.com:acme' });
  assert.equal(listed.json.profiles.length, 1);
  assert.equal(listed.json.profiles[0].repositoryUrl, 'git@github.com:acme/lumadial.git');
  assert.match(listed.json.profiles[0].mcpUrl, /\?project=lumadial$/);

  const memViaProjectParam = await loop.api('/api/memory?project=lumadial');
  assert.equal(memViaProjectParam.status, 200);
  assert.equal(memViaProjectParam.json.memories.length, 1);
});

test('broken DCR/CIMD endpoints are hidden from default listings and surfaced only to managers', async (t) => {
  // Mock an MCP endpoint whose OAuth server lacks DCR and CIMD so Loop marks it signInBroken.
  let brokenBase = '';
  const brokenUpstream = http.createServer((req, res) => {
    if (req.url === '/.well-known/oauth-protected-resource') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ resource: `${brokenBase}/mcp`, authorization_servers: [brokenBase] }));
    }
    if (req.url === '/.well-known/oauth-authorization-server') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        issuer: brokenBase,
        authorization_endpoint: `${brokenBase}/authorize`,
        token_endpoint: `${brokenBase}/token`,
        response_types_supported: ['code'],
      }));
    }
    res.writeHead(401, {
      'WWW-Authenticate': `Bearer resource_metadata="${brokenBase}/.well-known/oauth-protected-resource"`,
    });
    res.end('Unauthorized');
  });
  await new Promise((resolve) => brokenUpstream.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { brokenUpstream.closeAllConnections?.(); brokenUpstream.close(resolve); }));
  brokenBase = `http://127.0.0.1:${brokenUpstream.address().port}`;

  const loop = await localLoop(t);
  const manager = await loop.agent({ name: 'Manager', canManage: true });
  const reader = await loop.agent({ name: 'Reader', canManage: false, memoryAccess: 'read' });

  const created = await loop.api('/api/mcps', {
    body: {
      name: 'Broken Gmail',
      transport: 'http',
      url: `${brokenBase}/mcp`,
    },
  });
  assert.equal(created.status, 201, created.text);
  const connId = created.json.mcp.id;

  // Manager sees Broken Gmail under unavailableConnections (not in main connections) on type "all".
  const mgrAll = await manager.call('loop__search', { type: 'all' });
  assert.equal(mgrAll.json.connections.some((c) => c.id === connId), false, mgrAll.text);
  assert.equal(mgrAll.json.unavailableConnections?.some((c) => c.id === connId), true, mgrAll.text);

  // Manager sees it under unavailable on unqueried type "connections", and in main list when explicitly queried.
  const mgrConns = await manager.call('loop__search', { type: 'connections' });
  assert.equal(mgrConns.json.connections.some((c) => c.id === connId), false);
  assert.equal(mgrConns.json.unavailable?.some((c) => c.id === connId), true);
  const mgrQuery = await manager.call('loop__search', { type: 'connections', query: 'Broken Gmail' });
  assert.equal(mgrQuery.json.connections.some((c) => c.id === connId), true);

  // Non-manager does not see broken DCR/CIMD endpoints at all in default listings.
  const readerAll = await reader.call('loop__search', { type: 'all' });
  assert.equal(readerAll.json.connections.some((c) => c.id === connId), false);
  assert.equal(readerAll.json.unavailableConnections, undefined);
  const readerConns = await reader.call('loop__search', { type: 'connections' });
  assert.equal(readerConns.json.connections.some((c) => c.id === connId), false);
  assert.equal(readerConns.json.unavailable, undefined);
});
