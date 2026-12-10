// The Connections that a Skill needs: what the field takes, where Loop keeps it, and what agents and the
// owner see when one of them does not work.

import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';
import { MAX_SKILL_NEEDS, normalizeSkillNeeds, skillNeedsStatus, skillNotReadyText, storedSkillNeeds } from '../lib/skill-needs.mjs';
import { SkillStore } from '../lib/skills.mjs';

async function tempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-skill-needs-'));
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));
  return dir;
}

test('needs takes Connection ids or names, and refuses what is not one', () => {
  assert.deepEqual(normalizeSkillNeeds([' acme_api ', 'Acme API', 'ACME_API', 'github']), ['acme_api', 'Acme API', 'github']);
  assert.deepEqual(normalizeSkillNeeds(null), []);
  assert.deepEqual(normalizeSkillNeeds([]), []);
  for (const bad of ['acme_api', { acme: true }, 7, [''], ['  '], [42], [null], ['x'.repeat(101)], ['a\nb'], ['tab\there']]) {
    assert.throws(() => normalizeSkillNeeds(bad), (err) => err.status === 400 && err.code === 'SKILL_NEEDS_INVALID', JSON.stringify(bad));
  }
  const many = Array.from({ length: MAX_SKILL_NEEDS + 1 }, (_, i) => `c${i}`);
  assert.throws(() => normalizeSkillNeeds(many), /at most 10/);
  assert.equal(normalizeSkillNeeds([...many.slice(0, MAX_SKILL_NEEDS), 'C0']).length, MAX_SKILL_NEEDS, 'a repeat does not count');
  // What a damaged file holds never stops a read.
  assert.deepEqual(storedSkillNeeds('acme'), []);
  assert.deepEqual(storedSkillNeeds(['ok', '', 'x'.repeat(200), 7, 'next']), ['ok', 'next'], 'a bad entry drops only itself');
  assert.equal(storedSkillNeeds(Array.from({ length: 30 }, (_, i) => `c${i}`)).length, MAX_SKILL_NEEDS);
  assert.deepEqual(storedSkillNeeds(['ok', 'Ok']), ['ok']);
});

test('the store keeps needs when the text changes or the Skill is imported again, and [] removes it', async (t) => {
  const dir = await tempDir(t);
  const skills = new SkillStore(dir);
  const first = await skills.saveSkillMarkdown('acme', { name: 'acme', description: 'Use Acme', content: '# Acme\n', needs: ['acme_api'] });
  assert.deepEqual(first.needs, ['acme_api']);
  const edited = await skills.saveSkillMarkdown('acme', { name: 'acme', description: 'Use Acme', content: '# Acme v2\n' });
  assert.deepEqual(edited.needs, ['acme_api'], 'a save without needs keeps it');
  const src = path.join(dir, 'import-src');
  await mkdir(src, { recursive: true });
  await writeFile(path.join(src, 'SKILL.md'), '---\nname: acme\ndescription: Use Acme\n---\n# Acme v3\n');
  const imported = await skills.saveFromDir('acme', src);
  assert.deepEqual(imported.needs, ['acme_api'], 'an import keeps it');
  assert.deepEqual((await skills.list()).find((s) => s.id === 'acme').needs, ['acme_api']);
  assert.deepEqual((await skills.get('acme')).needs, ['acme_api']);
  await assert.rejects(skills.saveSkillMarkdown('acme', { name: 'acme', content: '# Acme\n', needs: 'acme_api' }), /needs is a list/);
  assert.deepEqual((await skills.get('acme')).needs, ['acme_api'], 'a refused save changes nothing');
  const cleared = await skills.saveSkillMarkdown('acme', { name: 'acme', content: '# Acme\n', needs: [] });
  assert.equal(cleared.needs, undefined);
  assert.equal((await skills.get('system:loop'))?.needs, undefined, 'a Loop built-in Skill needs nothing');
});

/* ---------------- Over MCP and HTTP ---------------- */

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

async function localLoop(t) {
  // t.after hooks run in the order they were added, so one hook closes the server first and only then removes its
  // data folder: a server that is still open writes to it while it shuts down (ENOTEMPTY under load).
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-skill-needs-'));
  let srv = null;
  t.after(async () => {
    try {
      await srv?.close();
    } finally {
      await rm(dataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
  srv = await startServer({ port: 0, dataDir, home: dataDir, authMode: 'local-test', detectLocalAgents: false, autoSync: false });
  const setup = await request(srv.port, '/api/auth/setup', { body: { password: 'test-password-1234' } });
  const cookie = String(setup.headers['set-cookie']).split(';')[0];
  const api = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...opts.headers } });
  // A ready Connection that works offline.
  const utils = await startStubTools(t, { tools: ['calc'] });
  const utilsId = await addStubConnection(`http://127.0.0.1:${srv.port}`, { Cookie: cookie }, { name: 'Utils', url: utils.url });
  const agent = async (name, canManage) => {
    const made = await api('/api/agents', { body: { name, kind: 'other', profile: 'all', canManage } });
    assert.equal(made.status, 201, made.text);
    const auth = { Authorization: `Bearer ${made.json.token}` };
    const init = await request(srv.port, '/mcp', {
      headers: auth,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'claude-code', version: '2.1.332' } } },
    });
    return async (tool, args) => {
      const res = await request(srv.port, '/mcp', {
        headers: { ...auth, 'Mcp-Session-Id': init.headers['mcp-session-id'] },
        body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: tool, arguments: args } },
      });
      const { result, error } = res.json;
      if (error) return { text: error.message, isError: true, json: null };
      const text = result.content[0].text;
      let json = null;
      try { json = JSON.parse(text); } catch { /* text */ }
      return { text, isError: Boolean(result.isError), json };
    };
  };
  return { api, call: await agent('Agent', true), agent, utilsId };
}

test('an agent saves a Skill with needs, and search, inspect and the dashboard say what stops it', async (t) => {
  const loop = await localLoop(t);
  const { utilsId } = loop;
  const off = await loop.call('loop__save', { type: 'connection', data: { name: 'Acme API', url: 'https://api.acme.example/mcp', enabled: false } });
  assert.equal(off.isError, false, off.text);
  const acmeId = off.json.connection.id;

  const saved = await loop.call('loop__save', {
    type: 'skill',
    data: { name: 'acme', description: 'Run Acme sandboxes', content: '# Acme\nUse the Acme API connection.', needs: ['Acme API', utilsId, 'Weather'] },
  });
  assert.equal(saved.isError, false, saved.text);
  assert.deepEqual(saved.json.skill.needs, ['Acme API', utilsId, 'Weather']);
  assert.match(saved.json.notReady, /^Not ready: this Skill needs the Connection "Acme API" \(Off\), "Weather" \(not in Loop\)\./);

  const found = await loop.call('loop__search', { type: 'skills', query: 'acme sandboxes' });
  const row = (found.json.skills || found.json.results || []).find((s) => s.id === 'acme');
  assert.ok(row, found.text);
  assert.match(row.notReady, /"Acme API" \(Off\)/);

  const inspected = await loop.call('loop__inspect', { type: 'skill', id: 'acme' });
  assert.equal(inspected.isError, false, inspected.text);
  const needs = inspected.json.needs || inspected.json.item?.needs;
  assert.deepEqual(needs.map((n) => [n.ref, n.ready, n.connectionId || null]), [
    ['Acme API', false, acmeId],
    [utilsId, true, utilsId],
    ['Weather', false, null],
  ]);

  const page = await loop.api('/api/skills');
  const card = page.json.skills.find((s) => s.id === 'acme');
  assert.match(card.notReady, /Not ready/);
  assert.deepEqual(card.needsStatus.filter((n) => !n.ready).map((n) => n.ref), ['Acme API', 'Weather']);

  // An agent that cannot manage Loop does not see a Connection that is off, also not through a Skill.
  const reader = await loop.agent('Reader', false);
  const readerView = await reader('loop__inspect', { type: 'skill', id: 'acme' });
  assert.equal(readerView.isError, false, readerView.text);
  assert.doesNotMatch(readerView.text, new RegExp(acmeId));
  const readerNeeds = readerView.json.needs || readerView.json.item?.needs;
  assert.deepEqual(readerNeeds.find((n) => n.ref === 'Acme API'), { ref: 'Acme API', ready: false, status: 'Not in Loop' });

  // Only what works: the row is like any other.
  const ready = await loop.call('loop__save', { type: 'skill', id: 'acme', data: { needs: [utilsId] } });
  assert.equal(ready.isError, false, ready.text);
  assert.equal(ready.json.notReady, undefined);
  assert.match((await loop.call('loop__inspect', { type: 'skill', id: 'acme' })).text, /Use the Acme API connection/, 'the text stays');
  const again = await loop.call('loop__search', { type: 'skills', query: 'acme sandboxes' });
  assert.equal((again.json.skills || again.json.results || []).find((s) => s.id === 'acme').notReady, undefined);
  assert.equal((await loop.api('/api/skills')).json.skills.find((s) => s.id === 'acme').notReady, undefined);

  for (const bad of ['Acme API', [''], Array.from({ length: 11 }, (_, i) => `c${i}`)]) {
    const refused = await loop.call('loop__save', { type: 'skill', id: 'acme', data: { needs: bad } });
    assert.equal(refused.isError, true, JSON.stringify(bad));
    assert.match(refused.text, /needs|need at most/);
  }
  const cleared = await loop.call('loop__save', { type: 'skill', id: 'acme', data: { needs: [] } });
  assert.equal(cleared.json.skill.needs, undefined);
});
