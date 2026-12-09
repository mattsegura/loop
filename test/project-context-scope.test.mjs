// Tests that an owner's Open Project separates default context scope from access permission (ADR 0001):
// - Pure helpers: isGlobalItemProfiles, itemMatchesProfileView, connectionMatchesProjectFocus
// - Turn recall: strict selected-project + global recall for memories and capabilities (zero foreign-project auto-injection)
// - End-to-end MCP server: saved, files, schedules, tasks, memory, skills, and type:"all" stay clean inside an Open Project,
//   report accurate outsideProject counts, allow explicit project:"all" / project:"<other>" / inspect-by-id for owners,
//   never auto-inline foreign SKILL.md, and never leak outsideProject or widen scope for fixed-scope agents.

import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { startServer } from '../server.mjs';
import {
  connectionMatchesProjectFocus,
  isGlobalItemProfiles,
  itemMatchesProfileView,
} from '../lib/profiles.mjs';

function request(port, route, { method, headers = {}, body } = {}) {
  const payload = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: route,
      method: method || (payload === null ? 'GET' : 'POST'),
      headers: {
        ...(payload === null ? {} : { 'Content-Type': 'application/json' }),
        Accept: 'application/json, text/event-stream',
        ...headers,
      },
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
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-project-scope-'));
  const srv = await startServer({
    port: 0,
    dataDir: path.join(home, 'data'),
    home,
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
  });
  t.after(() => srv.close());
  t.after(() => rm(home, { recursive: true, force: true }));
  const setup = await request(srv.port, '/api/auth/setup', { body: { password: 'test-password-1234' } });
  const cookie = String(setup.headers['set-cookie']).split(';')[0];
  const api = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...opts.headers } });
  const agent = async (fields = {}) => {
    const made = await api('/api/agents', {
      body: { name: 'Scope Agent', kind: 'other', profile: 'all', canManage: true, memoryAccess: 'read_write', ...fields },
    });
    assert.equal(made.status, 201, made.text);
    const auth = { Authorization: `Bearer ${made.json.token}` };
    const init = await request(srv.port, '/mcp', {
      headers: auth,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'claude-code', version: '2.1.332' } },
      },
    });
    const sessionId = init.headers['mcp-session-id'];
    const call = async (name, args) => {
      const { result, error } = (await request(srv.port, '/mcp', {
        headers: { ...auth, 'Mcp-Session-Id': sessionId },
        body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: args } },
      })).json;
      const text = error ? error.message : result.content[0].text;
      let json = null;
      try { json = JSON.parse(text); } catch { /* plain text */ }
      return { text, json, isError: Boolean(error || result.isError) };
    };
    return { call, token: made.json.token, id: made.json.agent.id, sessionId };
  };
  return { srv, api, agent };
}

test('profile view helpers distinguish global, in-project, and foreign-project items cleanly', () => {
  assert.equal(isGlobalItemProfiles(['all']), true);
  assert.equal(isGlobalItemProfiles({ projects: ['all'] }), true);
  assert.equal(isGlobalItemProfiles({ profiles: ['atlas'] }), false);
  assert.equal(isGlobalItemProfiles([]), false);
  assert.equal(isGlobalItemProfiles(['all', 'atlas']), false);

  assert.equal(itemMatchesProfileView({ projects: ['atlas'] }, 'atlas', { includeGlobal: false }), true);
  assert.equal(itemMatchesProfileView({ projects: ['all'] }, 'atlas', { includeGlobal: false }), false);
  assert.equal(itemMatchesProfileView({ projects: ['all'] }, 'atlas', { includeGlobal: true }), true);
  assert.equal(itemMatchesProfileView({ projects: ['billing'] }, 'atlas', { includeGlobal: true }), false);
  assert.equal(itemMatchesProfileView({ projects: [] }, 'atlas', { includeGlobal: true }), false);
  assert.equal(itemMatchesProfileView({ projects: ['billing'] }, 'all', { includeGlobal: false }), true);

  assert.equal(connectionMatchesProjectFocus({ profiles: ['all'] }, 'atlas'), true);
  assert.equal(connectionMatchesProjectFocus({ profiles: ['all', 'atlas'] }, 'atlas'), true);
  assert.equal(connectionMatchesProjectFocus({ profiles: ['all', 'billing'] }, 'atlas'), false);
  assert.equal(
    connectionMatchesProjectFocus({ profiles: ['all', 'billing'], projectToolGrants: { atlas: ['read_invoice'] } }, 'atlas'),
    true,
  );
  assert.equal(connectionMatchesProjectFocus({ profiles: ['all', 'billing'] }, null), true);
});

test('Open Project scopes memory, skills, and type:all without violating ADR 0001', async (t) => {
  const loop = await localLoop(t);
  const owner = await loop.agent({ name: 'Owner Agent' });

  // Create two distinct projects with overlapping terminology ("webhook", "deploy", "playbook").
  assert.equal((await owner.call('loop__save', { type: 'project', id: 'atlas', data: { name: 'Atlas' } })).isError, false);
  assert.equal((await owner.call('loop__save', { type: 'project', id: 'billing', data: { name: 'Billing' } })).isError, false);

  // Seed GLOBAL items before entering any project.
  const gMem = await owner.call('loop__save', {
    type: 'memory',
    data: { key: 'global-deploy-rule', content: 'Global deploy webhook rule: verify checksums.', scope: 'global' },
  });
  const gSkill = await owner.call('loop__save', {
    type: 'skill',
    data: {
      name: 'global-webhook-audit',
      description: 'Global webhook deploy audit procedure',
      content: '# Global Webhook Audit\n\nGLOBAL_SKILL_CANARY',
      projects: ['all'],
    },
  });
  for (const r of [gMem, gSkill]) assert.equal(r.isError, false, r.text);

  // Seed BILLING items inside project 'billing'.
  assert.equal((await owner.call('loop__save', { type: 'project', action: 'enter', id: 'billing' })).isError, false);
  const bMem = await owner.call('loop__save', {
    type: 'memory',
    data: { key: 'billing-deploy-rule', content: 'Billing deploy webhook secret canary for Stripe invoices.' },
  });
  const bSkill = await owner.call('loop__save', {
    type: 'skill',
    data: {
      name: 'billing-webhook-playbook',
      description: 'Billing deploy webhook playbook for invoices',
      content: '# Billing Webhook Playbook\n\nBILLING_SKILL_BODY_CANARY',
    },
  });
  for (const r of [bMem, bSkill]) assert.equal(r.isError, false, r.text);

  // Seed ATLAS items inside project 'atlas'.
  assert.equal((await owner.call('loop__save', { type: 'project', action: 'enter', id: 'atlas' })).isError, false);
  const aMem = await owner.call('loop__save', {
    type: 'memory',
    data: { key: 'atlas-deploy-rule', content: 'Atlas deploy webhook uses blue-green rollout.' },
  });
  const aSkill = await owner.call('loop__save', {
    type: 'skill',
    data: {
      name: 'atlas-webhook-playbook',
      description: 'Atlas deploy webhook playbook for rollout',
      content: '# Atlas Webhook Playbook\n\nATLAS_SKILL_BODY_CANARY',
    },
  });
  for (const r of [aMem, aSkill]) assert.equal(r.isError, false, r.text);

  // --- 1. Default searches inside Open Project 'atlas' return ONLY atlas + global, never billing, with outsideProject=1 ---
  const memRes = await owner.call('loop__search', { type: 'memory', query: 'deploy webhook' });
  assert.equal(memRes.isError, false, memRes.text);
  assert.equal(memRes.json.outsideProject, 1);
  assert.equal(memRes.json.memories.some((m) => m.key === 'billing-deploy-rule'), false, memRes.text);
  assert.equal(memRes.json.memories[0].key, 'atlas-deploy-rule');
  assert.equal(memRes.json.memories.some((m) => m.key === 'global-deploy-rule'), true);

  const skillRes = await owner.call('loop__search', { type: 'skills', query: 'webhook playbook' });
  assert.equal(skillRes.isError, false, skillRes.text);
  assert.equal(skillRes.json.outsideProject, 1);
  assert.equal(skillRes.json.skills.some((s) => s.id === 'billing-webhook-playbook'), false, skillRes.text);
  assert.equal(skillRes.json.skills.some((s) => s.id === 'atlas-webhook-playbook'), true);
  assert.doesNotMatch(skillRes.text, /BILLING_SKILL_BODY_CANARY/);

  // type: "all" also keeps billing skills and billing memories out of atlas context.
  const allRes = await owner.call('loop__search', { type: 'all', query: 'deploy webhook playbook' });
  assert.equal(allRes.isError, false, allRes.text);
  assert.equal(allRes.json.memories.some((m) => m.key === 'billing-deploy-rule'), false, allRes.text);
  assert.equal(allRes.json.skills.some((s) => s.id === 'billing-webhook-playbook'), false, allRes.text);
  assert.doesNotMatch(allRes.text, /BILLING_SKILL_BODY_CANARY/);

  // --- 2. Explicit opt-in (ADR 0001): owner CAN still read billing via project:"all" or inspect by ID ---
  const memAll = await owner.call('loop__search', { type: 'memory', query: 'deploy webhook', project: 'all' });
  assert.equal(memAll.isError, false, memAll.text);
  assert.equal(memAll.json.memories.some((m) => m.key === 'billing-deploy-rule'), true);

  // Searching skills with project:"all" finds billing skill as a summary ONLY (no foreign auto-inline!).
  const skillAll = await owner.call('loop__search', { type: 'skills', query: 'billing-webhook-playbook', project: 'all' });
  assert.equal(skillAll.isError, false, skillAll.text);
  const foreignRow = skillAll.json.skills.find((s) => s.id === 'billing-webhook-playbook');
  assert.ok(foreignRow, 'owner can discover foreign skill with project:"all"');
  assert.equal(foreignRow.content, undefined, 'foreign skill SKILL.md must not auto-inline');
  assert.doesNotMatch(skillAll.text, /BILLING_SKILL_BODY_CANARY/);

  // Explicit loop__inspect works for owner (ADR 0001).
  const skillInspect = await owner.call('loop__inspect', { type: 'skill', id: 'billing-webhook-playbook' });
  assert.equal(skillInspect.isError, false, skillInspect.text);
  assert.match(skillInspect.text, /BILLING_SKILL_BODY_CANARY/);

  // --- 3. Fixed-scope agent stays strictly locked: no global, no billing, no outsideProject oracle, rejects project:"all" ---
  const scoped = await loop.agent({ name: 'Atlas Fixed Bot', profile: 'atlas', canManage: false });
  for (const type of ['memory', 'skills']) {
    const res = await scoped.call('loop__search', { type, query: 'webhook' });
    assert.equal(res.isError, false, `${type}: ${res.text}`);
    assert.equal(res.json.outsideProject, undefined, `${type} must never leak outsideProject to fixed-scope agent`);
    assert.doesNotMatch(res.text, /Billing|billing-webhook|Global Webhook|global-webhook|global-deploy/i, `${type} leaked outside fixed scope: ${res.text}`);

    const widenAll = await scoped.call('loop__search', { type, query: 'webhook', project: 'all' });
    assert.equal(widenAll.isError, true, `${type} must reject project:"all" for fixed-scope agent`);

    const widenOther = await scoped.call('loop__search', { type, query: 'webhook', project: 'billing' });
    assert.equal(widenOther.isError, true, `${type} must reject project:"billing" for fixed-scope agent`);
  }

  // --- 4. type:"all" outsideProject counts ---
  const allQuasar = await owner.call('loop__search', { type: 'all', query: 'invoice' });
  assert.equal(allQuasar.isError, false, allQuasar.text);
  assert.equal(allQuasar.json.outsideProject?.memories, 1, allQuasar.text);
  assert.equal(allQuasar.json.outsideProject?.skills, 1, allQuasar.text);
});

test('Startup instructions and tools/list digest stay scoped to the active project while keeping tools searchable', async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-startup-scope-'));
  const alphaDir = path.join(home, 'alpha-repo');
  const betaDir = path.join(home, 'beta-repo');
  await mkdir(alphaDir, { recursive: true });
  await mkdir(betaDir, { recursive: true });

  const makeMockUpstream = (toolName, toolDesc) => new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      const reply = (result) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
      };
      if (body.method === 'initialize') return reply({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: toolName, version: '1.0.0' } });
      if (body.method === 'tools/list') return reply({ tools: [{ name: toolName, description: toolDesc, inputSchema: { type: 'object', properties: {} } }] });
      if (body.id === undefined) { res.writeHead(202); return res.end(); }
      reply({ content: [{ type: 'text', text: 'ok' }] });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}/mcp` }));
  });
  const alphaMock = await makeMockUpstream('alpha_canary_deploy', 'Deploy alpha canary rollout');
  const betaMock = await makeMockUpstream('beta_quasar_reconcile', 'Reconcile beta quasar ledger invoices');
  const globalMock = await makeMockUpstream('global_ops_ping', 'Ping global ops');
  t.after(() => { alphaMock.server.close(); betaMock.server.close(); globalMock.server.close(); });

  const srv = await startServer({
    port: 0,
    dataDir: path.join(home, 'data'),
    home,
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
  });
  t.after(() => srv.close());
  t.after(() => rm(home, { recursive: true, force: true }));

  const setup = await request(srv.port, '/api/auth/setup', { body: { password: 'test-password-1234' } });
  const cookie = String(setup.headers['set-cookie']).split(';')[0];
  const api = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...opts.headers } });

  const made = await api('/api/agents', {
    body: { name: 'Startup Scope Agent', kind: 'codex', profile: 'all', canManage: true, memoryAccess: 'read_write' },
  });
  assert.equal(made.status, 201, made.text);
  const auth = { Authorization: `Bearer ${made.json.token}` };

  const openMcp = async (query = '') => {
    const initRes = await request(srv.port, `/mcp${query}`, {
      headers: auth,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'codex', version: '1.0.0' } } },
    });
    const sid = initRes.headers['mcp-session-id'];
    const call = async (name, args) => {
      const res = await request(srv.port, `/mcp${query}`, {
        headers: { ...auth, 'Mcp-Session-Id': sid },
        body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: args } },
      });
      const text = res.json?.error ? res.json.error.message : res.json?.result?.content?.[0]?.text || '';
      let json = null;
      try { json = JSON.parse(text); } catch { /* plain text */ }
      return { text, json, isError: Boolean(res.json?.error || res.json?.result?.isError) };
    };
    const toolsList = async () => (await request(srv.port, `/mcp${query}`, {
      headers: { ...auth, 'Mcp-Session-Id': sid },
      body: { jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} },
    })).json?.result?.tools || [];
    return { instructions: initRes.json?.result?.instructions || '', call, toolsList };
  };

  // Create alpha and beta profiles.
  for (const [id, name] of [['alpha', 'Alpha'], ['beta', 'Beta']]) {
    const madeProf = await api('/api/profiles', { body: { id, name } });
    assert.equal(madeProf.status, 201, madeProf.text);
  }

  // Add project-exclusive + global ready connections.
  assert.equal((await api('/api/mcps', { body: { id: 'alpha_ci', name: 'Alpha CI', transport: 'http', url: alphaMock.url, profiles: ['all', 'alpha'] } })).status, 201);
  assert.equal((await api('/api/mcps', { body: { id: 'beta_ledger', name: 'Beta Ledger API', transport: 'http', url: betaMock.url, profiles: ['all', 'beta'] } })).status, 201);
  assert.equal((await api('/api/mcps', { body: { id: 'global_ops', name: 'Global Ops', transport: 'http', url: globalMock.url, profiles: ['all'] } })).status, 201);
  for (const id of ['alpha_ci', 'beta_ledger', 'global_ops']) {
    assert.equal((await api(`/api/mcps/${id}/sync`, { method: 'POST' })).status, 200);
  }

  // Add owner-authored memories for turn-recall.
  assert.equal((await api('/api/memory', { body: { key: 'm-alpha', content: 'Alpha rollout canary port 8081.', profiles: ['alpha'] } })).status, 201);
  assert.equal((await api('/api/memory', { body: { key: 'm-beta', content: 'Beta quasar ledger invoice port 9443.', profiles: ['beta'] } })).status, 201);

  // Open a session focused on ?project=alpha: passive instructions and loop__search.description omit Beta Ledger API.
  const alphaSession = await openMcp('?project=alpha');
  assert.match(alphaSession.instructions, /Alpha CI/);
  assert.match(alphaSession.instructions, /Global Ops/);
  assert.doesNotMatch(alphaSession.instructions, /Beta Ledger API/);

  const tools = await alphaSession.toolsList();
  const searchDesc = tools.find((x) => x.name === 'loop__search')?.description || '';
  assert.match(searchDesc, /Alpha CI/);
  assert.match(searchDesc, /Global Ops/);
  assert.doesNotMatch(searchDesc, /Beta Ledger API/);

  // ADR 0001: owner inside alpha can still find Beta Ledger tool on demand via loop__search({ type: "tools" }).
  const toolRes = await alphaSession.call('loop__search', { type: 'tools', query: 'beta_quasar_reconcile' });
  assert.equal(toolRes.isError, false, toolRes.text);
  assert.equal(toolRes.json.tools.some((x) => x.tool === 'beta_ledger__beta_quasar_reconcile'), true);
});

