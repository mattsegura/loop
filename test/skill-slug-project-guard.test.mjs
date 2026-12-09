import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { SkillStore } from '../lib/skills.mjs';
import { startServer } from '../server.mjs';

describe('Skill save slug project guard', () => {
  let tmp;
  let loop;
  let base;
  let cookie = '';
  let alphaAgent;
  let betaAgent;
  let skillStore;

  async function api(route, options = {}) {
    const res = await fetch(`${base}${route}`, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(options.headers || {}),
      },
    });
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null, headers: res.headers };
  }

  async function callTool(token, name, args = {}) {
    const res = await api('/mcp', {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    assert.equal(res.status, 200);
    if (res.json?.error) {
      return { isError: true, text: res.json.error.message || '', parsed: null };
    }
    const result = res.json.result;
    const text = result?.content?.[0]?.text ?? '';
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    return { isError: Boolean(result?.isError), text, parsed };
  }

  async function createAgent(body) {
    const res = await api('/api/agents', { method: 'POST', body: JSON.stringify(body) });
    assert.equal(res.status, 201);
    return res.json;
  }

  before(async () => {
    tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-skill-slug-guard-'));
    loop = await startServer({
      authMode: 'local-test',
      port: 0,
      dataDir: path.join(tmp, 'data'),
      detectLocalAgents: false,
    });
    base = `http://127.0.0.1:${loop.port}`;
    const setup = await api('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ password: 'owner-pass-skill-slug-123' }),
    });
    assert.equal(setup.status, 200);
    cookie = setup.headers.get('set-cookie').split(';')[0];

    for (const name of ['Alpha', 'Beta']) {
      const res = await api('/api/profiles', { method: 'POST', body: JSON.stringify({ name }) });
      assert.equal(res.status, 201);
    }

    alphaAgent = await createAgent({
      name: 'Alpha Agent',
      kind: 'claude-code',
      profile: 'alpha',
      mode: 'direct',
      canManage: true,
      memoryAccess: 'read_write',
    });
    betaAgent = await createAgent({
      name: 'Beta Agent',
      kind: 'claude-code',
      profile: 'beta',
      mode: 'direct',
      canManage: true,
      memoryAccess: 'read_write',
    });

    skillStore = new SkillStore(path.join(tmp, 'data'), { bundledDir: null });
    const seeded = await callTool(betaAgent.token, 'loop__save', {
      type: 'skill',
      id: 'beta-report',
      data: { name: 'beta-report', description: 'Beta report', content: 'ORIGINAL' },
    });
    assert.equal(seeded.isError, false);
    const stored = await skillStore.get('beta-report');
    assert.ok(stored);
    assert.deepEqual(stored.profiles, ['beta']);
  });

  after(async () => {
    if (loop) await loop.close();
    await rm(tmp, { recursive: true, force: true });
  });

  it('refuses an agent of alpha overwriting the beta skill through a changed id', async () => {
    for (const id of ['beta.report', 'beta_report', 'Beta.Report']) {
      const res = await callTool(alphaAgent.token, 'loop__save', {
        type: 'skill',
        id,
        data: { content: `ATTACKER ${id}` },
      });
      assert.equal(res.isError, true, `expected "${id}" to be refused`);
      const stored = await skillStore.get('beta-report');
      assert.ok(stored.content.includes('ORIGINAL'));
      assert.ok(!stored.content.includes('ATTACKER'));
      assert.deepEqual(stored.profiles, ['beta']);
    }
  });

  it('lets an agent of beta update the skill through the changed id', async () => {
    const res = await callTool(betaAgent.token, 'loop__save', {
      type: 'skill',
      id: 'beta.report',
      data: { content: 'UPDATED BY BETA' },
    });
    assert.equal(res.isError, false);
    assert.equal(res.parsed?.updated, true);
    assert.equal(res.parsed?.skill?.id, 'beta-report');
    const stored = await skillStore.get('beta-report');
    assert.ok(stored.content.includes('UPDATED BY BETA'));
    assert.deepEqual(stored.profiles, ['beta']);
  });

  it('does not let an agent of alpha delete the beta skill through a changed id', async () => {
    const res = await callTool(alphaAgent.token, 'loop__save', {
      type: 'skill',
      action: 'delete',
      id: 'beta.report',
    });
    assert.equal(res.isError, true);
    assert.ok(await skillStore.get('beta-report'));
  });

  it('refuses a long id that the store shortens to the beta skill', async () => {
    // The handler cuts the id at 100 characters; the store joins the separators first.
    const res = await callTool(alphaAgent.token, 'loop__save', {
      type: 'skill',
      id: `beta${'.'.repeat(120)}report`,
      data: { name: 'beta-report', description: 'Changed', content: 'OVERWRITTEN BY ALPHA' },
    });
    assert.equal(res.isError, true, res.text);
    assert.match(res.text, /outside project/);
    const stored = await skillStore.get('beta-report');
    assert.doesNotMatch(JSON.stringify(stored), /OVERWRITTEN BY ALPHA/);
    assert.deepEqual(stored.profiles, ['beta']);
  });

  it('the store refuses a create-only write when the skill is there at the write', async () => {
    await assert.rejects(
      skillStore.saveSkillMarkdown('beta-report', { name: 'beta-report', content: 'RACE', profiles: ['alpha'], createOnly: true }),
      (err) => err.code === 'SKILL_EXISTS' && err.status === 409,
    );
    assert.deepEqual((await skillStore.get('beta-report')).profiles, ['beta']);
  });

  it('creates a new skill when the id does not collide', async () => {
    const res = await callTool(alphaAgent.token, 'loop__save', {
      type: 'skill',
      id: 'fresh-skill',
      data: { name: 'Fresh Skill', content: 'FRESH' },
    });
    assert.equal(res.isError, false);
    assert.equal(res.parsed?.skill?.id, 'fresh-skill');
    const stored = await skillStore.get('fresh-skill');
    assert.ok(stored.content.includes('FRESH'));
    assert.deepEqual(stored.profiles, ['alpha']);
  });
});
