// Pi as a harness of Loop (earendil-works/pi, packages/coding-agent/docs/mcp.md). The default exposure of Pi
// ("codemode") declares no MCP tool to the model, so a model there does not learn that Loop exists. Loop writes its
// entry with the three tools of Loop as "direct" and with a description, and Pi reads Skills from ~/.agents/skills.
// Each test uses a temporary home folder: never the real ~/.pi or ~/.agents.
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import {
  LOOP_SERVER_DESCRIPTION,
  PI_DIRECT_TOOLS,
  buildServerEntry,
  detectInstallableAgents,
  installLoopIntoAgent,
} from '../lib/agent-installer.mjs';
import { AGENT_MANIFEST_BY_ID, getAgentSkillPaths, getGlobalSkillDirs } from '../lib/agents/manifest.mjs';

const LOOP_URL = 'https://loop.example.org/mcp';
const TOKEN = `loop_test_${'p'.repeat(20)}`;
const TOKEN_2 = `loop_test_${'q'.repeat(20)}`;

async function tempHome(t) {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-pi-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  return home;
}

const DIRECT = {
  loop__search: 'direct',
  loop__inspect: 'direct',
  loop__run: 'direct',
  loop__resume: 'direct',
  loop__write: 'direct',
  loop__handoff: 'direct',
};

test('the Pi entry of Loop: the six tools of Loop are direct, with a description of the server', () => {
  assert.deepEqual([...PI_DIRECT_TOOLS], [
    'loop__search',
    'loop__inspect',
    'loop__run',
    'loop__resume',
    'loop__write',
    'loop__handoff',
  ]);
  const entry = buildServerEntry('pi', { url: LOOP_URL, token: TOKEN });
  assert.deepEqual(entry, {
    url: LOOP_URL,
    headers: { Authorization: `Bearer ${TOKEN}` },
    description: LOOP_SERVER_DESCRIPTION,
    toolExposure: DIRECT,
  });
  // The description is one line that says what Loop is and names the tools; it holds no secret.
  assert.match(entry.description, /^Loop: /);
  for (const tool of PI_DIRECT_TOOLS) assert.ok(entry.description.includes(tool), tool);
  assert.ok(!entry.description.includes('\n') && entry.description.length <= 360);
  assert.doesNotMatch(JSON.stringify({ ...entry, headers: {} }), /loop_test_/);
  // Loop does not set the exposure of the server: the other tools of Loop keep the choice of the user.
  assert.equal('exposure' in entry, false);

  // The other apps keep their own shape, with no field of Pi.
  for (const other of ['cursor', 'claude-code', 'gemini', 'windsurf', 'opencode', 'antigravity', 'muse', 'kimi-code']) {
    const plain = buildServerEntry(other, { url: LOOP_URL, token: TOKEN, existing: { toolExposure: { x: 'direct' }, exposure: 'hidden' } });
    assert.equal('toolExposure' in plain, false, other);
    assert.equal('description' in plain, false, other);
    assert.equal('exposure' in plain, false, other);
  }
});

test('Loop installs itself into ~/.pi/agent/mcp.json with direct tools, and keeps the other servers', async (t) => {
  const home = await tempHome(t);
  const file = path.join(home, '.pi', 'agent', 'mcp.json');
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify({
    $schema: 'https://pi.dev/schemas/mcp.schema.json',
    autoEnableCodemode: true,
    mcpServers: { docs: { url: 'https://example.com/mcp', description: 'Product docs', exposure: 'deferred' } },
  }, null, 2));

  const written = await installLoopIntoAgent('pi', { url: LOOP_URL, token: TOKEN, home, env: {}, platform: 'linux' });
  assert.deepEqual([written.id, written.name, written.configPath], ['pi', 'Pi', '~/.pi/agent/mcp.json']);
  const config = JSON.parse(await readFile(file, 'utf8'));
  assert.deepEqual(config.mcpServers.loop, {
    url: LOOP_URL,
    headers: { Authorization: `Bearer ${TOKEN}` },
    description: LOOP_SERVER_DESCRIPTION,
    toolExposure: DIRECT,
  });
  assert.deepEqual(config.mcpServers.docs, { url: 'https://example.com/mcp', description: 'Product docs', exposure: 'deferred' }, 'the other server is unchanged');
  assert.deepEqual([config.$schema, config.autoEnableCodemode], ['https://pi.dev/schemas/mcp.schema.json', true]);
  assert.equal((await stat(file)).mode & 0o077, 0, 'only the user reads the file with the key');

  const detected = (await detectInstallableAgents({ home, env: {}, platform: 'linux', endpoint: LOOP_URL })).find((a) => a.id === 'pi');
  assert.deepEqual([detected.installed, detected.connected, detected.configPath], [true, true, '~/.pi/agent/mcp.json']);
});

test('a new install on Pi keeps the choices of the user and gives a new key', async (t) => {
  const home = await tempHome(t);
  const file = path.join(home, '.pi', 'agent', 'mcp.json');
  await installLoopIntoAgent('pi', { url: LOOP_URL, token: TOKEN, home, env: {}, platform: 'linux' });
  // The user changes things in Pi (/mcp): the save tool goes back to codemode, the other tools are deferred,
  // and the server is off in this session.
  const edited = JSON.parse(await readFile(file, 'utf8'));
  edited.mcpServers.loop = {
    ...edited.mcpServers.loop,
    enabled: false,
    exposure: 'deferred',
    timeout: 120,
    description: 'My own words',
    toolExposure: { loop__write: 'codemode', 'loop__inspect*': 'direct', broken: 7 },
    unknownField: 'dropped',
  };
  await writeFile(file, JSON.stringify(edited, null, 2));

  await installLoopIntoAgent('pi', { url: LOOP_URL, token: TOKEN_2, home, env: {}, platform: 'linux', backup: false });
  const entry = JSON.parse(await readFile(file, 'utf8')).mcpServers.loop;
  assert.deepEqual(entry, {
    url: LOOP_URL,
    headers: { Authorization: `Bearer ${TOKEN_2}` },
    description: LOOP_SERVER_DESCRIPTION,
    enabled: false,
    exposure: 'deferred',
    timeout: 120,
    toolExposure: {
      loop__search: 'direct',
      loop__inspect: 'direct',
      loop__run: 'direct',
      loop__resume: 'direct',
      loop__write: 'codemode',
      loop__handoff: 'direct',
      'loop__inspect*': 'direct',
    },
  });
  assert.doesNotMatch(await readFile(file, 'utf8'), new RegExp(TOKEN), 'the earlier key is gone');
});

test('Pi reads Skills from ~/.agents/skills, and the manifest turns its Skill link on', () => {
  assert.equal(AGENT_MANIFEST_BY_ID.pi.supportsSkillLink, true);
  const home = '/fake/home';
  const paths = getAgentSkillPaths('pi', { home, env: {}, cwd: '/repo' });
  assert.deepEqual([paths.globalDir, paths.projectDirs], [`${home}/.agents/skills`, ['/repo/.agents/skills']]);
  const shared = getGlobalSkillDirs({ home, env: {} }).find((d) => d.dir === paths.globalDir);
  assert.deepEqual([shared.id, shared.agents.includes('pi')], ['shared-agents', true]);
});
