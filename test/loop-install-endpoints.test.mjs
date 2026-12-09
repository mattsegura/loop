// `loop install` and `loop status` on a computer where each agent has two Loop servers: `loop` (a hosted Loop)
// and `loop-dev` (the Local Loop of a developer). The rules under test:
//   1. With no --url, the command uses the endpoint that the agents already have. It never moves an entry.
//   2. The skill and the hooks belong to `loop` only, and they come from the Loop that serves the endpoint:
//      the released agent files of a hosted Loop, or the install of a Local Loop (also a paired one).
// Each test uses temporary folders and a fake network only: never the real home of the user.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { hookRunnerPath } from '../lib/agent-hooks.mjs';
import { runLoopCli } from '../scripts/loop-cli.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOSTED = 'https://loop.example.org';
const LOCAL = 'http://127.0.0.1:8799';
const CHECKOUT_HOOK = path.join(ROOT, 'hooks', 'loop-hook.mjs');

const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const json = (value) => `${JSON.stringify(value, null, 2)}\n`;
const readJson = async (file) => JSON.parse(await readFile(file, 'utf8'));

// The agent files that the hosted Loop publishes: the hook and its text come from this repository.
const HOOK_SOURCE = await readFile(CHECKOUT_HOOK);
const SESSION_START_SOURCE = await readFile(path.join(ROOT, 'hooks', 'session-start.json'));
const RELEASED_SKILL = Buffer.from('---\nname: loop\ndescription: Released fixture skill.\n---\n\n# Loop (released)\n');

// A fake network. The hosted Loop serves its release; the Local Loop answers the pairing question.
function fakeFetch({ paired = null, hostedDown = false, calls = [] } = {}) {
  return async (url) => {
    const href = String(url);
    calls.push(href);
    if (href.startsWith(HOSTED)) {
      if (hostedDown) throw new Error('network down (fixture)');
      if (href === `${HOSTED}/release.json`) {
        return Response.json({
          release: 'fixture-1',
          version: '1.0.0',
          agentFiles: {
            skill: { url: `${HOSTED}/agent-files/loop-skill.md`, sha256: sha256(RELEASED_SKILL) },
            sessionStart: { url: `${HOSTED}/agent-files/session-start.json`, sha256: sha256(SESSION_START_SOURCE) },
            hook: { url: `${HOSTED}/agent-files/loop-hook.mjs`, sha256: sha256(HOOK_SOURCE) },
          },
        });
      }
      if (href === `${HOSTED}/agent-files/loop-skill.md`) return new Response(RELEASED_SKILL);
      if (href === `${HOSTED}/agent-files/session-start.json`) return new Response(SESSION_START_SOURCE);
      if (href === `${HOSTED}/agent-files/loop-hook.mjs`) return new Response(HOOK_SOURCE);
      return new Response('not found', { status: 404 });
    }
    if (href.startsWith('http://127.0.0.1:')) {
      if (href.includes('/health')) return Response.json({ ok: true, service: 'loop', version: 'fixture' });
      if (href.includes('/api/local/connect')) {
        return Response.json(paired ? { linked: true, paired: true, cloudUrl: paired } : { linked: false, paired: false });
      }
    }
    return new Response('not found', { status: 404 });
  };
}

async function tempHome(t) {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-install-endpoints-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  for (const dir of ['.claude', '.codex', '.cursor']) await mkdir(path.join(home, dir), { recursive: true });
  return home;
}

// Writes the MCP entries of Claude Code, Codex and Cursor: `loop`, and `loop-dev` when `devUrl` is given.
async function writeEntries(home, { loopUrl, devUrl = null, cursorLoopUrl = loopUrl }) {
  const dev = (key) => (devUrl ? { 'loop-dev': { [key]: devUrl } } : {});
  await writeFile(path.join(home, '.claude.json'), json({ mcpServers: { loop: { type: 'http', url: loopUrl }, ...(devUrl ? { 'loop-dev': { type: 'http', url: devUrl } } : {}) }, other: 1 }));
  await writeFile(path.join(home, '.cursor', 'mcp.json'), json({ mcpServers: { loop: { url: cursorLoopUrl }, ...dev('url') } }));
  await writeFile(
    path.join(home, '.codex', 'config.toml'),
    `[mcp_servers.loop]\nurl = "${loopUrl}"\ndefault_tools_approval_mode = "approve"\n${devUrl ? `\n[mcp_servers.loop-dev]\nurl = "${devUrl}"\ndefault_tools_approval_mode = "approve"\n` : ''}`,
  );
}

const hookCommand = (script, arg, client) => ({ type: 'command', command: `"${process.execPath}" "${script}" ${arg} --client ${client}`, timeout: 5 });

// A computer that uses a hosted Loop: its released agent files, and the SessionStart hook that runs them.
async function seedHostedLoop(home, { devEntries = true } = {}) {
  const agentFiles = path.join(home, '.loop', 'agent-files');
  await mkdir(path.join(agentFiles, 'skills', 'loop'), { recursive: true });
  await writeFile(path.join(agentFiles, 'loop-hook.mjs'), HOOK_SOURCE);
  await writeFile(path.join(agentFiles, 'session-start.json'), SESSION_START_SOURCE);
  await writeFile(path.join(agentFiles, 'skills', 'loop', 'SKILL.md'), RELEASED_SKILL);
  await writeFile(path.join(agentFiles, 'release.json'), json({
    mode: 'standalone',
    origin: HOSTED,
    release: 'fixture-1',
    version: '1.0.0',
    skillSha256: sha256(RELEASED_SKILL),
    sessionStartSha256: sha256(SESSION_START_SOURCE),
    hookSha256: sha256(HOOK_SOURCE),
  }));
  const released = path.join(agentFiles, 'loop-hook.mjs');
  await writeFile(path.join(home, '.claude', 'settings.json'), json({
    model: 'keep-me',
    hooks: { SessionStart: [{ hooks: [hookCommand(released, 'session-start', 'claude-code')] }] },
  }));
  await writeFile(path.join(home, '.codex', 'hooks.json'), json({ hooks: { SessionStart: [{ hooks: [hookCommand(released, 'session-start', 'codex')] }] } }));
  await writeEntries(home, { loopUrl: `${HOSTED}/mcp`, devUrl: devEntries ? `${LOCAL}/mcp` : null });
  return { agentFiles, released };
}

async function cli(home, argv, { fetchOptions = {}, env = {} } = {}) {
  const calls = [];
  const out = await runLoopCli(argv, {
    home,
    env: { LOOP_NO_AUTO_UPDATE: '1', ...env },
    fetch: fakeFetch({ ...fetchOptions, calls }),
    log: () => {},
    appDir: ROOT,
    binDir: null,
  });
  return { out, calls };
}

// Loop's own hooks in a Claude Code or Codex hook file, as [event, command or tool] pairs.
async function loopHooks(file) {
  const data = await readJson(file);
  const found = [];
  for (const [event, groups] of Object.entries(data.hooks || {})) {
    for (const group of groups) {
      for (const hook of group.hooks || []) {
        if (typeof hook.command === 'string' && hook.command.includes('loop-hook.mjs')) found.push([event, hook.command]);
        else if (hook.type === 'mcp_tool' && hook.tool === 'loop__turn_recall') found.push([event, `mcp_tool ${hook.server}`]);
      }
    }
  }
  return found;
}

const actions = (rows) => [...new Set((rows || []).map((row) => row.action))].sort();
const urlsOf = async (home) => {
  const servers = (await readJson(path.join(home, '.claude.json'))).mcpServers;
  return Object.fromEntries(Object.entries(servers).map(([name, entry]) => [name, entry.url]));
};

test('with no --url, loop install keeps `loop` on the hosted Loop that the agents already have', async (t) => {
  const home = await tempHome(t);
  await seedHostedLoop(home);
  const before = await readFile(path.join(home, '.claude.json'), 'utf8');

  // The Local Loop of the developer runs on this computer and is not paired. It must not become `loop`.
  const plan = (await cli(home, ['install', '--dry-run', '--json'])).out;
  assert.equal(plan.url, `${HOSTED}/mcp`);
  assert.equal(plan.urlSource, 'config');
  assert.deepEqual(actions(plan.mcp), ['keep'], 'no entry moves');
  assert.equal(await readFile(path.join(home, '.claude.json'), 'utf8'), before, 'a dry run writes nothing');

  const done = (await cli(home, ['install', '--json'])).out;
  assert.equal(done.ok, true);
  assert.deepEqual(await urlsOf(home), { loop: `${HOSTED}/mcp`, 'loop-dev': `${LOCAL}/mcp` });

  const status = (await cli(home, ['status', '--json'])).out;
  assert.equal(status.activeEndpoint, `${HOSTED}/mcp`);
  assert.equal(status.endpointSource, 'config');
  assert.deepEqual(status.mismatches, [], 'a hosted `loop` beside a Local Loop is not a mismatch');

  // A stated port says where the Local Loop is. It does not move an entry for a hosted Loop.
  const withPort = (await cli(home, ['install', '--port', '8800', '--dry-run', '--json'])).out;
  assert.equal(withPort.url, `${HOSTED}/mcp`);
});

test('loop install stops when the agents do not agree on the endpoint, until --url says which one', async (t) => {
  const home = await tempHome(t);
  await seedHostedLoop(home);
  await writeEntries(home, { loopUrl: `${HOSTED}/mcp`, devUrl: `${LOCAL}/mcp`, cursorLoopUrl: `${LOCAL}/mcp` });
  const cursorBefore = await readFile(path.join(home, '.cursor', 'mcp.json'), 'utf8');

  await assert.rejects(cli(home, ['install', '--json']), /do not agree on the "loop" endpoint/);
  assert.equal(await readFile(path.join(home, '.cursor', 'mcp.json'), 'utf8'), cursorBefore, 'nothing was written');

  const status = (await cli(home, ['status', '--json'])).out;
  assert.equal(status.activeEndpoint, null);
  assert.equal(status.endpointConflict.length, 2);

  const done = (await cli(home, ['install', '--url', HOSTED, '--json'])).out;
  assert.equal(done.ok, true);
  assert.equal((await readJson(path.join(home, '.cursor', 'mcp.json'))).mcpServers.loop.url, `${HOSTED}/mcp`);
});

test('for a hosted Loop, the hooks run the released hook file and the skill root links to the released skill', async (t) => {
  const home = await tempHome(t);
  const { agentFiles, released } = await seedHostedLoop(home);
  // The state that an install from a checkout left: hooks on the checkout with turn recall, and a skill copy.
  await writeFile(path.join(home, '.claude', 'settings.json'), json({
    model: 'keep-me',
    hooks: {
      SessionStart: [{ hooks: [hookCommand(CHECKOUT_HOOK, 'session-start', 'claude-code')] }],
      UserPromptSubmit: [
        { hooks: [{ type: 'command', command: 'echo other-tool' }] },
        { hooks: [hookCommand(CHECKOUT_HOOK, 'turn-sketch', 'claude-code'), { type: 'mcp_tool', server: 'loop', tool: 'loop__turn_recall', input: {}, timeout: 2 }] },
      ],
      Stop: [{ hooks: [hookCommand(CHECKOUT_HOOK, 'session-stop', 'claude-code')] }],
    },
  }));
  const canonical = path.join(home, '.agents', 'skills', 'loop');
  await mkdir(canonical, { recursive: true });
  await writeFile(path.join(canonical, 'SKILL.md'), await readFile(path.join(ROOT, 'skills', 'loop', 'SKILL.md')));

  const plan = (await cli(home, ['install', '--dry-run', '--json'])).out;
  assert.equal(plan.files.source, 'release');
  assert.equal(plan.skills.canonicalAction, 'update');
  assert.equal(plan.hooks.find((row) => row.id === 'claude-code').action, 'update', 'the plan shows the hook change');
  assert.equal((await lstat(canonical)).isDirectory(), true, 'a dry run writes nothing');

  const done = (await cli(home, ['install', '--json'])).out;
  assert.equal(done.ok, true);

  const settings = await readJson(path.join(home, '.claude', 'settings.json'));
  const expectedRunner = process.platform === 'win32' ? process.execPath : hookRunnerPath({ home });
  assert.deepEqual(
    await loopHooks(path.join(home, '.claude', 'settings.json')),
    [['SessionStart', `"${expectedRunner}" "${released}" session-start --client claude-code`]],
  );
  assert.equal(settings.model, 'keep-me');
  assert.deepEqual(settings.hooks.UserPromptSubmit, [{ hooks: [{ type: 'command', command: 'echo other-tool' }] }], 'the hook of another tool stays');

  const releasedSkill = await realpath(path.join(agentFiles, 'skills', 'loop'));
  assert.equal((await lstat(canonical)).isSymbolicLink(), true);
  assert.equal(await realpath(canonical), releasedSkill);
  assert.equal(await realpath(path.join(home, '.claude', 'skills', 'loop')), releasedSkill);
  assert.equal(await readFile(path.join(home, '.claude', 'skills', 'loop', 'SKILL.md'), 'utf8'), RELEASED_SKILL.toString());

  // A second run changes nothing.
  const again = (await cli(home, ['install', '--dry-run', '--json'])).out;
  assert.deepEqual(actions(again.mcp), ['keep']);
  assert.equal(again.skills.canonicalAction, 'keep');
  assert.deepEqual(actions(again.skills.targets), ['keep']);
  // An agent that is not on this computer gets a `skip` row.
  assert.deepEqual(
    again.hooks.filter((row) => row.action !== 'skip').map((row) => [row.id, row.action]),
    [['claude-code', 'keep'], ['codex', 'keep']],
  );
  assert.deepEqual((await cli(home, ['status', '--json'])).out.checkoutHooks, []);
});

test('with no released files and no network, loop install does not use the files of a checkout', async (t) => {
  const home = await tempHome(t);
  await writeEntries(home, { loopUrl: `${HOSTED}/mcp` });

  const done = (await cli(home, ['install', '--json'], { fetchOptions: { hostedDown: true } })).out;
  assert.equal(done.ok, false);
  assert.equal(done.files.ok, false);
  assert.match(done.files.error, /Could not get the Loop agent files/);
  await assert.rejects(lstat(path.join(home, '.claude', 'settings.json')), { code: 'ENOENT' }, 'no hook was written');
  await assert.rejects(lstat(path.join(home, '.agents', 'skills', 'loop')), { code: 'ENOENT' }, 'no skill was written');
});

test('another server name, such as loop-dev, adds only an MCP entry', async (t) => {
  const home = await tempHome(t);
  await seedHostedLoop(home, { devEntries: false });
  const settingsBefore = await readFile(path.join(home, '.claude', 'settings.json'), 'utf8');

  const added = (await cli(home, ['install', '--name', 'loop-dev', '--url', LOCAL, '--json'])).out;
  assert.equal(added.ok, true);
  assert.equal(added.files, null);
  assert.equal(added.skills, null);
  assert.equal(added.hooks, null);
  assert.deepEqual(await urlsOf(home), { loop: `${HOSTED}/mcp`, 'loop-dev': `${LOCAL}/mcp` });
  assert.equal(await readFile(path.join(home, '.claude', 'settings.json'), 'utf8'), settingsBefore, 'the hooks of `loop` did not change');
  await assert.rejects(lstat(path.join(home, '.agents', 'skills', 'loop')), { code: 'ENOENT' });

  // With no --url, the name keeps its own endpoint. A stated port moves it, because it is a Local Loop.
  const plan = (await cli(home, ['install', '--name', 'loop-dev', '--dry-run', '--json'])).out;
  assert.equal(plan.url, `${LOCAL}/mcp`);
  assert.deepEqual(actions(plan.mcp), ['keep']);
  const moved = (await cli(home, ['install', '--name', 'loop-dev', '--port', '8800', '--dry-run', '--json'])).out;
  assert.equal(moved.url, 'http://127.0.0.1:8800/mcp');

  const removed = (await cli(home, ['install', '--name', 'loop-dev', '--remove', '--json'])).out;
  assert.equal(removed.ok, true);
  assert.deepEqual(await urlsOf(home), { loop: `${HOSTED}/mcp` });
});

test('a Local Loop gives the files of its own install, also when it is paired with Loop Cloud', async (t) => {
  const home = await tempHome(t);
  await writeEntries(home, { loopUrl: `${LOCAL}/mcp` });
  const settingsFile = path.join(home, '.claude', 'settings.json');
  const fromInstall = (hooks) => hooks.every(([, command]) => command.startsWith('mcp_tool') || command.includes(CHECKOUT_HOOK));

  const local = (await cli(home, ['install', '--json'])).out;
  assert.equal(local.url, `${LOCAL}/mcp`);
  assert.equal(local.files.source, 'install');
  const localHooks = await loopHooks(settingsFile);
  assert.ok(fromInstall(localHooks));
  assert.ok(localHooks.some(([event]) => event === 'SessionStart'), 'a Local Loop installs its SessionStart hook');
  assert.equal((await lstat(path.join(home, '.agents', 'skills', 'loop'))).isDirectory(), true, 'the skill root is a copy');

  // Paired: the agents use Loop Cloud, but the Local Loop on this computer stays the owner of the hooks.
  const paired = await cli(home, ['install', '--json'], { fetchOptions: { paired: HOSTED } });
  assert.equal(paired.out.url, `${HOSTED}/mcp`);
  assert.equal(paired.out.urlSource, 'paired');
  assert.equal(paired.out.files.source, 'install');
  assert.deepEqual(paired.calls.filter((href) => href.startsWith(HOSTED)), [], 'no released file was downloaded');
  assert.deepEqual(await loopHooks(settingsFile), localHooks);
  assert.deepEqual(await urlsOf(home), { loop: `${HOSTED}/mcp` });

  const status = (await cli(home, ['status', '--json'], { fetchOptions: { paired: HOSTED } })).out;
  assert.equal(status.endpointSource, 'paired');
  assert.deepEqual(status.checkoutHooks, [], 'no warning for the hooks of a paired Local Loop');
});
