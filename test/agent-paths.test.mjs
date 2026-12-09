// One table of agent folders (lib/agents/agent-paths.json): where each agent app reads Skills. The manifest
// (lib/agents/manifest.mjs) and the connect script (scripts/connect-agents.mjs) read it, and a weekly check
// (scripts/check-agent-paths.mjs) compares it with its source, vercel-labs/skills.
// Each test uses temporary folders only: never the real home of the user.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, readlink, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';

import {
  AGENT_MANIFEST,
  AGENT_MANIFEST_BY_ID,
  AGENT_PATH_TABLE,
  getAgentSkillPaths,
  getGlobalSkillDirs,
  resolveAgentConfigDir,
} from '../lib/agents/manifest.mjs';
import { createConnectCliBundleBuilder } from '../lib/app/static-files.mjs';
import {
  diffAgentPaths,
  formatAgentPathDiff,
  normalizeUpstreamPath,
  parseUpstreamBases,
  parseUpstreamDefinitions,
  runAgentPathCheck,
} from '../scripts/check-agent-paths.mjs';
import { standaloneSkillTargets, syncStandaloneAgentFiles } from '../scripts/connect-agents.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOME = '/fake/home';

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-paths-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

const CONTRACT_IDS = ['claude-code', 'codex', 'antigravity', 'cursor', 'shared-agents', 'hermes', 'gemini', 'opencode', 'windsurf', 'goose', 'github-copilot', 'openclaw'];

test('the table is one JSON file with each agent app, its folders, and where it came from', async () => {
  const onDisk = JSON.parse(await readFile(path.join(ROOT, 'lib', 'agents', 'agent-paths.json'), 'utf8'));
  assert.deepEqual(AGENT_PATH_TABLE, onDisk, 'the manifest reads the file');
  assert.equal(onDisk.version, 1);
  assert.deepEqual(
    [onDisk.source.name, onDisk.source.file, onDisk.source.license],
    ['vercel-labs/skills', 'src/agents/definitions.ts', 'MIT'],
  );
  assert.match(onDisk.source.url, /^https:\/\/raw\.githubusercontent\.com\/vercel-labs\/skills\//);
  assert.match(onDisk.source.syncedAt, /^\d{4}-\d{2}-\d{2}$/);

  const ids = onDisk.agents.map((a) => a.id);
  assert.equal(new Set(ids).size, ids.length, 'each agent once');
  for (const wanted of ['claude-code', 'codex', 'hermes', 'pi', 'antigravity', 'cursor', 'gemini', 'opencode', 'windsurf', 'goose', 'github-copilot', 'openclaw']) {
    assert.ok(ids.includes(wanted), `the table has ${wanted}`);
  }
  for (const agent of onDisk.agents) {
    assert.match(agent.id, /^[a-z0-9-]+$/);
    assert.ok(agent.label && agent.upstream, agent.id);
    assert.match(agent.globalSkillsDir, /^(~|\$\{[A-Z0-9_]+:-~\/[^}]+\})\//, `${agent.id}: a global folder is under the home folder or an environment variable`);
    assert.ok(Array.isArray(agent.legacyGlobalSkillsDirs), agent.id);
    assert.ok(Array.isArray(agent.projectSkillsDirs) && agent.projectSkillsDirs.length > 0, `${agent.id} has a project folder`);
    for (const dir of agent.projectSkillsDirs) assert.ok(!path.isAbsolute(dir) && !dir.startsWith('~') && !dir.includes('..'), `${agent.id}: a project folder is relative`);
  }
  // The known corrections of the study plan.
  const byId = Object.fromEntries(onDisk.agents.map((a) => [a.id, a]));
  assert.equal(byId.codex.globalSkillsDir, '~/.agents/skills', 'Codex reads ~/.agents/skills');
  assert.deepEqual(byId.codex.legacyGlobalSkillsDirs, ['${CODEX_HOME:-~/.codex}/skills']);
  assert.equal(byId.hermes.globalSkillsDir, '${HERMES_HOME:-~/.hermes}/skills');
  assert.equal(byId.pi.globalSkillsDir, '~/.agents/skills');

  // Each folder that Loop reads and links is the folder of an agent of the table: no second list.
  const known = new Set(onDisk.agents.flatMap((a) => [a.globalSkillsDir, ...a.legacyGlobalSkillsDirs]));
  for (const entry of onDisk.globalSkillDirs) assert.ok(known.has(entry.path), `${entry.id}: ${entry.path} is the folder of an agent`);
  assert.deepEqual(onDisk.globalSkillDirs.map((d) => d.id), CONTRACT_IDS);
});

test('getGlobalSkillDirs: the folders that Loop always had, with their ids, then the new ones', () => {
  const dirs = getGlobalSkillDirs({ home: HOME, env: {} });
  assert.deepEqual(dirs.map((d) => d.id), CONTRACT_IDS);
  for (const d of dirs) {
    assert.deepEqual(Object.keys(d), ['id', 'label', 'dir', 'agents', 'legacy']);
    assert.ok(path.isAbsolute(d.dir) && Array.isArray(d.agents) && typeof d.legacy === 'boolean' && d.label);
  }
  // The five folders of the earlier list (lib/skills.mjs and scripts/connect-agents.mjs), unchanged.
  assert.deepEqual(dirs.slice(0, 5).map(({ id, label, dir }) => ({ id, label, dir })), [
    { id: 'claude-code', label: 'Claude Code', dir: `${HOME}/.claude/skills` },
    { id: 'codex', label: 'Codex', dir: `${HOME}/.codex/skills` },
    { id: 'antigravity', label: 'Antigravity', dir: `${HOME}/.gemini/config/skills` },
    { id: 'cursor', label: 'Cursor', dir: `${HOME}/.cursor/skills` },
    { id: 'shared-agents', label: 'Shared Agents (~/.agents)', dir: `${HOME}/.agents/skills` },
  ]);
  assert.deepEqual(Object.fromEntries(dirs.slice(5).map((d) => [d.id, d.dir])), {
    hermes: `${HOME}/.hermes/skills`,
    gemini: `${HOME}/.gemini/skills`,
    opencode: `${HOME}/.config/opencode/skills`,
    windsurf: `${HOME}/.codeium/windsurf/skills`,
    goose: `${HOME}/.config/goose/skills`,
    'github-copilot': `${HOME}/.copilot/skills`,
    openclaw: `${HOME}/.openclaw/skills`,
  });
  // Only the folder of older Codex versions is legacy.
  assert.deepEqual(dirs.filter((d) => d.legacy).map((d) => d.id), ['codex']);
  assert.deepEqual(dirs.find((d) => d.id === 'codex').agents, ['codex']);
  const shared = dirs.find((d) => d.id === 'shared-agents');
  assert.ok(shared.agents.includes('codex') && shared.agents.includes('pi'), 'Codex and Pi read ~/.agents/skills');
  assert.deepEqual(dirs.find((d) => d.id === 'hermes').agents, ['hermes']);

  const current = getGlobalSkillDirs({ home: HOME, env: {}, includeLegacy: false });
  assert.deepEqual(current.map((d) => d.id), CONTRACT_IDS.filter((id) => id !== 'codex'));
  assert.ok(current.every((d) => d.legacy === false));
  // The defaults: the home folder and the environment of this process.
  assert.equal(getGlobalSkillDirs().length >= 1, true);
  assert.equal(getGlobalSkillDirs({ env: {} }).find((d) => d.id === 'cursor').dir, path.join(os.homedir(), '.cursor', 'skills'));
});

test('getGlobalSkillDirs: an environment variable moves a folder, and one folder is one entry', () => {
  const env = {
    CLAUDE_CONFIG_DIR: '/work/claude',
    CODEX_HOME: '/work/codex',
    HERMES_HOME: '/srv/hermes',
    XDG_CONFIG_HOME: '/xdg',
    GEMINI_CONFIG_DIR: '/work/gemini',
  };
  const dirs = Object.fromEntries(getGlobalSkillDirs({ home: HOME, env }).map((d) => [d.id, d.dir]));
  assert.deepEqual(dirs, {
    'claude-code': '/work/claude/skills',
    codex: '/work/codex/skills',
    antigravity: '/work/gemini/config/skills',
    cursor: `${HOME}/.cursor/skills`,
    'shared-agents': `${HOME}/.agents/skills`,
    hermes: '/srv/hermes/skills',
    gemini: '/work/gemini/skills',
    opencode: '/xdg/opencode/skills',
    windsurf: `${HOME}/.codeium/windsurf/skills`,
    goose: '/xdg/goose/skills',
    'github-copilot': `${HOME}/.copilot/skills`,
    openclaw: `${HOME}/.openclaw/skills`,
  });
  // An empty variable is no variable.
  assert.equal(getGlobalSkillDirs({ home: HOME, env: { HERMES_HOME: '   ', CODEX_HOME: '' } }).find((d) => d.id === 'hermes').dir, `${HOME}/.hermes/skills`);

  // CODEX_HOME is ~/.agents: the legacy folder of Codex is the shared folder. One entry, not legacy, with both.
  const merged = getGlobalSkillDirs({ home: HOME, env: { CODEX_HOME: `${HOME}/.agents` } });
  assert.deepEqual(merged.map((d) => d.id), CONTRACT_IDS.filter((id) => id !== 'codex'));
  assert.equal(new Set(merged.map((d) => d.dir)).size, merged.length, 'no folder twice');
  const shared = merged.find((d) => d.id === 'shared-agents');
  assert.deepEqual([shared.legacy, shared.agents.includes('codex'), shared.agents.includes('pi')], [false, true, true]);
  // HERMES_HOME is the Claude folder: the first entry of the table names the folder, and both apps read it.
  const same = getGlobalSkillDirs({ home: HOME, env: { HERMES_HOME: `${HOME}/.claude` } });
  assert.equal(same.some((d) => d.id === 'hermes'), false);
  assert.deepEqual(same.find((d) => d.id === 'claude-code').agents, ['claude-code', 'hermes']);
});

test('getAgentSkillPaths: the global folder, the legacy folders and the project folders of one agent app', () => {
  assert.deepEqual(getAgentSkillPaths('codex', { home: HOME, env: { CODEX_HOME: '/work/codex' }, cwd: '/repo' }), {
    id: 'codex',
    label: 'Codex',
    globalDir: `${HOME}/.agents/skills`,
    legacyGlobalDirs: ['/work/codex/skills'],
    projectDirs: ['/repo/.agents/skills'],
  });
  assert.deepEqual(getAgentSkillPaths('hermes', { home: HOME, env: { HERMES_HOME: '/srv/hermes' }, cwd: '/repo' }), {
    id: 'hermes', label: 'Hermes', globalDir: '/srv/hermes/skills', legacyGlobalDirs: [], projectDirs: ['/repo/.hermes/skills'],
  });
  assert.deepEqual(getAgentSkillPaths('pi', { home: HOME, env: {}, cwd: '/repo' }), {
    id: 'pi', label: 'Pi', globalDir: `${HOME}/.agents/skills`, legacyGlobalDirs: [], projectDirs: ['/repo/.agents/skills'],
  });
  const claw = getAgentSkillPaths('openclaw', { home: HOME, env: {}, cwd: '/repo' });
  assert.deepEqual([claw.globalDir, claw.legacyGlobalDirs, claw.projectDirs], [`${HOME}/.openclaw/skills`, [`${HOME}/.clawdbot/skills`, `${HOME}/.moltbot/skills`], ['/repo/skills']]);
  assert.equal(getAgentSkillPaths('claude-code', { home: HOME, env: {}, cwd: '/repo' }).projectDirs[0], '/repo/.claude/skills');
  assert.equal(getAgentSkillPaths('goose', { home: HOME, env: { XDG_CONFIG_HOME: '/xdg' }, cwd: '/repo' }).globalDir, '/xdg/goose/skills');
  assert.equal(getAgentSkillPaths('github-copilot', { home: HOME, env: {} }).globalDir, `${HOME}/.copilot/skills`);
  // The name of the source table works too; the id is the Loop id.
  assert.equal(getAgentSkillPaths('hermes-agent', { home: HOME, env: {} }).id, 'hermes');
  assert.equal(getAgentSkillPaths('gemini-cli', { home: HOME, env: {} }).id, 'gemini');
  assert.equal(getAgentSkillPaths(' Codex ', { home: HOME, env: {} }).id, 'codex');
  // The defaults.
  assert.equal(getAgentSkillPaths('cursor', { env: {} }).globalDir, path.join(os.homedir(), '.cursor', 'skills'));
  assert.equal(getAgentSkillPaths('cursor', { home: HOME, env: {} }).projectDirs[0], path.resolve(process.cwd(), '.agents/skills'));
  for (const unknown of ['', 'nothing', null, undefined, 'claude-desktop', 'orca']) assert.equal(getAgentSkillPaths(unknown, { home: HOME, env: {} }), null);
});

test('the manifest and the table agree: an app with a Skill link has a folder that Loop links', () => {
  const linked = new Set(getGlobalSkillDirs({ home: HOME, env: {} }).map((d) => d.dir));
  for (const app of AGENT_MANIFEST) {
    const paths = getAgentSkillPaths(app.id, { home: HOME, env: {} });
    if (app.supportsSkillLink) {
      assert.ok(paths, `${app.id} has a Skill link, so the table has its folders`);
      assert.ok([paths.globalDir, ...paths.legacyGlobalDirs].some((dir) => linked.has(dir)), `Loop links a folder that ${app.id} reads`);
    } else {
      assert.equal(paths, null, `${app.id} has no Skill link and no folder in the table`);
    }
  }
  assert.deepEqual(
    AGENT_MANIFEST.filter((a) => a.supportsSkillLink).map((a) => a.id).sort(),
    ['antigravity', 'claude-code', 'codex', 'cursor', 'gemini', 'hermes', 'kimi-code', 'openclaw', 'opencode', 'pi', 'windsurf', 'zed'],
  );
  assert.equal(AGENT_MANIFEST_BY_ID.pi.supportsSkillLink, true, 'Pi reads ~/.agents/skills');
  assert.equal(getAgentSkillPaths('pi', { home: HOME, env: {} }).globalDir, `${HOME}/.agents/skills`);
  // The environment variable of the config folder of an app moves its Skills too.
  for (const [id, variable] of [['claude-code', 'CLAUDE_CONFIG_DIR'], ['hermes', 'HERMES_HOME']]) {
    const env = { [variable]: '/moved' };
    assert.equal(getAgentSkillPaths(id, { home: HOME, env }).globalDir, path.join(resolveAgentConfigDir(id, { home: HOME, env }), 'skills'));
  }
});

/* ---------------- The connect script ---------------- */

test('the connect script links the Loop Skill into the folders of the table, for the apps that are on the computer', async (t) => {
  const home = await tempDir(t, 'home');
  const targets = standaloneSkillTargets({ home, env: {} });
  assert.deepEqual(targets.map((x) => x.id), CONTRACT_IDS);
  assert.deepEqual(
    targets.slice(0, 5).map((x) => [path.relative(home, x.baseDir), path.relative(home, x.skillLink)]),
    [['.claude', '.claude/skills/loop'], ['.codex', '.codex/skills/loop'], ['.gemini/config', '.gemini/config/skills/loop'], ['.cursor', '.cursor/skills/loop'], ['.agents', '.agents/skills/loop']],
    'the five links of the earlier list are the same',
  );
  assert.equal(targets.find((x) => x.id === 'hermes').skillLink, path.join(home, '.hermes', 'skills', 'loop'));
  assert.ok(targets.find((x) => x.id === 'shared-agents').agentDirs.includes(path.join(home, '.pi')), 'Pi is an app that reads ~/.agents/skills');

  // This computer has Pi and Hermes (in HERMES_HOME), and nothing else. It has no ~/.agents yet.
  const hermesHome = path.join(home, 'srv', 'hermes');
  await mkdir(path.join(home, '.pi', 'agent'), { recursive: true });
  await mkdir(hermesHome, { recursive: true });
  const skillText = '---\nname: loop\ndescription: Fixture.\n---\n\n# Loop\n';
  const sha256 = createHash('sha256').update(skillText).digest('hex');
  const origin = 'https://loop.example.org';
  const fetchImpl = async (url) => {
    const href = String(url);
    if (href === `${origin}/release.json`) {
      return Response.json({ release: 'fixture-1', version: '1.0.0', agentFiles: { skill: { url: `${origin}/agent-files/skills/loop/SKILL.md`, sha256 } } });
    }
    if (href === `${origin}/agent-files/skills/loop/SKILL.md`) return new Response(skillText);
    return new Response('not found', { status: 404 });
  };
  const env = { HERMES_HOME: hermesHome, LOOP_HOME: path.join(home, '.loop') };
  const synced = await syncStandaloneAgentFiles({ baseOrigin: origin, home, env, fetchImpl });
  assert.deepEqual(synced.skillLinks.map((l) => [l.id, l.status]), [['shared-agents', 'created'], ['hermes', 'created']]);
  const skillDir = path.join(home, '.loop', 'agent-files', 'skills', 'loop');
  for (const link of [path.join(home, '.agents', 'skills', 'loop'), path.join(hermesHome, 'skills', 'loop')]) {
    assert.equal((await lstat(link)).isSymbolicLink(), true, link);
    assert.equal(await readlink(link), skillDir);
    assert.equal(await readFile(path.join(link, 'SKILL.md'), 'utf8'), skillText);
  }
  for (const absent of ['.claude', '.codex', '.cursor', '.gemini', '.hermes', '.copilot', '.openclaw', '.config']) {
    await assert.rejects(lstat(path.join(home, absent)), { code: 'ENOENT' }, `no folder for an app that is not here: ${absent}`);
  }
  // A second run changes nothing.
  const again = await syncStandaloneAgentFiles({ baseOrigin: origin, home, env, fetchImpl });
  assert.deepEqual(again.skillLinks.map((l) => [l.id, l.status]), [['shared-agents', 'linked'], ['hermes', 'linked']]);
});

test('the connect bundle (/connect.mjs) carries the table: it runs from a pipe with no file next to it', async (t) => {
  const bundle = await createConnectCliBundleBuilder(ROOT)('https://loop.example.org');
  assert.doesNotMatch(bundle, /^\s*import\s+[^'"]*['"]\.\.?\//m, 'no relative import');
  assert.doesNotMatch(bundle, /agent-paths\.json'\s+with/);
  assert.match(bundle, /const AGENT_PATHS = \{"version":1,/);
  assert.match(bundle, /const \{ resolveAgentConfigDir, getGlobalSkillDirs \} = /);
  const dir = await tempDir(t, 'bundle');
  const file = path.join(dir, 'connect.mjs');
  await writeFile(file, bundle);
  execFileSync(process.execPath, ['--check', file]);
  const piped = spawnSync(process.execPath, ['-', '--help'], {
    input: bundle,
    encoding: 'utf8',
    cwd: dir,
    env: { PATH: process.env.PATH, HOME: dir, LOOP_HOME: path.join(dir, '.loop'), LOOP_NO_AUTO_UPDATE: '1' },
  });
  assert.equal(piped.status, 0, piped.stderr);
  assert.match(piped.stdout, /Usage:/);
});

/* ---------------- The weekly check ---------------- */

// A source file in the format of vercel-labs/skills src/agents/definitions.ts, made from the table.
function sourceFrom(table, change = (agent) => agent) {
  const bases = [
    ['claudeHome', 'CLAUDE_CONFIG_DIR', '.claude'], ['codexHome', 'CODEX_HOME', '.codex'], ['hermesHome', 'HERMES_HOME', '.hermes'],
  ];
  const expression = (template) => {
    if (!/^[~$]/.test(template)) return template;
    if (template.startsWith('${XDG_CONFIG_HOME:-~/.config}/')) return `join(configHome, '${template.slice('${XDG_CONFIG_HOME:-~/.config}/'.length)}')`;
    for (const [name, variable, dir] of bases) {
      const prefix = `\${${variable}:-~/${dir}}/`;
      if (template.startsWith(prefix)) return `join(${name}, '${template.slice(prefix.length)}')`;
    }
    return `join(home, '${template.slice(2)}')`;
  };
  const blocks = table.agents.map((raw) => change({ ...raw })).filter(Boolean).map((agent) => {
    const key = /^[a-z0-9]+$/.test(agent.upstream) ? agent.upstream : `'${agent.upstream}'`;
    return [
      `  ${key}: {`,
      `    name: '${agent.upstream}',`,
      `    displayName: '${agent.label}',`,
      `    skillsDir: '${agent.projectSkillsDirs[0]}',`,
      `    globalSkillsDir: ${expression(agent.upstreamGlobalSkillsDir || agent.globalSkillsDir)},`,
      '    detectInstalled: async () => {',
      `      return existsSync(join(home, '.x'));`,
      '    },',
      '  },',
    ].join('\n');
  });
  return [
    "import { homedir } from 'os';",
    'const home = homedir();',
    "const configHome = xdgConfig ?? join(home, '.config');",
    ...bases.map(([name, variable, dir]) => `const ${name} = process.env.${variable}?.trim() || join(home, '${dir}');`),
    '',
    'export const agents: Record<AgentType, AgentConfig> = {',
    ...blocks,
    '};',
    '',
  ].join('\n');
}

test('the weekly check reads the source format and finds each kind of difference', () => {
  const bases = parseUpstreamBases([
    "const claudeHome = process.env.CLAUDE_CONFIG_DIR?.trim() || join(home, '.claude');",
    "const vibeHome = process.env.VIBE_HOME?.trim() || join(home, '.vibe');",
  ].join('\n'));
  assert.deepEqual(bases, { home: '~', configHome: '${XDG_CONFIG_HOME:-~/.config}', claudeHome: '${CLAUDE_CONFIG_DIR:-~/.claude}', vibeHome: '${VIBE_HOME:-~/.vibe}' });
  assert.equal(normalizeUpstreamPath("join(home, '.agents', 'skills'),", bases), '~/.agents/skills');
  assert.equal(normalizeUpstreamPath("join(home, '.gemini/config/skills')", bases), '~/.gemini/config/skills');
  assert.equal(normalizeUpstreamPath("join(claudeHome, 'skills')", bases), '${CLAUDE_CONFIG_DIR:-~/.claude}/skills');
  assert.equal(normalizeUpstreamPath("join(configHome, 'goose/skills')", bases), '${XDG_CONFIG_HOME:-~/.config}/goose/skills');
  assert.equal(normalizeUpstreamPath("'.claude/skills'", bases), '.claude/skills');
  assert.equal(normalizeUpstreamPath('getOpenClawGlobalSkillsDir()', bases), 'getOpenClawGlobalSkillsDir()', 'an expression that is no join stays as its text');

  // The table agrees with a source that says the same.
  const upstream = parseUpstreamDefinitions(sourceFrom(AGENT_PATH_TABLE));
  assert.equal(Object.keys(upstream).length, AGENT_PATH_TABLE.agents.length);
  assert.deepEqual(upstream['hermes-agent'], { displayName: 'Hermes', skillsDir: '.hermes/skills', globalSkillsDir: '${HERMES_HOME:-~/.hermes}/skills' });
  assert.deepEqual(upstream.codex.globalSkillsDir, '~/.agents/skills');
  // Where Loop chose another folder on purpose, the check uses what the source said then.
  assert.equal(upstream.antigravity.globalSkillsDir, '~/.gemini/config/skills');
  assert.equal(upstream.openclaw.globalSkillsDir, 'getOpenClawGlobalSkillsDir()');
  const same = diffAgentPaths(AGENT_PATH_TABLE, upstream);
  assert.deepEqual([same.ok, same.changed, same.missing, same.untracked], [true, [], [], []]);
  assert.match(formatAgentPathDiff(same, { table: AGENT_PATH_TABLE }), /agrees with vercel-labs\/skills/);

  // The source moves a global folder, moves a project folder, drops an agent and adds one.
  const moved = parseUpstreamDefinitions(sourceFrom(AGENT_PATH_TABLE, (agent) => {
    if (agent.id === 'cursor') return { ...agent, globalSkillsDir: '~/.cursor/agent-skills' };
    if (agent.id === 'windsurf') return { ...agent, projectSkillsDirs: ['.agents/skills'] };
    if (agent.id === 'goose') return null;
    if (agent.id === 'antigravity') return { ...agent, upstreamGlobalSkillsDir: '~/.antigravity/skills' };
    return agent;
  }) .replace('export const agents: Record<AgentType, AgentConfig> = {', "export const agents: Record<AgentType, AgentConfig> = {\n  newbot: {\n    name: 'newbot',\n    displayName: 'New Bot',\n    skillsDir: '.newbot/skills',\n    globalSkillsDir: join(home, '.newbot/skills'),\n  },"));
  const diff = diffAgentPaths(AGENT_PATH_TABLE, moved);
  assert.equal(diff.ok, false);
  assert.deepEqual(diff.changed, [
    { id: 'antigravity', upstream: 'antigravity', field: 'globalSkillsDir', table: '~/.gemini/config/skills', source: '~/.antigravity/skills' },
    { id: 'cursor', upstream: 'cursor', field: 'globalSkillsDir', table: '~/.cursor/skills', source: '~/.cursor/agent-skills' },
    { id: 'windsurf', upstream: 'windsurf', field: 'projectSkillsDirs[0]', table: '.windsurf/skills', source: '.agents/skills' },
  ]);
  assert.deepEqual(diff.missing, [{ id: 'goose', upstream: 'goose' }]);
  assert.deepEqual(diff.untracked, ['newbot'], 'an agent that the table does not have is not a difference');
  const text = formatAgentPathDiff(diff, { table: AGENT_PATH_TABLE, markdown: true });
  assert.match(text, /^## The agent path table differs from vercel-labs\/skills/);
  assert.match(text, /`cursor` \(cursor\) globalSkillsDir: the table has `~\/\.cursor\/skills`, the source has `~\/\.cursor\/agent-skills`\./);
  assert.match(text, /`goose`: the source no longer has `goose`\./);
});

test('the check command: exit code 0 for the same, 1 for a difference, 2 for a source that it cannot read', async (t) => {
  const dir = await tempDir(t, 'check');
  const good = path.join(dir, 'definitions.ts');
  await writeFile(good, sourceFrom(AGENT_PATH_TABLE));
  const out = [];
  const log = (line) => out.push(line);
  assert.equal((await runAgentPathCheck(['--source', good], { log })).exitCode, 0);
  assert.match(out.at(-1), /agrees with/);

  const drifted = path.join(dir, 'drifted.ts');
  await writeFile(drifted, sourceFrom(AGENT_PATH_TABLE, (agent) => (agent.id === 'pi' ? { ...agent, globalSkillsDir: '~/.pi/agent/skills' } : agent)));
  const res = await runAgentPathCheck([`--source=${drifted}`, '--json'], { log });
  assert.equal(res.exitCode, 1);
  assert.deepEqual(JSON.parse(out.at(-1)).changed, [{ id: 'pi', upstream: 'pi', field: 'globalSkillsDir', table: '~/.agents/skills', source: '~/.pi/agent/skills' }]);

  // The script as a command.
  const run = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'check-agent-paths.mjs'), '--source', drifted, '--markdown'], { encoding: 'utf8' });
  assert.equal(run.status, 1, run.stderr);
  assert.match(run.stdout, /`pi` \(pi\) globalSkillsDir/);
  assert.equal(spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'check-agent-paths.mjs'), '--source', good], { encoding: 'utf8' }).status, 0);

  // A source that is not there, a source in another format, and a URL that is not https.
  assert.equal((await runAgentPathCheck(['--source', path.join(dir, 'nothing.ts')], { log })).exitCode, 2);
  const other = path.join(dir, 'other.ts');
  await writeFile(other, 'export const agents = makeAgents();\n');
  assert.equal((await runAgentPathCheck(['--source', other], { log })).exitCode, 2);
  assert.match(out.at(-1), /its format changed/);
  const calls = [];
  const fetchImpl = async (url) => { calls.push(String(url)); return new Response(sourceFrom(AGENT_PATH_TABLE)); };
  assert.equal((await runAgentPathCheck(['--source', 'http://example.org/definitions.ts'], { log, fetchImpl })).exitCode, 2);
  assert.deepEqual(calls, [], 'no request to a URL that is not https');
  // With no --source, the check reads the URL that the table names.
  assert.equal((await runAgentPathCheck([], { log, fetchImpl })).exitCode, 0);
  assert.deepEqual(calls, [AGENT_PATH_TABLE.source.url]);
  const down = async () => new Response('gone', { status: 503 });
  assert.equal((await runAgentPathCheck([], { log, fetchImpl: down })).exitCode, 2);
});

test('the weekly workflow runs the check, changes no file, and has only the rights that it needs', async () => {
  const workflow = parseYaml(await readFile(path.join(ROOT, '.github', 'workflows', 'agent-paths-sync.yml'), 'utf8'));
  assert.match(workflow.on.schedule[0].cron, /^\d+ \d+ \* \* [0-6]$/, 'one time each week');
  assert.ok('workflow_dispatch' in workflow.on);
  assert.deepEqual(workflow.permissions, { contents: 'read', issues: 'write' });
  const steps = workflow.jobs.check.steps;
  const text = JSON.stringify(steps);
  assert.match(text, /node scripts\/check-agent-paths\.mjs --markdown/);
  assert.doesNotMatch(text, /git push|git commit|secrets\.(?!GITHUB_TOKEN)/, 'no write to the repository and no other secret');
  assert.ok(steps.some((s) => /exit 1/.test(s.run || '') && /!= '0'/.test(s.if || '')), 'the job fails when the table differs');
});
