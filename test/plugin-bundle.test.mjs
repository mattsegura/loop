// The Loop plugin (docs/plugin-bundle.md): this repository is a plugin for Claude Code and for Codex, with the Loop
// MCP server, the Loop Skills and the session start hook. The bundle holds no secret: each app signs in with OAuth.
// Each test uses temporary folders only: never the real ~/.claude or ~/.codex.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { discoverSources } from '../lib/importers.mjs';
import { LoopStore } from '../lib/store.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOSTED_MCP_URL = 'https://useloop.sh/mcp';

// Each JSON file that an agent app reads from the bundle.
const BUNDLE_JSON = [
  '.claude-plugin/plugin.json',
  '.claude-plugin/marketplace.json',
  '.codex-plugin/plugin.json',
  '.agents/plugins/marketplace.json',
  '.mcp.json',
  'hooks/hooks.json',
  'hooks/hooks-codex.json',
];

const readJson = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), 'utf8'));

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-plugin-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

// A path of a manifest: "./x" in the plugin folder, and not out of it.
async function assertBundlePath(value, label) {
  assert.equal(typeof value, 'string', label);
  assert.match(value, /^\.\//, `${label} starts with ./`);
  const resolved = path.resolve(ROOT, value);
  assert.ok(resolved === ROOT || resolved.startsWith(ROOT + path.sep), `${label} stays in the plugin`);
  await stat(resolved);
  return resolved;
}

test('the Claude Code plugin: a manifest and a marketplace with this folder as the one plugin', async () => {
  const pkg = await readJson('package.json');
  const plugin = await readJson('.claude-plugin/plugin.json');
  assert.equal(plugin.name, 'loop');
  assert.equal(plugin.version, pkg.version, 'the version of the plugin is the version of Loop');
  assert.equal(plugin.license, pkg.license);
  assert.equal(plugin.homepage, 'https://useloop.sh');
  assert.ok(plugin.description.length > 40 && plugin.description.length < 300);
  for (const tool of ['loop__search', 'loop__run', 'loop__save']) assert.ok(plugin.description.includes(tool), tool);
  assert.ok(Array.isArray(plugin.keywords) && plugin.keywords.includes('mcp'));
  // Claude Code finds skills/, hooks/hooks.json and .mcp.json in the plugin folder: the manifest names no path.
  for (const key of ['skills', 'hooks', 'mcpServers', 'commands', 'agents']) assert.equal(key in plugin, false, key);

  const market = await readJson('.claude-plugin/marketplace.json');
  assert.equal(market.name, 'loop');
  assert.ok(market.owner?.name);
  assert.equal(market.plugins.length, 1);
  assert.deepEqual(
    [market.plugins[0].name, market.plugins[0].source, market.plugins[0].version],
    ['loop', './', pkg.version],
  );
});

test('the Codex plugin: a manifest with the Skills, the MCP file and the hooks, and a marketplace', async () => {
  const pkg = await readJson('package.json');
  const plugin = await readJson('.codex-plugin/plugin.json');
  assert.deepEqual([plugin.name, plugin.version, plugin.license], ['loop', pkg.version, pkg.license]);
  assert.equal(plugin.description, (await readJson('.claude-plugin/plugin.json')).description, 'one description for the two apps');

  const skillsDir = await assertBundlePath(plugin.skills, 'skills');
  assert.equal(skillsDir, path.join(ROOT, 'skills'));
  assert.equal(await assertBundlePath(plugin.mcpServers, 'mcpServers'), path.join(ROOT, '.mcp.json'));
  // Codex reads the hook file that the manifest names, and then not hooks/hooks.json (which is for Claude Code).
  assert.equal(await assertBundlePath(plugin.hooks, 'hooks'), path.join(ROOT, 'hooks', 'hooks-codex.json'));

  assert.equal(plugin.interface.displayName, 'Loop');
  assert.ok(plugin.interface.shortDescription && plugin.interface.longDescription);
  assert.match(plugin.interface.longDescription, /codex mcp login loop/, 'the text says how to sign in');
  assert.ok(Array.isArray(plugin.interface.defaultPrompt) && plugin.interface.defaultPrompt.length > 0);
  // An asset that the manifest names must be in the bundle.
  for (const key of ['composerIcon', 'logo', 'logoDark']) {
    if (plugin.interface[key]) await assertBundlePath(plugin.interface[key], `interface.${key}`);
  }

  const market = await readJson('.agents/plugins/marketplace.json');
  assert.equal(market.name, 'loop');
  assert.equal(market.interface.displayName, 'Loop');
  assert.equal(market.plugins.length, 1);
  assert.deepEqual(market.plugins[0], {
    name: 'loop',
    source: { source: 'local', path: './' },
    policy: { installation: 'AVAILABLE', authentication: 'ON_INSTALL' },
    category: 'Productivity',
  });
});

test('.mcp.json: the hosted Loop address and nothing else', async () => {
  const mcp = await readJson('.mcp.json');
  assert.deepEqual(mcp, { mcpServers: { loop: { type: 'http', url: HOSTED_MCP_URL } } });
  const url = new URL(mcp.mcpServers.loop.url);
  assert.deepEqual([url.protocol, url.username, url.password, url.search, url.hash], ['https:', '', '', '', ''], 'no key in the address');
});

// A value that is a secret, or the name of a field that carries one.
const SECRET_VALUE_RES = [
  /loop_[a-z]+_[A-Za-z0-9_-]{16,}/, // a Loop key
  /\bBearer\s+\S+/i,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./, // a JWT
  /:\/\/[^/\s:@]+:[^/\s@]+@/, // user:password@ in an address
];
const SECRET_KEY_RE = /^(?:authorization|headers|http_headers|env_http_headers|bearer_token|bearer_token_env_var|env|token|access_token|refresh_token|api_?key|apikey|secret|client_?secret|password|cookie|credentials?)$/i;

function findSecrets(value, trail = '$') {
  const found = [];
  if (typeof value === 'string') {
    for (const re of SECRET_VALUE_RES) if (re.test(value)) found.push(`${trail}: a value like ${re}`);
  } else if (Array.isArray(value)) {
    value.forEach((item, index) => found.push(...findSecrets(item, `${trail}[${index}]`)));
  } else if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      if (SECRET_KEY_RE.test(key)) found.push(`${trail}.${key}: a field for a secret`);
      found.push(...findSecrets(item, `${trail}.${key}`));
    }
  }
  return found;
}

test('no file of the bundle holds a secret, or a field that carries one', async () => {
  // The check finds what it must find.
  assert.equal(findSecrets({ mcpServers: { loop: { url: HOSTED_MCP_URL } } }).length, 0);
  for (const bad of [
    { mcpServers: { loop: { url: HOSTED_MCP_URL, headers: { Authorization: 'Bearer x' } } } },
    { mcpServers: { loop: { url: HOSTED_MCP_URL, bearer_token_env_var: 'LOOP_TOKEN' } } },
    { mcpServers: { loop: { url: `https://useloop.sh/mcp?k=loop_live_${'a'.repeat(24)}` } } },
    { mcpServers: { loop: { url: 'https://user:pass@useloop.sh/mcp' } } },
    { hooks: [{ command: 'curl -H "Authorization: Bearer abc123"' }] },
    { plugins: [{ env: { LOOP_TOKEN: 'x' } }] },
  ]) {
    assert.ok(findSecrets(bad).length > 0, JSON.stringify(bad));
  }

  for (const file of BUNDLE_JSON) {
    const text = await readFile(path.join(ROOT, file), 'utf8');
    assert.deepEqual(findSecrets(JSON.parse(text)), [], `${file} holds no secret`);
    for (const re of SECRET_VALUE_RES) assert.doesNotMatch(text, re, `${file}: ${re}`);
    assert.doesNotMatch(text, /LOOP_TOKEN|loop_enr_|[\w.+-]+@[\w-]+\.[a-z]{2,}/i, `${file}: no key variable, no enrollment key, no email address`);
  }
  // The only address in the bundle is hosted Loop.
  const hosts = new Set();
  for (const file of BUNDLE_JSON) {
    for (const match of (await readFile(path.join(ROOT, file), 'utf8')).matchAll(/https?:\/\/[^\s"'\\]+/g)) hosts.add(new URL(match[0]).origin);
  }
  assert.deepEqual([...hosts], ['https://useloop.sh']);
});

test('the Skills of the bundle: skills/ with the loop Skill and a name for each Skill', async () => {
  const names = (await readdir(path.join(ROOT, 'skills'), { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name);
  assert.ok(names.includes('loop'), 'the loop Skill is in the bundle');
  for (const name of names) {
    const text = await readFile(path.join(ROOT, 'skills', name, 'SKILL.md'), 'utf8');
    const front = /^---\n([\s\S]*?)\n---\n/.exec(text);
    assert.ok(front, `${name}: SKILL.md has frontmatter`);
    assert.match(front[1], new RegExp(`^name:\\s*"?${name}"?\\s*$`, 'm'), `${name}: the name is the folder`);
    assert.match(front[1], /^description:\s*\S/m, `${name}: a description`);
  }
  const loopSkill = await readFile(path.join(ROOT, 'skills', 'loop', 'SKILL.md'), 'utf8');
  for (const tool of ['loop__search', 'loop__run', 'loop__save']) assert.ok(loopSkill.includes(tool), tool);
});

function runHook(command, { pluginRoot, home }) {
  // The agent app puts the folder of the plugin in the command and in the environment.
  return spawnSync('sh', ['-c', command], {
    encoding: 'utf8',
    cwd: home,
    env: { PATH: `${path.dirname(process.execPath)}:${process.env.PATH}`, HOME: home, CLAUDE_PLUGIN_ROOT: pluginRoot, PLUGIN_ROOT: pluginRoot, LOOP_NO_AUTO_UPDATE: '1' },
  });
}

test('the hooks: one SessionStart command for each app, which runs from the plugin folder alone', async (t) => {
  const forClaude = await readJson('hooks/hooks.json');
  const forCodex = await readJson('hooks/hooks-codex.json');
  const commandOf = (file) => {
    assert.deepEqual(Object.keys(file.hooks), ['SessionStart'], 'only the session start: no hook on a prompt or a tool');
    assert.equal(file.hooks.SessionStart.length, 1);
    const [hook, ...rest] = file.hooks.SessionStart[0].hooks;
    assert.deepEqual([rest.length, hook.type, hook.timeout], [0, 'command', 5]);
    return hook.command;
  };
  const claudeCommand = commandOf(forClaude);
  const codexCommand = commandOf(forCodex);
  assert.equal(claudeCommand, 'node "${CLAUDE_PLUGIN_ROOT}/hooks/loop-hook.mjs" session-start --client claude-code');
  assert.equal(codexCommand, claudeCommand.replace('--client claude-code', '--client codex'), 'the same command, for the other app');
  await stat(path.join(ROOT, 'hooks', 'loop-hook.mjs'));

  // A copy of only hooks/ in a folder with a space in its name: the hook needs no other file of the repository.
  const base = await tempDir(t, 'root');
  const pluginRoot = path.join(base, 'plugin cache', 'loop', '1.0.0');
  const home = path.join(base, 'home');
  await mkdir(home, { recursive: true });
  await cp(path.join(ROOT, 'hooks'), path.join(pluginRoot, 'hooks'), { recursive: true });

  const outputs = {};
  for (const [client, command] of [['claude-code', claudeCommand], ['codex', codexCommand]]) {
    const run = runHook(command, { pluginRoot, home });
    assert.equal(run.status, 0, run.stderr);
    const out = JSON.parse(run.stdout);
    assert.equal(out.hookSpecificOutput.hookEventName, 'SessionStart');
    const context = out.hookSpecificOutput.additionalContext;
    assert.match(context, /loop__search/);
    assert.doesNotMatch(context, /loop_[a-z]+_[A-Za-z0-9]{16,}|Bearer /, 'the reminder holds no key');
    outputs[client] = context;
  }
  // Each app gets its own sign-in help.
  assert.match(outputs['claude-code'], /run \/mcp, pick loop, then Authenticate/);
  assert.match(outputs.codex, /codex mcp login loop/);
  // The hook wrote nothing: no file in the home folder, and no new file in the plugin.
  assert.deepEqual(await readdir(home), []);
  assert.deepEqual((await readdir(path.join(pluginRoot, 'hooks'))).sort(), (await readdir(path.join(ROOT, 'hooks'))).sort());
});

test('Loop does not offer the server of its own plugin as a Connection to import', async (t) => {
  const tmp = await tempDir(t, 'import');
  const home = path.join(tmp, 'home');
  const own = path.join(home, '.claude', 'plugins', 'cache', 'loop', 'loop', '1.0.0');
  const other = path.join(home, '.claude', 'plugins', 'cache', 'acme', 'loop', '1.0.0');
  const third = path.join(home, '.claude', 'plugins', 'cache', 'loop', 'reports', '2.0.0');
  for (const dir of [own, other, third]) await mkdir(dir, { recursive: true });
  await writeFile(path.join(own, '.mcp.json'), await readFile(path.join(ROOT, '.mcp.json'), 'utf8'));
  await writeFile(path.join(other, '.mcp.json'), JSON.stringify({ mcpServers: { acme_loop: { type: 'http', url: 'https://acme.example/mcp' } } }));
  await writeFile(path.join(third, '.mcp.json'), JSON.stringify({ mcpServers: { reports: { type: 'http', url: 'https://reports.example/mcp' } } }));
  await writeFile(path.join(home, '.claude.json'), '{}');

  const store = new LoopStore(path.join(tmp, 'data'));
  const sources = await discoverSources(store, { home, platform: 'darwin', env: {} });
  const names = sources.flatMap((source) => source.servers.map((server) => server.name));
  assert.equal(names.includes('loop'), false, 'the server of the Loop plugin is not a candidate');
  assert.ok(names.includes('acme_loop'), 'a plugin with the same name from another marketplace is a candidate');
  assert.ok(names.includes('reports'), 'another plugin of a marketplace with the name "loop" is a candidate');
});

test('the connect script stays as the other way to install, and the documents name the two ways', async () => {
  const help = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'connect-agents.mjs'), '--help'], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: os.tmpdir(), LOOP_NO_AUTO_UPDATE: '1' },
  });
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /Usage:/);
  const doc = await readFile(path.join(ROOT, 'docs', 'plugin-bundle.md'), 'utf8');
  for (const file of [...BUNDLE_JSON, 'skills/', 'hooks/loop-hook.mjs']) assert.ok(doc.includes(`\`${file}\``), `the document lists ${file}`);
  assert.match(doc, /connect\.mjs/);
  assert.match(doc, /codex mcp login loop/);
  const readme = await readFile(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /docs\/plugin-bundle\.md/);
});
