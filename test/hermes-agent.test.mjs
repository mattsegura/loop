// Hermes as a harness of Loop (docs/arch-v2/PLAN.md 2.6d): its MCP servers are in `mcp_servers` of
// $HERMES_HOME/config.yaml (default ~/.hermes). Loop reads and edits only that part (lib/agents/yaml-lite.mjs),
// installs itself there, imports the other servers and removes them in a cleanup.
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { normalizeAgentKind } from '../lib/agent-handoff.mjs';
import {
  INSTALLABLE_HARNESSES,
  agentInstallTargets,
  detectInstallableAgents,
  installLoopIntoAgent,
  preflightInstallLoopIntoAgent,
} from '../lib/agent-installer.mjs';
import { AGENT_MANIFEST, resolveAgentConfigDir } from '../lib/agents/manifest.mjs';
import {
  HERMES_KEPT_SETTINGS,
  YamlLiteError,
  readYamlMcpServers,
  readYamlServerEntry,
  removeYamlMcpServers,
  upsertYamlMcpServer,
} from '../lib/agents/yaml-lite.mjs';
import { discoverSources, importCandidates, sourceDefinitions } from '../lib/importers.mjs';
import { inferAgentKind } from '../lib/mcp-oauth.mjs';
import { AGENT_KINDS, LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { INSTALL_KINDS, kindLabel } from '../public/agent-mark.js';

const LOOP_URL = 'http://127.0.0.1:8799/mcp';
const TOKEN = `loop_test_${'x'.repeat(20)}`;
const TOKEN_2 = `loop_test_${'y'.repeat(20)}`;

/** The lines that Loop writes for itself, at the indent of the names and of the settings. */
const loopLines = ({ names = 2, sub = 4, token = TOKEN, url = LOOP_URL } = {}) => [
  `${' '.repeat(names)}loop:`,
  `${' '.repeat(sub)}url: "${url}"`,
  `${' '.repeat(sub)}headers:`,
  `${' '.repeat(sub * 2 - names)}Authorization: "Bearer ${token}"`,
];

/** `text` with `entry` (lines) at the start of mcp_servers, where Loop adds itself. */
const atStart = (text, entry) => text.replace('mcp_servers:\n', `mcp_servers:\n${entry.join('\n')}\n`);

const BASE = [
  '# Hermes config',
  'model:',
  '  default: some-model   # the model',
  '',
  '# MCP servers',
  'mcp_servers:',
  '  time:',
  '    command: uvx',
  '    args: ["mcp-server-time"]',
  '  # GitHub needs a token',
  '  github:',
  '    command: npx',
  '    args:',
  '    - -y',
  '    - "@modelcontextprotocol/server-github"',
  '    env:',
  '      GITHUB_PERSONAL_ACCESS_TOKEN: "test#value"',
  '',
  '# Display',
  'display:',
  '  theme: dark',
  '',
].join('\n');

test('Hermes is a harness of Loop: the manifest, the kinds and the labels', () => {
  assert.deepEqual({ ...AGENT_MANIFEST.find((a) => a.id === 'hermes') }, {
    id: 'hermes', label: 'Hermes', format: 'yaml', serverKey: 'mcp_servers', envDirVar: 'HERMES_HOME', defaultSubdir: '.hermes',
    // Loop links its Skill into $HERMES_HOME/skills (lib/agents/agent-paths.json; test/agent-paths.test.mjs).
    supportsHooks: false, supportsSkillLink: true,
  });
  assert.equal(resolveAgentConfigDir('hermes', { home: '/h', env: {} }), path.join('/h', '.hermes'));
  assert.equal(resolveAgentConfigDir('hermes', { home: '/h', env: { HERMES_HOME: '/data/hermes' } }), '/data/hermes');
  assert.ok(INSTALLABLE_HARNESSES.includes('hermes'));
  assert.ok(AGENT_KINDS.includes('hermes'));
  assert.ok(INSTALL_KINDS.includes('hermes'));
  assert.equal(kindLabel('hermes'), 'Hermes');
  for (const name of ['Hermes', 'hermes-agent', 'Hermes Agent']) assert.equal(inferAgentKind(name), 'hermes');
  assert.equal(normalizeAgentKind('hermes'), 'hermes');
  assert.equal(normalizeAgentKind('', 'My Hermes Agent'), 'hermes');
  // "kimi" gave a kind that the store does not know, so the Agent became "other".
  assert.equal(normalizeAgentKind('kimi'), 'kimi-code');
  assert.ok(AGENT_KINDS.includes(normalizeAgentKind('kimi')));
});

test('the YAML reader reads mcp_servers as PyYAML does', () => {
  const text = [
    'model: x',
    'mcp_servers:',
    '  a:',
    '    command: "npx"   # a comment',
    '    args: [-y, "@scope/pkg", 3]',
    '    env: {TOKEN: "x#y", DEBUG: on}',
    '    enabled: no',
    '    timeout: 120',
    '    connect_timeout: 0x1F',
    '    mode: 0755',
    '    big: 1_000',
    '    ratio: .5',
    '    empty:',
    '    tilde: ~',
    "    quote: 'it''s'",
    '    escape: "tab\\there \\u00e9"',
    '    plain: some text # not a part of it',
    "    note: it's fine # a quote in a word opens no text",
    '    said: "say \\"hi\\" # not a comment" # a comment',
    '  b:',
    '    url: https://example.com/mcp?a=1#frag',
    '    headers:',
    '      Authorization: Bearer abc',
    '    tools:',
    '      include:',
    '      - list',
    '      - get',
    '    items:',
    '      - name: one',
    '        flag: yes',
    '      - plain item',
    'other: 1',
  ].join('\n');
  assert.deepEqual(readYamlMcpServers(text), {
    mcp_servers: {
      a: {
        command: 'npx', args: ['-y', '@scope/pkg', 3], env: { TOKEN: 'x#y', DEBUG: true }, enabled: false, timeout: 120,
        connect_timeout: 31, mode: 493, big: 1000, ratio: 0.5, empty: null, tilde: null, quote: "it's", escape: 'tab\there é',
        plain: 'some text', note: "it's fine", said: 'say "hi" # not a comment',
      },
      b: {
        url: 'https://example.com/mcp?a=1#frag', headers: { Authorization: 'Bearer abc' }, tools: { include: ['list', 'get'] },
        items: [{ name: 'one', flag: true }, 'plain item'],
      },
    },
  });
  assert.deepEqual(readYamlMcpServers(''), {});
  assert.deepEqual(readYamlMcpServers('model: x\n'), {});
  assert.deepEqual(readYamlMcpServers('mcp_servers: {}\n'), { mcp_servers: {} });
  assert.deepEqual(readYamlMcpServers('mcp_servers:\n'), { mcp_servers: null });
  // A value without quotes can go on over deeper lines: one space between two lines, a new line for an empty line.
  assert.deepEqual(readYamlMcpServers('mcp_servers:\n  a:\n    note: one\n      two\n\n      three # end\n    n: 1\n      2\n'), {
    mcp_servers: { a: { note: 'one two\nthree', n: '1 2' } },
  });
  assert.deepEqual(readYamlMcpServers('mcp_servers:\n  a:\n    url: "x\ty" # a\tb\n    note: one\n      two #\tc\n'), {
    mcp_servers: { a: { url: 'x\ty', note: 'one two' } },
  });
  // A setting that Loop cannot read does not hide the address and the key of one server.
  const withBlock = 'mcp_servers:\n  loop:\n    url: "u"\n    description: |\n      long text\n    headers:\n      Authorization: "Bearer k"\n';
  assert.deepEqual(readYamlServerEntry(withBlock, 'loop'), { url: 'u', headers: { Authorization: 'Bearer k' } });
  assert.equal(readYamlServerEntry(withBlock, 'nope'), null);
});

test('the YAML reader refuses what it cannot read safely', () => {
  for (const [text, reason] of [
    ['mcp_servers:\n  a:\n    url: &x y\n', /anchors/],
    ['mcp_servers:\n  a:\n    url: *x\n', /anchors/],
    ['mcp_servers:\n  a:\n    url: !!str y\n', /tags/],
    ['mcp_servers:\n  a: &x\n    url: y\n', /anchors/],
    ['mcp_servers:\n  a:\n    description: |\n      text\n', /block scalars/],
    ['mcp_servers:\n  a:\n    url: "one\n      two"\n', /more than one line/],
    ['mcp_servers:\n  a:\n    url: one # c\n      two\n', /comment/],
    ['mcp_servers:\n  a:\n    url: one\n      two: x\n', /":" and a space/],
    ['mcp_servers:\n  a:\n    url: x\t# c\n', /tab outside quotes/],
    ['mcp_servers:\n  a:\n\t\n    url: x\n', /tab in its indent/],
    ['mcp_servers:\n  a:\n    url: one\n      two\tthree\n', /tab outside quotes/],
    ['mcp_servers:\n  a:\n    url: x\u0001y\n', /control character/],
    ['mcp_servers:\n  a:\n    url: x\u2028y\n', /line break/],
    ['mcp_servers:\n  ? a\n  : 1\n', /complex keys/],
    ['mcp_servers:\n  a:\n    <<: {url: x}\n', /merge keys/],
    ['...\nmcp_servers: {}\n', /before the document/],
    ['%YAML 1.1\n---\nmcp_servers: {}\n', /directives/],
    ['- a\nmcp_servers: {}\n', /list/],
    ['a: 1\njust text\nmcp_servers: {}\n', /left margin/],
    ['mcp_servers:\n  a:\n    url: x\n  a:\n    url: y\n', /twice/],
    ['mcp_servers: {}\nmcp_servers: {}\n', /twice/],
    ['a: 1\n---\nmcp_servers: {}\n', /more than one YAML document/],
    ['mcp_servers:\n\ta:\n\t\turl: x\n', /tab/],
    ['mcp_servers:\n- a\n- b\n', /list/],
    ['mcp_servers:\n  a:\n    url: "no end\n', /no end/],
  ]) {
    assert.throws(() => readYamlMcpServers(text), (err) => err instanceof YamlLiteError && reason.test(err.message), text);
  }
});

test('the YAML editor adds Loop at the start of mcp_servers and keeps each other line', () => {
  const at = (text) => upsertYamlMcpServer(text, 'loop', { url: LOOP_URL, token: TOKEN });
  assert.equal(at(''), ['mcp_servers:', ...loopLines(), ''].join('\n'));
  assert.equal(at('model:\n  default: x\n'), ['model:', '  default: x', '', 'mcp_servers:', ...loopLines(), ''].join('\n'));
  // At the start of the part: a value at the end of the part (a block scalar) keeps the lines after it.
  const added = at(BASE);
  assert.equal(added, atStart(BASE, loopLines()));
  assert.deepEqual(Object.keys(readYamlMcpServers(added).mcp_servers), ['loop', 'time', 'github']);
  const scalar = 'mcp_servers:\n  a:\n    url: x\n    description: |\n      text\n\nother: 1\n';
  assert.equal(at(scalar), atStart(scalar, loopLines()));
  // A server name that YAML does not read as text ("on" is true) stays as it is. The reader does not read it.
  assert.equal(at('mcp_servers:\n  on:\n    url: x\n'), atStart('mcp_servers:\n  on:\n    url: x\n', loopLines()));
  // A second time gives the same text.
  assert.equal(at(added), added);
  // The indent of the names and of the settings comes from the file.
  assert.equal(at('mcp_servers:\n    a:\n        url: x\n'), ['mcp_servers:', ...loopLines({ names: 4, sub: 8 }), '    a:', '        url: x', ''].join('\n'));
  assert.equal(at('mcp_servers:\n  a:\n      url: x\n'), ['mcp_servers:', ...loopLines({ names: 2, sub: 6 }), '  a:', '      url: x', ''].join('\n'));
  // An empty value becomes a block. Loop keeps the comment of the line.
  assert.equal(at('mcp_servers: {}   # none yet\nother: 1\n'), ['mcp_servers: # none yet', ...loopLines(), 'other: 1', ''].join('\n'));
  assert.equal(at('mcp_servers: null\n'), ['mcp_servers:', ...loopLines(), ''].join('\n'));
  assert.equal(at('mcp_servers:\n'), ['mcp_servers:', ...loopLines(), ''].join('\n'));
  // Values that YAML reads in a different way stay text, in double quotes.
  const odd = upsertYamlMcpServer('', 'loop', { url: 'https://x.example/mcp?q=a: b#c', token: TOKEN });
  assert.equal(readYamlServerEntry(odd, 'loop').url, 'https://x.example/mcp?q=a: b#c');
  // The line ends and the byte order mark stay.
  const crlf = at('\uFEFFa: 1\r\nmcp_servers:\r\n  x:\r\n    url: y\r\n');
  assert.ok(crlf.startsWith('\uFEFFa: 1\r\n'));
  assert.equal(crlf.replace(/\r\n/g, '').includes('\n'), false);
  assert.equal(readYamlServerEntry(crlf, 'loop').headers.Authorization, `Bearer ${TOKEN}`);
  // A byte order mark before mcp_servers: Loop finds the part and adds no second one.
  const bom = at('\uFEFFmcp_servers:\n  x:\n    url: y\n');
  assert.equal(bom, ['\uFEFFmcp_servers:', ...loopLines(), '  x:', '    url: y', ''].join('\n'));
});

test('the YAML editor changes the old Loop entry in its place and keeps the settings that the user tunes', () => {
  assert.ok(HERMES_KEPT_SETTINGS.includes('timeout') && HERMES_KEPT_SETTINGS.includes('sampling'));
  const old = BASE.replace('  # GitHub needs a token\n', [
    '  loop:   # Loop gateway',
    '    url: "https://old.example.test/mcp"',
    '    auth: oauth',
    '    timeout: 600',
    '    sampling:',
    '      enabled: false',
    '    headers:',
    '      Authorization: "Bearer loop_old_key_0000000000000"',
    '  # GitHub needs a token',
    '',
  ].join('\n'));
  const next = upsertYamlMcpServer(old, 'loop', { url: LOOP_URL, token: TOKEN_2 });
  assert.equal(next, BASE.replace('  # GitHub needs a token\n', [
    `${loopLines({ token: TOKEN_2 })[0]} # Loop gateway`,
    ...loopLines({ token: TOKEN_2 }).slice(1),
    '    timeout: 600',
    '    sampling:',
    '      enabled: false',
    '  # GitHub needs a token',
    '',
  ].join('\n')));
  assert.deepEqual(Object.keys(readYamlMcpServers(next).mcp_servers), ['time', 'loop', 'github']);
  // The settings of the old entry keep their own indent, so the settings that stay fit.
  const deep = 'mcp_servers:\n  a:\n    url: x\n  loop:\n      url: "old"\n      timeout: 5\n';
  assert.equal(upsertYamlMcpServer(deep, 'loop', { url: LOOP_URL, token: TOKEN }),
    ['mcp_servers:', '  a:', '    url: x', ...loopLines({ names: 2, sub: 6 }), '      timeout: 5', ''].join('\n'));
});

test('the YAML editor refuses a file that it cannot edit safely', () => {
  const at = (text) => upsertYamlMcpServer(text, 'loop', { url: LOOP_URL, token: TOKEN });
  assert.throws(() => at('mcp_servers: {a: {url: x}}\n'), (err) => err instanceof YamlLiteError && /servers on one line/.test(err.message));
  assert.throws(() => at('mcp_servers:\n\ta:\n\t\turl: x\n'), YamlLiteError);
  assert.throws(() => at('mcp_servers:\n  loop:\n    url: a\n  loop:\n    url: b\n'), YamlLiteError);
  assert.throws(() => at('mcp_servers:\n- a\n'), YamlLiteError);
  // A value that Loop does not read does not hide a line that YAML refuses.
  assert.throws(() => at('mcp_servers:\n  a:\n    note: !!str x\n    url: - x\n'), (err) => err.kind === 'invalid');
  // Loop ends the file with a new line. In a block scalar at the end of the file, that line changes the value.
  for (const text of ['mcp_servers:\n  a:\n    description: |\n      text', 'mcp_servers:\n  a:\n    description: >\n      text']) {
    assert.throws(() => at(text), (err) => err.kind === 'refused' && /new line at the end/.test(err.message));
    assert.equal(removeYamlMcpServers(text, ['a']), text);
  }
  assert.equal(at('mcp_servers:\n  a:\n    description: |-\n      text'), atStart('mcp_servers:\n  a:\n    description: |-\n      text\n', loopLines()));
});

test('the YAML editor removes servers with the comments right above them and never breaks a file', () => {
  assert.equal(removeYamlMcpServers(BASE, ['time', 'github']), [
    '# Hermes config',
    'model:',
    '  default: some-model   # the model',
    '',
    '# MCP servers',
    'mcp_servers: {}',
    '',
    '# Display',
    'display:',
    '  theme: dark',
    '',
  ].join('\n'));
  assert.equal(removeYamlMcpServers(BASE, ['github']), BASE.replace(/ {2}# GitHub needs a token\n[\s\S]*test#value"\n/, ''));
  assert.deepEqual(Object.keys(readYamlMcpServers(removeYamlMcpServers(BASE, ['github'])).mcp_servers), ['time']);
  assert.equal(removeYamlMcpServers('mcp_servers:   # mine\n  a:\n    url: x\n', ['a']), 'mcp_servers: {} # mine\n');
  for (const same of [BASE, 'mcp_servers: {a: {url: x}}\n', 'mcp_servers:\n\ta:\n\t\turl: x\n', 'model: x\n', '']) {
    assert.equal(removeYamlMcpServers(same, ['a', 'nope']), same);
  }
});

async function tempHome(t, prefix) {
  const tmp = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const home = path.join(tmp, 'home');
  await mkdir(home, { recursive: true });
  return { tmp, home };
}

test('Loop installs itself into Hermes, and a second install changes only the Loop entry', async (t) => {
  const { home } = await tempHome(t, 'loop-hermes-');
  const opts = { home, env: {}, platform: 'darwin' };
  const row = async () => (await detectInstallableAgents({ ...opts, endpoint: LOOP_URL })).find((r) => r.id === 'hermes');
  assert.equal((await row()).installed, false);

  const config = path.join(home, '.hermes', 'config.yaml');
  await mkdir(path.dirname(config), { recursive: true });
  await writeFile(config, BASE);
  assert.equal((await row()).installed, true);
  assert.equal((await row()).connected, false);

  const done = await installLoopIntoAgent('hermes', { ...opts, url: LOOP_URL, token: TOKEN });
  assert.equal(done.kind, 'hermes');
  assert.equal(done.configPath, '~/.hermes/config.yaml');
  assert.ok(done.backupPath);
  const first = await readFile(config, 'utf8');
  assert.equal(first, atStart(BASE, loopLines()));
  assert.equal((await stat(config)).mode & 0o777, 0o600);
  assert.equal((await row()).connected, true);

  // The user tunes a setting of the Loop entry. A new key keeps it, and each other line stays.
  await writeFile(config, first.replace(`    headers:\n      Authorization: "Bearer ${TOKEN}"`, `    timeout: 300\n    headers:\n      Authorization: "Bearer ${TOKEN}"`));
  await installLoopIntoAgent('hermes', { ...opts, url: LOOP_URL, token: TOKEN_2 });
  assert.equal(await readFile(config, 'utf8'), atStart(BASE, [...loopLines({ token: TOKEN_2 }), '    timeout: 300']));
  assert.ok((await readdir(path.dirname(config))).some((f) => f.startsWith('config.yaml.loop-backup-')));
});

test('a Hermes config that Loop cannot edit safely stays as it is, with no backup', async (t) => {
  const { home } = await tempHome(t, 'loop-hermes-flow-');
  const opts = { home, env: {}, platform: 'darwin' };
  const config = path.join(home, '.hermes', 'config.yaml');
  await mkdir(path.dirname(config), { recursive: true });
  const flow = 'mcp_servers: {time: {command: uvx}}\n';
  await writeFile(config, flow);
  await assert.rejects(preflightInstallLoopIntoAgent('hermes', { ...opts, url: LOOP_URL }), /servers on one line.*by hand/);
  await assert.rejects(installLoopIntoAgent('hermes', { ...opts, url: LOOP_URL, token: TOKEN }), /by hand/);
  assert.equal(await readFile(config, 'utf8'), flow);
  assert.deepEqual((await readdir(path.dirname(config))).filter((f) => f.includes('loop-backup')), []);
  // A file that YAML does not allow: Hermes cannot read it either, so the user fixes it first.
  const bad = 'mcp_servers:\n  time:\n    command: - uvx\n';
  await writeFile(config, bad);
  await assert.rejects(installLoopIntoAgent('hermes', { ...opts, url: LOOP_URL, token: TOKEN }), /Hermes cannot read the file either\. Fix it/);
  assert.equal(await readFile(config, 'utf8'), bad);
  assert.deepEqual((await readdir(path.dirname(config))).filter((f) => f.includes('loop-backup')), []);
});

test('HERMES_HOME moves the config of Hermes, also out of the home folder', async (t) => {
  const { tmp, home } = await tempHome(t, 'loop-hermes-home-');
  const env = { HERMES_HOME: path.join(tmp, 'hermes-data') };
  const target = agentInstallTargets({ home, env, platform: 'darwin' }).find((x) => x.id === 'hermes');
  assert.deepEqual(target.files, [path.join(env.HERMES_HOME, 'config.yaml')]);
  assert.deepEqual(sourceDefinitions({ home, env, platform: 'darwin' }).find((d) => d.id === 'hermes').files, [path.join(env.HERMES_HOME, 'config.yaml')]);
  await installLoopIntoAgent('hermes', { home, env, platform: 'darwin', url: LOOP_URL, token: TOKEN });
  const written = await readFile(path.join(env.HERMES_HOME, 'config.yaml'), 'utf8');
  assert.equal(readYamlServerEntry(written, 'loop').headers.Authorization, `Bearer ${TOKEN}`);
});

test('Loop imports the servers of Hermes, and the cleanup removes the ready ones and keeps Loop', async (t) => {
  const { tmp, home } = await tempHome(t, 'loop-hermes-import-');
  const config = path.join(home, '.hermes', 'config.yaml');
  await mkdir(path.dirname(config), { recursive: true });
  const text = [
    'model:',
    '  default: x',
    'mcp_servers:',
    '  loop:',
    `    url: "${LOOP_URL}"`,
    '  # Ready in Loop',
    '  ready_mcp:',
    '    url: https://ready.example.com/mcp',
    '    timeout: 60',
    '  local_only:',
    '    url: https://not-in-loop.example.com/mcp',
    'display:',
    '  theme: dark',
    '',
  ].join('\n');
  await writeFile(config, text);
  const store = new LoopStore(path.join(tmp, 'data'));
  const vault = new Vault(path.join(tmp, 'data'));
  const ctx = { home, platform: 'darwin', env: {} };

  const sources = await discoverSources(store, ctx);
  const hermes = sources.find((s) => s.id === 'hermes');
  assert.equal(hermes.found, true);
  assert.equal(hermes.path, config);
  const ready = hermes.servers.find((s) => s.name === 'ready_mcp');
  assert.equal(ready.status, 'new');
  assert.equal(ready.candidate.url, 'https://ready.example.com/mcp');
  assert.equal(ready.candidate.transport, 'http');
  const { added } = await importCandidates(store, vault, [ready]);
  assert.equal(added.length, 1);
  assert.equal(added[0].entry.url, 'https://ready.example.com/mcp');
});
