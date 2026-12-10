// The `loop` command as a script or an agent uses it:
//   1. A command that fails exits with a status that is not 0, also when it fails without a thrown error
//      (a child program that stops with a code or by a signal, a restart that did not occur).
//   2. A command line that Loop does not fully understand stops before the first request and the first write.
//   3. `loop --version` and `loop -v` print the version.
//   4. With --json, stdout is JSON only: warnings and progress go to stderr.
//   5. A backup of an agent config is private (0600), and Loop keeps only the newest few.
// Each test uses temporary folders and a fake network, or a local port that the test owns: never the real home
// of the user, and never the Loop service of this computer.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { AGENT_CONFIG_BACKUP_KEEP, installLoopIntoAgent } from '../lib/agent-installer.mjs';
import { parseConnectArgs, runConnectCli } from '../scripts/connect-agents.mjs';
import { exitCodeForCliResult, parseLoopCliArgs, runLoopCli } from '../scripts/loop-cli.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LOOP_BIN = path.join(ROOT, 'scripts', 'loop.mjs');
const HOSTED = 'https://loop.example.org';
const TOKEN = `loop_${'a'.repeat(32)}`;
const posix = process.platform !== 'win32';

const json = (value) => `${JSON.stringify(value, null, 2)}\n`;

async function tempHome(t) {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-cli-exit-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  for (const dir of ['.claude', '.codex', '.cursor']) await mkdir(path.join(home, dir), { recursive: true });
  await writeFile(path.join(home, '.claude.json'), json({ mcpServers: { other: { type: 'http', url: 'https://other.example/mcp' } }, keep: 1 }));
  await writeFile(path.join(home, '.cursor', 'mcp.json'), json({ mcpServers: {} }));
  await writeFile(path.join(home, '.codex', 'config.toml'), 'model = "keep-me"\n');
  return home;
}

// Each file below `dir` with the hash of its content: two equal snapshots mean that nothing was written.
async function snapshot(dir) {
  const found = {};
  const walk = async (current) => {
    for (const entry of (await readdir(current, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile()) found[path.relative(dir, full)] = createHash('sha256').update(await readFile(full)).digest('hex');
      else found[path.relative(dir, full)] = 'link';
    }
  };
  await walk(dir);
  return found;
}

// A network that only counts: a rejected command line must not reach it.
function countingFetch(calls) {
  return async (url) => {
    calls.push(String(url));
    return new Response('not found', { status: 404 });
  };
}

const freePort = () => new Promise((resolve, reject) => {
  const server = net.createServer();
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});

// Runs the real entry of the `loop` command (package.json "bin") in its own process, with a temporary home.
function runLoopBin(args, { home, env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [LOOP_BIN, ...args], {
      cwd: home,
      env: {
        PATH: process.env.PATH,
        HOME: home,
        USERPROFILE: home,
        LOOP_HOME: path.join(home, '.loop'),
        LOOP_NO_AUTO_UPDATE: '1',
        LOOP_NO_AGENT_HOOKS: '1',
        NO_COLOR: '1',
        ...env,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

// A fake release with a server and legacy hook script whose exit behavior the test controls.
async function fakeInstall(home) {
  const release = path.join(home, '.loop', 'app', 'releases', 'fixture');
  await mkdir(path.join(release, 'scripts'), { recursive: true });
  const program = [
    "const how = process.env.FIXTURE_END || '0';",
    "if (how === 'signal') process.kill(process.pid, 'SIGKILL');",
    'else process.exit(Number(how));',
    '',
  ].join('\n');
  await writeFile(path.join(release, 'server.mjs'), program);
  await writeFile(path.join(release, 'scripts', 'agent-hooks.mjs'), program);
  await symlink(release, path.join(home, '.loop', 'app', 'current'), 'dir');
  return release;
}

test('the exit status of a returned result: 0 for success, the code or the signal of a failed child, else 1', () => {
  assert.equal(exitCodeForCliResult({ ok: true }), 0);
  assert.equal(exitCodeForCliResult({ ok: true, status: 3 }), 0, 'only ok:false is a failure');
  assert.equal(exitCodeForCliResult(undefined), 0);
  assert.equal(exitCodeForCliResult({ tools: [] }), 0, 'a result with no "ok" is not a failure');
  assert.equal(exitCodeForCliResult({ ok: false }), 1);
  assert.equal(exitCodeForCliResult({ ok: false, restarted: false, reason: 'service-not-loaded' }), 1);
  assert.equal(exitCodeForCliResult({ ok: false, status: 7 }), 7);
  assert.equal(exitCodeForCliResult({ ok: false, status: 0 }), 1, 'a failure never exits 0');
  assert.equal(exitCodeForCliResult({ ok: false, status: 404 }), 1, 'an HTTP status is not an exit code');
  assert.equal(exitCodeForCliResult({ ok: false, status: null, signal: 'SIGKILL' }), 128 + os.constants.signals.SIGKILL);
  assert.equal(exitCodeForCliResult({ ok: false, status: null, signal: 'SIGTERM' }), 128 + os.constants.signals.SIGTERM);
  assert.equal(exitCodeForCliResult({ ok: false, status: null, signal: 'SIGNOTREAL' }), 1);
});

test('scripts/loop.mjs exits non-zero when the child of `loop start` fails', { skip: !posix }, async (t) => {
  const home = await tempHome(t);
  await fakeInstall(home);
  const port = String(await freePort());

  const failed = await runLoopBin(['start', '--port', port, '--no-open'], { home, env: { FIXTURE_END: '7' } });
  assert.equal(failed.code, 7, `a child that exits 7 makes the command exit 7: ${failed.stderr}`);

  const killed = await runLoopBin(['start', '--port', port, '--no-open'], { home, env: { FIXTURE_END: 'signal' } });
  assert.equal(killed.code, 128 + os.constants.signals.SIGKILL, `a child that a signal stops makes the command fail: ${killed.stderr}`);

  const good = await runLoopBin(['start', '--port', port, '--no-open'], { home, env: { FIXTURE_END: '0' } });
  assert.equal(good.code, 0, good.stderr);

  const legacy = await runLoopBin(['hooks', 'status'], { home, env: { FIXTURE_END: '3' } });
  assert.equal(legacy.code, 0, legacy.stderr);
  assert.match(legacy.stdout, /no longer uses agent hooks/);
});

test('a restart that did not occur is a failed command', async (t) => {
  const home = await tempHome(t);
  const lines = [];
  // `restartLoop` stands for the background service: the test never restarts the Loop of this computer.
  const run = (argv, restarted) => runLoopCli(argv, {
    home,
    env: {},
    appDir: ROOT,
    binDir: null,
    fetch: countingFetch([]),
    log: (line) => lines.push(String(line)),
    restartLoop: () => (restarted ? { restarted: true } : { restarted: false, reason: 'service-not-loaded' }),
  });
  const down = await run(['restart'], false);
  assert.equal(down.ok, false);
  assert.equal(exitCodeForCliResult(down), 1);
  assert.equal(exitCodeForCliResult(await run(['restart'], true)), 0);

  lines.length = 0;
  const asJson = await run(['restart', '--json'], false);
  assert.deepEqual(JSON.parse(lines.join('\n')), { ok: false, restarted: false, reason: 'service-not-loaded' });
  assert.equal(asJson.ok, false);
});

test('a command line with an error is rejected with zero requests and zero writes', async (t) => {
  const home = await tempHome(t);
  const before = await snapshot(home);
  const calls = [];
  const deps = { home, env: {}, appDir: ROOT, binDir: null, fetch: countingFetch(calls), log: () => {}, warn: () => {} };

  const rejected = [
    [['install', '--bogus', '--url', HOSTED, '--no-files'], /Unknown option "--bogus"/],
    [['install', '--url', HOSTED, '--no-files', '-x'], /Unknown option "-x"/],
    [['install', '--no-files', '--url'], /Option "--url" needs a value/],
    [['install', '--url', '--json'], /Option "--url" needs a value/],
    [['install', '--url', HOSTED, '--no-files', '--all=yes'], /Option "--all" takes no value/],
    [['install', '--url', HOSTED, '--no-files', '--agents', 'claude-code,nope'], /Unknown agent "nope"/],
    [['install', '--url', HOSTED, '--no-files', '--agents', ','], /needs at least one agent id/],
    [['install', '--url', HOSTED, '--no-files', 'claude-code'], /Unexpected argument "claude-code"/],
    [['install', '--url', HOSTED, '--no-files', '--no-open'], /Option "--no-open" does not apply to "loop install"/],
    [['install', '--url', HOSTED, '--remove', '--agents', 'nope'], /Unknown agent "nope"/],
    [['connect', '--url', HOSTED, '--oauth', '--bogus'], /Unknown option "--bogus"/],
    [['add', '--url', HOSTED, '--agents', 'cursor,claude'], /Unknown agent "claude"/],
    [['connect', '--url', HOSTED, '--claim', 'LPAG-TEST', '--dry-run', '--cloud', HOSTED], /"--cloud" does not apply/],
    [['connect', '--url', HOSTED, '--cloud', HOSTED], /"--cloud" does not apply/],
    [['start', '--local', '--relay'], /cannot be used together|cannot be combined/],
    [['start', '--relay', '--port', '8799'], /cannot be used together|cannot be combined/],
    [['share', '--list', '--remote', 'local_only'], /cannot be used together|cannot be combined/],
    [['update', '--agents-only', '--force'], /cannot be used together|cannot be combined/],
    [['hooks', 'bogus'], /Usage: loop hooks/],
    // The options of the Local Loop pairing are gone: the relay is the only way to pair a computer.
    [['connect', '--url', HOSTED, '--import'], /Unknown option "--import"/],
    [['pair', 'CODE', '--bogus'], /Unknown option "--bogus"/],
    [['status', '--remove'], /Option "--remove" does not apply to "loop status"/],
    [['update', '--agents-only', '--frce'], /Unknown option "--frce"/],
    [['--bogus'], /Unknown option "--bogus"/],
    [['frobnicate', '--json'], /Unknown command "frobnicate"/],
  ];
  for (const [argv, message] of rejected) {
    await assert.rejects(runLoopCli(argv, deps), (err) => {
      assert.match(err.message, message, argv.join(' '));
      return true;
    }, argv.join(' '));
  }

  // The sign-in script alone (`curl .../connect.mjs | node -`) has the same rules. A claim code works one time:
  // a wrong command line must not use it.
  const connectDeps = { home, env: {}, fetch: countingFetch(calls), log: () => {}, warn: () => {}, sleep: async () => {}, openUrl: () => {} };
  const rejectedConnect = [
    [['--url', HOSTED, '--bogus'], /Unknown option "--bogus"/],
    [['--url', HOSTED, '--name', 'loop-dev'], /Unknown option "--name"/],
    [['--url', HOSTED, 'claude-code'], /Unexpected argument "claude-code"/],
    [['--url'], /Option "--url" needs a value/],
    [['--url', HOSTED, '--claim', 'LPAG-TEST', '--agents', 'claude-code,nope'], /Unknown agent "nope"/],
    [['--url', HOSTED, '--update', '--json=1'], /Option "--json" takes no value/],
  ];
  for (const [argv, message] of rejectedConnect) {
    await assert.rejects(runConnectCli(argv, connectDeps), (err) => {
      assert.match(err.message, message, argv.join(' '));
      return true;
    }, argv.join(' '));
  }

  // `connect --claim <CODE> --dry-run --json` previews cleanly with zero requests and zero writes.
  const claimDry = await runLoopCli(['connect', '--url', HOSTED, '--claim', 'LPAG-TEST', '--dry-run', '--json'], deps);
  assert.equal(claimDry.ok, true);
  assert.equal(claimDry.dryRun, true);
  assert.equal(claimDry.flow, 'claim');
  assert.equal(claimDry.endpoint, `${HOSTED}/mcp`);

  // `hooks status --json` and `hooks uninstall --dry-run --json` emit structured JSON and write nothing.
  const hooksStatus = await runLoopCli(['hooks', 'status', '--json'], deps);
  assert.equal(hooksStatus.ok, true);
  assert.equal(hooksStatus.subcommand, 'status');
  const hooksDry = await runLoopCli(['hooks', 'uninstall', '--dry-run', '--json'], deps);
  assert.equal(hooksDry.ok, true);
  assert.equal(hooksDry.dryRun, true);

  assert.deepEqual(calls, [], 'no request was made');
  assert.deepEqual(await snapshot(home), before, 'no file was written');

  // The real command: exit 1, the reason on stderr, nothing on stdout, nothing written.
  const viaBin = await runLoopBin(['install', '--bogus', '--url', HOSTED], { home });
  assert.equal(viaBin.code, 1);
  assert.match(viaBin.stderr, /Unknown option "--bogus"/);
  assert.equal(viaBin.stdout, '');
  assert.deepEqual(await snapshot(home), before, 'the real command wrote no file');

  // A request for help changes nothing, so it is never an error.
  const help = await runLoopCli(['install', '--bogus', '--help'], deps);
  assert.equal(help.help, true);

  // The same command without the error does write: the check above is not empty.
  const done = await runLoopCli(['install', '--url', HOSTED, '--no-files', '--agents', 'claude-code', '--json'], deps);
  assert.equal(done.ok, true);
  assert.equal(done.mcp[0].id, 'claude-code');
  assert.notDeepEqual(await snapshot(home), before);
  assert.equal(JSON.parse(await readFile(path.join(home, '.claude.json'), 'utf8')).mcpServers.loop.url, `${HOSTED}/mcp`);
});

test('the option readers keep the options that the commands use', () => {
  const install = parseLoopCliArgs(['install', '--name=loop-dev', '--url', 'http://127.0.0.1:8799', '--agents', 'Codex, cursor', '--dry-run']);
  assert.deepEqual(install.errors, []);
  assert.deepEqual([install.command, install.name, install.url, install.urlSpecified, install.dryRun], ['install', 'loop-dev', 'http://127.0.0.1:8799', true, true]);
  assert.deepEqual(install.agents, ['codex', 'cursor']);

  const call = parseLoopCliArgs(['call', 'loop__search', '--json', '{"query":"x"}']);
  assert.deepEqual([call.errors, call.argsJson, call.json, call.rest], [[], '{"query":"x"}', false, ['loop__search']]);
  const activity = parseLoopCliArgs(['activity', '--limit', '-5', '--json']);
  assert.deepEqual([activity.errors, activity.limit, activity.json], [[], '-5', true]);

  const connect = parseConnectArgs(['--url', HOSTED, '--agents=claude-code,codex', '--headless', '--no-pair', '--claim', 'LPAG-1']);
  assert.deepEqual(connect.errors, []);
  assert.deepEqual([connect.url, connect.noOpen, connect.noPair, connect.claim], [HOSTED, true, true, 'LPAG-1']);
  assert.deepEqual(connect.agents, ['claude-code', 'codex']);
});

test('`loop --version` and `loop -v` print the version', async (t) => {
  const home = await tempHome(t);
  assert.equal(parseLoopCliArgs(['--version']).command, 'version');
  assert.equal(parseLoopCliArgs(['-v']).command, 'version');
  assert.equal(parseLoopCliArgs([]).command, 'help');

  const lines = [];
  const inProcess = await runLoopCli(['--version'], { home, env: {}, appDir: ROOT, binDir: null, log: (line) => lines.push(String(line)) });
  assert.equal(inProcess.ok, true);
  assert.match(inProcess.version, /^\d+\.\d+\.\d+/);
  assert.equal(lines.length, 1, 'the version only, not the help text');
  assert.equal(lines[0], `Loop ${inProcess.version} (${inProcess.dir})`);

  const named = await runLoopBin(['version'], { home });
  for (const flag of ['--version', '-v']) {
    const out = await runLoopBin([flag], { home });
    assert.equal(out.code, 0, out.stderr);
    assert.match(out.stdout, /^Loop \d+\.\d+\.\d+\S* \(.+\)\n$/);
    assert.equal(out.stdout, named.stdout, `${flag} prints what "loop version" prints`);
    assert.doesNotMatch(out.stdout, /Usage:/);
  }
  const asJson = await runLoopBin(['--version', '--json'], { home });
  assert.equal(asJson.code, 0, asJson.stderr);
  assert.equal(JSON.parse(asJson.stdout).version, inProcess.version);

  // An option after the version flag gets the same check as each other command.
  const wrong = await runLoopBin(['--version', '--bogus'], { home });
  assert.equal(wrong.code, 1);
  assert.match(wrong.stderr, /Unknown option "--bogus"/);
});

test('--json keeps stdout parseable: warnings go to stderr and into the result', async (t) => {
  const home = await tempHome(t);
  // A local program that is not Loop holds the port: `loop install` warns about it.
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"hello":"not loop"}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const local = `http://127.0.0.1:${server.address().port}`;

  // In this process: `log` is stdout, `warn` is stderr.
  const out = [];
  const err = [];
  const result = await runLoopCli(['install', '--dry-run', '--json', '--no-files', '--url', local], {
    home,
    env: {},
    appDir: ROOT,
    binDir: null,
    portOwner: () => null,
    log: (line) => out.push(String(line)),
    warn: (line) => err.push(String(line)),
  });
  const parsed = JSON.parse(out.join('\n'));
  assert.equal(parsed.ok, true);
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.url, `${local}/mcp`);
  assert.equal(parsed.warnings.length, 1, 'the warning is in the result');
  assert.match(parsed.warnings[0], /not Loop|another program|holds/i);
  assert.ok(Array.isArray(parsed.mcp) && parsed.mcp.every((item) => item.id && item.action), 'one outcome for each agent');
  assert.deepEqual(result.warnings, parsed.warnings);
  assert.equal(err.length, 1);
  assert.match(err[0], /^Warning: /);

  // Without --json the same warning is in the text for the terminal.
  const text = [];
  await runLoopCli(['install', '--dry-run', '--no-files', '--url', local], {
    home, env: {}, appDir: ROOT, binDir: null, portOwner: () => null, log: (line) => text.push(String(line)), warn: () => assert.fail('no stderr without --json'),
  });
  assert.ok(text.some((line) => line.startsWith('Warning: ')));

  if (!posix) return;
  // The real command, with real stdout and stderr.
  const viaBin = await runLoopBin(['install', '--dry-run', '--json', '--no-files', '--url', local], { home });
  assert.equal(viaBin.code, 0, viaBin.stderr);
  const binParsed = JSON.parse(viaBin.stdout);
  assert.equal(binParsed.warnings.length, 1);
  assert.match(viaBin.stderr, /^Warning: /m);

  const status = await runLoopBin(['status', '--json', '--port', String(await freePort())], { home });
  assert.equal(status.code, 0, status.stderr);
  assert.equal(JSON.parse(status.stdout).running, false);

  // A command that fails: stdout is still JSON, and the exit status is not 0.
  const failed = await runLoopBin(['install', '--json', '--agents', 'nope'], { home });
  assert.equal(failed.code, 1);
  const failedParsed = JSON.parse(failed.stdout);
  assert.equal(failedParsed.ok, false);
  assert.match(failedParsed.error, /Unknown agent "nope"/);
  assert.match(failed.stderr, /^Error: Unknown agent "nope"/);
});

test('sign-in with --json: one JSON result with an outcome for each agent, the address and the code on stderr', async (t) => {
  const home = await tempHome(t);
  await writeFile(path.join(home, 'local-cli.key'), 'lcl_' + 'a'.repeat(43));
  const requests = [];
  const fetchImpl = async (url, init = {}) => {
    const href = String(url);
    requests.push(href);
    if (href === `${HOSTED}/oauth/device/code`) {
      const body = JSON.parse(init.body);
      assert.equal(body.pair_computer, undefined);
      assert.deepEqual(body.agents.map((a) => a.id), ['claude-code']);
      return Response.json({ device_code: 'dev-1', user_code: 'ABCD-1234', verification_uri: `${HOSTED}/device`, interval: 1, expires_in: 60 });
    }
    if (href === `${HOSTED}/oauth/device/token`) {
      // The Loop answers with one agent that this computer has, and one that no settings file exists for.
      return Response.json({
        mcp_url: `${HOSTED}/mcp`,
        agents: [
          { id: 'claude-code', name: 'Claude Code', access_token: TOKEN },
          { id: 'not-an-agent', name: 'Ghost', access_token: TOKEN },
        ],
      });
    }
    return new Response('not found', { status: 404 });
  };
  const out = [];
  const err = [];
  const result = await runConnectCli(['--url', HOSTED, '--agents', 'claude-code', '--json', '--no-files', '--no-open'], {
    home,
    env: { LOOP_HUB_DATA: home },
    fetch: fetchImpl,
    log: (line) => out.push(String(line)),
    warn: (line) => err.push(String(line)),
    sleep: async () => {},
    openUrl: () => assert.fail('--no-open'),
  });

  assert.equal(requests.some((url) => url.endsWith('/api/local/connect/pair-info')), false);
  const stdout = out.join('\n');
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, false, 'one agent failed, so the command failed');
  assert.equal(parsed.mcpUrl, `${HOSTED}/mcp`);
  assert.deepEqual(parsed.agents.map((a) => [a.id, a.ok, a.action]), [['claude-code', true, 'configured'], ['not-an-agent', false, 'error']]);
  assert.match(parsed.agents[1].error, /not-an-agent/);
  assert.doesNotMatch(stdout, new RegExp(TOKEN), 'no key in the output');
  assert.equal(result.ok, false);

  // The agent that works was connected: one failure does not stop the others.
  const claude = JSON.parse(await readFile(path.join(home, '.claude.json'), 'utf8'));
  assert.equal(claude.mcpServers.loop.url, `${HOSTED}/mcp`);
  assert.equal(claude.mcpServers.other.url, 'https://other.example/mcp');

  // What the person needs is on stderr.
  const stderr = err.join('\n');
  assert.match(stderr, new RegExp(`Open ${HOSTED}/device`));
  assert.match(stderr, /ABCD-1234/);
  assert.match(stderr, /Loop could not change the settings of Ghost/);

  // An agent that the user named, with a settings file that Loop cannot read: the command stops before the sign-in.
  await writeFile(path.join(home, '.cursor', 'mcp.json'), '[1, 2, 3]\n');
  requests.length = 0;
  await assert.rejects(
    runConnectCli(['--url', HOSTED, '--agents', 'cursor', '--json', '--no-files', '--no-pair', '--no-open'], {
      home, env: {}, fetch: fetchImpl, log: () => {}, warn: () => {}, sleep: async () => {}, openUrl: () => {},
    }),
    /Loop cannot change the settings of Cursor: .*Nothing was changed/,
  );
  assert.deepEqual(requests, [], 'no sign-in was started');
});

test('a backup of an agent config is private, and Loop keeps only the newest of each file', { skip: !posix }, async (t) => {
  const home = await tempHome(t);
  const config = path.join(home, '.claude.json');
  // The config file is readable by other users of the computer: the backup must not be.
  await writeFile(config, json({ mcpServers: { other: { type: 'http', url: 'https://other.example/mcp', headers: { Authorization: 'Bearer other-secret' } } } }), { mode: 0o644 });
  const backups = async () => (await readdir(home)).filter((name) => name.startsWith('.claude.json.loop-backup-')).sort();

  const writes = AGENT_CONFIG_BACKUP_KEEP + 4;
  const seen = [];
  let beforeLast = '';
  for (let i = 0; i < writes; i += 1) {
    beforeLast = await readFile(config, 'utf8');
    const written = await installLoopIntoAgent('claude-code', { url: `https://loop-${i}.example.org/mcp`, token: TOKEN, home, env: {} });
    assert.ok(written.backupPath, 'each change of the file makes a backup');
    seen.push(path.basename(written.backupPath));
    for (const name of await backups()) {
      assert.equal((await stat(path.join(home, name))).mode & 0o777, 0o600, `${name} is for the owner only`);
    }
    assert.ok((await backups()).length <= AGENT_CONFIG_BACKUP_KEEP);
  }

  const kept = await backups();
  assert.equal(new Set(seen).size, writes, 'each backup has its own name');
  assert.deepEqual(kept, seen.slice(-AGENT_CONFIG_BACKUP_KEEP).sort(), 'the newest are the ones that stay');
  assert.equal(await readFile(path.join(home, seen.at(-1)), 'utf8'), beforeLast, 'the newest backup is the file before the last change');
  // The backups of another file in the same folder are not touched.
  assert.equal(JSON.parse(await readFile(config, 'utf8')).mcpServers.other.headers.Authorization, 'Bearer other-secret');
});
