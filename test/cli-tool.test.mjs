// The CLI tool (lib/cli-tool.mjs): one fixed program, no shell, keys from the environment hidden in its
// output, and limits for time and output.

import assert from 'node:assert/strict';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import http from 'node:http';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

import { startServer } from '../server.mjs';
import { TOOL_CALL_TIMEOUT_MS } from '../lib/mcp-client.mjs';
import {
  CLI_TOOL_COMMAND,
  CLI_TOOL_SERVER,
  MAX_OUTPUT_BYTES,
  MAX_TIMEOUT_S,
  checkCallArgs,
  maskSecrets,
  parseCliToolArgs,
  resolveProgram,
  runProgram,
  runResultText,
  secretValuesOf,
  stdioLaunch,
  stopAllPrograms,
  withinSharePermissions,
} from '../lib/cli-tool.mjs';
import { STDIO_DEFAULT_MAX_BUFFER_SIZE } from '@modelcontextprotocol/sdk/shared/stdio.js';

const posix = process.platform !== 'win32';
const KEY = 'ak_live_Zx81+/ab=cd%Q9';

const FAKE_CLI = `
const [cmd, ...rest] = process.argv.slice(2);
if (cmd === 'echo-args') console.log(JSON.stringify(rest));
else if (cmd === 'print-env') {
  const v = process.env[rest[0]] || '';
  console.log('plain=' + v);
  console.log('b64=' + Buffer.from(v).toString('base64'));
  console.log('b64url=' + Buffer.from(v).toString('base64url'));
  console.log('url=' + encodeURIComponent(v));
  console.error('err=' + v);
} else if (cmd === 'exit') { console.log('bye'); process.exit(Number(rest[0])); }
else if (cmd === 'sleep') setTimeout(() => {}, 1e9);
else if (cmd === 'spawn-sleeper') {
  const { spawn } = await import('node:child_process');
  const c = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 1e9)'], { stdio: 'ignore' });
  // At once and whole: a time-out right after this line must not lose the number.
  (await import('node:fs')).writeSync(1, String(c.pid) + '\\n');
  setTimeout(() => {}, 1e9);
} else if (cmd === 'daemon') {
  // A server in the background that holds the output open, in its own session.
  const { spawn } = await import('node:child_process');
  const c = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 1e9)'], { stdio: 'inherit', detached: true });
  c.unref();
  console.log(String(c.pid));
} else if (cmd === 'helper') {
  // A helper in the same process group that outlives the program, with no output.
  const { spawn } = await import('node:child_process');
  const c = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 1e9)'], { stdio: 'ignore' });
  c.unref();
  console.log(String(c.pid));
} else if (cmd === 'ctrl') {
  process.stdout.write('\u0001'.repeat(Number(rest[0])));
  process.stderr.write('\u0001'.repeat(Number(rest[1])));
} else if (cmd === 'big') process.stdout.write('x'.repeat(Number(rest[0])) + (rest[1] || ''));
else if (cmd === 'repeat-env') process.stdout.write((process.env[rest[0]] || '').repeat(Number(rest[1])));
else if (cmd === 'utf8') process.stdout.write('x' + 'é'.repeat(Number(rest[0])));
else if (cmd === 'flood') {
  const chunk = 'y'.repeat(65536);
  const w = () => { while (process.stdout.write(chunk)); process.stdout.once('drain', w); };
  w();
} else if (cmd === 'cat') process.stdin.pipe(process.stdout);
else console.log('unknown ' + cmd);
`;

// `stop` runs before the folder goes. Node runs the "after" steps of a test in the sequence in which the test added
// them, so a `t.after(() => srv.close())` that comes later would let a server still write in the folder while this
// step removes it (ENOTEMPTY).
async function fixture(t, stop = null) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-cli-tool-'));
  t.after(async () => {
    await stop?.();
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  const script = path.join(dir, 'fake-cli.mjs');
  await writeFile(script, FAKE_CLI);
  // The program of a CLI tool is never node itself (an interpreter, refused): a small program "acme-cli" starts the
  // fake CLI. On Windows the tests that start the server do not run.
  const program = path.join(dir, 'acme-cli');
  await writeFile(program, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} "$@"\n`);
  await chmod(program, 0o755);
  return { dir, script, program };
}

const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const waitFor = async (check, ms = 3000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (check()) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return check();
};

test('the settings: one program, allowed commands, limits, and fixed arguments after "--"', () => {
  assert.deepEqual(parseCliToolArgs(['--program', 'acme', '--allow', 'sandbox  list', '--allow', 'whoami', '--timeout', '30', '--max-output', '4096', '--', 'api', '--json']), {
    program: 'acme', resolved: '', allow: [['sandbox', 'list'], ['whoami']], timeoutS: 30, maxOutputBytes: 4096, fixedArgs: ['api', '--json'],
  });
  assert.deepEqual(parseCliToolArgs(['--program', 'gh']).fixedArgs, []);
  assert.equal(parseCliToolArgs(['--program', 'gh', '--', '--program', 'x']).program, 'gh', 'after "--" nothing is a setting');
  for (const bad of [[], ['--allow', 'x'], ['--program'], ['--program', 'gh', '--timeout', '0'], ['--program', 'gh', '--timeout', String(MAX_TIMEOUT_S + 1)],
    ['--program', 'gh', '--timeout', '1.5'], ['--program', 'gh', '--max-output', '10'], ['--program', 'gh', '--max-output', String(MAX_OUTPUT_BYTES + 1)], ['--program', 'gh', '--allow', '  '],
    ['--program', 'gh', '--shell'], ['--program', 'g\nh'], ['--program', 'gh', '--', 'a\u0000b']]) {
    assert.throws(() => parseCliToolArgs(bad), (err) => err.code === 'CLI_TOOL_USAGE', JSON.stringify(bad));
  }
  // A shell or an interpreter as the program would run any command that a call gives it (D7).
  for (const shell of ['sh', 'bash', '/bin/BASH', 'bash-static', 'sh.distrib', 'zsh', 'fish', 'dash', 'csh', 'tcsh', 'ksh', 'rbash', 'nu', 'cmd', 'cmd.exe', 'C:\\Windows\\System32\\CMD.EXE',
    'powershell', 'powershell.exe', 'pwsh', 'node', process.execPath, 'deno', 'bun', 'npx', 'npm', 'uvx', 'python', 'python3', '/usr/bin/python3.12', 'python3.13t', 'ruby', 'perl', 'php',
    'lua', 'lua5.4', 'awk', 'gawk', 'env', '/usr/bin/env', 'xargs', 'sudo', 'nohup', 'timeout', 'find', 'loop', 'loop-relay']) {
    assert.throws(() => parseCliToolArgs(['--program', shell]), (err) => err.code === 'CLI_TOOL_USAGE' && /shell or a script interpreter/.test(err.message), shell);
  }
  // withinSharePermissions fails closed on unknown remoteAccess values.
  assert.equal(withinSharePermissions({ remoteAccess: 'ask_approval', allow: [] }, { remoteAccess: 'local_only', allow: [] }), true);
  assert.equal(withinSharePermissions({ remoteAccess: 'bogus', allow: [] }, { remoteAccess: 'local_only', allow: [] }), false);
  assert.equal(withinSharePermissions({ remoteAccess: 'ask_approval', allow: [] }, { remoteAccess: 'bogus', allow: [] }), false);
  for (const fine of ['gh', 'acme', 'stripe', '/usr/local/bin/aws', 'k9s', 'kubectl', 'nodemon-not', 'shellcheck']) {
    assert.equal(parseCliToolArgs(['--program', fine]).program, fine);
  }
  // The program stops, and its output comes back, before Loop stops the call.
  assert.ok(MAX_TIMEOUT_S * 1000 + 2 * 2000 + 2000 < TOOL_CALL_TIMEOUT_MS);
  // The largest answer (output, a quarter more for errors, each character escaped as \u0001) fits in one
  // stdio message of the MCP library.
  assert.ok(MAX_OUTPUT_BYTES * 1.25 * 6 + 64 * 1024 < STDIO_DEFAULT_MAX_BUFFER_SIZE);
});

test('the program is found once, in PATH or by a full path, and never by a relative path', { skip: !posix }, async (t) => {
  const { dir } = await fixture(t);
  const bin = path.join(dir, 'bin');
  await import('node:fs/promises').then((fs) => fs.mkdir(bin));
  const prog = path.join(bin, 'fakecli');
  await writeFile(prog, '#!/bin/sh\necho hi\n');
  await chmod(prog, 0o755);
  const notExec = path.join(bin, 'notexec');
  await writeFile(notExec, 'data');
  assert.equal(await resolveProgram('fakecli', { PATH: `relative/bin${path.delimiter}${bin}` }), prog);
  assert.equal(await resolveProgram(prog, { PATH: '' }), prog);
  await assert.rejects(resolveProgram('fakecli', { PATH: 'bin' }), /not installed/, 'a relative PATH entry is never used');
  await assert.rejects(resolveProgram('./fakecli', { PATH: bin }), /full path/);
  await assert.rejects(resolveProgram('bin/fakecli', { PATH: dir }), /full path/);
  await assert.rejects(resolveProgram(notExec, { PATH: '' }), /not a file that this computer can run/);
  await assert.rejects(resolveProgram('notexec', { PATH: bin }), /not installed/);
  await assert.rejects(resolveProgram(bin, { PATH: '' }), /not a file/, 'a folder is not a program');
  // Pinned resolved path fails closed instead of falling back to PATH when the pinned file disappears.
  await assert.rejects(resolveProgram('fakecli', { PATH: bin, pinned: path.join(dir, 'missing-pinned') }), /pinned|not a file|no longer exists/i);
  await assert.rejects(resolveProgram('\\\\server\\share\\tool.exe', { PATH: '' }), /UNC/);
});

test('on Windows only .exe and .com files run, by a name or a full path', async () => {
  const win = { platform: 'win32', PATH: 'C:\\nothing-here' };
  await assert.rejects(resolveProgram('acme.cmd', win), /only \.exe and \.com files/);
  await assert.rejects(resolveProgram('C:\\tools\\acme.ps1', win), /only \.exe and \.com files.*--program node/);
  await assert.rejects(resolveProgram('C:\\tools\\acme', win), /with \.exe/);
  await assert.rejects(resolveProgram('tools\\acme.exe', win), /full path/);
  await assert.rejects(resolveProgram('acme', win), /not installed/);
});

test('the arguments of a call: strings only, limits, and the allowed commands', () => {
  assert.deepEqual(checkCallArgs(['sandbox', 'list', '--json'], [['sandbox', 'list']]), ['sandbox', 'list', '--json']);
  assert.deepEqual(checkCallArgs([], []), []);
  for (const [args, allow, re] of [
    ['sandbox list', [], /list of strings/],
    [[1], [], /is a string/],
    [['a\u0000b'], [], /NUL/],
    [Array(257).fill('a'), [], /at most 256/],
    [['x'.repeat(32 * 1024 + 1)], [], /at most 32768/],
    [Array(9).fill('x'.repeat(30000)), [], /together/],
    [['sandbox', 'delete'], [['sandbox', 'list'], ['whoami']], /only these commands: "sandbox list", "whoami"/],
    [['--profile', 'x', 'sandbox', 'list'], [['sandbox', 'list']], /options after the command words/],
    [['sandbox'], [['sandbox', 'list']], /only these commands/],
    [[], [['whoami']], /only these commands/],
  ]) {
    assert.throws(() => checkCallArgs(args, allow), re, JSON.stringify(args).slice(0, 60));
  }
});

test('the values to hide: keys of the Connection, not the usual environment, and their encoded forms', () => {
  const secrets = secretValuesOf({ HOME: '/Users/someone', PATH: '/usr/bin:/bin', LC_ALL: 'en_US.UTF-8', ACME_API_KEY: KEY, SHORT: 'abc', Path: 'C:/x/y/z/w' });
  assert.deepEqual(secrets, [KEY]);
  const text = [KEY, Buffer.from(KEY).toString('base64'), Buffer.from(KEY).toString('base64url'), encodeURIComponent(KEY), 'safe'].join(' | ');
  assert.equal(maskSecrets(text, secrets), '•••• | •••• | •••• | •••• | safe');
  assert.equal(maskSecrets('a.b*c', ['a.b*c(d)']), 'a.b*c', 'a key is text, not a pattern');
  // Other encoders: \/ in JSON, lower-case %xx, + for a space, and base64 inside longer base64.
  assert.equal(maskSecrets(KEY.replace('/', '\\/'), [KEY]), '••••');
  assert.equal(maskSecrets(encodeURIComponent(KEY).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()), [KEY]), '••••');
  assert.equal(maskSecrets('pass+word+1234', ['pass word 1234']), '••••');
  for (const before of ['user:', 'me:', 'x:']) {
    const basic = `Basic ${Buffer.from(before + KEY).toString('base64')}`;
    assert.match(maskSecrets(basic, [KEY]), /^Basic [A-Za-z0-9+/]{0,8}••••[A-Za-z0-9+/=]{0,4}$/, before);
  }
  assert.deepEqual(secretValuesOf({ NPM_TOKEN: 'npm_abcdefgh1234', npm_config_cache: '/x/y/z/cache' }).sort(), ['/x/y/z/cache', 'npm_abcdefgh1234']);
  assert.equal(maskSecrets('', secrets), '');
});

test('the values to hide: hex, URL-encoding at any depth and JSON escapes, also across the cut', () => {
  const hex = Buffer.from(KEY).toString('hex');
  const twice = encodeURIComponent(encodeURIComponent(KEY));
  for (const form of [hex, hex.toUpperCase(), twice, twice.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()), encodeURIComponent(twice),
    [...KEY].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')]) {
    assert.equal(maskSecrets(`k=${form};`, [KEY]), 'k=••••;', form);
  }
  // A secret that starts before the cut is hidden whole, and nothing after the cut is shown.
  assert.equal(maskSecrets(`ab ${twice} tail`, [KEY], { end: 5 }), 'ab ••••');
  assert.equal(maskSecrets(`plain ${hex.slice(0, 12)} text`, [KEY]), `plain ${hex.slice(0, 12)} text`);
});

test('a run: no shell, the exit code, keys hidden in both streams, and input', async (t) => {
  const { script } = await fixture(t);
  const env = { PATH: process.env.PATH, ACME_API_KEY: KEY };
  const hostile = ['; touch /tmp/loop-cli-pwned', '$(whoami)', '`id`', '*', '"quoted"', "it's", '| cat', '&& exit 7', '$HOME'];
  const echoed = await runProgram({ program: process.execPath, args: [script, 'echo-args', ...hostile], env });
  assert.equal(echoed.exitCode, 0);
  assert.deepEqual(JSON.parse(echoed.stdout), hostile, 'each argument arrives as it is');

  const printed = await runProgram({ program: process.execPath, args: [script, 'print-env', 'ACME_API_KEY'], env });
  assert.equal(printed.stdout, 'plain=••••\nb64=••••\nb64url=••••\nurl=••••\n');
  assert.equal(printed.stderr, 'err=••••\n');
  assert.doesNotMatch(JSON.stringify(printed), /Zx81/);

  const failed = await runProgram({ program: process.execPath, args: [script, 'exit', '4'], env });
  assert.deepEqual([failed.exitCode, failed.stdout, failed.timedOut], [4, 'bye\n', false]);
  assert.match(runResultText(failed, { timeoutS: 60, maxOutputBytes: 1024 }), /^Exit code: 4\n--- stdout ---\nbye/);

  const cat = await runProgram({ program: process.execPath, args: [script, 'cat'], env, input: 'line one\nline two' });
  assert.equal(cat.stdout, 'line one\nline two');

  const missing = await runProgram({ program: path.join(os.tmpdir(), 'no-such-program-for-loop'), args: [], env });
  assert.match(missing.error, /did not start: ENOENT/);
});

test('limits: the output is cut, a key across the cut stays hidden, a flood and a long run are stopped', async (t) => {
  const { script } = await fixture(t);
  const env = { PATH: process.env.PATH, ACME_API_KEY: KEY };
  const big = await runProgram({ program: process.execPath, args: [script, 'big', '5000'], env, maxOutputBytes: 1024 });
  assert.equal(big.stdout.length, 1024);
  assert.equal(big.stdoutTruncated, true);
  assert.match(runResultText(big, { timeoutS: 60, maxOutputBytes: 1024 }), /cut: only the first 1024 bytes/);

  // The key starts 4 bytes before the cut: it is hidden whole, and the mask is cut at a whole character.
  const across = await runProgram({ program: process.execPath, args: [script, 'big', '1020', KEY], env, maxOutputBytes: 1024 });
  assert.equal(across.stdout, 'x'.repeat(1020) + '•');
  assert.equal(across.stdoutTruncated, true);

  // Each hidden key makes the text shorter, but the text after the cut never comes in: no part of a key.
  const longKey = 'k'.repeat(40) + KEY + 'z'.repeat(38);
  const repeated = await runProgram({ program: process.execPath, args: [script, 'repeat-env', 'LONG_KEY', '12'], env: { ...env, LONG_KEY: longKey }, maxOutputBytes: 1024 });
  assert.equal(repeated.stdout, '••••'.repeat(11));
  assert.doesNotMatch(repeated.stdout, /k|z|ak_/);

  // A mask is longer than a short key: what does not fit any more is cut, and the answer says so.
  const short = await runProgram({ program: process.execPath, args: [script, 'repeat-env', 'SHORT8', '128'], env: { ...env, SHORT8: 'k8secret' }, maxOutputBytes: 1024 });
  assert.equal(short.stdoutTruncated, true);
  assert.doesNotMatch(short.stdout, /k8/);
  assert.match(runResultText(short, { timeoutS: 60, maxOutputBytes: 1024 }), /cut: only the first 1024 bytes/);

  // A cut in a character of two bytes keeps only whole characters.
  const utf8 = await runProgram({ program: process.execPath, args: [script, 'utf8', '1000'], env, maxOutputBytes: 1024 });
  assert.equal(utf8.stdout, 'x' + 'é'.repeat(511));
  assert.doesNotMatch(utf8.stdout, /\ufffd/);

  const flood = await runProgram({ program: process.execPath, args: [script, 'flood'], env, maxOutputBytes: 4096, timeoutMs: 20000 });
  assert.equal(flood.runaway, true);
  assert.equal(flood.stdout.length, 4096);

  const started = Date.now();
  const slow = await runProgram({ program: process.execPath, args: [script, 'sleep'], env, timeoutMs: 300 });
  assert.equal(slow.timedOut, true);
  assert.ok(Date.now() - started < 5000);
  assert.match(runResultText(slow, { timeoutS: 1, maxOutputBytes: 1024 }), /^Stopped: the program ran longer than 1 seconds/);
});

test('a time-out also stops the programs that the program started', { skip: !posix }, async (t) => {
  const { script } = await fixture(t);
  // The property needs a child that exists when the time-out comes. Under a heavy load, Node can take longer
  // than a short limit to start the program and its child; then the time-out stops a program that has no child
  // yet, which proves nothing, and the run is repeated with a longer limit. The first run with a child decides.
  let res = null;
  for (const timeoutMs of [250, 1000, 4000, 15000]) {
    res = await runProgram({ program: process.execPath, args: [script, 'spawn-sleeper'], env: { PATH: process.env.PATH }, timeoutMs });
    assert.equal(res.timedOut, true);
    if (Number(res.stdout.trim()) > 0) break;
  }
  const grandchild = Number(res.stdout.trim());
  assert.ok(grandchild > 0, `the program never started its child: ${JSON.stringify(res.stdout)}`);
  assert.equal(await waitFor(() => !alive(grandchild)), true, 'the child of the program is gone');
});

test('a program that ends while a program that it started holds its output: the run still ends', { skip: !posix }, async (t) => {
  const { script } = await fixture(t);
  const started = Date.now();
  const res = await runProgram({ program: process.execPath, args: [script, 'daemon'], env: { PATH: process.env.PATH }, timeoutMs: 20000 });
  const daemon = Number(res.stdout.trim());
  t.after(() => { if (daemon > 0) try { process.kill(daemon, 'SIGKILL'); } catch { /* gone */ } }); // never pid 0: that is our own group
  assert.equal(res.exitCode, 0);
  assert.equal(res.timedOut, false);
  assert.ok(daemon > 0, res.stdout);
  assert.ok(Date.now() - started < 10000, 'it does not wait for the time limit');
});

test('a helper that a run leaves stops when the CLI tool server stops', { skip: !posix }, async (t) => {
  const { script } = await fixture(t);
  const res = await runProgram({ program: process.execPath, args: [script, 'helper'], env: { PATH: process.env.PATH }, timeoutMs: 20000 });
  const helper = Number(res.stdout.trim());
  t.after(() => { if (helper > 0) try { process.kill(helper, 'SIGKILL'); } catch { /* gone */ } }); // never pid 0: that is our own group
  assert.equal(res.exitCode, 0);
  assert.equal(alive(helper), true, 'the helper may run while the server runs');
  stopAllPrograms('SIGTERM');
  assert.equal(await waitFor(() => !alive(helper)), true, 'the server stop also stops it');
});

test('Loop starts its own CLI tool server for the command "loop-cli-tool", and nothing else changes', () => {
  assert.deepEqual(stdioLaunch(CLI_TOOL_COMMAND, ['--program', 'acme']), { command: process.execPath, args: [CLI_TOOL_SERVER, '--program', 'acme'] });
  assert.deepEqual(stdioLaunch('npx', ['-y', 'x']), { command: 'npx', args: ['-y', 'x'] });
  assert.deepEqual(stdioLaunch('./loop-cli-tool', []), { command: './loop-cli-tool', args: [] });
});

test('the MCP server: one "run" tool that says it can change data, the allowed commands, and a clear error for a missing program', { skip: !posix }, async (t) => {
  const { script, program } = await fixture(t);
  const launch = stdioLaunch(CLI_TOOL_COMMAND, ['--program', program, '--allow', 'echo-args', '--allow', 'print-env', '--timeout', '5', '--', script]);
  const transport = new StdioClientTransport({ command: launch.command, args: launch.args, env: { PATH: process.env.PATH, ACME_API_KEY: KEY }, stderr: 'pipe' });
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(transport);
  t.after(() => client.close());

  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((tool) => tool.name), ['run']);
  assert.deepEqual(tools[0].annotations, { title: 'Run acme-cli', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true });
  assert.match(tools[0].description, /There is no shell/);
  assert.match(tools[0].description, /only these commands: ".*fake-cli\.mjs echo-args", ".*fake-cli\.mjs print-env"/);

  const ok = await client.callTool({ name: 'run', arguments: { args: ['echo-args', 'a b', '$(id)'] } });
  assert.equal(ok.isError, false);
  assert.equal(ok.content[0].text, 'Exit code: 0\n--- stdout ---\n["a b","$(id)"]\n');
  const key = await client.callTool({ name: 'run', arguments: { args: ['print-env', 'ACME_API_KEY'] } });
  assert.doesNotMatch(key.content[0].text, /Zx81/);
  assert.match(key.content[0].text, /plain=••••/);

  const refused = await client.callTool({ name: 'run', arguments: { args: ['sleep'] } });
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /only these commands/);
  for (const bad of [{ args: 'echo-args' }, { args: ['echo-args'], timeoutSeconds: 6 }, { args: ['echo-args'], input: 7 }]) {
    const res = await client.callTool({ name: 'run', arguments: bad });
    assert.equal(res.isError, true, JSON.stringify(bad));
  }
  const other = await client.callTool({ name: 'shell', arguments: {} });
  assert.equal(other.isError, true);

  // A program that is not there: the server ends at once and says why.
  const gone = stdioLaunch(CLI_TOOL_COMMAND, ['--program', 'no-such-program-for-loop']);
  const failing = new StdioClientTransport({ command: gone.command, args: gone.args, env: { PATH: process.env.PATH }, stderr: 'pipe' });
  let stderr = '';
  failing.stderr?.on('data', (c) => { stderr += c; });
  const failingClient = new Client({ name: 'test', version: '1.0.0' });
  await assert.rejects(failingClient.connect(failing));
  await waitFor(() => stderr.length > 0);
  assert.match(stderr, /loop-cli-tool: The program "no-such-program-for-loop" is not installed/);
});

test('the MCP server: the largest output still comes back, and a helper stops when the Connection closes', { skip: !posix }, async (t) => {
  const { script, program } = await fixture(t);
  const launch = stdioLaunch(CLI_TOOL_COMMAND, ['--program', program, '--max-output', String(MAX_OUTPUT_BYTES), '--', script]);
  const transport = new StdioClientTransport({ command: launch.command, args: launch.args, env: { PATH: process.env.PATH }, stderr: 'pipe' });
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(transport);
  let closed = false;
  t.after(() => (closed ? null : client.close()));

  const flood = await client.callTool({ name: 'run', arguments: { args: ['ctrl', String(2 * MAX_OUTPUT_BYTES), String(MAX_OUTPUT_BYTES)] } }, undefined, { timeout: 60000 });
  const text = flood.content[0].text;
  assert.equal(flood.isError, false, text.slice(0, 200));
  assert.match(text, /cut: only the first 1048576 bytes/);
  assert.equal((text.match(/\u0001/g) || []).length, MAX_OUTPUT_BYTES + MAX_OUTPUT_BYTES / 4);

  const started = await client.callTool({ name: 'run', arguments: { args: ['helper'] } });
  const helper = Number(started.content[0].text.match(/--- stdout ---\n(\d+)/)[1]);
  t.after(() => { if (helper > 0) try { process.kill(helper, 'SIGKILL'); } catch { /* gone */ } }); // never pid 0: that is our own group
  assert.equal(alive(helper), true);
  await client.close();
  closed = true;
  assert.equal(await waitFor(() => !alive(helper), 5000), true, 'the helper stops with the server');
});

/* ---------------- In Loop ---------------- */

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

test('in Loop: the owner adds a CLI tool with a Vault key, and an agent runs it without the key', { skip: !posix }, async (t) => {
  let srv = null;
  const { dir, script, program } = await fixture(t, () => srv?.close());
  srv = await startServer({ port: 0, dataDir: dir, home: dir, authMode: 'local-test', detectLocalAgents: false, autoSync: false });
  const setup = await request(srv.port, '/api/auth/setup', { body: { password: 'test-password-1234' } });
  const cookie = String(setup.headers['set-cookie']).split(';')[0];
  const api = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...opts.headers } });

  assert.equal((await api('/api/vault', { body: { key: 'ACME_API_KEY', value: KEY } })).status < 300, true);
  const added = await api('/api/mcps', {
    body: {
      name: 'Acme CLI',
      transport: 'stdio',
      command: CLI_TOOL_COMMAND,
      args: ['--program', program, '--allow', 'print-env', '--timeout', '20', '--', script],
      env: { ACME_API_KEY: '{{vault:ACME_API_KEY}}' },
    },
  });
  assert.equal(added.status, 201, added.text);
  assert.equal(added.json.mcp.lastError, null, added.text);
  assert.deepEqual(added.json.mcp.tools.map((tool) => tool.name), ['run']);
  assert.doesNotMatch(added.text, /Zx81/);
  const connId = added.json.mcp.id;

  const made = await api('/api/agents', { body: { name: 'Agent', kind: 'other', profile: 'all', canManage: true } });
  assert.equal(made.status, 201, made.text);
  const auth = { Authorization: `Bearer ${made.json.token}` };
  const init = await request(srv.port, '/mcp', {
    headers: auth,
    body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'claude-code', version: '2.1.332' } } },
  });
  const run = async (args) => {
    const res = await request(srv.port, '/mcp', {
      headers: { ...auth, 'Mcp-Session-Id': init.headers['mcp-session-id'] },
      body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'loop__run', arguments: { tool: `${connId}__run`, arguments: { args } } } },
    });
    assert.equal(res.json.error, undefined, res.text);
    return { text: res.json.result.content.map((c) => c.text || '').join('\n'), isError: Boolean(res.json.result.isError), raw: res.text };
  };

  const printed = await run(['print-env', 'ACME_API_KEY']);
  assert.equal(printed.isError, false, printed.text);
  assert.match(printed.text, /plain=••••/);
  assert.match(printed.text, /b64=••••/);
  assert.doesNotMatch(printed.raw, /Zx81|YWtfbGl2Z/, 'no form of the key reaches the agent');

  const refused = await run(['echo-args', 'x']);
  assert.equal(refused.isError, true);
  assert.match(refused.text, /only these commands/);

  // A shell as the program is refused when the CLI tool is saved, not first when it starts (D7).
  for (const shell of ['bash', '/bin/sh', process.execPath, 'python3']) {
    const bad = await api('/api/mcps', {
      body: { name: `Shell ${path.basename(shell)}`, transport: 'stdio', command: CLI_TOOL_COMMAND, args: ['--program', shell, '--', '-c', 'echo hi'] },
    });
    assert.equal(bad.status, 400, bad.text);
    assert.match(bad.text, /shell or a script interpreter/);
  }
  const moved = await api(`/api/mcps/${connId}`, { method: 'PATCH', body: { args: ['--program', 'zsh', '--', '-c', 'id'] } });
  assert.equal(moved.status, 400, moved.text);
  assert.match(moved.text, /shell or a script interpreter/);
});
