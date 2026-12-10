// The thin relay of a paired computer (lib/relay-daemon.mjs, scripts/loop-relay.mjs): no TCP port, no owner
// password, no `local-cli.key` and no database. Loop is a fake here: a `fetchImpl` that checks the signature of
// the computer on each request, so this file opens no TCP port of its own.

import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CLI_TOOL_COMMAND, checkedCliExecutable, parseCliToolArgs } from '../lib/cli-tool.mjs';
import { CONNECT_TOKEN_VAULT_KEY, verifyDeviceSignature } from '../lib/loop-connect.mjs';
import {
  defaultRelayDir,
  probeRelayDaemon,
  relayRequest,
  relaySocketPath,
  startRelayDaemon,
  stopRelayDaemon,
  validateCliShareSpec,
} from '../lib/relay-daemon.mjs';

const posix = process.platform !== 'win32';
const RELAY_SCRIPT = fileURLToPath(new URL('../scripts/loop-relay.mjs', import.meta.url));
const LOOP_ORIGIN = 'https://loop.example.test';

const tmpDirs = [];
function makeTmp(prefix = 'lrd-') {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}
const openDaemons = new Set();
const openChildren = new Set();

after(async () => {
  for (const daemon of openDaemons) await daemon.close().catch(() => {});
  for (const child of openChildren) {
    try {
      child.kill('SIGKILL');
    } catch {
      // It stopped already.
    }
  }
  for (const dir of tmpDirs) rmSync(dir, { recursive: true, force: true });
});

async function waitFor(check, { timeoutMs = 8000, stepMs = 25, what = 'the condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() >= deadline) assert.fail(`Timed out: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, stepMs));
  }
}

function writeProgram(file, body) {
  writeFileSync(file, body, 'utf8');
  chmodSync(file, 0o755);
  return file;
}

// A CLI that prints JSON, as `orca` does.
function makeFakeCli(dir, name = 'orca') {
  mkdirSync(dir, { recursive: true });
  return writeProgram(path.join(dir, name), `#!/bin/sh\nprintf '{"cli":"${name}","args":"%s"}\\n' "$*"\n`);
}

// A fake Loop, as the paired computer sees it. Each request after the pairing must carry the token of the
// computer and a good signature of its key.
function makeFakeLoop(origin = LOOP_ORIGIN) {
  const loop = {
    origin,
    devices: new Map(), // token -> { id, name, publicKeyPem }
    redeems: [],
    catalogs: [],
    polls: 0,
    started: [],
    removed: [],
    grants: [],
    remoteAccessPatches: [],
    badSignatures: 0,
    queue: [],
    wakers: new Set(),
    answers: new Map(),
    nextCall: 0,
  };
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const headerOf = (headers, name) => {
    for (const [key, value] of Object.entries(headers || {})) {
      if (key.toLowerCase() === name.toLowerCase()) return String(value);
    }
    return '';
  };
  loop.register = ({ publicKeyPem, name = 'Test Computer' }) => {
    const device = { id: `dev_${randomBytes(8).toString('hex')}`, name, publicKeyPem };
    const token = `lpc_${randomBytes(24).toString('hex')}`;
    loop.devices.set(token, device);
    return { token, device: { id: device.id, name: device.name } };
  };
  // Puts one call in the queue of the computer and waits for its answer.
  loop.call = (call, { timeoutMs = 15000 } = {}) => new Promise((resolve, reject) => {
    loop.nextCall += 1;
    const callId = `call_${loop.nextCall}`;
    const timer = setTimeout(() => {
      loop.answers.delete(callId);
      reject(new Error(`The computer did not answer ${callId} (${call.kind || call.toolName}).`));
    }, timeoutMs);
    loop.answers.set(callId, (body) => {
      clearTimeout(timer);
      resolve(body);
    });
    loop.queue.push({ callId, profile: 'all', ...call });
    for (const wake of [...loop.wakers]) wake();
  });
  loop.fetchImpl = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.origin !== origin) throw new TypeError('fetch failed');
    const method = String(init.method || 'GET').toUpperCase();
    const body = typeof init.body === 'string' && init.body ? JSON.parse(init.body) : {};
    const route = `${method} ${url.pathname}`;
    const signedDevice = () => {
      const token = headerOf(init.headers, 'Authorization').replace(/^Bearer /, '');
      const device = loop.devices.get(token);
      if (!device) return { refuse: json(401, { error: 'Unknown device token.', code: 'UNKNOWN_DEVICE' }) };
      const good = verifyDeviceSignature(
        device.publicKeyPem,
        method,
        `${url.pathname}${url.search}`,
        headerOf(init.headers, 'X-Loop-Device-Ts'),
        headerOf(init.headers, 'X-Loop-Device-Sig'),
      );
      if (!good) {
        loop.badSignatures += 1;
        return { refuse: json(403, { error: 'Bad device signature.', code: 'BAD_SIGNATURE' }) };
      }
      return { device, token };
    };

    if (route === 'POST /api/connect/redeem') {
      loop.redeems.push(body);
      if (body.code !== 'PAIR-OK') return json(400, { error: 'This code is not valid.', code: 'INVALID_CODE' });
      return json(200, { ...loop.register({ publicKeyPem: body.publicKeyPem, name: body.name }), mcpUrl: `${origin}/mcp` });
    }
    const signed = signedDevice();
    if (signed.refuse) return signed.refuse;
    if (route === 'POST /api/connect/device-catalog') {
      loop.catalogs.push({ deviceId: signed.device.id, tools: body.tools });
      return json(200, { ok: true });
    }
    if (route === 'GET /api/connect/relay/poll/v2') {
      loop.polls += 1;
      const waitMs = Number(url.searchParams.get('waitMs')) || 0;
      return new Promise((resolve, reject) => {
        if (init.signal?.aborted) return reject(init.signal.reason || new Error('aborted'));
        let timer = null;
        const deliver = () => {
          clearTimeout(timer);
          loop.wakers.delete(deliver);
          resolve(json(200, { calls: loop.queue.splice(0) }));
        };
        if (loop.queue.length) return deliver();
        timer = setTimeout(deliver, waitMs);
        loop.wakers.add(deliver);
        init.signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          loop.wakers.delete(deliver);
          reject(init.signal.reason || new Error('aborted'));
        }, { once: true });
      });
    }
    if (route === 'POST /api/connect/relay/start') {
      loop.started.push(body.callId);
      return json(200, { ok: true });
    }
    if (route === 'POST /api/connect/relay/respond') {
      loop.answers.get(body.callId)?.(body);
      loop.answers.delete(body.callId);
      return json(200, { ok: true });
    }
    if (method === 'DELETE' && url.pathname.startsWith('/api/connect/devices/')) {
      loop.removed.push(decodeURIComponent(url.pathname.split('/').pop()));
      loop.devices.delete(signed.token);
      return json(200, { ok: true });
    }
    if (method === 'PATCH' && url.pathname.startsWith('/api/connect/device/accounts/')) {
      const connId = decodeURIComponent(url.pathname.split('/').pop());
      loop.remoteAccessPatches.push({ deviceId: signed.device.id, connId, remoteAccess: body.remoteAccess });
      return json(200, { ok: true, remoteAccess: body.remoteAccess });
    }
    if (route === 'POST /oauth/device/code') {
      loop.grants.push({ deviceId: signed.device.id, ...body });
      return json(200, {
        device_code: 'dc_test_1',
        user_code: 'ABCD-EFGH',
        verification_uri: `${origin}/device`,
        verification_uri_complete: `${origin}/device?user_code=ABCD-EFGH`,
        expires_in: 600,
        interval: 2,
      });
    }
    return json(404, { error: 'Not found.' });
  };
  return loop;
}

async function startTestDaemon(root, extra = {}) {
  const home = path.join(root, 'home');
  mkdirSync(home, { recursive: true });
  const daemon = await startRelayDaemon({
    dataDir: path.join(root, 'relay'),
    home,
    env: { PATH: process.env.PATH || '', HOME: home },
    installerHome: home,
    installerEnv: { PATH: '', HOME: home },
    relayPollWaitMs: 150,
    ...extra,
  });
  openDaemons.add(daemon);
  return daemon;
}

async function stopTestDaemon(daemon) {
  await daemon.close();
  openDaemons.delete(daemon);
}

const ipc = (daemon, method, requestPath, body) => relayRequest(daemon.socketPath, { method, path: requestPath, ...(body !== undefined ? { body } : {}) });
const tcpServers = () => process.getActiveResourcesInfo().filter((kind) => kind === 'TCPServerWrap').length;

// The files that only a full Loop has.
function assertThinFolder(dataDir) {
  const files = readdirSync(dataDir);
  for (const file of files) {
    assert.ok(!/\.(?:db|sqlite)(?:-wal|-shm)?$/.test(file), `the relay made a database: ${file}`);
  }
  for (const never of ['local-cli.key', 'hub.db', 'auth.json', 'sessions.json', 'owner.json']) {
    assert.ok(!files.includes(never), `the relay made ${never}`);
  }
  return files;
}

function spawnRelay(dir, extraArgs = []) {
  const home = path.join(dir, 'home');
  mkdirSync(home, { recursive: true });
  const env = { ...process.env, HOME: home, LOOP_VAULT_KEYSTORE: 'file' };
  for (const key of ['LOOP_RELAY_DIR', 'LOOP_HOME', 'LOOP_HOSTED', 'LOOP_VAULT_KEK', 'LOOP_VAULT_KEK_FILE', 'NODE_TEST_CONTEXT']) delete env[key];
  const child = spawn(process.execPath, [RELAY_SCRIPT, '--dir', path.join(dir, 'relay'), ...extraArgs], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  openChildren.add(child);
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  const exited = new Promise((resolve) => child.once('exit', (code, signal) => {
    openChildren.delete(child);
    resolve({ code, signal });
  }));
  return { child, exited, stderr: () => stderr, dataDir: path.join(dir, 'relay') };
}

describe('relay folder and socket path', () => {
  it('uses LOOP_RELAY_DIR, then LOOP_HOME, then ~/.loop/relay', () => {
    assert.equal(defaultRelayDir({ home: '/home/ada', env: {} }), path.join('/home/ada', '.loop', 'relay'));
    assert.equal(defaultRelayDir({ home: '/home/ada', env: { LOOP_HOME: '/srv/loop' } }), path.join('/srv/loop', 'relay'));
    assert.equal(defaultRelayDir({ home: '/home/ada', env: { LOOP_HOME: '/srv/loop', LOOP_RELAY_DIR: '/var/relay-x' } }), '/var/relay-x');
  });

  it('puts the socket in the folder, or in a private runtime/temp folder when the path is too long', { skip: !posix }, () => {
    assert.equal(relaySocketPath({ dataDir: '/tmp/r' }), path.join('/tmp/r', 'relay.sock'));
    assert.equal(relaySocketPath({ home: '/home/ada', env: {} }), path.join('/home/ada', '.loop', 'relay', 'relay.sock'));
    const deep = path.join('/tmp', 'x'.repeat(120), 'relay');
    const short = relaySocketPath({ dataDir: deep, env: {} });
    assert.match(path.basename(short), /^loop-relay-[0-9a-f]{12}\.sock$/);
    const tmpStat = lstatSync(os.tmpdir());
    const tmpPrivate = tmpStat.isDirectory() && tmpStat.uid === process.getuid() && (tmpStat.mode & 0o077) === 0
      && Buffer.byteLength(path.join(os.tmpdir(), 'loop-ipc', 'loop-relay-000000000000.sock')) <= 95;
    assert.equal(path.dirname(short), tmpPrivate ? path.join(os.tmpdir(), 'loop-ipc') : path.join('/tmp', `loop-ipc-${process.getuid()}`));
    assert.ok(Buffer.byteLength(short) < 104, 'the short path fits a socket address');
    assert.equal(relaySocketPath({ dataDir: deep, env: {} }), short, 'the same folder gives the same socket');
    assert.notEqual(relaySocketPath({ dataDir: `${deep}2`, env: {} }), short);

    // Prefers a 0700 uid-owned XDG_RUNTIME_DIR when it fits, and ignores an unsafe 0755 XDG_RUNTIME_DIR.
    const xdgRoot = makeTmp('lrd-xdg-');
    chmodSync(xdgRoot, 0o700);
    if (Buffer.byteLength(path.join(xdgRoot, 'loop-ipc', 'loop-relay-000000000000.sock')) <= 95) {
      const fromXdg = relaySocketPath({ dataDir: deep, env: { XDG_RUNTIME_DIR: xdgRoot } });
      assert.equal(path.dirname(fromXdg), path.join(xdgRoot, 'loop-ipc'));
      chmodSync(xdgRoot, 0o755);
      const fallback = relaySocketPath({ dataDir: deep, env: { XDG_RUNTIME_DIR: xdgRoot } });
      assert.notEqual(path.dirname(fallback), path.join(xdgRoot, 'loop-ipc'));
    }
  });
});

describe('validateCliShareSpec', { skip: !posix }, () => {
  const dir = makeTmp();
  const bin = path.join(dir, 'bin');
  const orca = makeFakeCli(bin);
  const env = { PATH: bin };

  it('refuses a shell or an interpreter by name, by path and behind a symbolic link', async () => {
    for (const program of ['bash', 'sh', 'node', 'python', 'python3', 'python3.13t', 'bash-static', 'sh.distrib', 'sudo', 'env', 'nohup', 'find', 'npx', 'loop', 'loop-relay', '/bin/sh', '/usr/bin/env', 'Bash', 'node22']) {
      await assert.rejects(validateCliShareSpec({ program }, { env: { PATH: process.env.PATH } }), (err) => {
        assert.equal(err.code, 'BLOCKED_CLI_PROGRAM', program);
        assert.equal(err.status, 400);
        return true;
      });
    }
    // "helper" is /bin/sh with a different name.
    symlinkSync('/bin/sh', path.join(bin, 'helper'));
    await assert.rejects(validateCliShareSpec({ program: 'helper' }, { env }), { code: 'BLOCKED_CLI_PROGRAM' });
    await assert.rejects(validateCliShareSpec({ program: path.join(bin, 'helper') }, { env }), { code: 'BLOCKED_CLI_PROGRAM' });
  });

  it('checks the symlink target again when running an approved program', async () => {
    const alias = path.join(bin, 'approved');
    symlinkSync(orca, alias);
    const spec = await validateCliShareSpec({ program: alias }, { env });
    assert.equal(await checkedCliExecutable(spec.resolvedPath), spec.realPath);
    rmSync(alias);
    symlinkSync('/bin/sh', alias);
    await assert.rejects(checkedCliExecutable(spec.resolvedPath), /not safe to share/);
  });

  it('refuses a program that is not there, a folder and a file that cannot run', async () => {
    await assert.rejects(validateCliShareSpec({ program: 'no-such-cli-zz9' }, { env }), { code: 'CLI_NOT_FOUND', status: 400 });
    await assert.rejects(validateCliShareSpec({ program: path.join(bin, 'missing') }, { env }), { code: 'CLI_NOT_FOUND' });
    await assert.rejects(validateCliShareSpec({ program: bin }, { env }), { code: 'CLI_NOT_FOUND' });
    const plain = path.join(bin, 'notes.txt');
    writeFileSync(plain, 'hello\n', { mode: 0o644 });
    await assert.rejects(validateCliShareSpec({ program: plain }, { env }), { code: 'CLI_NOT_FOUND' });
    await assert.rejects(validateCliShareSpec({ program: './orca' }, { env }), { code: 'INVALID_CLI_SPEC' });
    await assert.rejects(validateCliShareSpec({}, { env }), { code: 'INVALID_CLI_SPEC' });
    await assert.rejects(validateCliShareSpec(null, { env }), { code: 'INVALID_CLI_SPEC' });
  });

  it('finds the program and makes the arguments of the CLI tool', async () => {
    const plain = await validateCliShareSpec({ program: 'orca' }, { env });
    assert.equal(plain.program, 'orca');
    assert.equal(plain.resolvedPath, orca);
    assert.equal(plain.name, 'orca');
    assert.deepEqual(plain.allow, []);
    assert.equal(plain.timeoutS, 60);
    assert.equal(plain.maxOutputBytes, 256 * 1024);
    assert.deepEqual(plain.fixedArgs, []);
    assert.equal(plain.remoteAccess, 'ask_approval');
    assert.equal(plain.description, '');
    assert.deepEqual(plain.cliArgs, ['--program', 'orca']);

    const full = await validateCliShareSpec({
      program: orca,
      name: '  Orca   CLI ',
      allow: ['status', ' worktree   list ', 'status'],
      timeout: 30,
      maxOutput: '2048',
      fixedArgs: ['--json', '--no-color'],
      remoteAccess: 'remote_auto',
      description: `  ${'d'.repeat(400)}  `,
    }, { env: { PATH: '' } });
    assert.equal(full.resolvedPath, orca);
    assert.equal(full.name, 'Orca CLI');
    assert.deepEqual(full.allow, ['status', 'worktree list']);
    assert.equal(full.timeoutS, 30);
    assert.equal(full.maxOutputBytes, 2048);
    assert.equal(full.remoteAccess, 'remote_auto');
    assert.equal(full.description.length, 300);
    assert.deepEqual(full.cliArgs, [
      '--program', orca, '--allow', 'status', '--allow', 'worktree list', '--timeout', '30', '--max-output', '2048', '--', '--json', '--no-color',
    ]);
    const parsed = parseCliToolArgs(full.cliArgs);
    assert.equal(parsed.program, orca);
    assert.deepEqual(parsed.allow, [['status'], ['worktree', 'list']]);
    assert.equal(parsed.timeoutS, 30);
    assert.deepEqual(parsed.fixedArgs, ['--json', '--no-color']);
  });

  it('refuses settings outside their limits', async () => {
    const bad = [
      { timeout: 0 }, { timeout: 231 }, { timeout: 1.5 }, { timeout: 'soon' },
      { maxOutput: 1023 }, { maxOutput: 1024 * 1024 + 1 },
      { allow: 'status' }, { allow: [''] }, { allow: ['a\nb'] }, { allow: ['{{vault:x}}'] }, { allow: Array.from({ length: 33 }, (_, i) => `cmd${i}`) }, { allow: [7] },
      { fixedArgs: 'x' }, { fixedArgs: ['a\u0000b'] }, { fixedArgs: ['{{vault:x}}'] }, { fixedArgs: [1] },
      { remoteAccess: 'everyone' }, { remoteAccess: 5 },
      { resolvedPath: orca }, { name: 'bad\u202ename' }, { description: 'bad\u00adlabel' }, { description: 42 }, { name: 'x'.repeat(61) }, { name: '<b>' }, { name: 9 },
    ];
    for (const extra of bad) {
      await assert.rejects(validateCliShareSpec({ program: 'orca', ...extra }, { env }), (err) => {
        assert.equal(err.code, 'INVALID_CLI_SPEC', JSON.stringify(extra).slice(0, 80));
        return true;
      });
    }
  });
});

describe('thin relay daemon', { skip: !posix }, () => {
  const root = makeTmp();
  const loop = makeFakeLoop();
  const orca = makeFakeCli(path.join(root, 'bin'));
  let daemon;
  let deviceId;

  before(async () => {
    daemon = await startTestDaemon(root, { fetchImpl: loop.fetchImpl });
  });

  it('starts with no TCP port, a socket that only this user opens, and no file of a full Loop', async () => {
    const before = tcpServers();
    const other = await startTestDaemon(makeTmp());
    try {
      assert.ok(tcpServers() <= before, 'the relay opened a TCP port');
      assert.equal(other.server.address(), other.socketPath, 'the relay listens on its socket only');
      assert.equal(other.socketPath, path.join(other.dataDir, 'relay.sock'));
      assert.ok(lstatSync(other.socketPath).isSocket());
      assert.equal(statSync(other.socketPath).mode & 0o777, 0o600);
      assert.equal(statSync(other.dataDir).mode & 0o777, 0o700);
      const pidFile = path.join(other.dataDir, 'relay.pid');
      assert.equal(statSync(pidFile).mode & 0o777, 0o600);
      const saved = JSON.parse(readFileSync(pidFile, 'utf8'));
      assert.equal(saved.pid, process.pid);
      assert.equal(saved.socketPath, other.socketPath);
      assert.ok(Number.isFinite(Date.parse(saved.startedAt)));

      const health = await ipc(other, 'GET', '/health');
      assert.equal(health.status, 200);
      assert.deepEqual(health.data, {
        ok: true, mode: 'relay', pid: process.pid, dataDir: other.dataDir, socketPath: other.socketPath,
        linked: false, cloudUrl: null, deviceId: null, deviceName: null,
      });
      const status = await ipc(other, 'GET', '/status');
      assert.equal(status.status, 200);
      assert.equal(status.data.linked, false);
      assert.equal(status.data.mode, 'relay');
      assert.equal(status.data.pid, process.pid);
      assert.equal(status.data.socketPath, other.socketPath);
      assert.equal(status.data.toolCount, 0);
      const stale = await ipc(other, 'POST', '/share-cli', { program: orca, expectedPairing: { cloudUrl: LOOP_ORIGIN, deviceId: 'old' } });
      assert.equal(stale.data.code, 'PAIRING_CHANGED');
      assert.deepEqual((await ipc(other, 'GET', '/tools')).data, { ok: true, tools: [] });

      assert.deepEqual(await probeRelayDaemon({ dataDir: other.dataDir }), { running: true, health: health.data, socketPath: other.socketPath });
      assert.equal((await ipc(other, 'GET', '/nope')).status, 404);
      assert.equal((await ipc(other, 'DELETE', '/health')).status, 405);
      const notJson = await relayRequest(other.socketPath, { method: 'POST', path: '/link', body: 'text' });
      assert.equal(notJson.status, 400);
      assert.equal(notJson.data.code, 'INVALID_JSON');
      assertThinFolder(other.dataDir);
    } finally {
      await stopTestDaemon(other);
    }
    assert.equal(existsSync(other.socketPath), false, 'close removes the socket');
    assert.equal(existsSync(path.join(other.dataDir, 'relay.pid')), false, 'close removes relay.pid');
    assert.deepEqual(await probeRelayDaemon({ dataDir: other.dataDir }), { running: false, socketPath: other.socketPath });
  });

  it('requires a local socket path before starting a listener', async () => {
    const dataDir = makeTmp();
    await assert.rejects(startRelayDaemon({ dataDir, socketPath: '1234' }), { code: 'INVALID_RELAY_SOCKET' });
  });

  it('listens on a short socket path when its folder is deep', async () => {
    const deepRoot = path.join(makeTmp(), 'd'.repeat(90));
    const other = await startTestDaemon(deepRoot);
    try {
      assert.equal(statSync(path.dirname(other.socketPath)).mode & 0o777, 0o700);
      assert.equal(statSync(other.socketPath).mode & 0o777, 0o600);
      assert.equal((await probeRelayDaemon({ dataDir: other.dataDir, env: { HOME: path.join(deepRoot, 'home') } })).running, true);
    } finally {
      await stopTestDaemon(other);
    }
    assert.equal(existsSync(other.socketPath), false);
  });

  it('pairs with a code over the socket, with no password and no key file', async () => {
    const info = await ipc(daemon, 'GET', '/pair-info');
    assert.equal(info.status, 200);
    assert.equal(info.data.linked, false);
    assert.match(info.data.publicKeyPem, /BEGIN PUBLIC KEY/);
    assert.match(info.data.keyFingerprint, /^ed25519:[0-9a-f]{12}$/);

    const notPaired = await ipc(daemon, 'POST', '/device-grant', { agents: [{ id: 'claude-code', name: 'Claude Code' }] });
    assert.equal(notPaired.status, 409);
    assert.equal(notPaired.data.code, 'NOT_PAIRED');
    const noCode = await ipc(daemon, 'POST', '/link', { cloudUrl: LOOP_ORIGIN });
    assert.equal(noCode.status, 400);
    assert.equal(noCode.data.code, 'CODE_REQUIRED');
    const wrongCode = await ipc(daemon, 'POST', '/link', { cloudUrl: LOOP_ORIGIN, code: 'NOPE' });
    assert.equal(wrongCode.status, 400);
    assert.equal(wrongCode.data.code, 'INVALID_CODE');
    const plainHttp = await ipc(daemon, 'POST', '/link', { cloudUrl: 'http://loop.example.test', code: 'PAIR-OK' });
    assert.equal(plainHttp.status, 400);
    assert.equal(plainHttp.data.code, 'INSECURE_CLOUD_URL');
    assert.equal((await ipc(daemon, 'GET', '/status')).data.linked, false);

    const linked = await ipc(daemon, 'POST', '/link', { cloudUrl: LOOP_ORIGIN, code: 'PAIR-OK', deviceName: 'Relay Test Mac' });
    assert.equal(linked.status, 200, JSON.stringify(linked.data));
    assert.equal(linked.data.linked, true);
    assert.equal(linked.data.cloudUrl, LOOP_ORIGIN);
    assert.equal(linked.data.deviceName, 'Relay Test Mac');
    assert.match(linked.data.deviceId, /^dev_[0-9a-f]{16}$/);
    deviceId = linked.data.deviceId;
    assert.equal(loop.redeems.at(-1).publicKeyPem, info.data.publicKeyPem, 'Loop got the public key of this computer');
    assert.equal(loop.redeems.at(-1).name, 'Relay Test Mac');

    // The first list of tools went to Loop, signed; then the computer waits for calls.
    assert.deepEqual(loop.catalogs.at(-1), { deviceId, tools: [] });
    await waitFor(() => loop.polls > 0, { what: 'the first poll of the relay' });
    const health = (await ipc(daemon, 'GET', '/health')).data;
    assert.equal(health.linked, true);
    assert.equal(health.cloudUrl, LOOP_ORIGIN);
    assert.equal(health.deviceId, deviceId);
    assert.equal(health.deviceName, 'Relay Test Mac');
    assert.equal((await ipc(daemon, 'GET', '/pair-info')).data.linked, true);
    assert.match(await daemon.vault.getInternal(CONNECT_TOKEN_VAULT_KEY), /^lpc_/);

    const files = assertThinFolder(daemon.dataDir);
    assert.ok(files.includes('vault.json') && files.includes('loop-connect.json'));

    const grant = await ipc(daemon, 'POST', '/device-grant', { agents: [{ id: 'claude-code', name: 'Claude Code' }] });
    assert.equal(grant.status, 200, JSON.stringify(grant.data));
    assert.equal(grant.data.user_code, 'ABCD-EFGH');
    assert.equal(grant.data.cloudUrl, LOOP_ORIGIN);
    assert.deepEqual(loop.grants.at(-1).agents, [{ id: 'claude-code', name: 'Claude Code' }]);
    assert.equal(loop.grants.at(-1).deviceId, deviceId, 'the sign-in of agents is signed as this computer');
  });

  it('unlinks, stops its polls, and pairs again with a token that Loop already made', async () => {
    const unlinked = await ipc(daemon, 'POST', '/unlink', {});
    assert.equal(unlinked.status, 200);
    assert.deepEqual(unlinked.data, { ok: true, unlinked: true });
    assert.deepEqual(loop.removed, [deviceId], 'Loop was told that the computer left');
    assert.equal((await ipc(daemon, 'GET', '/status')).data.linked, false);
    assert.equal(await daemon.vault.getInternal(CONNECT_TOKEN_VAULT_KEY), null);
    const pollsAfter = loop.polls;
    await new Promise((resolve) => setTimeout(resolve, 500));
    assert.equal(loop.polls, pollsAfter, 'the relay polls no more after the unlink');
    assert.deepEqual((await ipc(daemon, 'POST', '/unlink', {})).data, { ok: true, unlinked: true }, 'a second unlink is harmless');

    // The owner said yes in the browser: Loop made the computer record, and the `loop` command hands it over.
    const info = (await ipc(daemon, 'GET', '/pair-info')).data;
    assert.equal(info.linked, false);
    const made = loop.register({ publicKeyPem: info.publicKeyPem, name: 'Relay Test Mac' });
    const badToken = await ipc(daemon, 'POST', '/complete-link', { cloudUrl: LOOP_ORIGIN, token: 'nope', device: made.device });
    assert.equal(badToken.status, 400);
    assert.equal(badToken.data.code, 'INVALID_DEVICE_TOKEN');
    const wrongOrigin = await ipc(daemon, 'POST', '/complete-link', { cloudUrl: LOOP_ORIGIN, token: made.token, device: made.device, mcpUrl: 'https://elsewhere.example/mcp' });
    assert.equal(wrongOrigin.data.code, 'INVALID_DEVICE_RECORD');
    assert.equal((await ipc(daemon, 'GET', '/status')).data.linked, false);
    const done = await ipc(daemon, 'POST', '/complete-link', { cloudUrl: LOOP_ORIGIN, token: made.token, device: made.device, mcpUrl: `${LOOP_ORIGIN}/mcp` });
    assert.equal(done.status, 200, JSON.stringify(done.data));
    assert.equal(done.data.linked, true);
    assert.equal(done.data.deviceId, made.device.id);
    deviceId = made.device.id;
    const again = await ipc(daemon, 'POST', '/complete-link', { cloudUrl: LOOP_ORIGIN, token: made.token, device: made.device });
    assert.equal(again.status, 409);
    assert.equal(again.data.code, 'ALREADY_LINKED');
    const relinkOther = await ipc(daemon, 'POST', '/link', { cloudUrl: 'https://other.example.test', code: 'PAIR-OK' });
    assert.equal(relinkOther.status, 409);
    assert.equal(relinkOther.data.code, 'ALREADY_LINKED');
    await waitFor(() => loop.polls > pollsAfter, { what: 'the polls of the new pairing' });
    assert.equal(loop.catalogs.at(-1).deviceId, deviceId);
    assertThinFolder(daemon.dataDir);
  });

  it('refuses to share a shell or an interpreter', async () => {
    for (const program of ['bash', 'sh', 'node', 'python', 'sudo', 'env', '/bin/sh', '/bin/bash']) {
      const res = await ipc(daemon, 'POST', '/share-cli', { program });
      assert.equal(res.status, 400, program);
      assert.equal(res.data.code, 'BLOCKED_CLI_PROGRAM', program);
    }
    const missing = await ipc(daemon, 'POST', '/share-cli', { program: 'no-such-cli-zz9' });
    assert.equal(missing.status, 400);
    assert.equal(missing.data.code, 'CLI_NOT_FOUND');
    assert.deepEqual((await ipc(daemon, 'GET', '/tools')).data.tools, []);
    assert.deepEqual(await daemon.store.list(), []);
  });

  it('shares a real CLI: starts it, lists its tool, sends it to Loop and runs a call that comes through Loop', async () => {
    const catalogsBefore = loop.catalogs.length;
    const shared = await ipc(daemon, 'POST', '/share-cli', {
      program: orca,
      allow: ['status', 'worktree list'],
      timeout: 20,
      description: 'Orca worktrees',
    });
    assert.equal(shared.status, 200, JSON.stringify(shared.data));
    assert.equal(shared.data.ok, true);
    assert.equal(shared.data.synced, true);
    assert.deepEqual(shared.data.tools.map((tool) => tool.name), ['run']);
    const conn = shared.data.connection;
    assert.equal(conn.id, 'orca');
    assert.equal(conn.name, 'orca');
    assert.equal(conn.kind, 'cli');
    assert.equal(conn.command, CLI_TOOL_COMMAND);
    assert.equal(conn.program, orca);
    assert.equal(conn.resolvedPath, orca);
    assert.deepEqual(conn.allow, ['status', 'worktree list']);
    assert.equal(conn.timeoutS, 20);
    assert.equal(conn.remoteAccess, 'ask_approval');
    assert.equal(conn.description, 'Orca worktrees');
    assert.equal(conn.toolCount, 1);

    // The Connection in the store of this computer.
    const saved = await daemon.store.get('orca');
    assert.equal(saved.transport, 'stdio');
    assert.equal(saved.command, CLI_TOOL_COMMAND);
    assert.deepEqual(saved.args, ['--program', orca, '--allow', 'status', '--allow', 'worktree list', '--timeout', '20']);
    assert.equal(saved.enabled, true);
    assert.deepEqual(saved.env, {});

    // The list that Loop got.
    assert.ok(loop.catalogs.length > catalogsBefore);
    const row = loop.catalogs.at(-1).tools.find((tool) => tool.id === 'orca');
    assert.ok(row, 'Loop got the shared CLI');
    assert.equal(loop.catalogs.at(-1).deviceId, deviceId);
    assert.equal(row.kind, 'program');
    assert.equal(row.ready, true);
    assert.equal(row.remoteAccess, 'ask_approval');
    assert.deepEqual(row.tools.map((tool) => tool.name), ['run']);
    assert.ok(!JSON.stringify(row).includes('lpc_'));

    const listed = (await ipc(daemon, 'GET', '/tools')).data;
    assert.equal(listed.ok, true);
    assert.deepEqual(listed.tools.map((tool) => [tool.id, tool.kind, tool.program, tool.remoteAccess, tool.toolCount]), [['orca', 'cli', orca, 'ask_approval', 1]]);
    assert.equal((await ipc(daemon, 'GET', '/status')).data.toolCount, 1);

    // A call from an agent on a different computer waits for the yes of the owner ("Ask").
    const noYes = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['status'] }, payload: { caller: { kind: 'owners_agent' } } });
    assert.match(noYes.error, /owner approval/);
    assert.equal(loop.started.length, 0, 'a refused call is never claimed');

    const ran = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['status', '--json'] }, ownerApproved: true, payload: { caller: { kind: 'owners_agent' } } });
    assert.equal(ran.error, undefined, JSON.stringify(ran));
    assert.equal(ran.result.isError, false);
    assert.match(ran.result.content[0].text, /Exit code: 0/);
    assert.match(ran.result.content[0].text, /"cli":"orca","args":"status --json"/);
    assert.deepEqual(loop.started, [ran.callId]);

    // The allow list of the share holds for a call through Loop.
    const outside = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['delete', '--all'] }, ownerApproved: true, payload: { caller: { kind: 'owners_agent' } } });
    assert.ok(outside.error || outside.result?.isError, 'a command outside the allow list does not run');
    assert.ok(!JSON.stringify(outside).includes('"args":"delete'), 'the program did not get the command');

    // The same tool straight from the pool of the relay.
    const direct = await daemon.pool.callTool('orca', 'run', { args: ['worktree', 'list'] });
    assert.match(direct.content[0].text, /"args":"worktree list"/);

    // Sharing the same name again changes the tool; it does not make a second one, and updates remoteAccess on Cloud first.
    const patchesBefore = loop.remoteAccessPatches.length;
    const changed = await ipc(daemon, 'POST', '/share-cli', { program: orca, remoteAccess: 'remote_auto', description: 'Orca, open' });
    assert.equal(changed.status, 200, JSON.stringify(changed.data));
    assert.equal(changed.data.connection.id, 'orca');
    assert.equal(changed.data.connection.remoteAccess, 'remote_auto');
    assert.deepEqual(changed.data.connection.allow, []);
    assert.equal((await ipc(daemon, 'GET', '/tools')).data.tools.length, 1);
    assert.equal(loop.remoteAccessPatches.length, patchesBefore + 1, 'Cloud remoteAccess updated when existing CLI level changes');
    assert.deepEqual(loop.remoteAccessPatches.at(-1), { deviceId, connId: 'orca', remoteAccess: 'remote_auto' });
    assert.equal(loop.catalogs.at(-1).tools.find((tool) => tool.id === 'orca').remoteAccess, 'remote_auto');
    const open = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['delete', '--all'] }, payload: { caller: { kind: 'owners_agent' } } });
    assert.match(open.result.content[0].text, /"args":"delete --all"/);
    assert.equal(loop.badSignatures, 0, 'each request of the computer had a good signature');

    // Overwriting an existing CLI that carries env vars resets env to {} and pins cwd to homedir.
    await daemon.store.update('orca', { env: { LEAKED_SECRET: 'top-secret' } });
    const scrubbed = await ipc(daemon, 'POST', '/share-cli', { program: orca, remoteAccess: 'remote_auto' });
    assert.equal(scrubbed.status, 200, JSON.stringify(scrubbed.data));
    const afterScrub = await daemon.store.get('orca');
    assert.deepEqual(afterScrub.env, {});
    assert.equal(afterScrub.cwd, os.homedir());
  });

  it('does the jobs that Loop asks of a paired computer, with no store of a full Loop', async () => {
    const catalog = await loop.call({ kind: 'catalog', payload: {} });
    assert.deepEqual(catalog.result, { orca: { profiles: ['all'], remoteAccess: 'remote_auto', tools: ['run'] } });

    const agents = await loop.call({ kind: 'agents_scan', payload: {} });
    assert.equal(agents.error, undefined, JSON.stringify(agents));
    assert.ok(Array.isArray(agents.result.agents));

    const scan = await loop.call({ kind: 'import_scan', payload: {} });
    assert.equal(scan.error, undefined, JSON.stringify(scan));
    assert.ok(Array.isArray(scan.result.sources));

    const wrongLoop = await loop.call({ kind: 'agents_install', payload: { mcpUrl: 'https://other.example.test/mcp', agents: [{ id: 'claude-code', token: 't' }] } });
    assert.match(wrongLoop.error, /Unexpected Loop address/);
    const noAgents = await loop.call({ kind: 'agents_install', payload: { mcpUrl: `${LOOP_ORIGIN}/mcp`, agents: [] } });
    assert.deepEqual(noAgents.result, { results: [] });

    const copy = await loop.call({ kind: 'copy_to_loop', payload: { connId: 'orca' } });
    assert.equal(copy.result.ok, false);
    assert.equal(copy.result.code, 'NOT_CLOUD_CAPABLE');

    const publish = await loop.call({ kind: 'publish_catalog', payload: {} });
    assert.deepEqual(publish.result, { ok: true });
    const runners = await loop.call({ kind: 'agent_catalog', payload: {} });
    assert.deepEqual(runners.result.runners, []);
    const future = await loop.call({ kind: 'job_of_a_newer_loop', payload: {} });
    assert.match(future.error, /Update Loop/);
    const unknownTool = await loop.call({ connId: 'nothing_here', toolName: 'run', arguments: {} });
    assert.match(unknownTool.error, /Local tool unavailable/);

    // The owner turned the account to "This computer only" on the page of Loop.
    const policy = await loop.call({ kind: 'policy_sync', connId: 'orca', payload: { connId: 'orca', remoteAccess: 'local_only' } });
    assert.deepEqual(policy.result, { synced: true });
    assert.equal((await ipc(daemon, 'GET', '/tools')).data.tools[0].remoteAccess, 'local_only');
    const closed = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['status'] }, ownerApproved: true });
    assert.match(closed.error, /This computer only/);
    assert.deepEqual((await loop.call({ kind: 'catalog', payload: {} })).result, {});
  });

  it('shares nothing when the program does not start', async () => {
    const other = makeFakeCli(path.join(root, 'bin'), 'tern');
    const realSync = daemon.pool.sync.bind(daemon.pool);
    daemon.pool.sync = async () => {
      throw new Error('spawn failed for the test');
    };
    try {
      const failed = await ipc(daemon, 'POST', '/share-cli', { program: other });
      assert.equal(failed.status, 422);
      assert.equal(failed.data.code, 'CLI_LAUNCH_FAILED');
      assert.match(failed.data.error, /spawn failed for the test/);
      // A change that does not start keeps the old settings.
      const kept = await ipc(daemon, 'POST', '/share-cli', { program: orca, remoteAccess: 'remote_auto', allow: ['nope'] });
      assert.equal(kept.status, 422);
    } finally {
      daemon.pool.sync = realSync;
    }
    await waitFor(() => daemon.pool.isIdle(), { what: 'the pool to be idle' });
    const tools = (await ipc(daemon, 'GET', '/tools')).data.tools;
    assert.deepEqual(tools.map((tool) => [tool.id, tool.remoteAccess, tool.allow]), [['orca', 'local_only', []]]);
  });

  it('keeps the pairing and the tools after a restart, and refuses a second relay for the same folder', async () => {
    await assert.rejects(startRelayDaemon({ dataDir: daemon.dataDir, fetchImpl: loop.fetchImpl, relayPollWaitMs: 150 }), (err) => {
      assert.equal(err.code, 'RELAY_ALREADY_RUNNING');
      assert.equal(err.pid, process.pid);
      return true;
    });
    assert.ok(lstatSync(daemon.socketPath).isSocket(), 'the socket of the relay that runs is still there');
    assert.equal(JSON.parse(readFileSync(path.join(daemon.dataDir, 'relay.pid'), 'utf8')).pid, process.pid);
    assert.equal((await ipc(daemon, 'GET', '/health')).data.linked, true);

    await stopTestDaemon(daemon);
    assert.equal(existsSync(daemon.socketPath), false);
    const pollsBefore = loop.polls;
    await new Promise((resolve) => setTimeout(resolve, 400));
    assert.equal(loop.polls, pollsBefore, 'a relay that stopped polls no more');

    daemon = await startTestDaemon(root, { fetchImpl: loop.fetchImpl });
    const status = (await ipc(daemon, 'GET', '/status')).data;
    assert.equal(status.linked, true);
    assert.equal(status.deviceId, deviceId);
    assert.equal(status.toolCount, 1);
    await waitFor(() => loop.polls > pollsBefore, { what: 'the polls after the restart' });
    const shared = await ipc(daemon, 'POST', '/share-cli', { program: orca, remoteAccess: 'remote_auto' });
    assert.equal(shared.status, 200, JSON.stringify(shared.data));
    const ran = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['after', 'restart'] } });
    assert.match(ran.result.content[0].text, /"args":"after restart"/);
    assertThinFolder(daemon.dataDir);
  });

  it('removes a shared tool and tells Loop', async () => {
    assert.equal((await ipc(daemon, 'DELETE', '/tools/not_there')).status, 404);
    assert.equal((await ipc(daemon, 'DELETE', '/tools/..%2Fconfig')).status, 404);
    const removed = await ipc(daemon, 'DELETE', '/tools/orca');
    assert.equal(removed.status, 200, JSON.stringify(removed.data));
    assert.deepEqual(removed.data, { ok: true, removed: 'orca', synced: true });
    assert.deepEqual(loop.catalogs.at(-1), { deviceId, tools: [] });
    assert.deepEqual((await ipc(daemon, 'GET', '/tools')).data.tools, []);
    assert.equal(await daemon.store.get('orca'), null);
    assert.equal((await ipc(daemon, 'GET', '/status')).data.toolCount, 0);
    const gone = await loop.call({ connId: 'orca', toolName: 'run', arguments: { args: ['status'] }, ownerApproved: true });
    assert.match(gone.error, /Local tool unavailable/);
    assert.equal((await ipc(daemon, 'DELETE', '/tools/orca')).status, 404);
    assert.equal(loop.badSignatures, 0);
  });

  it('stops on POST /shutdown and leaves no socket and no pid file', async () => {
    const stopped = await stopRelayDaemon({ dataDir: daemon.dataDir });
    assert.deepEqual(stopped, { stopped: true, wasRunning: true, method: 'shutdown', socketPath: daemon.socketPath });
    await daemon.closed;
    openDaemons.delete(daemon);
    assert.equal(existsSync(daemon.socketPath), false);
    assert.equal(existsSync(path.join(daemon.dataDir, 'relay.pid')), false);
    assert.deepEqual(await stopRelayDaemon({ dataDir: daemon.dataDir }), { stopped: false, wasRunning: false, method: null, socketPath: daemon.socketPath });
  });
});

describe('stale socket and the relay program', { skip: !posix }, () => {
  it('starts over a socket file that a dead relay left, and never removes a file that is not a socket', async () => {
    const root = makeTmp();
    const dataDir = path.join(root, 'relay');
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const socketPath = relaySocketPath({ dataDir });
    // A process that listened there and was killed: its socket file stays.
    const holder = spawn(process.execPath, ['-e', "const fs=require('node:fs');require('node:net').createServer().listen(process.argv[1], () => { fs.chmodSync(process.argv[1], 0o600); console.log('up'); })", socketPath], { stdio: ['ignore', 'pipe', 'ignore'] });
    openChildren.add(holder);
    await new Promise((resolve) => holder.stdout.once('data', resolve));
    const gone = new Promise((resolve) => holder.once('exit', resolve));
    holder.kill('SIGKILL');
    await gone;
    openChildren.delete(holder);
    assert.ok(lstatSync(socketPath).isSocket(), 'the dead process left its socket file');
    writeFileSync(path.join(dataDir, 'relay.pid'), JSON.stringify({ pid: 999999, socketPath, startedAt: new Date(0).toISOString() }));
    assert.deepEqual(await probeRelayDaemon({ dataDir }), { running: false, socketPath });

    const daemon = await startTestDaemon(root);
    try {
      assert.equal(daemon.socketPath, socketPath);
      assert.equal((await ipc(daemon, 'GET', '/health')).data.pid, process.pid);
      assert.equal(statSync(socketPath).mode & 0o777, 0o600);
      assert.equal(JSON.parse(readFileSync(path.join(dataDir, 'relay.pid'), 'utf8')).pid, process.pid);
      // A world/group-accessible socket is rejected by assertOwnSocket.
      chmodSync(socketPath, 0o644);
      await assert.rejects(relayRequest(socketPath, { path: '/health' }), { code: 'RELAY_SOCKET_NOT_OWNED' });
      chmodSync(socketPath, 0o600);
    } finally {
      await stopTestDaemon(daemon);
    }

    const notes = path.join(root, 'notes.txt');
    writeFileSync(notes, 'keep me\n');
    await assert.rejects(startRelayDaemon({ dataDir, socketPath: notes }), { code: 'RELAY_SOCKET_PATH_IN_USE' });
    assert.equal(readFileSync(notes, 'utf8'), 'keep me\n');
    await assert.rejects(relayRequest(notes, { path: '/health' }), { code: 'ENOTSOCK' });
  });

  it('sends SIGTERM to a relay that holds its socket and does not answer', async () => {
    const root = makeTmp();
    const dataDir = path.join(root, 'relay');
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const socketPath = relaySocketPath({ dataDir });
    // It takes each connection and never answers.
    const hung = spawn(process.execPath, ['-e', "const fs=require('node:fs');require('node:net').createServer(() => {}).listen(process.argv[1], () => { fs.chmodSync(process.argv[1], 0o600); console.log('up'); })", socketPath], { stdio: ['ignore', 'pipe', 'ignore'] });
    openChildren.add(hung);
    await new Promise((resolve) => hung.stdout.once('data', resolve));
    const exited = new Promise((resolve) => hung.once('exit', (code, signal) => resolve({ code, signal })));
    writeFileSync(path.join(dataDir, 'relay.pid'), JSON.stringify({ pid: hung.pid, socketPath, startedAt: new Date().toISOString() }));
    assert.equal((await probeRelayDaemon({ dataDir, timeoutMs: 300 })).running, false, 'it is not a relay that answers');
    // A relay that is only slow keeps its socket: a new one does not take it.
    await assert.rejects(startRelayDaemon({ dataDir }), { code: 'RELAY_ALREADY_RUNNING' });
    assert.ok(lstatSync(socketPath).isSocket());

    const unrelated = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
    openChildren.add(unrelated);
    writeFileSync(path.join(dataDir, 'relay.pid'), JSON.stringify({ pid: unrelated.pid, socketPath }));
    assert.equal((await stopRelayDaemon({ dataDir, timeoutMs: 500 })).stopped, false);
    assert.equal(unrelated.signalCode, null);
    writeFileSync(path.join(dataDir, 'relay.pid'), JSON.stringify({ pid: hung.pid, socketPath }));
    const stopped = await stopRelayDaemon({ dataDir, timeoutMs: 4000 });
    assert.deepEqual(stopped, { stopped: true, wasRunning: true, method: 'sigterm', socketPath });
    assert.deepEqual(await exited, { code: null, signal: 'SIGTERM' });
    openChildren.delete(hung);
  });

  it('runs as a program: one line when it listens, no TCP port, exit 0 on SIGTERM, exit 3 for a second one', async () => {
    const root = makeTmp();
    const relay = spawnRelay(root);
    await waitFor(() => relay.stderr().includes('[loop-relay] listening on '), { timeoutMs: 20000, what: `the start line of the relay program: ${relay.stderr()}` });
    const socketPath = relaySocketPath({ dataDir: relay.dataDir });
    assert.ok(relay.stderr().includes(`[loop-relay] listening on ${socketPath}\n`));
    const probe = await probeRelayDaemon({ dataDir: relay.dataDir });
    assert.equal(probe.running, true);
    assert.equal(probe.health.pid, relay.child.pid);
    assert.equal(probe.health.linked, false);
    assert.equal(statSync(socketPath).mode & 0o777, 0o600);

    // What the system says: this process listens on no TCP port.
    const lsof = spawnSync('lsof', ['-nP', '-a', '-p', String(relay.child.pid), '-iTCP', '-sTCP:LISTEN'], { encoding: 'utf8' });
    if (!lsof.error) assert.equal(lsof.stdout.trim(), '', `the relay program listens on TCP:\n${lsof.stdout}`);

    const second = spawnRelay(root);
    const secondExit = await second.exited;
    assert.equal(secondExit.code, 3, second.stderr());
    assert.match(second.stderr(), /already runs/);
    assert.equal((await probeRelayDaemon({ dataDir: relay.dataDir })).health.pid, relay.child.pid, 'the first relay still runs');

    relay.child.kill('SIGTERM');
    const exit = await relay.exited;
    assert.deepEqual(exit, { code: 0, signal: null }, relay.stderr());
    assert.equal(existsSync(socketPath), false);
    assert.equal(existsSync(path.join(relay.dataDir, 'relay.pid')), false);
    assertThinFolder(relay.dataDir);

    // POST /shutdown stops the program with exit 0 too.
    const third = spawnRelay(root);
    await waitFor(async () => (await probeRelayDaemon({ dataDir: third.dataDir })).running, { timeoutMs: 20000, what: `the relay program to listen again: ${third.stderr()}` });
    const stopped = await stopRelayDaemon({ dataDir: third.dataDir });
    assert.equal(stopped.stopped, true);
    assert.equal(stopped.method, 'shutdown');
    assert.deepEqual(await third.exited, { code: 0, signal: null }, third.stderr());

    const usage = spawnSync(process.execPath, [RELAY_SCRIPT, '--port', '8799'], { encoding: 'utf8' });
    assert.equal(usage.status, 2);
    assert.match(usage.stderr, /Unknown argument "--port"/);
  });
});
