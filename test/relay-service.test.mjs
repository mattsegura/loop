// The login service of the thin relay (lib/relay-service.mjs): launchd on macOS, systemd of the user on Linux.
//
// No test here runs the real `launchctl` or `systemctl`, and none writes into the real ~/Library/LaunchAgents
// or ~/.config/systemd/user: each test gives a temporary home folder and a fake `execService`. The guard that
// makes this safe without a fake (a home folder that is not the home of the account is never managed) has
// its own tests.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { probeRelayDaemon, relaySocketPath, stopRelayDaemon } from '../lib/relay-daemon.mjs';
import {
  LINUX_RELAY_UNIT,
  MACOS_RELAY_LABEL,
  buildLaunchdPlist,
  buildSystemdUnit,
  canManageRelayService,
  installAndStartRelayService,
  relayServiceFilePath,
  relayServicePathEnv,
  relayServiceStatus,
  stopAndRemoveRelayService,
} from '../lib/relay-service.mjs';
import { runLoopCli } from '../scripts/loop-cli.mjs';

const posix = process.platform !== 'win32';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RELAY_SCRIPT = path.join(ROOT, 'scripts', 'loop-relay.mjs');
const UID = 501;
const TARGET = `gui/${UID}/${MACOS_RELAY_LABEL}`;

function tmpDir(t, prefix = 'loop-relay-svc-') {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function waitFor(check, { timeoutMs = 20_000, stepMs = 50, what = 'the condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() >= deadline) assert.fail(`Timed out: ${what}`);
    await new Promise((resolve) => setTimeout(resolve, stepMs));
  }
}

const noSleep = async () => {};

// A fake launchd: it keeps "loaded" and the list of the commands that it got. It starts no program.
function fakeLaunchctl({ loaded = false, bootstrapCode = 0, printCode = null } = {}) {
  const state = { loaded, calls: [] };
  const execService = async (command, args) => {
    state.calls.push([command, ...args].join(' '));
    assert.equal(command, 'launchctl');
    if (args[0] === 'print') {
      if (printCode !== null) return { code: printCode, stdout: '', stderr: printCode === 112 ? 'Could not find domain for' : '' };
      return { code: state.loaded ? 0 : 113, stdout: '', stderr: state.loaded ? '' : 'Could not find service' };
    }
    if (args[0] === 'bootout') {
      const was = state.loaded;
      state.loaded = false;
      return { code: was ? 0 : 3, stdout: '', stderr: was ? '' : 'Boot-out failed: 3: No such process' };
    }
    if (args[0] === 'bootstrap') {
      if (bootstrapCode === 0) state.loaded = true;
      return { code: bootstrapCode, stdout: '', stderr: bootstrapCode ? `Bootstrap failed: ${bootstrapCode}: Domain does not support specified action` : '' };
    }
    return { code: 0, stdout: '', stderr: '' };
  };
  return { state, execService };
}

// A fake `systemctl --user`. With `fail`, each command fails as on a computer with no session bus.
function fakeSystemctl({ fail = false, activeState = 'inactive' } = {}) {
  const state = { enabled: false, activeState, calls: [] };
  const execService = async (command, args) => {
    state.calls.push([command, ...args].join(' '));
    assert.equal(command, 'systemctl');
    assert.equal(args[0], '--user');
    if (fail) return { code: 1, stdout: '', stderr: 'Failed to connect to bus: No medium found' };
    if (args[1] === 'enable') state.enabled = true;
    if (args[1] === 'disable') { state.enabled = false; state.activeState = 'inactive'; }
    if (args[1] === 'stop') state.activeState = 'inactive';
    if (args[1] === 'is-enabled') return { code: state.enabled ? 0 : 1, stdout: '', stderr: '' };
    if (args[1] === 'show') return { code: 0, stdout: `${state.activeState}\n`, stderr: '' };
    return { code: 0, stdout: '', stderr: '' };
  };
  return { state, execService };
}

function serviceInput(home, extra = {}) {
  return {
    relayScript: path.join(home, '.loop', 'app', 'current', 'scripts', 'loop-relay.mjs'),
    relayDir: path.join(home, '.loop', 'relay'),
    logFile: path.join(home, '.loop', 'relay', 'relay.log'),
    nodePath: '/opt/homebrew/bin/node',
    home,
    env: { PATH: '/usr/bin:/bin' },
    uid: UID,
    sleep: noSleep,
    ...extra,
  };
}

/* ------------------------------------------------ the files ------------------------------------------------ */

test('relayServiceFilePath: LaunchAgents on macOS, the systemd folder of the user on Linux, nothing elsewhere', () => {
  const home = '/Users/owner';
  assert.equal(MACOS_RELAY_LABEL, 'sh.useloop.relay');
  assert.equal(LINUX_RELAY_UNIT, 'loop-relay.service');
  assert.equal(relayServiceFilePath({ home, platform: 'darwin', env: {} }), '/Users/owner/Library/LaunchAgents/sh.useloop.relay.plist');
  assert.equal(relayServiceFilePath({ home, platform: 'linux', env: {} }), '/Users/owner/.config/systemd/user/loop-relay.service');
  assert.equal(relayServiceFilePath({ home, platform: 'linux', env: { XDG_CONFIG_HOME: '/cfg' } }), '/cfg/systemd/user/loop-relay.service');
  assert.equal(relayServiceFilePath({ home, platform: 'win32', env: {} }), null);
});

test('buildLaunchdPlist: the label, --service, RunAtLoad, KeepAlive only after a failure, and XML escapes', (t) => {
  const input = {
    nodePath: '/opt/R&D tools/bin/node',
    relayScript: `/Users/o'brien/Loop <beta> "2"/scripts/loop-relay.mjs`,
    relayDir: `/Users/o'brien/.loop/relay`,
    logFile: `/Users/o'brien/.loop/relay/relay & more.log`,
    pathEnv: '/Users/o\'brien/bin:/usr/bin:relative/bin::/usr/bin',
    env: { LOOP_HOME: `/Users/o'brien/.loop`, SECRET_TOKEN: 'never-in-the-file' },
  };
  const plist = buildLaunchdPlist(input);

  assert.match(plist, /<key>Label<\/key>\s*<string>sh\.useloop\.relay<\/string>/);
  assert.match(plist, /<key>RunAtLoad<\/key>\s*<true\/>/);
  assert.ok(plist.includes('<key>KeepAlive</key>\n  <dict><key>SuccessfulExit</key><false/></dict>'), 'it starts again only after an exit that is not 0');
  assert.match(plist, /<key>ThrottleInterval<\/key>\s*<integer>10<\/integer>/);
  assert.ok(plist.includes('<string>/opt/R&amp;D tools/bin/node</string>'));
  assert.ok(plist.includes('<string>/Users/o&apos;brien/Loop &lt;beta&gt; &quot;2&quot;/scripts/loop-relay.mjs</string>'));
  assert.ok(plist.includes('<string>--service</string>'));
  assert.ok(plist.includes('<string>/Users/o&apos;brien/.loop/relay/relay &amp; more.log</string>'));
  assert.equal(plist.includes('never-in-the-file'), false, 'no other variable of the shell goes into the file');
  // No raw special character is left in a value.
  for (const line of plist.split('\n').filter((row) => row.includes('<string>'))) {
    const value = line.replace(/^\s*<string>/, '').replace(/<\/string>$/, '');
    assert.doesNotMatch(value, /[<>"']|&(?!amp;|lt;|gt;|quot;|apos;)/, line);
  }

  // What macOS itself reads from the file: the same values as the input.
  const plutil = process.platform === 'darwin' ? spawnSync('plutil', ['-version']) : { error: true };
  if (!plutil.error) {
    const file = path.join(tmpDir(t), 'relay.plist');
    writeFileSync(file, plist);
    assert.equal(spawnSync('plutil', ['-lint', file]).status, 0, 'plutil accepts the file');
    const parsed = JSON.parse(spawnSync('plutil', ['-convert', 'json', '-o', '-', file], { encoding: 'utf8' }).stdout);
    assert.deepEqual(parsed, {
      Label: 'sh.useloop.relay',
      ProgramArguments: [input.nodePath, input.relayScript, '--service'],
      EnvironmentVariables: {
        PATH: `/opt/R&D tools/bin:/Users/o'brien/bin:/usr/bin:/opt/homebrew/bin:/usr/local/bin:/bin`,
        LOOP_RELAY_DIR: input.relayDir,
        LOOP_HOME: input.env.LOOP_HOME,
      },
      RunAtLoad: true,
      KeepAlive: { SuccessfulExit: false },
      ThrottleInterval: 10,
      StandardOutPath: input.logFile,
      StandardErrorPath: input.logFile,
    });
  }
});

test('the PATH of the service: the folder of Node.js, the absolute folders of the shell, then the usual folders', () => {
  assert.equal(relayServicePathEnv({ nodePath: '/n/bin/node', pathEnv: '' }), '/n/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin');
  assert.equal(
    relayServicePathEnv({ nodePath: '/usr/local/bin/node', pathEnv: '/home/o/.local/bin/:bin:.:/usr/bin' }),
    '/usr/local/bin:/home/o/.local/bin:/usr/bin:/opt/homebrew/bin:/bin',
  );
});

test('buildSystemdUnit: quotes for ExecStart and Environment, restart only after a failure, never after code 3', () => {
  const unit = buildSystemdUnit({
    nodePath: '/opt/my $node/bin/node',
    relayScript: '/home/o/Loop "beta" 100% $HOME\\x/scripts/loop-relay.mjs',
    relayDir: '/home/o/.loop/relay "one"',
    logFile: '/home/o/.loop/relay/relay 100%.log',
    pathEnv: '/home/o/bin',
    env: { LOOP_HOME: '/home/o/.loop', SECRET_TOKEN: 'never-in-the-file' },
  });
  const lines = unit.split('\n');
  assert.deepEqual(lines.filter((line) => line.startsWith('[')), ['[Unit]', '[Service]', '[Install]']);
  assert.ok(lines.includes('Description=Loop Relay'));
  assert.ok(lines.includes('After=network-online.target'));
  assert.ok(lines.includes('Type=simple'));
  assert.ok(lines.includes('Restart=on-failure'));
  assert.ok(lines.includes('RestartSec=5'));
  assert.ok(lines.includes('RestartPreventExitStatus=3'));
  assert.ok(lines.includes('WantedBy=default.target'));
  // `"` and `\` have a backslash; `%` is doubled and the ":" prefix preserves `$`, so systemd reads them as text.
  assert.ok(lines.includes('ExecStart=:/bin/sh -c \'exec "$0" "$@"\' "/opt/my $node/bin/node" "/home/o/Loop \\"beta\\" 100%% $HOME\\\\x/scripts/loop-relay.mjs" --service'), unit);
  assert.ok(lines.includes('Environment="PATH=/opt/my $node/bin:/home/o/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"'), unit);
  assert.ok(lines.includes('Environment="LOOP_RELAY_DIR=/home/o/.loop/relay \\"one\\""'), unit);
  assert.ok(lines.includes('Environment="LOOP_HOME=/home/o/.loop"'), unit);
  assert.ok(lines.includes('StandardOutput=append:/home/o/.loop/relay/relay 100%%.log'), unit);
  assert.ok(lines.includes('StandardError=append:/home/o/.loop/relay/relay 100%%.log'), unit);
  assert.equal(unit.includes('never-in-the-file'), false);
});

test('the builders refuse a value that a service file cannot hold', () => {
  const good = { nodePath: '/n/node', relayScript: '/r/loop-relay.mjs', relayDir: '/r/relay', logFile: '/r/relay.log' };
  for (const build of [buildLaunchdPlist, buildSystemdUnit]) {
    assert.doesNotThrow(() => build(good));
    // A line break would add a line of its own to the file (a second ExecStart=, a second key).
    for (const key of ['relayScript', 'relayDir', 'logFile', 'nodePath']) {
      assert.throws(() => build({ ...good, [key]: `${good[key]}\nExecStart=/bin/sh` }), { code: 'RELAY_SERVICE_BAD_VALUE' }, `${build.name} ${key}`);
      assert.throws(() => build({ ...good, [key]: '' }), { code: 'RELAY_SERVICE_BAD_VALUE' }, `${build.name} ${key} empty`);
    }
    assert.throws(() => build({ ...good, env: { LOOP_HOME: '/h\n[Install]' } }), { code: 'RELAY_SERVICE_BAD_VALUE' });
  }
});

/* ------------------------------------------------ the guard ------------------------------------------------ */

test('canManageRelayService fails safe: off by LOOP_NO_RELAY_SERVICE=1, and never for a home that is not the account home', async (t) => {
  const tempHome = tmpDir(t);
  const fake = fakeLaunchctl().execService;
  // Off by the variable, also with a fake and also for the real home.
  assert.equal(canManageRelayService({ home: tempHome, platform: 'darwin', env: { LOOP_NO_RELAY_SERVICE: '1' }, execService: fake }), false);
  assert.equal(canManageRelayService({ home: os.homedir(), platform: 'darwin', env: { LOOP_NO_RELAY_SERVICE: '1' } }), false);
  // The real commands would run (no fake): a temporary home is never managed.
  for (const platform of ['darwin', 'linux']) {
    assert.equal(canManageRelayService({ home: tempHome, platform, env: {} }), false, platform);
    assert.equal(canManageRelayService({ home: tempHome, platform, env: {}, execService: fake }), true, `${platform} with a fake`);
  }
  assert.equal(canManageRelayService({ home: tempHome, platform: 'win32', env: {}, execService: fake }), false);

  // Each function that changes the system does nothing then: no file, no folder, no command.
  const input = serviceInput(tempHome, { env: {}, platform: 'darwin' });
  assert.deepEqual(await installAndStartRelayService(input), { managed: false, reason: 'non-default-home' });
  assert.deepEqual(await stopAndRemoveRelayService({ home: tempHome, platform: 'darwin', env: {}, uid: UID }), { managed: false, reason: 'non-default-home' });
  assert.deepEqual(await installAndStartRelayService({ ...input, env: { LOOP_NO_RELAY_SERVICE: '1' }, execService: fake }), { managed: false, reason: 'disabled' });
  assert.deepEqual(await installAndStartRelayService({ ...input, platform: 'win32', execService: fake }), { managed: false, reason: 'unsupported' });
  assert.deepEqual(readdirSync(tempHome), [], 'nothing was written');
  const status = await relayServiceStatus({ home: tempHome, platform: 'darwin', env: {}, uid: UID });
  assert.deepEqual(status, {
    supported: false, installed: false, loaded: false, servicePath: path.join(tempHome, 'Library', 'LaunchAgents', 'sh.useloop.relay.plist'), label: 'sh.useloop.relay', reason: 'non-default-home',
  });
});

test('a process with a temporary HOME cannot manage the login service of the real account', { skip: !posix }, (t) => {
  // `os.homedir()` follows HOME: a test that starts the `loop` command with HOME=<temporary folder> must not
  // reach launchd or systemd of the user who runs the tests.
  const tempHome = tmpDir(t);
  const code = `import { canManageRelayService } from ${JSON.stringify(path.join(ROOT, 'lib', 'relay-service.mjs'))};
import os from 'node:os';
process.stdout.write(JSON.stringify({ home: os.homedir(), can: canManageRelayService({ env: {} }) }));`;
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', code], { env: { ...process.env, HOME: tempHome }, encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  assert.deepEqual(JSON.parse(res.stdout), { home: tempHome, can: false });
});

/* ------------------------------------------------- macOS ------------------------------------------------- */

test('macOS: install writes the plist (0600) and loads it; a loaded service is booted out first', { skip: !posix }, async (t) => {
  const home = tmpDir(t);
  const launchd = fakeLaunchctl();
  const input = serviceInput(home, { platform: 'darwin', execService: launchd.execService });
  const plistPath = path.join(home, 'Library', 'LaunchAgents', 'sh.useloop.relay.plist');

  const first = await installAndStartRelayService(input);
  assert.deepEqual(first, { managed: true, platform: 'darwin', servicePath: plistPath, label: 'sh.useloop.relay', changed: true, started: true });
  assert.deepEqual(launchd.state.calls, [
    `launchctl print ${TARGET}`,
    `launchctl enable ${TARGET}`,
    `launchctl bootstrap gui/${UID} ${plistPath}`,
    `launchctl kickstart ${TARGET}`,
  ]);
  assert.equal(statSync(plistPath).mode & 0o777, 0o600);
  assert.equal(statSync(path.dirname(plistPath)).mode & 0o777, 0o755);
  assert.equal(readFileSync(plistPath, 'utf8'), buildLaunchdPlist({ ...input, pathEnv: input.env.PATH }));
  assert.deepEqual(readdirSync(path.dirname(plistPath)), ['sh.useloop.relay.plist'], 'no temporary file is left');
  assert.deepEqual(await relayServiceStatus({ ...input, relayDir: input.relayDir }), {
    supported: true, installed: true, loaded: true, servicePath: plistPath, label: 'sh.useloop.relay', forThisRelay: true,
  });

  // A new release path: the loaded service goes out before the new file goes in, so the change takes effect.
  launchd.state.calls.length = 0;
  const moved = { ...input, relayScript: path.join(home, '.loop', 'app', 'releases', 'v2', 'scripts', 'loop-relay.mjs') };
  const second = await installAndStartRelayService(moved);
  assert.equal(second.managed, true);
  assert.equal(second.changed, true);
  assert.deepEqual(launchd.state.calls, [
    `launchctl print ${TARGET}`,
    `launchctl bootout ${TARGET}`,
    `launchctl print ${TARGET}`,
    `launchctl enable ${TARGET}`,
    `launchctl bootstrap gui/${UID} ${plistPath}`,
    `launchctl kickstart ${TARGET}`,
  ]);
  assert.ok(readFileSync(plistPath, 'utf8').includes('/releases/v2/scripts/loop-relay.mjs'));

  // `reload: false` (the relay runs already): a loaded service is not stopped.
  launchd.state.calls.length = 0;
  const kept = await installAndStartRelayService({ ...moved, reload: false });
  assert.deepEqual(kept, { managed: true, platform: 'darwin', servicePath: plistPath, label: 'sh.useloop.relay', changed: false, started: false });
  assert.deepEqual(launchd.state.calls, [`launchctl print ${TARGET}`]);

  chmodSync(plistPath, 0o644);
  assert.equal((await installAndStartRelayService({ ...moved, reload: false })).changed, true);
  assert.equal(statSync(plistPath).mode & 0o777, 0o600);

  // Stop and remove: boot out, then the file goes. The relay does not come back at the next login.
  launchd.state.calls.length = 0;
  assert.deepEqual(await stopAndRemoveRelayService(input), { managed: true, removed: true, wasInstalled: true });
  assert.deepEqual(launchd.state.calls, [`launchctl bootout ${TARGET}`, `launchctl print ${TARGET}`]);
  assert.equal(existsSync(plistPath), false);
  assert.equal(launchd.state.loaded, false);
  // A service that is not there is not an error.
  assert.deepEqual(await stopAndRemoveRelayService(input), { managed: true, removed: true, wasInstalled: false });
  const after = await relayServiceStatus(input);
  assert.equal(after.installed, false);
  assert.equal(after.loaded, false);
});

test('macOS: when launchd fails with no GUI domain (112) the plist stays for next login; other failures remove a newly written plist', { skip: !posix }, async (t) => {
  // Code 112 (no GUI domain, e.g. SSH-only session): keep newly written plist for next graphical login.
  const home112 = tmpDir(t);
  const noGui = fakeLaunchctl({ bootstrapCode: 112, printCode: 112 });
  const input112 = serviceInput(home112, { platform: 'darwin', execService: noGui.execService });
  const res112 = await installAndStartRelayService(input112);
  assert.equal(res112.managed, false);
  assert.equal(res112.reason, 'launchctl-unavailable');
  assert.match(res112.error, /Bootstrap failed: 112/);
  assert.equal(noGui.state.calls.some((call) => call.startsWith('launchctl kickstart')), false);
  assert.equal(existsSync(res112.servicePath), true, 'exit 112 retains plist for next graphical login');
  // waitUntilUnloaded also treats exit 112 as unloaded cleanly.
  assert.deepEqual(await stopAndRemoveRelayService(input112), { managed: true, removed: true, wasInstalled: true });

  // Other bootstrap failure (e.g. 125): newly written plist is cleaned up instead of left behind.
  const home125 = tmpDir(t);
  const broken = fakeLaunchctl({ bootstrapCode: 125 });
  const input125 = serviceInput(home125, { platform: 'darwin', execService: broken.execService });
  const res125 = await installAndStartRelayService(input125);
  assert.equal(res125.managed, false);
  assert.equal(res125.reason, 'launchctl-unavailable');
  assert.match(res125.error, /Bootstrap failed: 125/);
  assert.equal(broken.state.calls.filter((call) => call.startsWith('launchctl bootstrap')).length, 3, 'it tried again before it gave up');
  assert.equal(broken.state.calls.some((call) => call.startsWith('launchctl kickstart')), false);
  assert.equal(existsSync(res125.servicePath), false, 'non-112 bootstrap failure removes newly written plist');
});

test('a relay of another folder never takes or removes the login service of the default relay', { skip: !posix }, async (t) => {
  const home = tmpDir(t);
  const launchd = fakeLaunchctl();
  const input = serviceInput(home, { platform: 'darwin', execService: launchd.execService });
  await installAndStartRelayService(input);
  const plistPath = relayServiceFilePath({ home, platform: 'darwin' });
  const text = readFileSync(plistPath, 'utf8');

  // LOOP_RELAY_DIR of an experiment on the same account.
  launchd.state.calls.length = 0;
  const other = { ...input, relayDir: path.join(home, 'experiment', 'relay') };
  assert.deepEqual(await installAndStartRelayService(other), { managed: false, reason: 'other-relay-dir', servicePath: plistPath, label: 'sh.useloop.relay' });
  assert.deepEqual(await stopAndRemoveRelayService(other), { managed: false, reason: 'other-relay-dir' });
  assert.deepEqual(launchd.state.calls, [], 'no command ran');
  assert.equal(readFileSync(plistPath, 'utf8'), text, 'the file of the default relay is as it was');
  assert.equal((await relayServiceStatus({ ...other, probe: false })).forThisRelay, false);

  // The default relay takes a service that an experiment left.
  await stopAndRemoveRelayService(input);
  assert.equal((await installAndStartRelayService(other)).managed, true);
  assert.equal((await stopAndRemoveRelayService(input)).reason, 'other-relay-dir');
  const back = await installAndStartRelayService(input);
  assert.equal(back.managed, true);
  assert.equal((await relayServiceStatus({ ...input, probe: false })).forThisRelay, true);
});

/* ------------------------------------------------- Linux ------------------------------------------------- */

test('Linux: install writes the unit (0644), reloads systemd and enables it now; remove disables it', { skip: !posix }, async (t) => {
  const home = tmpDir(t);
  const systemd = fakeSystemctl();
  const input = serviceInput(home, { platform: 'linux', nodePath: '/usr/bin/node', execService: systemd.execService });
  const unitPath = path.join(home, '.config', 'systemd', 'user', 'loop-relay.service');

  assert.deepEqual(await installAndStartRelayService(input), {
    managed: true, platform: 'linux', servicePath: unitPath, label: 'loop-relay.service', changed: true, started: true,
  });
  assert.deepEqual(systemd.state.calls, ['systemctl --user daemon-reload', 'systemctl --user enable loop-relay.service', 'systemctl --user restart loop-relay.service']);
  assert.equal(statSync(unitPath).mode & 0o777, 0o644);
  assert.equal(readFileSync(unitPath, 'utf8'), buildSystemdUnit({ ...input, pathEnv: input.env.PATH }));
  assert.deepEqual(await relayServiceStatus(input), {
    supported: true, installed: true, loaded: true, servicePath: unitPath, label: 'loop-relay.service', forThisRelay: true,
  });

  // The relay runs already: the unit is enabled for the next login, and no second relay starts now.
  systemd.state.calls.length = 0;
  assert.equal((await installAndStartRelayService({ ...input, reload: false })).started, false);
  assert.deepEqual(systemd.state.calls, ['systemctl --user daemon-reload', 'systemctl --user enable loop-relay.service']);

  systemd.state.calls.length = 0;
  assert.deepEqual(await stopAndRemoveRelayService(input), { managed: true, removed: true, wasInstalled: true });
  assert.deepEqual(systemd.state.calls, ['systemctl --user disable --now loop-relay.service', 'systemctl --user daemon-reload']);
  assert.equal(existsSync(unitPath), false);

  // XDG_CONFIG_HOME moves the unit.
  const xdg = path.join(home, 'xdg');
  const moved = await installAndStartRelayService({ ...input, env: { XDG_CONFIG_HOME: xdg } });
  assert.equal(moved.servicePath, path.join(xdg, 'systemd', 'user', 'loop-relay.service'));
  assert.equal(existsSync(moved.servicePath), true);
});

test('Linux: with no service manager of the user, the unit is removed and the caller gets the reason', { skip: !posix }, async (t) => {
  const home = tmpDir(t);
  const systemd = fakeSystemctl({ fail: true });
  const input = serviceInput(home, { platform: 'linux', nodePath: '/usr/bin/node', execService: systemd.execService });
  const res = await installAndStartRelayService(input);
  assert.equal(res.managed, false);
  assert.equal(res.reason, 'systemctl-unavailable');
  assert.match(res.error, /Failed to connect to bus/);
  assert.equal(existsSync(res.servicePath), false, 'a unit that is not enabled never starts: it is not left there');
  assert.equal((await relayServiceStatus(input)).installed, false);
  // Remove on such a computer is not an error.
  assert.deepEqual(await stopAndRemoveRelayService(input), { managed: true, removed: true, wasInstalled: false });

  // A `systemctl` that is not there at all (the runner throws).
  const missing = await installAndStartRelayService({ ...input, execService: async () => { throw new Error('spawn systemctl ENOENT'); } });
  assert.equal(missing.reason, 'systemctl-unavailable');
  assert.match(missing.error, /ENOENT/);

  // Removing when no unit file exists still stops an activating unit (ActiveState=activating).
  const homeAct = tmpDir(t);
  const activating = fakeSystemctl({ activeState: 'activating' });
  const resAct = await stopAndRemoveRelayService(serviceInput(homeAct, { platform: 'linux', execService: activating.execService }));
  assert.deepEqual(resAct, { managed: true, removed: true, wasInstalled: false });
  assert.ok(activating.state.calls.includes('systemctl --user show -p ActiveState --value loop-relay.service'));
  assert.ok(activating.state.calls.includes('systemctl --user stop loop-relay.service'));
});

/* ---------------------------------------- the relay program: --service ---------------------------------------- */

function spawnRelayProgram(t, dir, extraArgs = []) {
  const child = spawn(process.execPath, [RELAY_SCRIPT, '--dir', dir, ...extraArgs], { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const exited = new Promise((resolve) => child.on('exit', (code, signal) => resolve({ code, signal })));
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  });
  return { child, exited, stderr: () => stderr };
}

test('loop-relay.mjs --service ends with code 0 when a relay already holds the socket; without it, code 3', { skip: !posix }, async (t) => {
  const dir = path.join(tmpDir(t), 'relay');
  const first = spawnRelayProgram(t, dir);
  await waitFor(() => first.stderr().includes('[loop-relay] listening on '), { what: `the start of the relay: ${first.stderr()}` });
  const pid = (await probeRelayDaemon({ dataDir: dir })).health.pid;
  assert.equal(pid, first.child.pid);

  // By hand: code 3, as before.
  const byHand = spawnRelayProgram(t, dir);
  assert.deepEqual(await byHand.exited, { code: 3, signal: null }, byHand.stderr());
  assert.match(byHand.stderr(), /already runs/);

  // From the login service: code 0, so launchd (KeepAlive after a failure only) does not start it again.
  const fromService = spawnRelayProgram(t, dir, ['--service']);
  assert.deepEqual(await fromService.exited, { code: 0, signal: null }, fromService.stderr());
  assert.match(fromService.stderr(), /already runs/);
  assert.match(fromService.stderr(), /login service has nothing to start/);
  assert.equal((await probeRelayDaemon({ dataDir: dir })).health.pid, pid, 'the first relay still runs');

  // With --service and a free socket it is the relay, and it stops with code 0 when asked.
  first.child.kill('SIGTERM');
  assert.deepEqual(await first.exited, { code: 0, signal: null }, first.stderr());
  const service = spawnRelayProgram(t, dir, ['--service']);
  await waitFor(() => service.stderr().includes('[loop-relay] listening on '), { what: `the start of the relay with --service: ${service.stderr()}` });
  assert.equal((await stopRelayDaemon({ dataDir: dir, timeoutMs: 6000 })).stopped, true);
  assert.deepEqual(await service.exited, { code: 0, signal: null }, service.stderr());
});

/* ------------------------------------------- the `loop` command ------------------------------------------- */

function cliDeps(home, extra = {}) {
  const lines = [];
  return {
    lines,
    deps: {
      home,
      env: { LOOP_HOME: path.join(home, '.loop'), LOOP_NO_AGENT_HOOKS: '1', LOOP_NO_AUTO_UPDATE: '1' },
      appDir: ROOT,
      binDir: null,
      fetch: async () => { throw new Error('a test of the relay service makes no request'); },
      log: (line) => lines.push(String(line)),
      warn: () => {},
      ...extra,
    },
  };
}

test('loop pair knows no option of the Local Loop pairing: --legacy-local, --import, --start and --port are refused', async (t) => {
  const home = tmpDir(t);
  const { deps } = cliDeps(home);
  const refused = [
    [['pair', 'ABCD-EFGH', '--legacy-local'], /Unknown option "--legacy-local"/],
    [['pair', 'ABCD-EFGH', '--import'], /Unknown option "--import"/],
    [['pair', 'ABCD-EFGH', '--start'], /Unknown option "--start"/],
    [['pair', 'ABCD-EFGH', '--port', '8799'], /Option "--port" does not apply to "loop pair"/],
    [['connect', '--pair', 'ABCD-EFGH', '--legacy-local'], /Unknown option "--legacy-local"/],
    [['connect', '--pair', 'ABCD-EFGH', '--import'], /Unknown option "--import"/],
    [['add', 'pair', 'ABCD-EFGH', '--port', '8799'], /"--port" does not apply/],
    [['add', '--pair', 'ABCD-EFGH', 'pair', 'WXYZ-1234'], /Use either/],
  ];
  for (const [argv, message] of refused) {
    await assert.rejects(runLoopCli(argv, deps), (err) => {
      assert.match(err.message, message, argv.join(' '));
      return true;
    });
  }
  assert.deepEqual(readdirSync(home), [], 'a refused command starts no relay and writes no file');

  // The one way that is left is the relay.
  const plan = await runLoopCli(['pair', 'ABCD-EFGH', '--cloud', 'https://loop.example.test', '--dry-run', '--json'], deps);
  assert.equal(plan.mode, 'relay');
  assert.deepEqual(readdirSync(home), []);
});

// A fake launchd that does what launchd does with the plist of the relay: `bootstrap` starts the relay
// program with --service, and `bootout` stops it. The relay is the real program, in a temporary folder.
function launchdThatRunsTheRelay(t, { home, relayDir }) {
  const state = { loaded: false, child: null, exit: null, calls: [], starts: 0 };
  const start = () => {
    state.starts += 1;
    const child = spawn(process.execPath, [RELAY_SCRIPT, '--service'], {
      env: { PATH: process.env.PATH, HOME: home, LOOP_RELAY_DIR: relayDir },
      stdio: 'ignore',
    });
    state.child = child;
    state.exit = new Promise((resolve) => child.on('exit', (code) => resolve(code)));
  };
  const execService = async (command, args) => {
    state.calls.push([command, ...args].join(' '));
    if (args[0] === 'print') return { code: state.loaded ? 0 : 113 };
    if (args[0] === 'bootstrap') {
      state.loaded = true;
      start();
      return { code: 0 };
    }
    if (args[0] === 'bootout') {
      if (!state.loaded) return { code: 3 };
      state.loaded = false;
      if (state.child && state.child.exitCode === null) {
        state.child.kill('SIGTERM');
        await state.exit;
      }
      return { code: 0 };
    }
    return { code: 0 };
  };
  t.after(() => {
    if (state.child && state.child.exitCode === null && state.child.signalCode === null) state.child.kill('SIGKILL');
  });
  return { state, execService };
}

test('loop relay start | status | restart | stop use the login service: it starts the relay, and stop removes it', { skip: !posix }, async (t) => {
  const home = tmpDir(t);
  const relayDir = path.join(home, '.loop', 'relay');
  const launchd = launchdThatRunsTheRelay(t, { home, relayDir });
  const { deps, lines } = cliDeps(home, { relayService: { platform: 'darwin', uid: UID, execService: launchd.execService, sleep: noSleep } });
  t.after(() => stopRelayDaemon({ dataDir: relayDir, timeoutMs: 6000 }).catch(() => {}));
  const plistPath = path.join(home, 'Library', 'LaunchAgents', 'sh.useloop.relay.plist');
  const bootstraps = () => launchd.state.calls.filter((call) => call.startsWith('launchctl bootstrap')).length;

  // Start: the service starts the relay. The `loop` command itself starts no program.
  const started = await runLoopCli(['relay', 'start', '--json'], deps);
  assert.equal(started.ok, true);
  assert.equal(started.started, true);
  assert.equal(started.running, true);
  assert.equal(started.autoStart, true);
  assert.equal(started.pid, launchd.state.child.pid, 'the relay that runs is the one that the service started');
  assert.equal(launchd.state.starts, 1);
  const plist = readFileSync(plistPath, 'utf8');
  assert.ok(plist.includes(`<string>${RELAY_SCRIPT}</string>`), 'the service runs the relay program of this release');
  assert.ok(plist.includes(`<string>${relayDir}</string>`));

  // The relay runs already: nothing is stopped and nothing more starts.
  const again = await runLoopCli(['relay', 'start', '--json'], deps);
  assert.equal(again.alreadyRunning, true);
  assert.equal(again.pid, started.pid);
  assert.equal(bootstraps(), 1);

  // Status says that the relay starts at login.
  const status = await runLoopCli(['relay', 'status', '--json'], deps);
  assert.equal(status.autoStart, true);
  lines.length = 0;
  const all = await runLoopCli(['status', '--json'], deps);
  assert.equal(all.relay.running, true);
  assert.equal(all.relay.autoStart, true);
  lines.length = 0;
  await runLoopCli(['status', '--all'], deps);
  assert.ok(lines.some((line) => /^Starts at login: yes/.test(line)), lines.join('\n'));
  lines.length = 0;
  await runLoopCli(['relay', 'status'], deps);
  assert.ok(lines.some((line) => /starts again each time you log in/.test(line)), lines.join('\n'));

  // Restart: the service goes out, comes back with a file of this release, and a new relay runs.
  const restarted = await runLoopCli(['relay', 'restart', '--json'], deps);
  assert.equal(restarted.restarted, true);
  assert.equal(restarted.wasRunning, true);
  assert.equal(restarted.running, true);
  assert.equal(restarted.autoStart, true);
  assert.notEqual(restarted.pid, started.pid);
  assert.equal(restarted.pid, launchd.state.child.pid);
  assert.equal(bootstraps(), 2);

  // `loop restart` (and an update) does the same for a relay that runs.
  const viaRestart = await runLoopCli(['restart', '--json'], { ...deps, restartLoop: () => ({ restarted: false, reason: 'service-not-loaded' }) });
  assert.equal(viaRestart.ok, true);
  assert.equal(viaRestart.relay.restarted, true);
  assert.equal(viaRestart.relay.autoStart, true);
  assert.equal(bootstraps(), 3);
  assert.equal(viaRestart.relay.pid, launchd.state.child.pid);

  // Stop: the service first (so nothing starts the relay again), and its file goes.
  const bootoutsBefore = launchd.state.calls.filter((call) => call.startsWith('launchctl bootout')).length;
  const stopped = await runLoopCli(['relay', 'stop', '--json'], deps);
  assert.equal(stopped.ok, true);
  assert.equal(stopped.stopped, true);
  assert.equal(stopped.wasRunning, true);
  assert.equal(stopped.serviceRemoved, true);
  assert.equal(stopped.autoStart, false);
  assert.equal(launchd.state.calls.filter((call) => call.startsWith('launchctl bootout')).length, bootoutsBefore + 1);
  assert.equal(existsSync(plistPath), false, 'no login service is left: the relay stays off after a restart');
  assert.equal((await probeRelayDaemon({ dataDir: relayDir })).running, false);
  assert.equal(await launchd.state.exit, 0, 'the relay stopped with code 0');
  const off = await runLoopCli(['relay', 'status', '--json'], deps);
  assert.equal(off.running, false);
  assert.equal(off.autoStart, false);
});

test('with no service manager the relay starts as a background program, and status says that it does not start at login', { skip: !posix }, async (t) => {
  const home = tmpDir(t);
  const relayDir = path.join(home, '.loop', 'relay');
  const systemd = fakeSystemctl({ fail: true });
  const { deps, lines } = cliDeps(home, { relayService: { platform: 'linux', execService: systemd.execService } });
  t.after(() => stopRelayDaemon({ dataDir: relayDir, timeoutMs: 6000 }).catch(() => {}));

  const started = await runLoopCli(['relay', 'start', '--json'], deps);
  assert.equal(started.started, true);
  assert.equal(started.running, true);
  assert.equal(started.autoStart, false);
  assert.ok(systemd.state.calls.includes('systemctl --user daemon-reload'), 'the service manager was asked first');
  assert.equal(existsSync(path.join(home, '.config', 'systemd', 'user', 'loop-relay.service')), false);
  assert.equal((await probeRelayDaemon({ dataDir: relayDir })).running, true);
  assert.equal(relaySocketPath({ dataDir: relayDir }), started.socketPath);

  lines.length = 0;
  await runLoopCli(['status', '--all'], deps);
  assert.ok(lines.some((line) => /^Starts at login: no\. After a restart of this computer, run `loop start`\./.test(line)), lines.join('\n'));

  const unlinked = await runLoopCli(['relay', 'unlink', '--json'], deps);
  assert.equal(unlinked.unlinked, true);
  assert.equal(unlinked.autoStart, false);
  assert.equal((await probeRelayDaemon({ dataDir: relayDir })).running, false);
});

test('a relay program from before the login service never gets one', { skip: !posix }, async (t) => {
  // After `loop rollback` the relay program can be one that stops on "--service". A login service would
  // start it again and again, so the `loop` command starts such a relay as a background program only.
  const home = tmpDir(t);
  const oldRelease = path.join(home, 'old-release');
  mkdirSync(path.join(oldRelease, 'scripts'), { recursive: true });
  writeFileSync(path.join(oldRelease, 'scripts', 'loop-relay.mjs'), `import ${JSON.stringify(RELAY_SCRIPT)};\n`);
  const relayDir = path.join(home, '.loop', 'relay');
  const launchd = fakeLaunchctl();
  const { ensureRelayDaemonRuns } = await import('../scripts/loop-cli.mjs');
  t.after(() => stopRelayDaemon({ dataDir: relayDir, timeoutMs: 6000 }).catch(() => {}));
  const out = await ensureRelayDaemonRuns({
    home,
    env: { LOOP_HOME: path.join(home, '.loop') },
    serverDir: oldRelease,
    installService: true,
    service: { platform: 'darwin', uid: UID, execService: launchd.execService, sleep: noSleep },
  });
  assert.equal(out.started, true);
  assert.equal(out.autoStart, false);
  assert.deepEqual(launchd.state.calls, [], 'launchd was not asked');
  assert.equal(existsSync(path.join(home, 'Library')), false);
});

test('failed service removal keeps the definition and the CLI reports failure', async (t) => {
  for (const platform of ['darwin', 'linux']) {
    const home = tmpDir(t);
    const execService = async () => ({ code: platform === 'darwin' ? 0 : 1, stderr: 'manager rejected request' });
    const input = serviceInput(home, { platform, execService });
    const file = relayServiceFilePath(input);
    mkdirSync(path.dirname(file), { recursive: true });
    const definition = platform === 'darwin' ? buildLaunchdPlist(input) : buildSystemdUnit(input);
    writeFileSync(file, definition);
    const { deps } = cliDeps(home, { relayService: { platform, execService, uid: UID, sleep: noSleep } });
    await assert.rejects(runLoopCli(['relay', 'stop'], deps), /still loaded|manager rejected request/);
    assert.equal(readFileSync(file, 'utf8'), definition);
  }
});

test('a fake runner with a temporary home cannot write to an inherited external XDG directory', (t) => {
  const input = serviceInput(tmpDir(t), { platform: 'linux', env: { XDG_CONFIG_HOME: tmpDir(t) }, execService: fakeSystemctl().execService });
  assert.equal(canManageRelayService(input), false);
});

test('the login service exits cleanly after logging a permanent argument error', () => {
  const args = [RELAY_SCRIPT, '--unknown-option'];
  assert.equal(spawnSync(process.execPath, args).status, 2);
  const result = spawnSync(process.execPath, [...args, '--service'], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.match(result.stderr, /Unknown argument/);
});

test('concurrent service writes leave one complete private plist and no temporary files', async (t) => {
  const home = tmpDir(t);
  const input = serviceInput(home, { platform: 'darwin', execService: fakeLaunchctl().execService, reload: false });
  await Promise.all(Array.from({ length: 8 }, () => installAndStartRelayService(input)));
  const file = relayServiceFilePath(input);
  assert.equal(readFileSync(file, 'utf8'), buildLaunchdPlist({ ...input, pathEnv: input.env.PATH }));
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(path.dirname(file)), [path.basename(file)]);
});
