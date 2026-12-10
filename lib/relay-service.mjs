// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The login service of the thin relay (scripts/loop-relay.mjs): the part of the system that starts the relay
// of a paired computer again after a restart of the computer, with no `loop start` from the user.
//
//   macOS   a launchd agent of the user: ~/Library/LaunchAgents/sh.useloop.relay.plist
//   Linux   a systemd unit of the user:  ~/.config/systemd/user/loop-relay.service
//
// The service runs `node scripts/loop-relay.mjs --service`. With `--service` the relay ends with code 0 when a
// relay already runs for its folder, and the service does not start it again after a code 0. So a relay that
// the user started by hand and the service never fight for the socket.
//
// This module has no imports from Loop: only Node.js. Each function that changes the system takes
// `execService` (the runner of `launchctl` and `systemctl`), so a test gives a fake and no real command runs.
// Without a fake, a home folder that is not the home of this account is never managed: a test with a
// temporary home cannot change the services of the real user.

import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { constants, existsSync, realpathSync } from 'node:fs';
import { mkdir, open, rename, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

/** The launchd label of the relay. `local.loop-gateway` is a different service: a Local Loop for development. */
export const MACOS_RELAY_LABEL = 'sh.useloop.relay';
export const LINUX_RELAY_UNIT = 'loop-relay.service';

const DEFAULT_PATH_DIRS = Object.freeze(['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin']);
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/** The file of the login service for this system, or null when the system has no login service that Loop uses. */
export function relayServiceFilePath({ home = os.homedir(), platform = process.platform, env = process.env } = {}) {
  if (platform === 'darwin') return path.join(home, 'Library', 'LaunchAgents', `${MACOS_RELAY_LABEL}.plist`);
  if (platform === 'linux') return path.join((path.isAbsolute(env?.XDG_CONFIG_HOME || '') ? env.XDG_CONFIG_HOME : path.join(home, '.config')), 'systemd', 'user', LINUX_RELAY_UNIT);
  return null;
}

// ---------------------------------------------------------------------------------------------------------
// The text of the service file
// ---------------------------------------------------------------------------------------------------------

// A value that goes into a service file: text with no line break and no other control character. Neither
// file format can hold them safely, so the builders refuse them.
function fileValue(name, value) {
  const text = typeof value === 'string' ? value : '';
  if (!text) throw Object.assign(new Error(`The login service of the relay needs ${name}.`), { code: 'RELAY_SERVICE_BAD_VALUE' });
  if (CONTROL_CHARS.test(text)) {
    throw Object.assign(new Error(`The login service of the relay cannot use ${name}: it has a control character.`), { code: 'RELAY_SERVICE_BAD_VALUE' });
  }
  return text;
}

/**
 * The PATH of the service: the folder of Node.js, then the absolute folders of `pathEnv` (the PATH of the
 * shell that installs the service), then the usual folders for programs. Each folder is there one time.
 */
export function relayServicePathEnv({ nodePath = process.execPath, pathEnv = '' } = {}) {
  const dirs = [path.posix.dirname(nodePath), ...String(pathEnv || '').split(':'), ...DEFAULT_PATH_DIRS];
  const seen = new Set();
  for (const raw of dirs) {
    const dir = raw.length > 1 ? raw.replace(/\/+$/, '') : raw;
    if (dir.startsWith('/') && !CONTROL_CHARS.test(dir)) seen.add(dir);
  }
  return [...seen].join(':');
}

// The environment of the service, in the sequence of the file: PATH, the folder of the relay, and LOOP_HOME
// when the user set it. No other variable of the shell goes into the file.
function serviceEnvironment({ nodePath, relayDir, pathEnv, env }) {
  const out = [
    ['PATH', relayServicePathEnv({ nodePath, pathEnv })],
    ['LOOP_RELAY_DIR', fileValue('the folder of the relay', relayDir)],
  ];
  if (typeof env?.LOOP_HOME === 'string' && env.LOOP_HOME) out.push(['LOOP_HOME', fileValue('LOOP_HOME', env.LOOP_HOME)]);
  return out;
}

const xmlText = (value) => String(value)
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&apos;');

const plistEnvEntry = (key, value) => `    <key>${xmlText(key)}</key>\n    <string>${xmlText(value)}</string>`;

/** The launchd agent of the relay, as the text of its property list. */
export function buildLaunchdPlist({ nodePath = process.execPath, relayScript, relayDir, logFile, pathEnv = '', env = {} } = {}) {
  const node = fileValue('the path of Node.js', nodePath);
  const script = fileValue('the relay program', relayScript);
  const log = fileValue('the log file', logFile);
  const environment = serviceEnvironment({ nodePath: node, relayDir, pathEnv, env });
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${MACOS_RELAY_LABEL}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlText(node)}</string>`,
    `    <string>${xmlText(script)}</string>`,
    '    <string>--service</string>',
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    ...environment.map(([key, value]) => plistEnvEntry(key, value)),
    '  </dict>',
    '  <key>RunAtLoad</key>',
    '  <true/>',
    // Start it again after a crash or an error. Never after a code 0: the user stopped it, or a relay runs.
    '  <key>KeepAlive</key>',
    '  <dict><key>SuccessfulExit</key><false/></dict>',
    '  <key>ThrottleInterval</key>',
    '  <integer>10</integer>',
    '  <key>StandardOutPath</key>',
    `  <string>${xmlText(log)}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${xmlText(log)}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

// Quote each ExecStart argument and escape specifiers. The ":" prefix preserves literal dollar signs.
const systemdExecArg = (value) => `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;
// One KEY=value of Environment= in double quotes. `$` has no special meaning in Environment=.
const systemdEnvLine = (key, value) => `Environment="${`${key}=${value}`.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;

/** The systemd unit of the relay for the service manager of the user, as text. */
export function buildSystemdUnit({ nodePath = process.execPath, relayScript, relayDir, logFile, pathEnv = '', env = {} } = {}) {
  const node = fileValue('the path of Node.js', nodePath);
  const script = fileValue('the relay program', relayScript);
  const log = fileValue('the log file', logFile);
  const environment = serviceEnvironment({ nodePath: node, relayDir, pathEnv, env });
  return [
    '[Unit]',
    'Description=Loop Relay',
    'After=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    // systemd restricts executable names. Only positional arguments contain paths, so sh treats them literally.
    `ExecStart=:/bin/sh -c 'exec "$0" "$@"' ${systemdExecArg(node)} ${systemdExecArg(script)} --service`,
    // Start it again after a crash or an error. Code 3 (a relay already runs for the folder) is not a reason.
    'Restart=on-failure',
    'RestartSec=5',
    'RestartPreventExitStatus=3',
    ...environment.map(([key, value]) => systemdEnvLine(key, value)),
    // The path after "append:" is the remainder of the line; only `%` is special there.
    `StandardOutput=append:${log.replace(/%/g, '%%')}`,
    `StandardError=append:${log.replace(/%/g, '%%')}`,
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');
}

// True when the text of a service file starts the relay of `relayDir`.
function serviceFileIsFor(text, relayDir, platform) {
  const entry = platform === 'darwin' ? plistEnvEntry('LOOP_RELAY_DIR', relayDir) : systemdEnvLine('LOOP_RELAY_DIR', relayDir);
  return text.includes(`${entry}\n`);
}

// ---------------------------------------------------------------------------------------------------------
// The guard
// ---------------------------------------------------------------------------------------------------------

const realPathOf = (target) => {
  try {
    return realpathSync(target);
  } catch {
    const absolute = path.resolve(target);
    const parent = path.dirname(absolute);
    return parent === absolute ? absolute : path.join(realPathOf(parent), path.basename(absolute));
  }
};

// True when `home` is the home folder of the account that runs this process. `os.homedir()` follows the HOME
// variable, so a process that a test started with a temporary HOME would pass a check against it alone. The
// account database does not follow HOME.
function isAccountHome(home) {
  const targetHome = realPathOf(home);
  if (targetHome !== realPathOf(os.homedir())) return false;
  let accountHome = '';
  try {
    accountHome = os.userInfo().homedir || '';
  } catch {
    return false;
  }
  return Boolean(accountHome) && realPathOf(accountHome) === targetHome;
}

// Why this process must not manage the login service: 'disabled' | 'unsupported' | 'non-default-home', or null.
function blockReason({ home = os.homedir(), platform = process.platform, env = process.env, execService } = {}) {
  if (env?.LOOP_NO_RELAY_SERVICE === '1') return 'disabled';
  if (platform !== 'darwin' && platform !== 'linux') return 'unsupported';
  if (!isAccountHome(home)) {
    if (typeof execService !== 'function') return 'non-default-home';
    const file = relayServiceFilePath({ home, platform, env });
    const relative = path.relative(realPathOf(home), realPathOf(file));
    if (relative === '..' || relative.startsWith('../') || !relative) return 'non-default-home';
  }
  return null;
}

/**
 * True when this process can install, start, stop and remove the login service of the relay. False when
 * LOOP_NO_RELAY_SERVICE=1, on a system that is not macOS or Linux, and — when the real commands would run
 * (no `execService` given) — for each home folder that is not the home of this account.
 */
export function canManageRelayService(opts = {}) {
  return blockReason(opts) === null;
}

// ---------------------------------------------------------------------------------------------------------
// The commands of the system
// ---------------------------------------------------------------------------------------------------------

// Runs `launchctl` or `systemctl`. Gives { code, stdout, stderr }; a command that is not there gives a code
// that is not 0, with the reason in `stderr`. It does not throw.
function runSystemCommand(command, args) {
  return new Promise((resolve) => {
    execFile(command, args, { encoding: 'utf8', timeout: 20_000 }, (err, stdout, stderr) => {
      if (!err) return resolve({ code: 0, stdout: stdout || '', stderr: stderr || '' });
      return resolve({ code: typeof err.code === 'number' ? err.code : 1, stdout: stdout || '', stderr: String(stderr || err.message || '') });
    });
  });
}

// The runner with one shape of answer: a fake can give a number, { code } or { status }, or throw.
function runnerOf(execService) {
  const exec = typeof execService === 'function' ? execService : runSystemCommand;
  return async (command, args) => {
    try {
      const res = await exec(command, args);
      const code = typeof res === 'number' ? res : Number(res?.code ?? res?.status ?? 0);
      return { code: Number.isInteger(code) ? code : 1, stdout: String(res?.stdout || ''), stderr: String(res?.stderr || '') };
    } catch (err) {
      return { code: 1, stdout: '', stderr: String(err?.message || err) };
    }
  };
}

const failureText = (res, command) => (res.stderr || res.stdout || `${command} ended with code ${res.code}`).trim().slice(0, 300);
const currentUid = () => (typeof process.getuid === 'function' ? process.getuid() : null);
const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function readServiceFile(file) {
  let handle;
  try {
    handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`Expected a regular relay login service file at ${file}.`);
    return { text: await handle.readFile('utf8'), mode: stat.mode & 0o777 };
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  } finally {
    await handle?.close();
  }
}

async function writeFileAtomic(file, text, mode) {
  await mkdir(path.dirname(file), { recursive: true, mode: 0o755 });
  const tmp = `${file}.tmp-${randomUUID()}`;
  const handle = await open(tmp, 'wx', mode);
  try {
    try {
      await handle.writeFile(text);
      await handle.chmod(mode);
    } finally {
      await handle.close();
    }
    await rename(tmp, file);
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

// The default folder of the relay for a home folder. The relay of this folder owns the login service: a
// relay of another folder (LOOP_RELAY_DIR of an experiment) never takes or removes a service that it did
// not install.
const isDefaultRelayDir = (relayDir, home, env = {}) => {
  const loopHome = typeof env?.LOOP_HOME === 'string' && env.LOOP_HOME ? env.LOOP_HOME : path.join(home, '.loop');
  return realPathOf(relayDir) === realPathOf(path.join(loopHome, 'relay'));
};
const belongsToAnotherRelay = (text, relayDir, home, platform, env = {}) => Boolean(
  text !== null && relayDir && !serviceFileIsFor(text, relayDir, platform) && !isDefaultRelayDir(relayDir, home, env),
);

// launchd unloads a service a moment after `bootout` answers. A `bootstrap` before that moment fails.
// Exit 112 means no GUI domain exists (e.g., SSH-only macOS session), so the service is not loaded.
async function waitUntilUnloaded(exec, target, sleep) {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const res = await exec('launchctl', ['print', target]);
    if (res.code === 113 || res.code === 112 || res.code === 3) return true;
    if (res.code !== 0) throw new Error(`Cannot confirm the relay login service stopped: ${failureText(res, 'launchctl print')}`);
    await sleep(100);
  }
  return false;
}

// ---------------------------------------------------------------------------------------------------------
// Install, remove, status
// ---------------------------------------------------------------------------------------------------------

/**
 * Writes the login service of the relay and starts it. Returns { managed: true, platform, servicePath, label,
 * changed, started }, or { managed: false, reason } when the service is not for this process to manage or the
 * service manager of the system did not take it. The caller then starts the relay as a background program.
 *
 * `reload` (the default) stops a service that is loaded before it loads the file, so a new release path or
 * environment always takes effect. With `reload: false` a service that runs is left as it is: the caller only
 * makes sure that the relay starts at the next login (the relay already runs).
 *
 * Reasons: 'disabled' | 'unsupported' | 'non-default-home' | 'other-relay-dir' | 'launchctl-unavailable' |
 * 'systemctl-unavailable'.
 */
export async function installAndStartRelayService({
  relayScript,
  relayDir,
  logFile,
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  nodePath = process.execPath,
  uid = currentUid(),
  execService,
  reload = true,
  sleep = defaultSleep,
} = {}) {
  const reason = blockReason({ home, platform, env, execService });
  if (reason) return { managed: false, reason };
  if (platform === 'darwin' && !Number.isInteger(uid)) return { managed: false, reason: 'unsupported' };
  const exec = runnerOf(execService);
  const servicePath = relayServiceFilePath({ home, platform, env });
  const label = platform === 'darwin' ? MACOS_RELAY_LABEL : LINUX_RELAY_UNIT;
  const build = platform === 'darwin' ? buildLaunchdPlist : buildSystemdUnit;
  const text = build({ nodePath, relayScript, relayDir, logFile, pathEnv: env?.PATH || '', env });

  const existing = await readServiceFile(servicePath);
  const before = existing?.text ?? null;
  if (belongsToAnotherRelay(before, relayDir, home, platform, env)) return { managed: false, reason: 'other-relay-dir', servicePath, label };
  const mode = platform === 'darwin' ? 0o600 : 0o644;
  const changed = before !== text || existing?.mode !== mode;
  if (changed) await writeFileAtomic(servicePath, text, mode);
  const done = (extra) => ({ managed: true, platform, servicePath, label, changed, ...extra });

  if (platform === 'darwin') {
    const domain = `gui/${uid}`;
    const target = `${domain}/${MACOS_RELAY_LABEL}`;
    let loaded = (await exec('launchctl', ['print', target])).code === 0;
    // The relay runs: launchd reads the file again at the next login. Do not stop the relay for that.
    if (loaded && !reload) return done({ started: false });
    if (loaded) {
      await exec('launchctl', ['bootout', target]);
      if (!await waitUntilUnloaded(exec, target, sleep)) throw new Error('The relay login service is still loaded. Retry from your macOS login session.');
      loaded = false;
    }
    if (!loaded) {
      // Ensure the label is enabled before bootstrap (ignore benign errors on disabled/no-GUI states).
      await exec('launchctl', ['enable', target]);
      let boot = null;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        boot = await exec('launchctl', ['bootstrap', domain, servicePath]);
        if (boot.code === 0) break;
        await sleep(300);
      }
      const checkAfter = boot.code !== 0 ? await exec('launchctl', ['print', target]) : { code: 0 };
      if (boot.code !== 0 && checkAfter.code !== 0) {
        // Retain a newly written plist only when no GUI domain exists (112, e.g., SSH-only macOS),
        // so launchd loads it at the next login; remove newly created plists on other failures.
        if (before === null && boot.code !== 112 && checkAfter.code !== 112) {
          await rm(servicePath, { force: true });
        }
        return { managed: false, reason: 'launchctl-unavailable', error: failureText(boot, 'launchctl bootstrap'), servicePath, label };
      }
    }
    if (!reload) return done({ started: false });
    // RunAtLoad starts it. `kickstart` starts a service that is loaded but does not run; else it changes nothing.
    await exec('launchctl', ['kickstart', target]);
    return done({ started: true });
  }

  const daemonReload = await exec('systemctl', ['--user', 'daemon-reload']);
  const enabled = daemonReload.code === 0
    ? await exec('systemctl', ['--user', 'enable', LINUX_RELAY_UNIT])
    : daemonReload;
  if (enabled.code !== 0) {
    // No service manager of the user (a container, a server with no session bus). A unit file that is not
    // enabled never starts: remove it, so that the status of the service says the truth.
    if (before !== null) throw new Error(`Cannot reload the installed relay login service: ${failureText(enabled, 'systemctl --user')}`);
    await rm(servicePath, { force: true });
    return { managed: false, reason: 'systemctl-unavailable', error: failureText(enabled, 'systemctl --user'), servicePath, label };
  }
  if (reload) {
    const restarted = await exec('systemctl', ['--user', 'restart', LINUX_RELAY_UNIT]);
    if (restarted.code !== 0) throw new Error(`Cannot restart the relay login service: ${failureText(restarted, 'systemctl --user restart')}`);
  }
  return done({ started: reload });
}

/**
 * Stops the login service of the relay and removes its file, so that the relay does not start at the next
 * login. A service that is not there is not an error. Returns { managed: true, removed: true, wasInstalled },
 * or { managed: false, reason } when the service is not for this process to manage.
 */
export async function stopAndRemoveRelayService({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  uid = currentUid(),
  execService,
  relayDir = null,
  sleep = defaultSleep,
} = {}) {
  const reason = blockReason({ home, platform, env, execService });
  if (reason) return { managed: false, reason };
  if (platform === 'darwin' && !Number.isInteger(uid)) return { managed: false, reason: 'unsupported' };
  const exec = runnerOf(execService);
  const servicePath = relayServiceFilePath({ home, platform, env });
  const before = (await readServiceFile(servicePath))?.text ?? null;
  if (before !== null && relayDir && !serviceFileIsFor(before, relayDir, platform)) return { managed: false, reason: 'other-relay-dir' };

  if (before === null) {
    // A loaded default service can outlive its file. A custom relay cannot claim it without that file.
    const ownsLabel = !relayDir || isDefaultRelayDir(relayDir, home, env);
    if (!ownsLabel) return { managed: true, removed: true, wasInstalled: false };
    if (platform === 'darwin') {
      const active = await exec('launchctl', ['print', `gui/${uid}/${MACOS_RELAY_LABEL}`]);
      if (active.code !== 0) return { managed: true, removed: true, wasInstalled: false };
    } else {
      // Check ActiveState directly so activating/reloading units (where `is-active` exits 3) are still stopped.
      const shown = await exec('systemctl', ['--user', 'show', '-p', 'ActiveState', '--value', LINUX_RELAY_UNIT]);
      const activeState = shown.stdout.trim().toLowerCase();
      if (shown.code !== 0 || !activeState || activeState === 'inactive' || activeState === 'failed' || activeState === 'not-found') {
        return { managed: true, removed: true, wasInstalled: false };
      }
    }
  }
  if (platform === 'darwin') {
    const target = `gui/${uid}/${MACOS_RELAY_LABEL}`;
    await exec('launchctl', ['bootout', target]);
    if (!await waitUntilUnloaded(exec, target, sleep)) throw new Error('The relay login service is still loaded. Retry from your macOS login session.');
    await rm(servicePath, { force: true });
  } else {
    const action = before === null ? ['stop'] : ['disable', '--now'];
    const stopped = await exec('systemctl', ['--user', ...action, LINUX_RELAY_UNIT]);
    if (stopped.code !== 0) throw new Error(`Cannot stop the relay login service: ${failureText(stopped, 'systemctl --user disable --now')}. Retry from your Linux login session.`);
    await rm(servicePath, { force: true });
    await exec('systemctl', ['--user', 'daemon-reload']);
  }
  return { managed: true, removed: true, wasInstalled: before !== null };
}

/**
 * The login service of the relay, read only: { supported, installed, loaded, servicePath, label }.
 *   supported   this process can manage the service (canManageRelayService)
 *   installed   the service file is there
 *   loaded      the service manager has the service (macOS: loaded; Linux: enabled). With `probe: false` no
 *               command runs and `loaded` is null.
 * With `relayDir`, `forThisRelay` says if the installed file starts the relay of that folder (null: no file).
 */
export async function relayServiceStatus({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  uid = currentUid(),
  execService,
  relayDir = null,
  probe = true,
} = {}) {
  const servicePath = relayServiceFilePath({ home, platform, env });
  const label = platform === 'darwin' ? MACOS_RELAY_LABEL : platform === 'linux' ? LINUX_RELAY_UNIT : null;
  const reason = blockReason({ home, platform, env, execService });
  const supported = reason === null && !(platform === 'darwin' && !Number.isInteger(uid));
  const installed = Boolean(servicePath) && existsSync(servicePath);
  const out = { supported, installed, loaded: probe ? false : null, servicePath, label, ...(reason ? { reason } : {}) };
  if (relayDir) {
    const text = installed ? (await readServiceFile(servicePath))?.text ?? null : null;
    out.forThisRelay = text === null ? null : serviceFileIsFor(text, relayDir, platform);
  }
  if (!supported || !probe || (platform === 'linux' && !installed)) return out;
  const exec = runnerOf(execService);
  const res = platform === 'darwin'
    ? await exec('launchctl', ['print', `gui/${uid}/${MACOS_RELAY_LABEL}`])
    : await exec('systemctl', ['--user', 'is-enabled', LINUX_RELAY_UNIT]);
  out.loaded = res.code === 0;
  return out;
}
