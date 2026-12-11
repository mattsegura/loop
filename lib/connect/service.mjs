// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Auto-start OS login service for Loop Connect (`launchd` on macOS, `systemd --user` on Linux).
// Ensures Loop Connect comes back automatically after a reboot with its persisted configuration.
//
//   macOS: ~/Library/LaunchAgents/sh.useloop.connect.plist
//   Linux: ~/.config/systemd/user/loop-connect.service
//
// Safe by default: refuses to touch the real account's launchd/systemd when given a non-default
// `home` without a mock `execService` runner (matching lib/connect/relay-service.mjs).

import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { corePaths, defaultCoreDir } from './runtime.mjs';

const DEFAULT_PATH_DIRS = ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin'];

function relayServicePathEnv({ nodePath = process.execPath, pathEnv = '' } = {}) {
  const dirs = [path.posix.dirname(nodePath), ...String(pathEnv || '').split(':'), ...DEFAULT_PATH_DIRS];
  const seen = new Set();
  for (const raw of dirs) {
    const dir = raw.length > 1 ? raw.replace(/\/+$/, '') : raw;
    if (dir.startsWith('/') && !CONTROL_CHARS.test(dir)) seen.add(dir);
  }
  return [...seen].join(':');
}

export const MACOS_CONNECT_LABEL = 'sh.useloop.connect';
export const LINUX_CONNECT_UNIT = 'loop-connect.service';

const DAEMON_RUNNER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'daemon-runner.mjs');
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export function connectServiceFilePath({ home = os.homedir(), platform = process.platform, env = process.env } = {}) {
  if (platform === 'darwin') return path.join(home, 'Library', 'LaunchAgents', `${MACOS_CONNECT_LABEL}.plist`);
  if (platform === 'linux') {
    const cfg = path.isAbsolute(env?.XDG_CONFIG_HOME || '') ? env.XDG_CONFIG_HOME : path.join(home, '.config');
    return path.join(cfg, 'systemd', 'user', LINUX_CONNECT_UNIT);
  }
  return null;
}

function safeVal(name, value) {
  const text = typeof value === 'string' ? value : '';
  if (!text || CONTROL_CHARS.test(text)) {
    throw new Error(`Invalid Loop Connect service value for ${name}.`);
  }
  return text;
}

const xmlEscape = (v) => String(v)
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&apos;');

export function buildConnectLaunchdPlist({
  nodePath = process.execPath,
  daemonScript = DAEMON_RUNNER,
  connectDir = defaultCoreDir(),
  logFile = corePaths(connectDir).logFile,
  pathEnv = process.env.PATH || '',
} = {}) {
  const node = safeVal('nodePath', nodePath);
  const script = safeVal('daemonScript', daemonScript);
  const dir = safeVal('connectDir', path.resolve(connectDir));
  const log = safeVal('logFile', path.resolve(logFile));
  const envPath = relayServicePathEnv({ nodePath: node, pathEnv });
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${MACOS_CONNECT_LABEL}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlEscape(node)}</string>`,
    `    <string>${xmlEscape(script)}</string>`,
    '    <string>--service</string>',
    '    <string>--dir</string>',
    `    <string>${xmlEscape(dir)}</string>`,
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>PATH</key>',
    `    <string>${xmlEscape(envPath)}</string>`,
    '    <key>LOOP_CONNECT_DIR</key>',
    `    <string>${xmlEscape(dir)}</string>`,
    '  </dict>',
    '  <key>RunAtLoad</key>',
    '  <true/>',
    '  <key>KeepAlive</key>',
    '  <dict><key>SuccessfulExit</key><false/></dict>',
    '  <key>ThrottleInterval</key>',
    '  <integer>10</integer>',
    '  <key>StandardOutPath</key>',
    `  <string>${xmlEscape(log)}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${xmlEscape(log)}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

const sdArg = (v) => `"${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;
const sdEnv = (k, v) => `Environment="${`${k}=${v}`.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;

export function buildConnectSystemdUnit({
  nodePath = process.execPath,
  daemonScript = DAEMON_RUNNER,
  connectDir = defaultCoreDir(),
  logFile = corePaths(connectDir).logFile,
  pathEnv = process.env.PATH || '',
} = {}) {
  const node = safeVal('nodePath', nodePath);
  const script = safeVal('daemonScript', daemonScript);
  const dir = safeVal('connectDir', path.resolve(connectDir));
  const log = safeVal('logFile', path.resolve(logFile));
  const envPath = relayServicePathEnv({ nodePath: node, pathEnv });
  return [
    '[Unit]',
    'Description=Loop Connect Daemon',
    'After=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    `ExecStart=:/bin/sh -c 'exec "$0" "$@"' ${sdArg(node)} ${sdArg(script)} --service --dir ${sdArg(dir)}`,
    'Restart=on-failure',
    'RestartSec=5',
    sdEnv('PATH', envPath),
    sdEnv('LOOP_CONNECT_DIR', dir),
    `StandardOutput=append:${log.replace(/%/g, '%%')}`,
    `StandardError=append:${log.replace(/%/g, '%%')}`,
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');
}

const realPathSafe = (p) => {
  try { return realpathSync(p); } catch { return path.resolve(p); }
};

function isRealAccountHome(home) {
  try {
    const acc = os.userInfo().homedir || '';
    return Boolean(acc) && realPathSafe(home) === realPathSafe(acc) && realPathSafe(home) === realPathSafe(os.homedir());
  } catch {
    return false;
  }
}

function runCmd(command, args) {
  return new Promise((resolve) => {
    execFile(command, args, { encoding: 'utf8', timeout: 20_000 }, (err, stdout, stderr) => {
      if (!err) return resolve({ code: 0, stdout: stdout || '', stderr: stderr || '' });
      return resolve({ code: typeof err.code === 'number' ? err.code : 1, stdout: stdout || '', stderr: String(stderr || err.message || '') });
    });
  });
}

async function writeAtomic(file, text, mode = 0o644) {
  await mkdir(path.dirname(file), { recursive: true, mode: 0o755 });
  const tmp = `${file}.tmp-${randomUUID()}`;
  const fh = await open(tmp, 'wx', mode);
  try {
    await fh.writeFile(text, 'utf8');
    await fh.chmod(mode);
  } finally {
    await fh.close();
  }
  await rename(tmp, file);
}

export async function installConnectService({
  connectDir = defaultCoreDir(),
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  nodePath = process.execPath,
  execService = null,
} = {}) {
  if (env?.LOOP_NO_CONNECT_SERVICE === '1') {
    return { ok: false, installed: false, reason: 'disabled' };
  }
  const file = connectServiceFilePath({ home, platform, env });
  if (!file) {
    return { ok: false, installed: false, reason: `unsupported platform (${platform})` };
  }
  if (!execService && !isRealAccountHome(home)) {
    return { ok: false, installed: false, reason: 'non-default-home' };
  }
  const paths = corePaths(connectDir);
  await mkdir(paths.root, { recursive: true, mode: 0o700 });
  const text = platform === 'darwin'
    ? buildConnectLaunchdPlist({ nodePath, connectDir: paths.root, logFile: paths.logFile, pathEnv: env?.PATH || '' })
    : buildConnectSystemdUnit({ nodePath, connectDir: paths.root, logFile: paths.logFile, pathEnv: env?.PATH || '' });
  await writeAtomic(file, text, 0o644);

  const exec = typeof execService === 'function' ? execService : runCmd;
  if (platform === 'darwin') {
    const uid = typeof process.getuid === 'function' ? process.getuid() : null;
    if (uid !== null) {
      await exec('launchctl', ['bootout', `gui/${uid}/${MACOS_CONNECT_LABEL}`]);
      const res = await exec('launchctl', ['bootstrap', `gui/${uid}`, file]);
      if (res?.code && res.code !== 0) {
        return { ok: false, installed: true, file, error: res.stderr || res.stdout || `launchctl exited ${res.code}` };
      }
    }
  } else if (platform === 'linux') {
    await exec('systemctl', ['--user', 'daemon-reload']);
    const res = await exec('systemctl', ['--user', 'enable', '--now', LINUX_CONNECT_UNIT]);
    if (res?.code && res.code !== 0) {
      return { ok: false, installed: true, file, error: res.stderr || res.stdout || `systemctl exited ${res.code}` };
    }
  }

  return { ok: true, installed: true, platform, file, label: platform === 'darwin' ? MACOS_CONNECT_LABEL : LINUX_CONNECT_UNIT };
}

export async function uninstallConnectService({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
  execService = null,
} = {}) {
  const file = connectServiceFilePath({ home, platform, env });
  if (!file) return { ok: true, removed: false, reason: `unsupported platform (${platform})` };
  if (!execService && !isRealAccountHome(home)) {
    return { ok: false, removed: false, reason: 'non-default-home' };
  }
  const exec = typeof execService === 'function' ? execService : runCmd;
  if (platform === 'darwin') {
    const uid = typeof process.getuid === 'function' ? process.getuid() : null;
    if (uid !== null) await exec('launchctl', ['bootout', `gui/${uid}/${MACOS_CONNECT_LABEL}`]);
  } else if (platform === 'linux') {
    await exec('systemctl', ['--user', 'disable', '--now', LINUX_CONNECT_UNIT]);
  }
  const existed = existsSync(file);
  if (existed) await rm(file, { force: true });
  if (platform === 'linux') await exec('systemctl', ['--user', 'daemon-reload']);
  return { ok: true, removed: existed, file };
}

export async function connectServiceStatus({
  home = os.homedir(),
  platform = process.platform,
  env = process.env,
} = {}) {
  const file = connectServiceFilePath({ home, platform, env });
  if (!file) return { ok: true, supported: false, installed: false, platform };
  const installed = existsSync(file);
  let text = '';
  if (installed) {
    text = await readFile(file, 'utf8').catch(() => '');
  }
  return {
    ok: true,
    supported: true,
    installed,
    platform,
    file,
    label: platform === 'darwin' ? MACOS_CONNECT_LABEL : LINUX_CONNECT_UNIT,
    ...(installed ? { previewBytes: text.length } : {}),
  };
}
