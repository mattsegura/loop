// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The thin relay of a paired computer.
//
// A computer that is paired with Loop needs only this: a small background program that keeps the pairing,
// starts the local programs that the owner shared (a CLI, a local MCP server) and takes the calls that come
// through Loop. It is not a second Loop: no TCP port, no page, no owner password or cookie, no
// `local-cli.key` and no database. Its state is a few files in one folder that only this user can read:
//
//   config.json        the tools that the owner shared from this computer (lib/store.mjs)
//   vault.json         the key pair of this computer, its Loop token and the keys of local tools (lib/vault.mjs)
//   loop-connect.json  which Loop this computer is paired with (lib/loop-connect.mjs)
//   relay.sock         the socket that the `loop` command on this computer talks to (mode 0600)
//   relay.pid          { pid, socketPath, startedAt }
//
// The `loop` command reaches it over that socket only (a Unix domain socket; a named pipe on Windows). The file
// permissions of the socket are the proof that the caller is this user: a page in a browser, another user and
// another computer cannot open it.

import { execFileSync } from 'node:child_process';
import { constants, lstatSync, readFileSync } from 'node:fs';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmod, lstat, mkdir, open, readFile, readdir, readlink, realpath, rename, stat, unlink } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CLI_TOOL_COMMAND,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_TIMEOUT_S,
  MAX_ALLOW_CHARS,
  MAX_ARGS,
  MAX_ARG_CHARS,
  MAX_CLI_ALLOW,
  MAX_NAME_CHARS,
  MAX_OUTPUT_BYTES,
  MAX_PROGRAM_CHARS,
  MAX_TIMEOUT_S,
  SHARE_WHITESPACE_RE,
  UNSAFE_SHARE_TEXT,
  cliProgramBaseName,
  findProgram,
  isBlockedCliProgram,
  isWindowsUncPath,
  parseCliToolArgs,
  resolveProgram,
} from './cli-tool.mjs';
import { atomicWriteFile, createWriteQueue } from './json-file-store.mjs';
import { LoopConnectClient, LoopConnectError, runsThroughLoop } from './loop-connect.mjs';
import { ConnectionPool, needsAutoSync } from './mcp-client.mjs';
import { buildSelfIdentity } from './outbound-policy.mjs';
import { LoopStore } from './store.mjs';
import { LocalInstallStore, REMOTE_ACCESS_LEVELS, ToolSetupError, ToolSetupStore, defaultRemoteAccessFor } from './tool-setups.mjs';
import { Vault } from './vault.mjs';

export const RELAY_MODE = 'relay';
export const RELAY_SOCKET_FILE = 'relay.sock';
export const RELAY_PID_FILE = 'relay.pid';
const RELAY_LOCK_FILE = 'relay.lock';
const RELAY_PIPE_AUTH_FILE = 'relay-pipe.json';
const WINDOWS_PIPE_TOKEN_HEADER = 'x-loop-relay-token';
// A socket address holds 104 bytes on macOS and 108 on Linux, with the NUL at the end.
const MAX_SOCKET_PATH_BYTES = 95;
const MAX_BODY_BYTES = 1024 * 1024;
const BODY_READ_TIMEOUT_MS = 10_000;
const MAX_ANSWER_BYTES = 8 * 1024 * 1024;
export { MAX_CLI_ALLOW };
export const MAX_CLI_DESCRIPTION_CHARS = 300;
const isWindows = process.platform === 'win32';
const windowsPipeTokensByPath = new Map();

const LOOP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RELAY_SELF_STDIO_IDENTITIES = [
  path.join(LOOP_ROOT, 'stdio.mjs'),
  path.join(LOOP_ROOT, 'server.mjs'),
  path.join(LOOP_ROOT, 'scripts', 'loop.mjs'),
  path.join(LOOP_ROOT, 'scripts', 'loop-cli.mjs'),
  path.join(LOOP_ROOT, 'scripts', 'loop-relay.mjs'),
].map((stdioPath) => buildSelfIdentity({ stdioPath }));

const relaySelfIdentity = {
  port: null,
  isSelfUrl: () => false,
  isSelfStdio: (cmd, args = []) => {
    const base = cliProgramBaseName(cmd);
    if (base === 'loop' || base === 'loop-relay') return true;
    return RELAY_SELF_STDIO_IDENTITIES.some((id) => id.isSelfStdio(cmd, args));
  },
};

export class RelayError extends Error {
  constructor(message, status = 400, code = 'RELAY_ERROR', extra = {}) {
    super(message);
    this.name = 'RelayError';
    this.status = status;
    this.code = code;
    Object.assign(this, extra);
  }
}

const sha256Hex = (text) => createHash('sha256').update(String(text), 'utf8').digest('hex');
const hasControl = (text) => UNSAFE_SHARE_TEXT.test(text);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const isPlainObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function isProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code !== 'ESRCH';
  }
}

/** The folder of the relay: LOOP_RELAY_DIR, or `relay` in the Loop folder of this user (~/.loop). */
export function defaultRelayDir({ home = os.homedir(), env = process.env } = {}) {
  if (env?.LOOP_RELAY_DIR) return env.LOOP_RELAY_DIR;
  return path.join(env?.LOOP_HOME || path.join(home, '.loop'), 'relay');
}

function readWindowsPipeAuth(dir) {
  try {
    const parsed = JSON.parse(readFileSync(path.join(dir, RELAY_PIPE_AUTH_FILE), 'utf8'));
    if (
      isPlainObject(parsed) &&
      typeof parsed.suffix === 'string' && /^[0-9a-f]{16,32}$/.test(parsed.suffix) &&
      typeof parsed.token === 'string' && /^[0-9a-f]{48,128}$/.test(parsed.token)
    ) {
      return { suffix: parsed.suffix, token: parsed.token };
    }
  } catch {
    // Pipe auth file does not exist yet or is unreadable.
  }
  return null;
}

async function ensureWindowsPipeAuth(dir) {
  const existing = readWindowsPipeAuth(dir);
  if (existing) return existing;
  const auth = {
    suffix: randomBytes(12).toString('hex'),
    token: randomBytes(32).toString('hex'),
  };
  await atomicWriteFile(path.join(dir, RELAY_PIPE_AUTH_FILE), `${JSON.stringify(auth, null, 2)}\n`, { mode: 0o600 });
  return auth;
}

function isPrivateUserDirSync(dir, uid) {
  if (!dir || !path.isAbsolute(dir)) return false;
  try {
    const st = lstatSync(dir);
    return st.isDirectory() && st.uid === uid && (st.mode & 0o077) === 0;
  } catch {
    return false;
  }
}

function shortSocketBaseDir(env = process.env) {
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid !== null) {
    const xdg = typeof env?.XDG_RUNTIME_DIR === 'string' ? env.XDG_RUNTIME_DIR.trim() : '';
    if (xdg && isPrivateUserDirSync(xdg, uid)) {
      const candidate = path.join(xdg, 'loop-ipc');
      if (Buffer.byteLength(path.join(candidate, 'loop-relay-000000000000.sock')) <= MAX_SOCKET_PATH_BYTES) {
        return candidate;
      }
    }
    const tmp = os.tmpdir();
    if (tmp && isPrivateUserDirSync(tmp, uid)) {
      const candidate = path.join(tmp, 'loop-ipc');
      if (Buffer.byteLength(path.join(candidate, 'loop-relay-000000000000.sock')) <= MAX_SOCKET_PATH_BYTES) {
        return candidate;
      }
    }
  }
  return path.join('/tmp', `loop-ipc-${uid ?? 'user'}`);
}

/**
 * Where the relay listens. A named pipe (with per-user random suffix) on Windows. A socket file in the relay
 * folder on other systems; when that path is too long for a socket address (a deep test folder), a file in a
 * user-private runtime/temp folder ($XDG_RUNTIME_DIR, private os.tmpdir(), or /tmp/loop-ipc-<uid>).
 */
export function relaySocketPath({ home = os.homedir(), env = process.env, dataDir = null } = {}) {
  const dir = path.resolve(dataDir || defaultRelayDir({ home, env }));
  const mark = sha256Hex(dir).slice(0, 12);
  if (isWindows) {
    const auth = readWindowsPipeAuth(dir);
    const pipePath = auth ? `\\\\.\\pipe\\loop-relay-${mark}-${auth.suffix}` : `\\\\.\\pipe\\loop-relay-${mark}`;
    if (auth) windowsPipeTokensByPath.set(pipePath, auth.token);
    return pipePath;
  }
  const inDir = path.join(dir, RELAY_SOCKET_FILE);
  if (Buffer.byteLength(inDir) <= MAX_SOCKET_PATH_BYTES) return inDir;
  return path.join(shortSocketBaseDir(env), `loop-relay-${mark}.sock`);
}

// ---------------------------------------------------------------------------------------------------------
// The CLI that the owner shares
// ---------------------------------------------------------------------------------------------------------

const specError = (message, code = 'INVALID_CLI_SPEC', extra = {}) => new RelayError(message, 400, code, extra);

function blockedProgramError(shown) {
  return specError(
    `"${String(shown).slice(0, 80)}" is a shell or a script interpreter. A shared CLI of that kind lets an agent run any command on this computer. Share the program itself, for example "gh".`,
    'BLOCKED_CLI_PROGRAM',
  );
}

function wholeNumber(value, label, min, max) {
  const n = typeof value === 'string' && /^\d{1,9}$/.test(value.trim()) ? Number(value.trim()) : value;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < min || n > max) {
    throw specError(`${label} is a whole number from ${min} to ${max}.`);
  }
  return n;
}

function stringList(value, label, { max, maxChars }) {
  if (!Array.isArray(value)) throw specError(`${label} is a list of strings.`);
  if (value.length > max) throw specError(`${label} has at most ${max} entries.`);
  for (const item of value) {
    if (typeof item !== 'string') throw specError(`Each entry of ${label} is a string.`);
    if (item.length > maxChars) throw specError(`An entry of ${label} is too long.`);
  }
  return value;
}

/**
 * Checks what the owner gave to share a CLI from this computer, and makes the settings of its Connection.
 *
 *   { program, name?, allow?, timeout?, maxOutput?, fixedArgs?, remoteAccess?, description? }
 *
 * `program` is a name (found in PATH and the standard bin folders) or a full path. A shell or an interpreter
 * is refused by its name, by the name of the file that Loop found, and by the name of the file behind a
 * symbolic link. Returns { program, resolvedPath, realPath, name, allow, timeoutS, maxOutputBytes, fixedArgs,
 * remoteAccess, description, cliArgs }; `cliArgs` are the arguments of lib/cli-tool-server.mjs.
 */
export async function validateCliShareSpec(input, { env = process.env } = {}) {
  if (input && ['resolved', 'resolvedPath', '--resolved'].some((key) => Object.hasOwn(input, key))) throw specError('The relay resolves the executable itself.');
  if (!isPlainObject(input)) throw specError('Give the program to share, for example { "program": "gh" }.');
  const program = typeof input.program === 'string' ? input.program.trim() : '';
  if (!program) throw specError('Give the program to share, for example { "program": "gh" }.');
  if (program.length > MAX_PROGRAM_CHARS || hasControl(input.program) || program.includes('{{') || program.includes('}}')) {
    throw specError('The program is a name, such as "gh", or a full path.');
  }
  if (isWindowsUncPath(program)) throw specError('Windows UNC paths are not allowed.');
  if (isBlockedCliProgram(program)) throw blockedProgramError(program);

  const hasSeparator = program.includes('/') || (isWindows && program.includes('\\'));
  if (hasSeparator && !path.isAbsolute(program)) {
    throw specError(`Give the program as a name, such as "gh", or as a full path, not "${program.slice(0, 200)}".`);
  }
  let resolvedPath;
  try {
    resolvedPath = await resolveProgram(program, { PATH: env?.PATH || '' });
  } catch (err) {
    throw specError(err?.message || `The program "${program.slice(0, 200)}" is not on this computer.`, 'CLI_NOT_FOUND');
  }
  // The file behind a symbolic link: "mytool" -> /bin/bash is a shell with a different name.
  let realPath;
  try {
    realPath = await realpath(resolvedPath);
    if (!(await stat(realPath)).isFile()) throw new Error('not a file');
  } catch {
    throw specError(`The program "${resolvedPath}" is not a file that this computer can run.`, 'CLI_NOT_FOUND');
  }
  if (hasControl(resolvedPath) || hasControl(realPath)) throw specError('The program path contains a hidden character.');
  if (isWindowsUncPath(resolvedPath) || isWindowsUncPath(realPath)) throw specError('Windows UNC paths are not allowed.');
  if (isBlockedCliProgram(resolvedPath)) throw blockedProgramError(resolvedPath);
  if (isBlockedCliProgram(realPath)) throw blockedProgramError(`${path.basename(resolvedPath)} -> ${realPath}`);

  // The name of the file ("gh", "s3", "7z"), without the .exe of Windows.
  let name = (path.basename(resolvedPath).replace(/\.(?:exe|com)$/i, '') || path.basename(resolvedPath)).slice(0, MAX_NAME_CHARS);
  if (input.name !== undefined && input.name !== null && input.name !== '') {
    if (typeof input.name !== 'string') throw specError('name is a string.');
    if (hasControl(input.name)) throw specError('name has a control character.');
    name = input.name.replace(SHARE_WHITESPACE_RE, ' ').trim();
    if (!name || name.length > MAX_NAME_CHARS || hasControl(name) || /[<>]/.test(name)) {
      throw specError(`name has 1 to ${MAX_NAME_CHARS} characters, without < or >.`);
    }
  }

  const allow = [];
  if (input.allow !== undefined && input.allow !== null) {
    for (const raw of stringList(input.allow, 'allow', { max: MAX_CLI_ALLOW, maxChars: MAX_ALLOW_CHARS })) {
      if (hasControl(raw)) throw specError('An entry of allow has a control character.');
      if (raw.includes('{{') || raw.includes('}}')) throw specError('An entry of allow cannot contain template markers.');
      const words = raw.trim().replace(SHARE_WHITESPACE_RE, ' ');
      if (!words) throw specError('Each entry of allow has one word or more, for example "sandbox list".');
      if (!allow.includes(words)) allow.push(words);
    }
  }

  const givenTimeout = input.timeout !== undefined && input.timeout !== null && input.timeout !== '';
  const timeoutS = givenTimeout ? wholeNumber(input.timeout, 'timeout (seconds)', 1, MAX_TIMEOUT_S) : DEFAULT_TIMEOUT_S;
  const givenMaxOutput = input.maxOutput !== undefined && input.maxOutput !== null && input.maxOutput !== '';
  const maxOutputBytes = givenMaxOutput ? wholeNumber(input.maxOutput, 'maxOutput (bytes)', 1024, MAX_OUTPUT_BYTES) : DEFAULT_MAX_OUTPUT_BYTES;

  const fixedArgs = [];
  if (input.fixedArgs !== undefined && input.fixedArgs !== null) {
    for (const arg of stringList(input.fixedArgs, 'fixedArgs', { max: MAX_ARGS, maxChars: MAX_ARG_CHARS })) {
      if (arg.includes('\u0000')) throw specError('An entry of fixedArgs has a NUL character.');
      if (arg.includes('{{') || arg.includes('}}')) throw specError('An entry of fixedArgs cannot contain template markers.');
      fixedArgs.push(arg);
    }
  }

  let remoteAccess = 'ask_approval';
  if (input.remoteAccess !== undefined && input.remoteAccess !== null && input.remoteAccess !== '') {
    if (typeof input.remoteAccess !== 'string' || !REMOTE_ACCESS_LEVELS.includes(input.remoteAccess)) {
      throw specError('remoteAccess is "local_only", "ask_approval" or "remote_auto".');
    }
    remoteAccess = input.remoteAccess;
  }

  let description = '';
  if (input.description !== undefined && input.description !== null) {
    if (typeof input.description !== 'string') throw specError('description is a string.');
    if (hasControl(input.description)) throw specError('description has a control character.');
    description = input.description.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_CLI_DESCRIPTION_CHARS).trim();
  }

  // `--program` keeps what the owner gave: a name is found again when the program moves (an upgrade), and a
  // full path stays that exact file.
  const cliArgs = [
    '--program', program,
    ...allow.flatMap((words) => ['--allow', words]),
    ...(givenTimeout ? ['--timeout', String(timeoutS)] : []),
    ...(givenMaxOutput ? ['--max-output', String(maxOutputBytes)] : []),
    ...(fixedArgs.length ? ['--', ...fixedArgs] : []),
  ];
  try {
    parseCliToolArgs(cliArgs);
  } catch (err) {
    throw specError(err?.message || 'Loop cannot make a CLI tool from these settings.');
  }
  return { program, resolvedPath, realPath, name, allow, timeoutS, maxOutputBytes, fixedArgs, remoteAccess, description, cliArgs };
}

// ---------------------------------------------------------------------------------------------------------
// The `loop` command side: requests over the socket
// ---------------------------------------------------------------------------------------------------------

// A socket file that this user did not make is not the relay of this user: a `loop` command that sent a
// pairing code or a token to it would give them away (a shared temporary folder).
export async function prepareRelayDir(dir) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  if (isWindows) return;
  const handle = await open(dir, constants.O_NOFOLLOW | constants.O_DIRECTORY);
  try {
    const st = await handle.stat();
    if (st.uid !== process.getuid()) throw new RelayError('Relay directory belongs to another user.', 403, 'RELAY_DIR_NOT_OWNED');
    if (st.mode & 0o022) throw new RelayError('Choose a relay directory only you can change.', 403, 'RELAY_DIR_UNSAFE');
    await handle.chmod(0o700);
  } finally {
    await handle.close();
  }
}

async function assertOwnSocket(socketPath) {
  if (isWindows) return;
  const st = await lstat(socketPath);
  if (!st.isSocket()) throw Object.assign(new Error(`${socketPath} is not a socket.`), { code: 'ENOTSOCK' });
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  const parent = await lstat(path.dirname(socketPath));
  if (!parent.isDirectory() || (uid !== null && parent.uid !== uid) || (parent.mode & 0o077) !== 0) {
    throw Object.assign(new Error('The relay socket directory is unsafe.'), { code: 'RELAY_SOCKET_NOT_OWNED' });
  }
  if (uid !== null && st.uid !== uid) {
    throw new RelayError(`${socketPath} belongs to a different user of this computer.`, 403, 'RELAY_SOCKET_NOT_OWNED');
  }
  if ((st.mode & 0o077) !== 0) {
    throw new RelayError(`${socketPath} is accessible to other users.`, 403, 'RELAY_SOCKET_NOT_OWNED');
  }
}

/**
 * One request to the relay over its socket (never TCP). Returns { status, ok, data }. Throws when nothing
 * listens there (ENOENT, ECONNREFUSED), when the socket is not this user's, and after `timeoutMs`
 * (code RELAY_TIMEOUT).
 */
export async function relayRequest(socketPath, { method = 'GET', path: requestPath = '/health', body = undefined, timeoutMs = 15000, relayToken = '', dataDir = null, home = os.homedir(), env = process.env } = {}) {
  if (typeof socketPath !== 'string' || !socketPath) throw new RelayError('Give the socket of the relay.', 400, 'RELAY_SOCKET_REQUIRED');
  await assertOwnSocket(socketPath);
  const winToken = isWindows
    ? (relayToken || windowsPipeTokensByPath.get(socketPath) || readWindowsPipeAuth(path.resolve(dataDir || defaultRelayDir({ home, env })))?.token || '')
    : '';
  const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
  return new Promise((resolve, reject) => {
    let done = false;
    let timer = null;
    const finish = (fn, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn(value);
    };
    const req = http.request({
      socketPath,
      method: String(method || 'GET').toUpperCase(),
      path: requestPath,
      agent: false,
      headers: {
        Host: 'loop-relay',
        Accept: 'application/json',
        Connection: 'close',
        ...(winToken ? { [WINDOWS_PIPE_TOKEN_HEADER]: winToken } : {}),
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
      },
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_ANSWER_BYTES) {
          req.destroy();
          finish(reject, new RelayError('The answer of the relay is too large.', 502, 'RELAY_ANSWER_TOO_LARGE'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('error', (err) => finish(reject, err));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = null;
        if (text) {
          try {
            data = JSON.parse(text);
          } catch {
            data = { raw: text.slice(0, 2000) };
          }
        }
        const status = res.statusCode || 0;
        finish(resolve, { status, ok: status >= 200 && status < 300, data });
      });
    });
    timer = setTimeout(() => {
      req.destroy();
      finish(reject, new RelayError('The Loop relay did not answer in time.', 504, 'RELAY_TIMEOUT'));
    }, Math.max(1, Number(timeoutMs) || 15000));
    req.on('error', (err) => finish(reject, err));
    req.end(payload || undefined);
  });
}

// Does a program answer on this socket? `listening` is also true when something holds the socket and resets or
// times out (for example a relay mid-shutdown or busy): a relay that still holds its socket must not lose it,
// and stopRelayDaemon must wait until the socket is truly closed before a restart spawns a replacement.
async function probeSocket(socketPath, timeoutMs) {
  try {
    const res = await relayRequest(socketPath, { path: '/health', timeoutMs });
    const isRelay = res.ok && res.data?.mode === RELAY_MODE;
    return { listening: true, isRelay, health: isRelay ? res.data : null };
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ECONNREFUSED' || err?.code === 'ENOTSOCK') {
      return { listening: false, isRelay: false, health: null, code: err.code };
    }
    return { listening: true, isRelay: false, health: null, code: err?.code || null };
  }
}

/** Is the relay of this folder running? { running: true, health, socketPath } or { running: false, socketPath }. */
export async function probeRelayDaemon({ home, env, dataDir, socketPath, timeoutMs = 1500 } = {}) {
  const sock = socketPath || relaySocketPath({ home, env, dataDir });
  const probe = await probeSocket(sock, timeoutMs);
  return probe.isRelay ? { running: true, health: probe.health, socketPath: sock } : { running: false, socketPath: sock };
}

// A stale pid file can now identify another process. Require an open socket
// descriptor in that process before using the signal fallback.
async function holdsRelaySocket(pid, socketPath) {
  try {
    if (process.platform === 'linux') {
      const table = await readFile('/proc/net/unix', 'utf8');
      const inodes = new Set(table.split('\n').map((line) => line.match(/^\S+(?:\s+\S+){5}\s+(\d+)\s+(.+)$/))
        .filter((row) => row && row[2] === socketPath).map((row) => `socket:[${row[1]}]`));
      for (const fd of await readdir(`/proc/${pid}/fd`)) {
        if (inodes.has(await readlink(`/proc/${pid}/fd/${fd}`).catch(() => ''))) return true;
      }
    } else if (process.platform === 'darwin') {
      const files = execFileSync('/usr/sbin/lsof', ['-nP', '-a', '-p', String(pid), '-U', '-Fn'], { encoding: 'utf8', timeout: 1500 });
      const names = files.split('\n');
      return names.includes('n' + socketPath) || names.includes('n' + await realpath(socketPath));
    }
  } catch { /* No verifiable owner. */ }
  return false;
}

async function readPidFile(dir) {
  try {
    const parsed = JSON.parse(await readFile(path.join(dir, RELAY_PID_FILE), 'utf8'));
    return isPlainObject(parsed) && Number.isInteger(parsed.pid) && parsed.pid > 0 ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Stops the relay: asks it over the socket, then waits until the socket is quiet. A relay that holds its
 * socket and does not stop gets SIGTERM. Returns { stopped, wasRunning, method, socketPath }.
 */
export async function stopRelayDaemon({ home, env, dataDir, socketPath, timeoutMs = 5000 } = {}) {
  const sock = socketPath || relaySocketPath({ home, env, dataDir });
  const dir = path.resolve(dataDir || defaultRelayDir({ home, env }));
  const deadline = Date.now() + Math.max(500, Number(timeoutMs) || 5000);
  const first = await probeSocket(sock, 1500);
  if (!first.listening) return { stopped: false, wasRunning: false, method: null, socketPath: sock };
  let pid = Number.isInteger(first.health?.pid) ? first.health.pid : null;
  const quiet = async (until) => {
    while (Date.now() < until) {
      if (!(await probeSocket(sock, 500)).listening) return true;
      await sleep(100);
    }
    return !(await probeSocket(sock, 500)).listening;
  };
  if (first.isRelay) {
    await relayRequest(sock, { method: 'POST', path: '/shutdown', body: {}, timeoutMs: 3000 }).catch(() => {});
    // Half of the time for a clean stop; the rest for a signal.
    if (await quiet(Math.max(Date.now() + 250, deadline - Math.floor((deadline - Date.now()) / 2)))) {
      return { stopped: true, wasRunning: true, method: 'shutdown', socketPath: sock };
    }
  }
  // Only a program that still holds this socket gets a signal, and only the one that the relay itself named.
  if (!pid) {
    const saved = await readPidFile(dir);
    if (saved && saved.socketPath === sock) pid = saved.pid;
  }
  if (pid && pid !== process.pid && await holdsRelaySocket(pid, sock)) {
    try {
      process.kill(pid, 'SIGTERM');
    } catch {
      // It stopped in the meantime, or it is not this user's process.
    }
    if (await quiet(Math.max(Date.now() + 500, deadline))) {
      return { stopped: true, wasRunning: true, method: 'sigterm', socketPath: sock };
    }
  }
  return { stopped: await quiet(Date.now()), wasRunning: true, method: null, socketPath: sock };
}

// ---------------------------------------------------------------------------------------------------------
// The relay itself
// ---------------------------------------------------------------------------------------------------------

// Loop asks through LoopConnectClient for stores that only a full Loop has. The relay has none of them: no
// skills, no notes, no approval rules of its own, no activity list and no page to refresh.
const NO_SKILLS = Object.freeze({
  list: async () => [],
  listSkillManifestFiles: async () => null,
  readSkillFile: async () => null,
});
const NO_MEMORY = Object.freeze({ list: async () => [] });
const NO_POLICIES = Object.freeze({ get: async () => ({ connections: {}, tools: {} }) });
const NO_ACTIVITY = Object.freeze({ record() {}, log() {}, list: async () => [] });
const NO_APPROVALS = Object.freeze({ list: async () => [], pending: () => [] });

class RelayConnectClient extends LoopConnectClient {
  // No key file for the `loop` command: the socket of the relay is the proof that the caller is this user.
  async localCliKey() {
    return '';
  }

  // Also ends the poll that is open and the publish that waits, so that a new pairing starts clean.
  async unlink() {
    const loop = this._relayLoopPromise;
    const out = await super.unlink();
    clearTimeout(this.catalogTimer);
    this.catalogTimer = null;
    this._catalogSent = null;
    if (loop) await Promise.race([loop.catch(() => {}), sleep(6000)]);
    return out;
  }
}

async function acquireStartLock(dataDir) {
  const file = path.join(dataDir, RELAY_LOCK_FILE);
  const deadline = Date.now() + 5000;
  for (;;) {
    try {
      const handle = await open(file, 'wx', 0o600);
      let ownStat = null;
      try {
        await handle.writeFile(String(process.pid), 'utf8');
        ownStat = await handle.stat();
      } finally {
        await handle.close();
      }
      return async () => {
        const cur = await lstat(file).catch(() => null);
        if (cur && ownStat && cur.dev === ownStat.dev && cur.ino === ownStat.ino) {
          await unlink(file).catch(() => {});
        }
      };
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
    }
    const st = await lstat(file).catch((err) => { if (err.code !== 'ENOENT') throw err; });
    if (!st) continue;
    if (!st.isFile()) throw new RelayError('The relay lock is not a regular file.', 409, 'RELAY_LOCK_UNSAFE');
    const holder = Number((await readFile(file, 'utf8').catch(() => '')).trim());
    const age = Date.now() - st.mtimeMs;
    const known = Number.isInteger(holder) && holder > 0;
    // A lock of a start that stopped: its process is gone, or it is older than any start.
    // Move aside atomically before unlinking so concurrent stale-lock cleaners cannot unlink a newly acquired lock.
    if (known ? !isProcessAlive(holder) || age > 30_000 : age > 2000) {
      const tmp = `${file}.stale-${process.pid}-${randomBytes(6).toString('hex')}`;
      const cur = await lstat(file).catch(() => null);
      if (cur && cur.dev === st.dev && cur.ino === st.ino) {
        const moved = await rename(file, tmp).then(() => true, () => false);
        if (moved) await unlink(tmp).catch(() => {});
      }
      continue;
    }
    if (Date.now() >= deadline) {
      throw new RelayError('A Loop relay starts for this folder now.', 409, 'RELAY_ALREADY_RUNNING', { dataDir });
    }
    await sleep(50);
  }
}

function listenOn(server, socketPath) {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      server.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    // The socket file is made by this call. With this mask only this user can open it from the first moment.
    // (A worker thread cannot set the mask: the chmod after the start then closes the socket to other users.)
    let before = null;
    if (!isWindows) {
      try {
        before = process.umask(0o177);
      } catch {
        before = null;
      }
    }
    try {
      server.listen({ path: socketPath });
    } finally {
      if (before !== null) process.umask(before);
    }
  });
}

// Takes the socket for this process. A relay that runs keeps its socket; only a socket file that nothing
// listens on (a relay that stopped without cleanup) is removed.
async function claimSocket(server, { dataDir, socketPath }) {
  const release = await acquireStartLock(dataDir);
  try {
    const running = (probe) => new RelayError(
      `A Loop relay already runs on ${socketPath}${probe.health?.pid ? ` (process ${probe.health.pid})` : ''}.`,
      409,
      'RELAY_ALREADY_RUNNING',
      { socketPath, ...(probe.health?.pid ? { pid: probe.health.pid } : {}) },
    );
    if (isWindows) {
      const probe = await probeSocket(socketPath, 1500);
      if (probe.listening) throw running(probe);
    } else {
      const st = await lstat(socketPath).catch(() => null);
      if (st) {
        if (!st.isSocket()) {
          throw new RelayError(`${socketPath} is a file that the relay did not make. Give a different socket path.`, 409, 'RELAY_SOCKET_PATH_IN_USE', { socketPath });
        }
        const probe = await probeSocket(socketPath, 1500);
        if (probe.listening) throw running(probe);
        if (probe.code !== 'ENOENT') {
          if (probe.code !== 'ECONNREFUSED') throw running(probe);
          const stale = await lstat(socketPath).catch(() => null);
          if (stale) {
            if (stale.dev !== st.dev || stale.ino !== st.ino || !stale.isSocket()) throw running(probe);
            await unlink(socketPath).catch((err) => {
              if (err?.code !== 'ENOENT') throw err;
            });
          }
        }
      } else {
        await mkdir(path.dirname(socketPath), { recursive: true });
      }
    }
    try {
      await listenOn(server, socketPath);
    } catch (err) {
      if (err?.code === 'EADDRINUSE') {
        throw new RelayError(`A Loop relay already runs on ${socketPath}.`, 409, 'RELAY_ALREADY_RUNNING', { socketPath });
      }
      throw err;
    }
    let ownSocketStat = null;
    try {
      if (!isWindows) {
        await chmod(socketPath, 0o600);
        ownSocketStat = await lstat(socketPath).catch(() => null);
      }
      await atomicWriteFile(
        path.join(dataDir, RELAY_PID_FILE),
        `${JSON.stringify({ pid: process.pid, socketPath, startedAt: new Date().toISOString() }, null, 2)}\n`,
        { mode: 0o600 },
      );
      return ownSocketStat;
    } catch (err) {
      await new Promise((resolve) => server.close(() => resolve()));
      throw err;
    }
  } finally {
    await release();
  }
}

function sendJson(res, status, body) {
  if (res.headersSent || res.destroyed) return;
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    'Cache-Control': 'no-store',
    Connection: 'close',
  });
  res.end(text);
}

function readJsonBody(req, { timeoutMs = BODY_READ_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };
    const timer = setTimeout(() => {
      req.destroy();
      finish(reject, new RelayError('The request body timed out.', 408, 'BODY_TIMEOUT'));
    }, timeoutMs);
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        finish(reject, new RelayError('The request is too large.', 413, 'BODY_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('error', (err) => finish(reject, err));
    req.on('aborted', () => finish(reject, new RelayError('The request was aborted.', 400, 'REQUEST_ABORTED')));
    req.on('end', () => {
      if (settled) return;
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) return finish(resolve, {});
      try {
        const parsed = JSON.parse(text);
        if (!isPlainObject(parsed)) throw new Error('not an object');
        finish(resolve, parsed);
      } catch {
        finish(reject, new RelayError('The request body is not a JSON object.', 400, 'INVALID_JSON'));
      }
    });
  });
}

function errorAnswer(err) {
  if (err instanceof LoopConnectError || err instanceof ToolSetupError) {
    return { status: err.status || 400, body: { error: err.publicMessage || err.message, ...(err.code ? { code: err.code } : {}) } };
  }
  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  return {
    status,
    body: { error: err?.message || 'The relay could not do this.', code: typeof err?.code === 'string' && err.code ? err.code : status === 500 ? 'RELAY_ERROR' : 'BAD_REQUEST' },
  };
}

/**
 * Starts the thin relay of this computer.
 *
 * Options: { dataDir, home, env, socketPath, fetchImpl, allowLoopbackHttp, relayPollWaitMs, installerHome,
 * installerPlatform, installerEnv }. Tests can also give `vaultOptions` (lib/vault.mjs) and `syncOnStart: false`.
 *
 * Returns { mode, pid, dataDir, socketPath, store, vault, pool, localConnect, server, close(), closed }. It
 * throws a RelayError with code RELAY_ALREADY_RUNNING when a relay already holds the socket.
 */
export async function startRelayDaemon(opts = {}) {
  const env = opts.env || process.env;
  const home = opts.home || os.homedir();
  const dataDir = path.resolve(opts.dataDir || defaultRelayDir({ home, env }));
  await prepareRelayDir(dataDir);
  let windowsPipeToken = '';
  if (isWindows) {
    const auth = await ensureWindowsPipeAuth(dataDir);
    windowsPipeToken = auth.token;
  }
  const socketPath = opts.socketPath || relaySocketPath({ home, env, dataDir });
  if (isWindows ? !/^\\\\\.\\pipe\\[^\\]+$/i.test(socketPath) : !path.isAbsolute(socketPath) || Buffer.byteLength(socketPath) > 103) {
    throw new RelayError('Give an absolute local socket path that fits the platform.', 400, 'INVALID_RELAY_SOCKET');
  }
  if (isWindows && windowsPipeToken) {
    windowsPipeTokensByPath.set(socketPath, windowsPipeToken);
  }
  if (!isWindows) {
    const sockDir = path.dirname(socketPath);
    if (sockDir !== dataDir) await prepareRelayDir(sockDir);
    const parent = await lstat(sockDir);
    if (!parent.isDirectory() || parent.uid !== process.getuid() || (parent.mode & 0o077) !== 0) {
      throw new RelayError('Choose a socket in a directory only you can access (mode 0700).', 403, 'RELAY_SOCKET_DIR_UNSAFE');
    }
  }

  let route = null;
  let failStart = null;
  const ready = new Promise((resolve, reject) => {
    route = resolve;
    failStart = reject;
  });
  ready.catch(() => {});
  let closing = null;
  const server = http.createServer((req, res) => {
    if (closing) {
      sendJson(res, 503, { error: 'The relay stops now.', code: 'RELAY_CLOSING' });
      return;
    }
    ready.then(
      (handle) => handle(req, res),
      () => sendJson(res, 503, { error: 'The relay did not start.', code: 'RELAY_NOT_READY' }),
    );
  });
  server.on('connection', (sock) => {
    if (closing) sock.destroy();
  });
  server.on('clientError', (_err, socket) => socket.destroy());
  // The socket first: a second relay for the same folder stops here, before it reads the pairing or polls.
  const ownSocketStat = await claimSocket(server, { dataDir, socketPath });

  let store = null;
  let vault = null;
  let pool = null;
  let localConnect = null;
  let markClosed = null;
  const closed = new Promise((resolve) => {
    markClosed = resolve;
  });
  const background = new Set();
  const track = (promise) => {
    const tracked = Promise.resolve(promise).catch(() => {});
    background.add(tracked);
    tracked.finally(() => background.delete(tracked));
    return tracked;
  };
  // One change of the shared tools at a time: two requests for the same name make one tool, not two.
  const oneChange = createWriteQueue();

  const close = () => {
    if (closing) return closing;
    closing = (async () => {
      if (localConnect) await localConnect.close().catch(() => {});
      // Drain in-flight state mutations before tearing down the pool and server.
      await Promise.race([oneChange(() => {}), sleep(5000)]).catch(() => {});
      // Close the pool before awaiting background syncs so hanging child processes abort promptly.
      if (pool) await pool.close().catch(() => {});
      await Promise.race([Promise.allSettled([...background]), sleep(5000)]);
      const saved = await readPidFile(dataDir);
      if (saved && saved.pid === process.pid && saved.socketPath === socketPath) {
        await unlink(path.join(dataDir, RELAY_PID_FILE)).catch(() => {});
      }
      // Closing the server removes its socket file while the socket is still this process's.
      await new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
      if (!isWindows && ownSocketStat) {
        const sockStat = await lstat(socketPath).catch(() => null);
        if (sockStat?.isSocket() && sockStat.dev === ownSocketStat.dev && sockStat.ino === ownSocketStat.ino) {
          await unlink(socketPath).catch(() => {});
        }
      }
      markClosed();
    })();
    return closing;
  };

  try {
    // Thin relay daemon keeps only JSON files in its folder (no workspace.db).
    store = new LoopStore(dataDir, { ledger: false });
    // Never the Vault of a hosted Loop: this is the Vault of one computer, with its key in a file of this folder
    // (or where LOOP_VAULT_KEYSTORE / LOOP_VAULT_KEK of this user say).
    vault = new Vault(dataDir, { hosted: false, env, ...(isPlainObject(opts.vaultOptions) ? opts.vaultOptions : {}) });
    const toolSetupStore = new ToolSetupStore(dataDir);
    const localInstallStore = new LocalInstallStore(dataDir);
    pool = new ConnectionPool(store, vault, {
      selfIdentity: relaySelfIdentity,
      // Each account that runs on this computer is in the catalog that Loop gets (lib/loop-connect.mjs).
      onSync: (updated) => {
        if (updated && !closing) localConnect?.scheduleCatalog();
      },
    });

    const installerOpts = {
      home: opts.installerHome ?? opts.home,
      platform: opts.installerPlatform,
      env: opts.installerEnv,
    };
    // Loaded only when Loop asks for one of these jobs: the relay starts without them.
    let installer = null;
    const loadInstaller = () => (installer ||= import('./agent-installer.mjs'));
    let importJobs = null;
    const loadImportJobs = () => (importJobs ||= import('./connect-computer-jobs.mjs').then(({ computerImportJobs }) => computerImportJobs({
      store,
      vault,
      pool,
      // The relay has no port and no stdio entry of its own that an agent could name.
      resolvePort: () => null,
      stdioPath: null,
      getOutboundPolicy: () => pool.outboundPolicy,
      track,
      home: installerOpts.home,
      platform: installerOpts.platform,
      env: installerOpts.env,
    })));

    const connectContext = {
      dataDir,
      personal: false,
      store,
      vault,
      pool,
      toolSetupStore,
      localInstallStore,
      skillStore: NO_SKILLS,
      memoryStore: NO_MEMORY,
      policyStore: NO_POLICIES,
      activity: NO_ACTIVITY,
      approvalQueue: NO_APPROVALS,
      broadcast: () => {},
      installAgent: async (target, config) => (await loadInstaller()).installLoopIntoAgent(target, { ...config, ...installerOpts }),
      detectAgents: async (config = {}) => (await loadInstaller()).detectInstallableAgents({ ...config, ...installerOpts }),
      importFromAgents: {
        scan: async (payload) => (await loadImportJobs()).scan(payload),
        apply: async (payload) => (await loadImportJobs()).apply(payload),
      },
    };
    localConnect = new RelayConnectClient(connectContext, {
      fetchImpl: opts.fetchImpl || fetch,
      allowLoopbackHttp: Boolean(opts.allowLoopbackHttp || env.LOOP_ALLOW_INSECURE_CONNECT === '1'),
      ...(opts.relayPollWaitMs !== undefined ? { relayPollWaitMs: opts.relayPollWaitMs } : {}),
      env,
    });
    await localConnect.startIfLinked();
    if (opts.syncOnStart !== false) {
      // A tool whose list is old (or was never read) is read again in the background.
      for (const conn of await store.list()) {
        if (runsThroughLoop(conn) && needsAutoSync(conn)) track(pool.sync(conn.id));
      }
    }
  } catch (err) {
    failStart(err);
    await close();
    throw err;
  }

  const statusOrNull = () => localConnect.getStatus().catch(() => null);
  const isLinked = async () => Boolean((await statusOrNull())?.linked);
  // The answer for "did Loop get the new list?": { synced } and, when not, why.
  async function publishIfLinked() {
    if (!(await isLinked())) return { synced: false };
    try {
      await localConnect.syncNow({ force: true });
      return { synced: true };
    } catch (err) {
      return { synced: false, syncError: err?.publicMessage || err?.message || 'Loop did not take the list.' };
    }
  }

  // One shared tool, as the `loop` command shows it. No environment and no header: a key never leaves here.
  async function toolRow(conn) {
    const isCli = conn.command === CLI_TOOL_COMMAND;
    let cli = null;
    if (isCli) {
      try {
        cli = parseCliToolArgs(conn.args);
      } catch {
        cli = null;
      }
    }
    const program = cli?.program || null;
    let resolvedPath = typeof conn.programPath === 'string' && conn.programPath ? conn.programPath : null;
    if (!resolvedPath && program) {
      resolvedPath = path.isAbsolute(program) ? program : await findProgram(program, { PATH: env?.PATH || '' }).catch(() => null);
    }
    const transport = String(conn.transport || (conn.command ? 'stdio' : 'http')).toLowerCase();
    return {
      id: conn.id,
      name: conn.name,
      kind: isCli ? 'cli' : 'mcp',
      transport,
      command: transport === 'stdio' ? conn.command || null : null,
      program,
      resolvedPath,
      allow: cli ? cli.allow.map((words) => words.join(' ')) : [],
      ...(cli ? { timeoutS: cli.timeoutS, maxOutputBytes: cli.maxOutputBytes, fixedArgs: cli.fixedArgs } : {}),
      remoteAccess: defaultRemoteAccessFor(conn),
      description: conn.description || '',
      enabled: conn.enabled !== false,
      toolCount: Array.isArray(conn.tools) ? conn.tools.length : 0,
      lastSyncAt: conn.lastSyncAt || null,
      lastError: conn.lastError || null,
    };
  }
  const sharedConnections = async () => (await store.list()).filter(runsThroughLoop);

  async function shareCli(body) {
    if (body.expectedPairing) {
      const state = await localConnect.getStatus();
      if (!state.linked || state.deviceId !== body.expectedPairing.deviceId || state.cloudUrl !== body.expectedPairing.cloudUrl) {
        throw new RelayError('The computer pairing changed during approval. Nothing was shared.', 409, 'PAIRING_CHANGED');
      }
    }
    const spec = await validateCliShareSpec(body, { env });
    if (body.expectedRealPath && body.expectedRealPath !== spec.realPath) {
      throw new RelayError('The executable changed during approval. Nothing was shared.', 409, 'SHARE_CHANGED');
    }
    const wanted = spec.name.toLowerCase();
    const existing = (await store.list()).find((conn) => conn.command === CLI_TOOL_COMMAND && String(conn.name || '').toLowerCase() === wanted) || null;
    let existingProgram = '';
    if (existing) {
      try {
        existingProgram = parseCliToolArgs(existing.args).program;
      } catch {
        existingProgram = '';
      }
    }
    const existingHasEnv = Boolean(existing?.env && typeof existing.env === 'object' && Object.keys(existing.env).length > 0);
    const existingPath = typeof existing?.programPath === 'string' ? existing.programPath : '';
    const executableChanged = Boolean(
      existing && (
        (existingPath && existingPath !== spec.resolvedPath) ||
        (existingProgram && existingProgram !== spec.program && existingProgram !== spec.resolvedPath)
      ),
    );
    const pinnedArgs = [...spec.cliArgs];
    if (pinnedArgs[0] === '--program') pinnedArgs[1] = spec.resolvedPath;
    const settings = {
      args: pinnedArgs,
      description: spec.description,
      remoteAccess: spec.remoteAccess,
      enabled: true,
      programPath: spec.resolvedPath,
      cwd: os.homedir(),
      ...(!existing || executableChanged || existingHasEnv ? { env: {} } : {}),
    };
    let entry;
    if (existing) {
      entry = await store.update(existing.id, settings);
      // The program that runs now has the old settings: the next start has the new ones.
      await pool.invalidate(existing.id).catch(() => {});
    } else {
      entry = await store.add({ name: spec.name, transport: 'stdio', command: CLI_TOOL_COMMAND, ...settings });
    }
    if (!entry) throw new RelayError('Loop could not save this tool.', 500, 'RELAY_ERROR');

    // Start it one time and read its tools: a tool that does not start is not shared.
    let synced = null;
    let launchError = '';
    try {
      synced = await pool.sync(entry.id);
      if (!synced || synced.lastError || !Array.isArray(synced.tools) || synced.tools.length === 0) {
        launchError = synced?.lastError || 'The program started, but it gave no tool.';
      }
    } catch (err) {
      launchError = err?.message || 'The program did not start.';
    }
    if (launchError) {
      await pool.invalidate(entry.id).catch(() => {});
      if (existing) {
        await store.restoreConnectionSnapshot(existing).catch(() => {});
        track(pool.sync(existing.id));
      } else {
        await store.remove(entry.id).catch(() => {});
      }
      throw new RelayError(
        `Loop could not start "${spec.name}": ${String(launchError).slice(0, 400)} ${existing ? 'The tool keeps its old settings.' : 'Nothing was shared.'}`,
        422,
        'CLI_LAUNCH_FAILED',
      );
    }
    let remoteAccessSyncError = '';
    const linkedNow = await isLinked();
    if (existing && linkedNow && spec.remoteAccess !== defaultRemoteAccessFor(existing)) {
      try {
        await localConnect.setLocalRemoteAccess(entry.id, spec.remoteAccess);
      } catch (err) {
        remoteAccessSyncError = err?.publicMessage || err?.message || 'Loop did not update remote access.';
      }
    }
    const published = await publishIfLinked();
    const syncOutcome = remoteAccessSyncError
      ? { synced: false, syncError: published.syncError || remoteAccessSyncError }
      : published;
    return {
      ok: true,
      connection: await toolRow(synced),
      tools: synced.tools.map((tool) => ({ name: tool.name, ...(tool.title ? { title: tool.title } : {}), description: tool.description || '' })),
      ...syncOutcome,
    };
  }

  async function removeTool(id) {
    const conn = /^[a-z0-9_]{1,64}$/.test(id) ? await store.get(id) : null;
    if (!conn) throw new RelayError('This computer shares no tool with that id.', 404, 'NOT_FOUND');
    await pool.invalidate(conn.id).catch(() => {});
    await store.remove(conn.id, { dropJobDefaults: true });
    return { ok: true, removed: conn.id, ...(await publishIfLinked()) };
  }

  const KNOWN_PATHS = new Map([
    ['/health', ['GET']],
    ['/status', ['GET']],
    ['/pair-info', ['GET']],
    ['/link', ['POST']],
    ['/complete-link', ['POST']],
    ['/device-grant', ['POST']],
    ['/unlink', ['POST']],
    ['/tools', ['GET']],
    ['/share-cli', ['POST']],
    ['/shutdown', ['POST']],
  ]);

  async function handle(req, res) {
    try {
      if (closing) return sendJson(res, 503, { error: 'The relay stops now.', code: 'RELAY_CLOSING' });
      if (isWindows) {
        const given = Buffer.from(String(req.headers[WINDOWS_PIPE_TOKEN_HEADER] || ''), 'utf8');
        const expected = Buffer.from(windowsPipeToken, 'utf8');
        if (!expected.length || given.length !== expected.length || !timingSafeEqual(given, expected)) {
          return sendJson(res, 401, { error: 'Unauthorized relay request.', code: 'RELAY_UNAUTHORIZED' });
        }
      }
      const method = String(req.method || 'GET').toUpperCase();
      let pathname = '/';
      try {
        pathname = new URL(req.url || '/', 'http://loop-relay').pathname;
      } catch {
        return sendJson(res, 400, { error: 'Bad request path.', code: 'BAD_REQUEST' });
      }
      const toolMatch = /^\/tools\/([^/]+)$/.exec(pathname);
      const allowed = toolMatch ? ['DELETE'] : KNOWN_PATHS.get(pathname);
      if (!allowed) return sendJson(res, 404, { error: 'Not found.', code: 'NOT_FOUND' });
      if (!allowed.includes(method)) {
        res.setHeader('Allow', allowed.join(', '));
        return sendJson(res, 405, { error: 'Method not allowed.', code: 'METHOD_NOT_ALLOWED' });
      }

      if (pathname === '/health') {
        const status = await statusOrNull();
        return sendJson(res, 200, {
          ok: true,
          mode: RELAY_MODE,
          pid: process.pid,
          dataDir,
          socketPath,
          linked: Boolean(status?.linked),
          cloudUrl: status?.cloudUrl || null,
          deviceId: status?.deviceId || null,
          deviceName: status?.deviceName || null,
        });
      }
      if (pathname === '/status') {
        return sendJson(res, 200, {
          ...(await localConnect.getStatus()),
          mode: RELAY_MODE,
          pid: process.pid,
          socketPath,
          // How many tools this computer shares (the rows of GET /tools).
          toolCount: (await sharedConnections()).length,
        });
      }
      if (pathname === '/pair-info') return sendJson(res, 200, await localConnect.getPairInfo());
      if (pathname === '/tools') {
        return sendJson(res, 200, { ok: true, tools: await Promise.all((await sharedConnections()).map(toolRow)) });
      }
      if (toolMatch) {
        let id = '';
        try {
          id = decodeURIComponent(toolMatch[1]);
        } catch {
          id = '';
        }
        return sendJson(res, 200, await oneChange(() => removeTool(id)));
      }

      const body = await readJsonBody(req);
      if (pathname === '/link') {
        if (typeof body.code !== 'string' || !body.code.trim()) {
          throw new RelayError('Give the pairing code.', 400, 'CODE_REQUIRED');
        }
        return sendJson(res, 200, await oneChange(async () => {
          const cur = await localConnect.getStatus();
          if (cur.linked && cur.cloudUrl) {
            let requestedOrigin = '';
            try {
              requestedOrigin = new URL(String(body.cloudUrl || 'https://useloop.sh').trim()).origin;
            } catch {
              requestedOrigin = '';
            }
            if (requestedOrigin && requestedOrigin !== cur.cloudUrl) {
              throw new RelayError(
                `This computer is already paired with ${cur.cloudUrl}. Unlink it first before pairing with ${requestedOrigin}.`,
                409,
                'ALREADY_LINKED',
              );
            }
          }
          return localConnect.link({ cloudUrl: body.cloudUrl, code: body.code.trim(), deviceName: body.deviceName });
        }));
      }
      if (pathname === '/complete-link') return sendJson(res, 200, await oneChange(() => localConnect.completeLink(body)));
      if (pathname === '/device-grant') return sendJson(res, 200, await localConnect.startDeviceGrant(body));
      if (pathname === '/unlink') {
        await oneChange(() => localConnect.unlink());
        return sendJson(res, 200, { ok: true, unlinked: true });
      }
      if (pathname === '/share-cli') return sendJson(res, 200, await oneChange(() => shareCli(body)));
      if (pathname === '/shutdown') {
        res.once('finish', () => setImmediate(() => close()));
        return sendJson(res, 200, { ok: true });
      }
      return sendJson(res, 404, { error: 'Not found.', code: 'NOT_FOUND' });
    } catch (err) {
      const { status, body } = errorAnswer(err);
      return sendJson(res, status, body);
    }
  }
  route(handle);

  return { mode: RELAY_MODE, pid: process.pid, dataDir, socketPath, store, vault, pool, localConnect, server, close, closed };
}
