// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A command-line program as a Loop Connection (the "CLI tool").
//
// A Connection with `command: "loop-cli-tool"` starts lib/cli-tool-server.mjs, a small MCP server that
// runs ONE program, given by `--program`, with the arguments of each call. Why this and not a
// terminal command such as `loop run --secret KEY -- acme ...`:
//
// - The program is fixed in the settings of the Connection. The owner approves the program, its fixed
//   arguments and its keys one time, and again when an agent changes them (a local program always asks
//   the owner, see "add_local" in lib/mcp-server.mjs). An agent cannot run another program with the key.
// - The key goes from the Vault into the environment of that program only (Connection `env` with
//   {{vault:KEY}}). The agent never has it, and Loop hides it in the output.
// - Each call goes through loop__run: the owner's approval rules, the activity list and the limits
//   apply. A terminal command would run outside all of them, for any process that can start it.
// - It runs only where Loop may start local programs: never for another person on a shared server.
//
// What stays weaker than a web API Connection: the program can send the key wherever its own
// arguments let it. The tool says that it can delete data (destructiveHint), so an owner who sets such
// tools to "Always ask" is asked before each call, and `--allow` can limit the commands that an agent
// may give. A shell or an interpreter as the program (bash, node -e) gives the agent any command.
//
// No shell: the arguments go to the program as they are, so quotes, pipes, $VARS and * do nothing.
// Loop hides each whole key and its base64, URL-encoded and JSON forms, not a part of a key that the
// program itself prints.

import { spawn } from 'node:child_process';
import { constants as fsConstants } from 'node:fs';
import { access, realpath, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { MASK, maxEncodedSecretBytes, secretMatcher } from './secret-refs.mjs';

export const CLI_TOOL_COMMAND = 'loop-cli-tool';
export const CLI_TOOL_SERVER = fileURLToPath(new URL('./cli-tool-server.mjs', import.meta.url));

export const DEFAULT_TIMEOUT_S = 60;
// Loop stops a tool call after 240 seconds (TOOL_CALL_TIMEOUT_MS in lib/mcp-client.mjs). The CLI tool
// stops the program before that, so that the agent still gets its output.
export const MAX_TIMEOUT_S = 230;
// The MCP stdio transport refuses a message over 10 MiB and then closes the Connection. One answer holds
// the output and a quarter of it for errors, and JSON can make text up to 6 times longer (\u0001).
export const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024;
export const MAX_OUTPUT_BYTES = 1024 * 1024;
export const MAX_ARGS = 256;
export const MAX_ARG_CHARS = 32 * 1024;
export const MAX_ALL_ARGS_CHARS = 256 * 1024;
export const MAX_INPUT_CHARS = 1024 * 1024;
export const MAX_CLI_ALLOW = 32;
export const MAX_ALLOW_CHARS = 120;
export const MAX_NAME_CHARS = 60;
export const MAX_PROGRAM_CHARS = 512;
export const SHARE_WHITESPACE_RE = /\s+/g;
export const WINDOWS_UNC_PATH_RE = /^\\\\[^\\]+\\[^\\]+\\/;
const KILL_GRACE_MS = 2000;
// When the program ended but a program that it started still holds its output open, Loop stops reading.
const EXIT_GRACE_MS = 2000;

function usage(message) {
  return Object.assign(new Error(message), { code: 'CLI_TOOL_USAGE' });
}

/**
 * The program for a Connection's command: Loop's own CLI tool server, or the command itself.
 * `programPath` is the full path that Loop found for the program when the Connection was saved
 * (lib/connection-admission.mjs). Only Loop adds `--resolved`: the saved arguments cannot hold it.
 */
export function stdioLaunch(command, args, { programPath = null, realPath = null } = {}) {
  if (command === CLI_TOOL_COMMAND) {
    const pinned = typeof programPath === 'string' && programPath ? ['--resolved', programPath] : [];
    const pinnedReal = typeof realPath === 'string' && realPath ? ['--real-path', realPath] : [];
    return { command: process.execPath, args: [CLI_TOOL_SERVER, ...pinned, ...pinnedReal, ...args] };
  }
  return { command, args };
}

export const UNSAFE_SHARE_TEXT = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;

export function isWindowsUncPath(value) {
  const text = String(value || '').trim();
  return WINDOWS_UNC_PATH_RE.test(text) || /^\\\\[?.]\\/.test(text);
}

const hasControl = (text) => /[\u0000-\u001f\u007f]/.test(text);

// Shells, script interpreters, command launchers, package runners, and Loop's own CLIs. As the program of a CLI
// tool, each one would let an agent run arbitrary commands with the keys of the tool ("bash -c ...", "node -e ...",
// "env other-program ..."). Loop checks the name of the file, in any letter case, without .exe, ABI/build tags, or version.
export const BLOCKED_CLI_PROGRAMS = Object.freeze(new Set([
  'sh', 'bash', 'zsh', 'fish', 'dash', 'csh', 'tcsh', 'ksh', 'ash', 'mksh', 'yash', 'busybox',
  'rbash', 'rksh', 'nu', 'nushell', 'elvish', 'xonsh', 'toybox',
  'cmd', 'powershell', 'powershell_ise', 'pwsh', 'cscript', 'wscript', 'mshta', 'rundll32', 'wsl', 'forfiles',
  'node', 'nodejs', 'deno', 'bun', 'npx', 'bunx', 'npm', 'pnpm', 'yarn', 'tsx', 'ts-node',
  'python', 'pythonw', 'py', 'pypy', 'ipython', 'micropython', 'uv', 'uvx', 'pipx', 'pip',
  'ruby', 'irb', 'perl', 'php', 'lua', 'luajit', 'tclsh', 'wish', 'osascript',
  'swift', 'java', 'jshell', 'groovy', 'rscript', 'julia', 'elixir', 'escript', 'runhaskell', 'ghci', 'guile', 'racket',
  'awk', 'gawk', 'mawk', 'nawk',
  'env', 'xargs', 'sudo', 'doas', 'su', 'pkexec', 'runuser', 'chroot',
  'nohup', 'nice', 'ionice', 'timeout', 'gtimeout', 'time', 'watch', 'setsid', 'stdbuf', 'script',
  'caffeinate', 'arch', 'xcrun', 'sandbox-exec', 'open', 'expect', 'parallel', 'find',
  'strace', 'ltrace', 'gdb', 'lldb',
  'loop', 'loop-relay',
]));

/** The name of a program as Loop checks it: "/usr/bin/Python3.11" -> "python", "C:\\x\\cmd.EXE" -> "cmd", "python3.13t-dbg" -> "python". */
export function cliProgramBaseName(program) {
  let base = (String(program || '').trim().split(/[\\/]/).pop() || '')
    .toLowerCase()
    .replace(/\.(?:exe|com|bat|cmd|ps1)$/, '');
  let prev;
  do {
    prev = base;
    base = base
      .replace(/[-_.](?:static|dbg|debug|bin|distrib|intel64|arm64|x86_64|amd64|i386|i686|universal2?|musl|gnu|real|orig|free-?threaded)$/, '')
      .replace(/(\d[\d.]*)[tdmu]{1,2}$/, '$1')
      .replace(/[-_.]?\d[\d.]*$/, '');
  } while (base !== prev);
  return base;
}

export const SHARE_REMOTE_ACCESS = Object.freeze(['local_only', 'ask_approval', 'remote_auto']);

/** An owner may narrow the computer's offer. An empty command list permits every command. */
export function withinSharePermissions(requested, approved) {
  if (!requested || !approved || typeof requested !== 'object' || typeof approved !== 'object') return false;
  const reqIdx = SHARE_REMOTE_ACCESS.indexOf(requested.remoteAccess);
  const appIdx = SHARE_REMOTE_ACCESS.indexOf(approved.remoteAccess);
  if (reqIdx < 0 || appIdx < 0 || appIdx > reqIdx) return false;
  if (!Array.isArray(requested.allow) || !Array.isArray(approved.allow)) return false;
  if (!requested.allow.length) return true;
  return approved.allow.length > 0 && approved.allow.every((command) =>
    typeof command === 'string' && requested.allow.some((prefix) => command === prefix || command.startsWith(prefix + ' ')));
}

/** Resolve again at startup and execution time because a package manager may retarget a CLI symlink. */
export async function checkedCliExecutable(file, { expectedRealPath = '' } = {}) {
  if (isWindowsUncPath(file)) {
    throw usage('The target of this CLI is not safe to share.');
  }
  const target = await realpath(file);
  if (UNSAFE_SHARE_TEXT.test(target) || isWindowsUncPath(target) || isBlockedCliProgram(target)) {
    throw usage('The target of this CLI is not safe to share.');
  }
  if (expectedRealPath && target !== expectedRealPath) {
    throw usage('The target of this CLI changed since it was approved.');
  }
  return target;
}

/** True when the program is a shell or an interpreter (BLOCKED_CLI_PROGRAMS). */
export function isBlockedCliProgram(program) {
  return BLOCKED_CLI_PROGRAMS.has(cliProgramBaseName(program));
}

/**
 * The settings of the CLI tool server, from the `args` of its Connection:
 *   --program <name or full path>   the one program that it runs (required)
 *   --allow "<words>"               (repeatable) the arguments of a call must start with these words
 *   --timeout <seconds>             the longest time for one call (1 to 230, default 60)
 *   --max-output <bytes>            the most output that it keeps (1024 to 1 MiB, default 256 KiB)
 *   -- <args>                       arguments that go before the arguments of every call
 */
export function parseCliToolArgs(argv, { launch = false } = {}) {
  const out = {
    program: '',
    resolved: '',
    ...(launch ? { realPath: '' } : {}),
    allow: [],
    timeoutS: DEFAULT_TIMEOUT_S,
    maxOutputBytes: DEFAULT_MAX_OUTPUT_BYTES,
    fixedArgs: [],
  };
  const list = Array.isArray(argv) ? argv.map(String) : [];
  for (let i = 0; i < list.length; i += 1) {
    const arg = list[i];
    if (arg === '--') {
      out.fixedArgs = list.slice(i + 1);
      break;
    }
    const value = () => {
      if (i + 1 >= list.length) throw usage(`${arg} needs a value.`);
      i += 1;
      return list[i];
    };
    if (arg === '--program') out.program = value().trim();
    // Loop adds these when it starts the server (stdioLaunch). A saved Connection cannot hold them: they would
    // name a file apart from --program, and the check of --program would not see that file.
    else if (arg === '--resolved' && launch) out.resolved = value().trim();
    else if (arg === '--real-path' && launch) out.realPath = value().trim();
    else if (arg === '--allow') {
      const words = value().trim().split(/\s+/).filter(Boolean);
      if (!words.length) throw usage('--allow needs one or more words, for example --allow "sandbox list".');
      out.allow.push(words);
    } else if (arg === '--timeout') {
      const s = Number(value());
      if (!Number.isInteger(s) || s < 1 || s > MAX_TIMEOUT_S) throw usage(`--timeout is a whole number of seconds from 1 to ${MAX_TIMEOUT_S}.`);
      out.timeoutS = s;
    } else if (arg === '--max-output') {
      const n = Number(value());
      if (!Number.isInteger(n) || n < 1024 || n > MAX_OUTPUT_BYTES) throw usage(`--max-output is a number of bytes from 1024 to ${MAX_OUTPUT_BYTES}.`);
      out.maxOutputBytes = n;
    } else throw usage(`Unknown setting "${arg}". Put the arguments of the program after "--".`);
  }
  if (!out.program) throw usage('Give the program with --program, for example --program acme.');
  if (hasControl(out.program)) throw usage('The program name has a control character.');
  if (isWindowsUncPath(out.program)) throw usage('Windows UNC paths are not allowed as the program.');
  if (isBlockedCliProgram(out.program)) {
    throw usage(
      `"${path.basename(out.program).slice(0, 60)}" is a shell or a script interpreter. As the program of a CLI tool it would let an agent run any command with the keys of the tool. Give the program itself, for example --program acme.`,
    );
  }
  if (out.resolved && (hasControl(out.resolved) || isWindowsUncPath(out.resolved) || isBlockedCliProgram(out.resolved))) {
    throw usage('The pinned executable path is not valid.');
  }
  if (out.realPath && (hasControl(out.realPath) || isWindowsUncPath(out.realPath) || isBlockedCliProgram(out.realPath))) {
    throw usage('The pinned real executable path is not valid.');
  }
  for (const fixed of out.fixedArgs) {
    if (fixed.includes('\u0000')) throw usage('An argument after "--" has a NUL character.');
  }
  return out;
}

const isWindows = process.platform === 'win32';

async function isRunnableFile(file, windows) {
  try {
    const st = await stat(file);
    if (!st.isFile()) return false;
    if (windows) return true;
    await access(file, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Folders that a terminal has in PATH and a background service does not. macOS launchd, systemd and cron
 * start Loop with PATH=/usr/bin:/bin:/usr/sbin:/sbin, so a program from Homebrew, npm, cargo or a version
 * manager is "not found" there. Loop looks in these folders after PATH. Each one is a fixed place of the
 * system or of this user; none is relative.
 */
export function standardProgramDirs({ platform = process.platform, home = os.homedir(), execPath = process.execPath } = {}) {
  if (platform === 'win32') return [];
  const p = path.posix;
  const dirs = ['/opt/homebrew/bin', '/usr/local/bin'];
  if (home && p.isAbsolute(home)) {
    for (const rel of ['.local/bin', '.cargo/bin', 'bin', '.bun/bin', '.deno/bin', 'go/bin', '.volta/bin', '.asdf/shims', '.local/share/mise/shims', '.nix-profile/bin']) {
      dirs.push(p.join(home, rel));
    }
  }
  dirs.push('/home/linuxbrew/.linuxbrew/bin', '/snap/bin', '/nix/var/nix/profiles/default/bin', '/run/current-system/sw/bin');
  // The Node.js that runs Loop: `node`, `npx` and the CLIs that npm installed with it (also under nvm or fnm).
  if (execPath && p.isAbsolute(execPath)) dirs.push(p.dirname(execPath));
  dirs.push('/usr/bin', '/bin', '/usr/sbin', '/sbin');
  return dirs;
}

/** The folders where Loop looks for a program: PATH first, then the standard folders. Each one once. */
export function programSearchDirs({ PATH = process.env.PATH || '', platform = process.platform, home, execPath } = {}) {
  const windows = platform === 'win32';
  const paths = windows ? path.win32 : path.posix;
  const seen = new Set();
  const out = [];
  for (const dir of [...String(PATH).split(windows ? ';' : ':'), ...standardProgramDirs({ platform, home, execPath })]) {
    if (!dir || !paths.isAbsolute(dir) || seen.has(dir)) continue; // A relative entry in PATH depends on the folder: never used.
    seen.add(dir);
    out.push(dir);
  }
  return out;
}

/**
 * The PATH for a program that Loop starts: the given PATH, then `extraDirs` (the folder of the program), then
 * the standard folders. A script that starts with `#!/usr/bin/env node` finds `node` with it under launchd.
 */
export function programPathEnv(PATH = process.env.PATH || '', { extraDirs = [], platform = process.platform, home, execPath } = {}) {
  if (platform === 'win32') return String(PATH);
  const have = String(PATH).split(':').filter(Boolean);
  const seen = new Set(have);
  const out = [...have];
  for (const dir of [...extraDirs, ...standardProgramDirs({ platform, home, execPath })]) {
    if (!dir || !path.posix.isAbsolute(dir) || seen.has(dir)) continue;
    seen.add(dir);
    out.push(dir);
  }
  return out.join(':');
}

/** The full path of a program that is given by its name, or null when it is not in the search folders. */
export async function findProgram(program, { PATH = process.env.PATH || '', platform = process.platform, home, execPath } = {}) {
  const windows = platform === 'win32';
  const paths = windows ? path.win32 : path.posix;
  const name = String(program || '').trim();
  if (!name || name.includes('/') || (windows && name.includes('\\'))) return null;
  const ext = paths.extname(name).toLowerCase();
  // Windows tries .com and then .exe for a name without an extension, and nothing else.
  const names = windows && !ext ? [`${name}.com`, `${name}.exe`] : [name];
  for (const dir of programSearchDirs({ PATH, platform, home, execPath })) {
    for (const file of names.map((n) => paths.join(dir, n))) {
      if (await isRunnableFile(file, windows)) return file;
    }
  }
  return null;
}

/** True when `file` is a full path whose file name is the program `name` (on Windows also name.exe or name.com). */
function isPathOfProgram(file, name, windows) {
  const paths = windows ? path.win32 : path.posix;
  if (!file || !paths.isAbsolute(file)) return false;
  const base = paths.basename(file);
  if (!windows) return base === name;
  const lower = base.toLowerCase();
  const want = name.toLowerCase();
  return lower === want || lower === `${want}.exe` || lower === `${want}.com`;
}

/**
 * The full path of the program. A path must be absolute. A name is looked up, once, when the server starts:
 * first the path that Loop saved for it when the Connection was made (`pinned`), then PATH and the standard
 * folders. So a program that moved (an upgrade, another version manager) is found again without a new setup.
 * Windows starts only .exe and .com files without a shell: a .cmd, .bat or .ps1 file needs one.
 */
export async function resolveProgram(program, { PATH = process.env.PATH || '', platform = process.platform, pinned = '', home, execPath } = {}) {
  const name = String(program || '').trim();
  if (!name) throw usage('Give the program with --program.');
  if (isWindowsUncPath(name)) throw usage('Windows UNC paths are not allowed as the program.');
  const windows = platform === 'win32';
  const paths = windows ? path.win32 : path.posix;
  const ext = paths.extname(name).toLowerCase();
  if (windows && ext && ext !== '.exe' && ext !== '.com') {
    throw usage(`On Windows the CLI tool runs only .exe and .com files, not "${name}". For a CLI that npm installed, give --program node and the full path of its .js file after "--".`);
  }
  if (name.includes('/') || (windows && name.includes('\\'))) {
    if (!paths.isAbsolute(name)) throw usage(`Give the program as a name, such as "acme", or as a full path, not "${name}".`);
    if (windows && !ext) throw usage(`On Windows give the full name of the program, with .exe, not "${name}".`);
    if (!(await isRunnableFile(name, windows))) {
      throw usage(`The program "${name}" is not a file that this computer can run. If it moved, give its new full path with --program, or give only its name.`);
    }
    return name;
  }
  const saved = String(pinned || '').trim();
  if (saved) {
    if (isWindowsUncPath(saved) || hasControl(saved) || isBlockedCliProgram(saved) || !isPathOfProgram(saved, name, windows)) {
      throw usage(`The pinned executable "${saved}" is not valid for "${name}".`);
    }
    if (!(await isRunnableFile(saved, windows))) {
      throw usage(`The pinned program "${name}" is no longer runnable at ${saved}. Re-share or update this Connection if it moved.`);
    }
    return saved;
  }
  const found = await findProgram(name, { PATH, platform, home, execPath });
  if (found) return found;
  throw usage(`The program "${name}" is not installed on this computer: Loop looked in PATH and in the standard bin folders. Install it, or give its full path with --program.`);
}

/**
 * How Loop starts the local program of a Connection: `{ command, args, programDir }`. A command that is a
 * name (`npx`, `uvx`, `docker`) becomes a full path, so it starts under a service PATH too: the path that
 * was saved with the Connection when it still is there, else a new lookup. A command that nobody finds
 * stays as it is, and the start fails with the name in the error. Windows keeps the name: it needs its
 * own lookup for .cmd files.
 */
export async function stdioLaunchFor(conn, args, { PATH = process.env.PATH || '', platform = process.platform } = {}) {
  const command = String(conn?.command || '');
  const windows = platform === 'win32';
  const paths = windows ? path.win32 : path.posix;
  const pinned = typeof conn?.programPath === 'string' && paths.isAbsolute(conn.programPath) ? conn.programPath : '';
  if (command === CLI_TOOL_COMMAND) {
    // The server of the CLI tool does the lookup itself (resolveProgram), with the saved path as the first try.
    return { ...stdioLaunch(command, args, { programPath: pinned }), programDir: pinned ? paths.dirname(pinned) : '' };
  }
  if (windows || !command || command.includes('/')) {
    return { command, args, programDir: !windows && paths.isAbsolute(command) ? paths.dirname(command) : '' };
  }
  let file = pinned && isPathOfProgram(pinned, command, windows) && (await isRunnableFile(pinned, windows)) ? pinned : '';
  if (!file) file = (await findProgram(command, { PATH, platform })) || '';
  return { command: file || command, args, programDir: file ? paths.dirname(file) : '' };
}

/**
 * The full path to save with a Connection (`programPath`): where its program is on this computer now.
 * Null when the program is given as a path, is not on this computer (a Connection of another computer),
 * or holds a Vault reference.
 */
export async function pinnedProgramPath({ command, args } = {}, opts = {}) {
  let name = String(command || '').trim();
  if (name === CLI_TOOL_COMMAND) {
    try {
      name = parseCliToolArgs(args).program;
    } catch {
      return null;
    }
  }
  if (!name || name.includes('{{') || hasControl(name)) return null;
  try {
    return await findProgram(name, opts);
  } catch {
    return null;
  }
}

/** Checks the arguments of one call. Returns them, or throws a message for the agent. */
export function checkCallArgs(args, allow = []) {
  if (!Array.isArray(args)) throw usage('args is a list of strings, for example ["sandbox", "list"].');
  if (args.length > MAX_ARGS) throw usage(`Give at most ${MAX_ARGS} arguments.`);
  let total = 0;
  for (const arg of args) {
    if (typeof arg !== 'string') throw usage('Each argument is a string.');
    if (arg.includes('\u0000')) throw usage('An argument cannot hold a NUL character.');
    if (arg.length > MAX_ARG_CHARS) throw usage(`An argument can have at most ${MAX_ARG_CHARS} characters.`);
    total += arg.length;
  }
  if (total > MAX_ALL_ARGS_CHARS) throw usage(`All arguments together can have at most ${MAX_ALL_ARGS_CHARS} characters.`);
  if (allow.length > 0 && !allow.some((words) => words.every((word, i) => args[i] === word))) {
    throw usage(`This Connection runs only these commands: ${allow.map((w) => `"${w.join(' ')}"`).join(', ')}. Put options after the command words.`);
  }
  return args;
}

// The environment names that are not keys: what Loop gives every local program, and what describes the
// computer. The values of all other names in the environment of the program are hidden in its output.
const NOT_SECRET_ENV = new Set([
  'HOME', 'LOGNAME', 'PATH', 'SHELL', 'TERM', 'USER', 'USERNAME', 'PWD', 'OLDPWD', 'SHLVL', 'TMPDIR', 'TMP', 'TEMP',
  'LANG', 'LANGUAGE', 'TZ', 'COLORTERM', 'TERM_PROGRAM', 'TERM_PROGRAM_VERSION', 'NODE_ENV', 'APPDATA', 'LOCALAPPDATA',
  'HOMEDRIVE', 'HOMEPATH', 'PROCESSOR_ARCHITECTURE', 'SYSTEMDRIVE', 'SYSTEMROOT', 'USERPROFILE', 'PROGRAMFILES', 'WINDIR', 'COMSPEC', 'PATHEXT',
]);
const MIN_SECRET_CHARS = 8;

/** The values to hide: the values of the environment that are not in NOT_SECRET_ENV, and long enough. */
export function secretValuesOf(env) {
  const out = new Set();
  for (const [name, value] of Object.entries(env || {})) {
    if (NOT_SECRET_ENV.has(name.toUpperCase()) || /^(LC|XDG)_/i.test(name)) continue;
    if (typeof value === 'string' && value.length >= MIN_SECRET_CHARS) out.add(value);
  }
  return [...out];
}

// Base64 of a value inside longer base64 (for example "Basic " + base64("user:" + key)): the characters
// that hold only bytes of the value, for each of the 3 places where the value can start in a group.
function base64Inside(bytes) {
  const out = [];
  for (let shift = 0; shift < 3; shift += 1) {
    const enc = Buffer.concat([Buffer.alloc(shift), bytes]).toString('base64').replace(/=+$/, '');
    const start = shift === 0 ? 0 : shift + 1;
    const end = (shift + bytes.length) % 3 === 0 ? enc.length : enc.length - 1;
    const inner = enc.slice(start, end);
    out.push(inner, inner.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  return out;
}

// The values that Loop hides (long enough), and their base64 and base64url forms, also inside longer
// base64. The plain, JSON, URL (any depth) and hex forms come from the shared matcher (lib/secret-refs.mjs).
function secretValues(secrets) {
  return [...new Set(secrets || [])].filter((v) => typeof v === 'string' && v.length >= MIN_SECRET_CHARS);
}
function base64Forms(values) {
  const forms = new Set();
  for (const value of values) {
    const bytes = Buffer.from(value, 'utf8');
    const b64 = bytes.toString('base64');
    for (const form of [
      b64,
      b64.replace(/=+$/, ''),
      b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
      ...base64Inside(bytes),
    ]) if (form.length >= MIN_SECRET_CHARS) forms.add(form);
  }
  return [...forms];
}

/**
 * Hides each secret value in the text, also its encoded forms (lib/secret-refs.mjs `secretMatcher`). With
 * `end`, it keeps only the text before that index, and a secret that starts before `end` is hidden whole.
 */
export function maskSecrets(text, secrets, { end = Infinity } = {}) {
  const str = typeof text === 'string' ? text : '';
  const stop = Math.min(end, str.length);
  const values = secretValues(secrets);
  const matcher = secretMatcher(values, base64Forms(values));
  if (!matcher) return str.slice(0, stop);
  let out = '';
  let last = 0;
  for (const [start, finish] of matcher.spans(str)) {
    if (start >= stop) break;
    out += str.slice(last, start) + MASK;
    last = finish;
  }
  return last < stop ? out + str.slice(last, stop) : out;
}

// The end of the first `bytes` bytes of a UTF-8 buffer, moved back to the start of a character.
function wholeCharEnd(buf, bytes) {
  let end = Math.min(bytes, buf.length);
  for (let i = 0; i < 3 && end > 0 && end < buf.length && (buf[end] & 0xc0) === 0x80; i += 1) end -= 1;
  return end;
}

// Keeps the first `max` bytes of a stream, and `slack` bytes more: a secret that starts before the cut is
// then whole when Loop hides it. It counts the rest.
function collector(max, slack = 0) {
  const chunks = [];
  const limit = max + slack;
  let kept = 0;
  let seen = 0;
  return {
    add(chunk) {
      seen += chunk.length;
      if (kept >= limit) return;
      const part = chunk.length > limit - kept ? chunk.subarray(0, limit - kept) : chunk;
      chunks.push(part);
      kept += part.length;
    },
    get seen() { return seen; },
    // The first `max` bytes of the output, with the secrets hidden, and whether text was cut. The text
    // after the cut is never shown, and the cut is at a whole character.
    text(secrets) {
      const buf = Buffer.concat(chunks);
      const end = buf.length > max ? buf.subarray(0, wholeCharEnd(buf, max)).toString('utf8').length : Infinity;
      const shown = Buffer.from(maskSecrets(buf.toString('utf8'), secrets, { end }), 'utf8');
      // A mask can be longer than a short key: cut again, at a whole character.
      const cutAt = wholeCharEnd(shown, max);
      return { text: shown.subarray(0, cutAt).toString('utf8'), cut: seen > max || cutAt < shown.length };
    },
  };
}

// The programs that run now, so that they stop when the CLI tool server stops.
const running = new Set();
// The process groups of runs that ended while a program that they started still runs (POSIX). They stop
// when the server stops. A group is forgotten as soon as it is empty, so that a later group with the same
// number is never hit.
const lingering = new Set();
let lingerTimer = null;

function groupAlive(pgid) {
  try {
    process.kill(-pgid, 0);
    return true;
  } catch {
    return false;
  }
}

function watchLingering() {
  if (lingerTimer) return;
  lingerTimer = setInterval(() => {
    for (const pgid of lingering) if (!groupAlive(pgid)) lingering.delete(pgid);
    if (lingering.size === 0) {
      clearInterval(lingerTimer);
      lingerTimer = null;
    }
  }, 5000);
  lingerTimer.unref();
}

/** Stops every program that runs now, and what the runs that ended left (the server calls it when it ends). */
export function stopAllPrograms(sig = 'SIGTERM') {
  for (const child of running) signalTree(child, sig);
  for (const pgid of lingering) {
    if (!groupAlive(pgid)) lingering.delete(pgid);
    else try { process.kill(-pgid, sig); } catch { /* gone */ }
  }
}

// Sends the signal to the program and to the programs that it started: its process group on POSIX, and
// its process tree on Windows (taskkill /T), which has no process groups.
function signalTree(child, sig) {
  if (isWindows) {
    const direct = () => {
      try { child.kill(sig); } catch { /* gone */ }
    };
    if (!child.pid) return direct();
    try {
      const tk = spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      tk.on('error', direct);
      tk.on('exit', direct);
    } catch {
      direct();
    }
    return;
  }
  try {
    if (child.pid) process.kill(-child.pid, sig);
    else child.kill(sig);
  } catch {
    try { child.kill(sig); } catch { /* gone */ }
  }
}

// The whole process group, also when the program itself already ended and a program that it started runs.
function killTree(child) {
  signalTree(child, 'SIGTERM');
  const hard = setTimeout(() => signalTree(child, 'SIGKILL'), KILL_GRACE_MS);
  hard.unref();
}

/**
 * Runs the program once, with no shell, and returns
 * { exitCode, signal, stdout, stderr, stdoutTruncated, stderrTruncated, timedOut, runaway, durationMs },
 * or { error, durationMs } when the program did not start.
 * The output is decoded as UTF-8, cut at `maxOutputBytes` for each stream, and has its secrets hidden.
 */
export function runProgram({
  program,
  args,
  input,
  env = process.env,
  cwd,
  timeoutMs = DEFAULT_TIMEOUT_S * 1000,
  maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES,
  secrets = secretValuesOf(env),
  signal = null,
}) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const notStarted = (err) => finish({ error: `The program did not start: ${err?.code || err?.message || 'unknown error'}.`, durationMs: Date.now() - started });
    let child;
    try {
      child = spawn(program, args, {
        shell: false,
        env,
        ...(cwd ? { cwd } : {}),
        stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
        detached: !isWindows, // its own process group, so a time-out stops its children too
        windowsHide: true,
      });
    } catch (err) {
      notStarted(err);
      return;
    }
    // A secret across the cut of the output must still be whole when it is hidden.
    const slack = Math.max(0, ...secretValues(secrets).map(maxEncodedSecretBytes)) + 16;
    const out = collector(maxOutputBytes, slack);
    const errOut = collector(Math.max(1024, Math.floor(maxOutputBytes / 4)), slack);
    let timedOut = false;
    let runaway = false;
    const runawayLimit = maxOutputBytes * 16;
    const watch = () => {
      if (!runaway && out.seen + errOut.seen > runawayLimit) {
        runaway = true;
        killTree(child);
      }
    };
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
    }, timeoutMs);
    const onAbort = () => killTree(child);
    const cleanUp = () => {
      clearTimeout(timer);
      running.delete(child);
      signal?.removeEventListener?.('abort', onAbort);
    };
    child.on('error', (err) => {
      // A program that never started has no pid, and Node may not send 'close' for it.
      if (child.pid === undefined) {
        cleanUp();
        notStarted(err);
      }
    });
    if (child.pid === undefined) return; // 'error' follows
    running.add(child);
    signal?.addEventListener?.('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort(); // the call was stopped before the program started
    child.stdout.on('data', (chunk) => { out.add(chunk); watch(); });
    child.stderr.on('data', (chunk) => { errOut.add(chunk); watch(); });
    if (input !== undefined) {
      child.stdin.on('error', () => {}); // a program that does not read its input closes it
      child.stdin.end(input);
    }
    // A program that it started (a server in the background) can hold the output open after the program
    // ended. Then 'close' does not come: stop reading after a short time.
    child.on('exit', () => {
      const grace = setTimeout(() => {
        child.stdout?.destroy();
        child.stderr?.destroy();
      }, EXIT_GRACE_MS);
      grace.unref();
    });
    child.on('close', (code, sig) => {
      cleanUp();
      if (!isWindows && child.pid && groupAlive(child.pid)) {
        lingering.add(child.pid);
        watchLingering();
      }
      const stdout = out.text(secrets);
      const stderr = errOut.text(secrets);
      finish({
        exitCode: code,
        signal: sig || null,
        stdout: stdout.text,
        stderr: stderr.text,
        stdoutTruncated: stdout.cut,
        stderrTruncated: stderr.cut,
        timedOut,
        runaway,
        durationMs: Date.now() - started,
      });
    });
  });
}

/** The text that the agent reads for one run. */
export function runResultText(result, { timeoutS, maxOutputBytes }) {
  if (result.error) return result.error;
  const lines = [];
  if (result.timedOut) lines.push(`Stopped: the program ran longer than ${timeoutS} seconds.`);
  else if (result.runaway) lines.push('Stopped: the program wrote far more output than the limit.');
  lines.push(result.exitCode === null ? `Ended by signal ${result.signal || 'unknown'}.` : `Exit code: ${result.exitCode}`);
  lines.push('--- stdout ---', result.stdout || '(empty)');
  if (result.stdoutTruncated) lines.push(`(cut: only the first ${maxOutputBytes} bytes are kept)`);
  if (result.stderr) {
    lines.push('--- stderr ---', result.stderr);
    if (result.stderrTruncated) lines.push('(cut)');
  }
  return lines.join('\n');
}
