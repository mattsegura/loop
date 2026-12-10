#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The thin relay of a paired computer, as a program (lib/relay-daemon.mjs).
//
//   node scripts/loop-relay.mjs [--dir <folder>] [--socket <path>] [--service]
//
// It keeps the pairing of this computer with Loop and runs the tools that the owner shared from it. It opens
// no TCP port: the `loop` command on this computer reaches it over a socket that only this user can open.
// The folder is --dir, else LOOP_RELAY_DIR, else ~/.loop/relay.
//
// Exit codes: 0 it stopped when asked (SIGINT, SIGTERM, POST /shutdown) · 1 it could not start ·
// 2 wrong arguments · 3 a relay already runs for this folder.
//
// --service: the login service of the computer started it (lib/relay-service.mjs). The service starts the
// relay again after each code that is not 0. So with --service, "a relay already runs" ends with code 0: the
// relay that runs does the work, and the service does not start one more every few seconds.

const USAGE = `Usage: loop-relay [--dir <folder>] [--socket <path>] [--service]

  --dir <folder>    where the relay keeps its files (default: LOOP_RELAY_DIR, else ~/.loop/relay)
  --socket <path>   where it listens (default: relay.sock in that folder)
  --service         the login service runs it: end with code 0 when a relay already runs
  -h, --help        show this text`;

function parseArgs(argv) {
  const out = { dataDir: '', socketPath: '', service: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = () => {
      const next = argv[i + 1];
      if (typeof next !== 'string' || !next) throw new Error(`${arg} needs a value.`);
      i += 1;
      return next;
    };
    if (arg === '--dir') out.dataDir = value();
    else if (arg.startsWith('--dir=')) out.dataDir = arg.slice('--dir='.length);
    else if (arg === '--socket') out.socketPath = value();
    else if (arg.startsWith('--socket=')) out.socketPath = arg.slice('--socket='.length);
    else if (arg === '--service') out.service = true;
    else if (arg === '-h' || arg === '--help') out.help = true;
    else throw new Error(`Unknown argument "${arg}".`);
  }
  return out;
}

const log = (line) => process.stderr.write(`[loop-relay] ${line}\n`);

let args;
try {
  args = parseArgs(process.argv.slice(2));
} catch (err) {
  process.stderr.write(`${err.message}\n\n${USAGE}\n`);
  // A login manager would repeat the same invalid command on every failure.
  process.exit(process.argv.slice(2).includes('--service') ? 0 : 2);
}
if (args.help) {
  process.stdout.write(`${USAGE}\n`);
  process.exit(0);
}

const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 22 || (major === 22 && minor < 13)) {
  log(`Node.js 22.13 or newer is needed; this is ${process.versions.node}.`);
  process.exit(1);
}

process.title = 'loop-relay';
// Loaded after the check of the Node.js version: the modules of Loop do not load on an old one.
const { startRelayDaemon } = await import('../lib/relay-daemon.mjs');

let daemon;
try {
  daemon = await startRelayDaemon({
    ...(args.dataDir ? { dataDir: args.dataDir } : {}),
    ...(args.socketPath ? { socketPath: args.socketPath } : {}),
  });
} catch (err) {
  if (err?.code === 'RELAY_ALREADY_RUNNING') {
    if (args.service) {
      log(`${err.message} The login service has nothing to start.`);
      process.exit(0);
    }
    log(err.message);
    process.exit(3);
  }
  log(`could not start: ${err?.message || err}`);
  process.exit(1);
}

let stopping = false;
const stop = (signal) => {
  if (stopping) {
    // A second signal: stop now.
    process.exit(1);
  }
  stopping = true;
  log(`${signal}: stopping`);
  daemon.close().then(
    () => process.exit(0),
    (err) => {
      log(`stop failed: ${err?.message || err}`);
      process.exit(1);
    },
  );
};
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => stop(signal));
// A call that fails in the background must not stop the relay of the computer.
process.on('unhandledRejection', (err) => log(`background error: ${err?.message || err}`));

log(`listening on ${daemon.socketPath}`);
const status = await daemon.localConnect.getStatus().catch(() => null);
log(status?.linked
  ? `paired with ${status.cloudUrl} as ${status.deviceName} (process ${daemon.pid}, folder ${daemon.dataDir})`
  : `not paired yet (process ${daemon.pid}, folder ${daemon.dataDir})`);

// POST /shutdown on the socket also stops it.
await daemon.closed;
process.exit(0);
