#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Background daemon entrypoint for `loop connect up`, `loop connect join`, `mcp-stdio` auto-start,
// and `--service` OS login startup.
//
// First-principles separation:
//   - Local bus (`connect.sock`) needs ZERO TCP ports and always starts cleanly.
//   - Control plane (TCP port) is opt-in (`--host-cp` or lazy `invite`), auto-falls back
//     to a free port if unpinned and 0 remote peers exist, stays pinned once peers depend on it,
//     and never takes down `connect.sock` during background `--service` recovery.

import { existsSync } from 'node:fs';
import { mkdir, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { LoopNode, corePaths, defaultCoreDir } from './runtime.mjs';

function parseArgs(argv) {
  const out = {
    dir: defaultCoreDir(),
    name: null,
    hostCp: null,
    localOnly: false,
    cpPort: null,
    cpHost: null,
    portPinned: null,
    autoAllow: null,
    transport: null,
    insecure: false,
    service: false,
    joinUrl: '',
    joinCode: '',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      i += 1;
      return argv[i] || '';
    };
    if (a === '--dir') out.dir = path.resolve(next());
    else if (a === '--name') out.name = next();
    else if (a === '--host-cp') out.hostCp = true;
    else if (a === '--local-only') {
      out.localOnly = true;
      out.hostCp = false;
    } else if (a === '--port') {
      const parsed = Number.parseInt(next(), 10);
      out.cpPort = Number.isFinite(parsed) ? parsed : 8899;
    } else if (a === '--pin-port') out.portPinned = true;
    else if (a === '--host') out.cpHost = next() || '127.0.0.1';
    else if (a === '--auto-allow') out.autoAllow = true;
    else if (a === '--transport') out.transport = next() || 'auto';
    else if (a === '--insecure') out.insecure = true;
    else if (a === '--service') out.service = true;
    else if (a === '--join-url') out.joinUrl = next();
    else if (a === '--join-code') out.joinCode = next();
  }
  return out;
}

const rawArgs = parseArgs(process.argv.slice(2));
const paths = corePaths(rawArgs.dir);
const serviceConfigPath = path.join(paths.root, 'service-config.json');
await mkdir(paths.root, { recursive: true, mode: 0o700 });

let savedConfig = {};
if (existsSync(serviceConfigPath)) {
  try {
    savedConfig = JSON.parse(await readFile(serviceConfigPath, 'utf8'));
  } catch {
    savedConfig = {};
  }
}

const config = {
  name: rawArgs.name ?? savedConfig.name ?? os.hostname(),
  hostCp: rawArgs.hostCp !== null ? rawArgs.hostCp : Boolean(savedConfig.hostCp),
  cpPort: rawArgs.cpPort ?? savedConfig.cpPort ?? 8899,
  cpHost: rawArgs.cpHost ?? savedConfig.cpHost ?? '127.0.0.1',
  portPinned: rawArgs.portPinned !== null ? rawArgs.portPinned : Boolean(savedConfig.portPinned),
  autoAllow: rawArgs.autoAllow !== null ? rawArgs.autoAllow : Boolean(savedConfig.autoAllow),
  transport: rawArgs.transport ?? savedConfig.transport ?? 'auto',
};

const core = new LoopNode({
  dataDir: paths.root,
  deviceName: config.name,
  transportMode: config.transport,
});

// Check socket ownership BEFORE binding any TCP port so a duplicate `--service` launch never
// collides with the running daemon's control-plane port.
if (await core.isSocketAlive()) {
  if (rawArgs.service || rawArgs.localOnly) {
    process.exit(0);
  }
  process.stderr.write(`Loop Connect is already running on ${paths.socketPath}.\n`);
  process.exit(1);
}

await core.start({ listenSocket: false, connectRelay: false });

if (config.hostCp) {
  try {
    await core.ensureControlPlane({
      port: config.cpPort,
      host: config.cpHost,
      autoAllow: config.autoAllow,
      allowFallbackPort: !config.portPinned,
      persistConfig: !rawArgs.service,
    });
  } catch (err) {
    if (rawArgs.service) {
      // Background/auto-start recovery: NEVER let a busy TCP port take down local `connect.sock`.
      core.setControlPlaneError(err, { port: config.cpPort, host: config.cpHost });
      process.stderr.write(
        `[loop-connect] Control plane could not bind ${config.cpHost}:${config.cpPort} (${err?.code || err?.message}). Running local-only on ${paths.socketPath}.\n`,
      );
    } else {
      const msg = err?.code === 'EADDRINUSE'
        ? `Port ${config.cpPort} is already in use by another process. Free port ${config.cpPort} or pass --port <other>.`
        : String(err?.message || err);
      process.stderr.write(`${msg}\n`);
      await core.stop().catch(() => {});
      process.exit(1);
    }
  }
} else if (rawArgs.joinUrl && rawArgs.joinCode) {
  await core.joinControlPlane({
    controlPlaneUrl: rawArgs.joinUrl,
    code: rawArgs.joinCode,
    deviceName: config.name,
    insecure: rawArgs.insecure,
  });
}

try {
  await core._startSocketServer();
} catch (err) {
  if (err?.code === 'CORE_ALREADY_RUNNING' && (rawArgs.service || rawArgs.localOnly)) {
    await core.stop().catch(() => {});
    process.exit(0);
  }
  throw err;
}

// For already-paired non-host peers, reconnect to the remote relay in the background so
// `connect.sock` never blocks on offline/firewalled networks during startup.
if (!config.hostCp && !rawArgs.joinUrl && core.net.pairing) {
  core.net.connectRelay().then(() => core._publishDirectory()).catch(() => {
    core.net._scheduleReconnect();
  });
}

const shutdown = async () => {
  try {
    await core.stop();
  } finally {
    process.exit(0);
  }
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
