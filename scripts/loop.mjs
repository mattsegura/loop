#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Entry point for the `loop` CLI. Imports only `node:fs` first so it runs on any Node.js
// and reports a clear upgrade message if the runtime is older than engines.node.

import { readFileSync } from 'node:fs';

let minimum = '22.13.0';
let version = '2.0.0';
try {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const stated = /(\d+)\.(\d+)\.(\d+)/.exec(String(pkg?.engines?.node || ''));
  if (stated) minimum = stated[0];
  if (pkg?.version) version = String(pkg.version);
} catch {
  // Fallback defaults hold when package.json is absent.
}

const parts = (v) => String(v).split('.').map((n) => Number.parseInt(n, 10) || 0);
const current = parts(process.versions.node);
const needed = parts(minimum);
let supported = true;
for (let i = 0; i < 3; i += 1) {
  if (current[i] !== needed[i]) {
    supported = current[i] > needed[i];
    break;
  }
}

const rawArgs = process.argv.slice(2);
// Backwards-compatible alias: `loop connect <subcommand>` -> `loop <subcommand>`.
const argv = rawArgs[0] === 'connect' ? rawArgs.slice(1) : rawArgs;
const command = argv[0] || 'help';
const jsonOutput = argv.includes('--json');

if (command === 'version' || command === '--version' || command === '-v') {
  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify({ ok: true, name: 'loop', version, node: process.versions.node }, null, 2)}\n`);
  } else {
    process.stdout.write(`loop ${version} (node ${process.versions.node})\n`);
  }
  process.exit(0);
}

if (!supported && !['help', '--help', '-h'].includes(command)) {
  const msg = `Loop requires Node.js ${minimum} or newer (found ${process.versions.node} at ${process.execPath}).`;
  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify({ ok: false, error: msg }, null, 2)}\n`, () => process.exit(1));
  } else {
    console.error(`Error: ${msg}`);
    process.exit(1);
  }
}

try {
  const { runLoopConnectCli } = await import('./loop-connect.mjs');
  const result = await runLoopConnectCli(argv);
  if (result?.ok === false && !process.exitCode) process.exitCode = 1;
} catch (err) {
  const message = supported
    ? String(err?.message || err)
    : `Loop requires Node.js ${minimum} or newer (found ${process.versions.node}).`;
  console.error(`Error: ${message}`);
  if (!jsonOutput) process.exit(1);
  process.stdout.write(`${JSON.stringify({ ok: false, error: message }, null, 2)}\n`, () => process.exit(1));
}
