#!/usr/bin/env node
// The entry of the `loop` command. It imports only `node:fs`, so it starts on any Node.js and can say which
// version Loop needs. The CLI itself (scripts/loop-cli.mjs) loads after that check: on an old Node.js its
// imports can fail with an error that tells the user nothing ("No such built-in module: node:sqlite").

import { readFileSync } from 'node:fs';

// The floor is `engines.node` of package.json; the fallback is MIN_NODE_VERSION of lib/release.mjs.
let minimum = '22.13.0';
try {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const stated = /(\d+)\.(\d+)\.(\d+)/.exec(String(pkg?.engines?.node || ''));
  if (stated) minimum = stated[0];
} catch {
  // An install without package.json: the fallback holds.
}

const parts = (version) => String(version).split('.').map((n) => Number.parseInt(n, 10) || 0);
const current = parts(process.versions.node);
const needed = parts(minimum);
let supported = true;
for (let i = 0; i < 3; i += 1) {
  if (current[i] !== needed[i]) {
    supported = current[i] > needed[i];
    break;
  }
}

const command = process.argv[2] || 'help';
// `loop status` on an old Node.js still tries to run and says what is wrong, and `help` and `version` change
// nothing. Each other command stops here.
if (!supported && !['status', 'help', 'version', '--help', '-h', '--version', '-v'].includes(command)) {
  console.error(
    `Error: Loop needs Node.js ${minimum} or newer. This "node" is ${process.versions.node} (${process.execPath}). Install a newer Node.js, or put it first in PATH, then run the command again.`,
  );
  process.exit(1);
}

// This file is what the `loop` command runs, so the exit status is decided here. A command can fail without a
// thrown error: it returns a result with `ok: false` (a restart that did not occur, a child program that
// stopped with a code or by a signal, an install with a failed agent). Each of them must exit non-zero, or a
// script and an agent read a failed command as done.
// With --json, stdout must be JSON in each case, so a thrown error is a JSON result there too. stderr always
// has the line for a person.
let jsonOutput = false;
try {
  const { runLoopCli, exitCodeForCliResult, parseLoopCliArgs } = await import('./loop-cli.mjs');
  jsonOutput = parseLoopCliArgs(process.argv.slice(2)).json === true;
  const result = await runLoopCli();
  const code = exitCodeForCliResult(result);
  // `exitCode`, not `exit()`: the output that is still on its way to a pipe gets written first.
  if (code !== 0 && !process.exitCode) process.exitCode = code;
} catch (err) {
  const message = supported
    ? String(err?.message || err)
    : `Loop needs Node.js ${minimum} or newer. This "node" is ${process.versions.node} (${process.execPath}).`;
  console.error(`Error: ${message}`);
  if (!jsonOutput) process.exit(1);
  process.stdout.write(`${JSON.stringify({ ok: false, error: message }, null, 2)}\n`, () => process.exit(1));
}
