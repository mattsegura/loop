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
if (!supported && !['status', 'help', 'version', '--help', '-h'].includes(command)) {
  console.error(
    `Error: Loop needs Node.js ${minimum} or newer. This "node" is ${process.versions.node} (${process.execPath}). Install a newer Node.js, or put it first in PATH, then run the command again.`,
  );
  process.exit(1);
}

try {
  const { runLoopCli } = await import('./loop-cli.mjs');
  await runLoopCli();
} catch (err) {
  if (!supported) {
    console.error(`Error: Loop needs Node.js ${minimum} or newer. This "node" is ${process.versions.node} (${process.execPath}).`);
  } else {
    console.error(`Error: ${err?.message || err}`);
  }
  process.exit(1);
}
