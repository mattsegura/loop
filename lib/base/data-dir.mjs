// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Where Loop keeps its data on this computer. This file imports only Node built-ins that every Node
// version has, so the `loop` command can read the folder, and say that Node is too old, before it loads
// a module that needs a new Node (`node:sqlite`, through lib/policy/vault.mjs).

import os from 'node:os';
import path from 'node:path';

export function defaultDataDir() {
  if (process.env.LOOP_HUB_DATA) return path.resolve(process.env.LOOP_HUB_DATA);
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'Loop Hub');
  }
  return path.join(
    process.env.XDG_DATA_HOME || path.join(os.homedir(), '.local', 'share'),
    'loop-hub',
  );
}
