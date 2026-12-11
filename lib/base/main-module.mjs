// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Is this module the command that Node runs (`node file.mjs`), or was it imported (by a test, for example)?
// Node gives `import.meta.url` with symlinks resolved, but `process.argv[1]` as typed. So both sides are compared
// as real paths: a checkout under a symlink (macOS /tmp is /private/tmp) or a linked install still counts as main.
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

function realPathOf(file) {
  try {
    return realpathSync(file);
  } catch {
    return path.resolve(file);
  }
}

/** True when the module with this `import.meta.url` is the script that Node was started with. */
export function isMainModule(metaUrl, argv1 = process.argv[1]) {
  if (!argv1 || argv1 === '-' || !metaUrl) return false;
  return realPathOf(argv1) === realPathOf(fileURLToPath(metaUrl));
}
