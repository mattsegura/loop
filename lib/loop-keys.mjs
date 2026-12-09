// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop keys: agent keys and OAuth tokens (`loop_`), computer keys (`lpc_`) and the local CLI key (`lcl_`).
// They prove who calls Loop, so they never go to another service.
const LOOP_KEY_RE = /(?:^|[^A-Za-z0-9_-])(?:loop|lpc|lcl)_[A-Za-z0-9_-]{40,}/;

/** True when a string, or any string inside an object or array (12 levels at most), holds a Loop key. */
export function containsLoopKey(value, depth = 0) {
  if (depth > 12 || value === null || value === undefined) return false;
  if (typeof value === 'string') return LOOP_KEY_RE.test(value);
  if (Array.isArray(value)) return value.some((v) => containsLoopKey(v, depth + 1));
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (LOOP_KEY_RE.test(k) || containsLoopKey(v, depth + 1)) return true;
    }
  }
  return false;
}
