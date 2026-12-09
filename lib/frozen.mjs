// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Freezes an object and everything in it. Caches that share one parsed object between callers freeze
// it, so a change in place fails at once (a TypeError in strict mode) and cannot reach other callers.
export function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}
