// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Zero-dependency process-local cache registry for Loop runtime modules.
// Modules register in-process Maps, Sets, LRU caches, or clear callbacks so
// shutdown, workspace resets, and tests can clear all process-local state cleanly.

const registeredCaches = new Map();

function isClearableCache(cache) {
  if (typeof cache === 'function') return true;
  return cache !== null && typeof cache === 'object' && typeof cache.clear === 'function';
}

/**
 * Registers a process-local cache under a unique name and returns `cache`.
 * `cache` must be either a function `() => void` or an object with a `.clear()` method.
 * Re-registering an existing name replaces the previous entry cleanly.
 */
export function registerProcessLocalCache(name, cache) {
  if (typeof name !== 'string' || name.trim().length === 0) {
    throw new TypeError('Process-local cache name must be a non-empty string');
  }
  if (!isClearableCache(cache)) {
    throw new TypeError(`Process-local cache "${name}" must be a function or an object with a clear() method`);
  }
  registeredCaches.set(name, cache);
  return cache;
}

/**
 * Unregisters a process-local cache by name. Returns true if it was registered.
 */
export function unregisterProcessLocalCache(name) {
  if (typeof name !== 'string') return false;
  return registeredCaches.delete(name);
}

/**
 * Returns a snapshot array of registered process-local cache names.
 */
export function listRegisteredCaches() {
  return Array.from(registeredCaches.keys());
}

/**
 * Clears all registered process-local caches and returns the count cleared.
 * Isolates per-cache errors so one failing clear never skips remaining caches.
 */
export function clearRegisteredProcessLocalCaches(options = {}) {
  const onError = options && typeof options === 'object' && typeof options.onError === 'function'
    ? options.onError
    : null;
  const entries = Array.from(registeredCaches.entries());
  let cleared = 0;

  for (const [name, cache] of entries) {
    try {
      if (typeof cache === 'function') {
        cache();
      } else {
        cache.clear();
      }
      cleared += 1;
    } catch (err) {
      if (onError) {
        try {
          onError(err, name);
        } catch {
          // Caller error hooks must never abort cache cleanup.
        }
      }
    }
  }

  return cleared;
}
