// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Two Access fields of an Agent that shape what its app sees of Loop, and their checks, for each route that sets
// them: the Agent routes, the OAuth consent page and the device sign-in page (docs/arch-v2/PLAN.md 2.6d). A module
// without imports of Loop, as lib/library-access.mjs, so that each of them can use it.
//
// `modules`: the parts of Loop that the Agent gets. A part that is off gives no tools, no enum values and no lines
// (lib/mcp/surface-compiler.mjs). Only `false` turns a part off; null means each part.
// `mounts`: how Loop shows each Connection to the Agent (GLOSSARY.md: Mount), by Connection id. `mount` is the
// default and is not stored. A Mount never changes Access.

export const AGENT_MODULE_KEYS = Object.freeze([
  'connections',
  'vault',
  'memory',
  'skills',
]);

// Keys that Loop had once and now ignores: a client or a saved Agent can still send one, and Loop drops it.
export const LEGACY_AGENT_MODULE_KEYS = Object.freeze(['builtinWeb', 'tasks', 'storage', 'uiCards']);

export const MOUNT_MODES = Object.freeze(['mount', 'yield', 'coexist']);
export const MAX_AGENT_MOUNTS = 500;

const FORBIDDEN_IDS = new Set(['__proto__', 'constructor', 'prototype']);
const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** Why Loop refuses this value of `modules`, or null when it is good. Undefined and null are good. */
export function modulesRefusal(value) {
  if (value === undefined || value === null) return null;
  const entries = isPlainObject(value) ? Object.entries(value) : null;
  const bad = !entries || entries.some(([key, on]) =>
    (!AGENT_MODULE_KEYS.includes(key) && !LEGACY_AGENT_MODULE_KEYS.includes(key)) || typeof on !== 'boolean');
  return bad ? `modules must map ${AGENT_MODULE_KEYS.join(', ')} to true or false.` : null;
}

/** Why Loop refuses this value of `mounts`, or null when it is good. Undefined and null are good. */
export function mountsRefusal(value) {
  if (value === undefined || value === null) return null;
  const entries = isPlainObject(value) ? Object.entries(value) : null;
  const bad = !entries || entries.length > MAX_AGENT_MOUNTS || entries.some(([id, mode]) =>
    !id.trim() || id.length > 120 || /[\r\n\0]/.test(id) || FORBIDDEN_IDS.has(id.trim().toLowerCase()) || !MOUNT_MODES.includes(mode));
  return bad ? `mounts must map at most ${MAX_AGENT_MOUNTS} Connection ids to "mount", "yield" or "coexist".` : null;
}

/** Good `modules` as Loop keeps them: a copy, or null for each part. */
export function storedModules(value) {
  if (!isPlainObject(value)) return null;
  const out = {};
  for (const key of AGENT_MODULE_KEYS) if (typeof value[key] === 'boolean') out[key] = value[key];
  return Object.keys(out).length ? out : null;
}

/** Good `mounts` as Loop keeps them: only `yield` and `coexist`, or null when each Connection is a `mount`. */
export function storedMounts(value) {
  if (!isPlainObject(value)) return null;
  const out = {};
  for (const [id, mode] of Object.entries(value)) {
    if (mode === 'yield' || mode === 'coexist') out[id.trim()] = mode;
  }
  return Object.keys(out).length ? out : null;
}
