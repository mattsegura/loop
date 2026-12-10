// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The `loop` namespace belongs to Loop itself: its own tools are `loop__search`, `loop__run`, ... and its host
// tools `loop_host__...`. An upstream tool is named `<connection>__<tool>`, and an agent may name a Connection by
// its id or by its name. So no Connection (nor a hub or catalog app) may have an id or a name that reads as
// `loop` or `loop_host`: `loop__run({ tool: "loop__run" })` would run that Connection's `run` tool instead of
// telling the agent to call the builtin. Every check of this rule comes from here.

export const RESERVED_NAMESPACES = Object.freeze(['loop', 'loop_host']);
const RESERVED = new Set(RESERVED_NAMESPACES);

/** How Loop reads a Connection id or name as a namespace: lowercase, every run of other characters one `_`. */
export function namespaceKey(value) {
  return String(value ?? '')
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '_')
    .replace(/^_+|_+$/g, '');
}

/** True when an id or a name reads as a namespace of Loop itself ("loop", "Loop", "LOOP host", "loop-host"). */
export function isReservedNamespace(value) {
  return RESERVED.has(namespaceKey(value));
}

/** True when a Connection would sit in a namespace of Loop itself, by its id or by its name. */
export function connectionInReservedNamespace(conn) {
  return Boolean(conn) && (isReservedNamespace(conn.id) || isReservedNamespace(conn.name));
}

/** The answer to a create or a rename into a reserved namespace. */
export function reservedNameMessage(name) {
  const shown = JSON.stringify(String(name ?? '').trim().slice(0, 60));
  return `The name ${shown} is reserved: Loop's own tools are named loop__search, loop__run and so on, so a connection named like that would be confused with them. Choose another name, for example ${JSON.stringify(`${String(name ?? '').trim().slice(0, 40) || 'Loop'} App`)} or the name of the service.`;
}

/** What the user does with a Connection saved before this rule (it is closed until then). */
export function reservedConnectionNextStep(conn) {
  return `Rename the connection ${JSON.stringify(conn?.name || conn?.id || '')} in Loop: its name is reserved for Loop's own tools (loop__...), so Loop does not run it until it has another name.`;
}

/**
 * A tool reference that names a builtin of Loop (`loop__search`, `Loop__Run`, ...). Such a reference never
 * resolves to a Connection. `loop_host__...` host tools are not builtins of this kind: loop__run runs them.
 */
export function isBuiltinToolRef(ref) {
  if (typeof ref !== 'string') return false;
  const sep = ref.indexOf('__');
  return sep > 0 && namespaceKey(ref.slice(0, sep)) === 'loop';
}
