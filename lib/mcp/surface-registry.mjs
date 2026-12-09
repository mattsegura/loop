// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Single registration table for Loop's built-in MCP surface: tool names, supported
// search/inspect/save types, module bindings, and per-type save actions.
// JSON Schema enums (lib/mcp/tool-schemas.mjs), runtime validation/dispatch
// (lib/mcp/handlers/*), initialize metadata, and /health?detail=1 all derive from here.

export const BUILTIN_LOOP_TOOLS = Object.freeze([
  'loop__search',
  'loop__inspect',
  'loop__run',
  'loop__save',
]);

// Canonical public search types, in schema order.
export const SEARCH_REGISTRY = Object.freeze({
  all: Object.freeze({ module: null }),
  tools: Object.freeze({ module: 'connections' }),
  connections: Object.freeze({ module: 'connections' }),
  skills: Object.freeze({ module: 'skills' }),
  memory: Object.freeze({ module: 'memory' }),
  vault: Object.freeze({ module: 'vault' }),
  profiles: Object.freeze({ module: null, aliases: Object.freeze(['projects']) }),
});

// Canonical public inspect types, in schema order.
export const INSPECT_REGISTRY = Object.freeze({
  tool: Object.freeze({ module: 'connections' }),
  connection: Object.freeze({ module: 'connections' }),
  skill: Object.freeze({ module: 'skills' }),
  memory: Object.freeze({ module: 'memory' }),
  profile: Object.freeze({ module: null, aliases: Object.freeze(['project']) }),
  result: Object.freeze({ module: 'connections' }),
});

// Canonical public save types and the exact actions supported for each type.
// `sessionActions` are handled on the MCP session layer (jsonrpc.mjs) before handleSave.
export const SAVE_REGISTRY = Object.freeze({
  connection: Object.freeze({
    module: 'connections',
    actions: Object.freeze(['save', 'delete', 'sync', 'invite']),
  }),
  skill: Object.freeze({
    module: 'skills',
    actions: Object.freeze(['save', 'delete']),
  }),
  memory: Object.freeze({
    module: 'memory',
    actions: Object.freeze(['save', 'delete']),
  }),
  profile: Object.freeze({
    module: null,
    aliases: Object.freeze(['project']),
    actions: Object.freeze(['save', 'delete', 'invite', 'install', 'enter', 'exit', 'add_tools']),
    sessionActions: Object.freeze(['enter', 'exit', 'add_tools']),
  }),
  agent: Object.freeze({
    module: null,
    actions: Object.freeze(['save', 'delete', 'invite', 'memory']),
  }),
  api_key: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'capture', 'delete']),
  }),
  login: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'capture', 'delete']),
  }),
  payment: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'capture', 'delete']),
  }),
  note: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'capture', 'delete']),
  }),
  invite: Object.freeze({
    module: null,
    actions: Object.freeze(['save', 'invite']),
  }),
});

function moduleMapFrom(registry) {
  const map = {};
  for (const [type, spec] of Object.entries(registry)) {
    if (spec.module) map[type] = spec.module;
  }
  return Object.freeze(map);
}

function aliasMapFrom(registry) {
  const map = new Map();
  for (const [type, spec] of Object.entries(registry)) {
    map.set(type, type);
    for (const alias of spec.aliases || []) {
      map.set(alias, type);
    }
  }
  return map;
}

const SAVE_ALIAS_MAP = aliasMapFrom(SAVE_REGISTRY);

export const SEARCH_TYPES = Object.freeze(Object.keys(SEARCH_REGISTRY));
export const SEARCH_TYPE_MODULES = moduleMapFrom(SEARCH_REGISTRY);

export const INSPECT_TYPES = Object.freeze(Object.keys(INSPECT_REGISTRY));
export const INSPECT_TYPE_MODULES = moduleMapFrom(INSPECT_REGISTRY);
export const VALID_INSPECT_TYPES = new Set([
  ...INSPECT_TYPES,
  ...Object.values(INSPECT_REGISTRY).flatMap((spec) => spec.aliases || []),
]);

export const SAVE_PUBLIC_TYPES = Object.freeze(Object.keys(SAVE_REGISTRY));
export const SAVE_TYPE_MODULES = moduleMapFrom(SAVE_REGISTRY);
export const SAVE_SESSION_ACTIONS = new Set(
  Object.values(SAVE_REGISTRY).flatMap((spec) => spec.sessionActions || []),
);
export const SAVE_ACTIONS = Object.freeze([
  ...new Set(Object.values(SAVE_REGISTRY).flatMap((spec) => spec.actions)),
]);

export function canonicalSaveType(raw) {
  const clean = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return SAVE_ALIAS_MAP.get(clean) || '';
}

export function saveActionsForType(raw, { includeSession = true } = {}) {
  const canon = canonicalSaveType(raw);
  if (!canon) return [];
  const spec = SAVE_REGISTRY[canon];
  if (includeSession || !spec.sessionActions?.length) return spec.actions;
  const sessionSet = new Set(spec.sessionActions);
  return spec.actions.filter((action) => !sessionSet.has(action));
}

export function describeBuiltinSurface({ hostTools = [] } = {}) {
  const save = {};
  for (const type of SAVE_PUBLIC_TYPES) {
    save[type] = [...SAVE_REGISTRY[type].actions];
  }
  return {
    tools: [...BUILTIN_LOOP_TOOLS],
    search: [...SEARCH_TYPES],
    inspect: [...INSPECT_TYPES],
    save,
    ...(hostTools.length > 0 ? { hostTools: [...hostTools] } : {}),
  };
}

export function describeSurfaceFromTools(loopTools, { hostTools = [], canManage = true } = {}) {
  const list = Array.isArray(loopTools) ? loopTools : [];
  const byName = new Map(list.filter((tool) => tool?.name).map((tool) => [tool.name, tool]));
  const tools = list.map((tool) => tool?.name).filter(Boolean);
  const searchEnum = byName.get('loop__search')?.inputSchema?.properties?.type?.enum;
  const inspectEnum = byName.get('loop__inspect')?.inputSchema?.properties?.type?.enum;
  const saveProps = byName.get('loop__save')?.inputSchema?.properties;
  const saveTypeEnum = saveProps?.type?.enum;
  const saveActionEnum = saveProps?.action?.enum;
  const allowedActionSet = Array.isArray(saveActionEnum) ? new Set(saveActionEnum) : null;

  let save;
  if (Array.isArray(saveTypeEnum)) {
    save = {};
    for (const rawType of saveTypeEnum) {
      const canon = canonicalSaveType(rawType);
      if (!canon) continue;
      if (!allowedActionSet) {
        save[canon] = ['save'];
      } else if (!canManage) {
        if (canon === 'connection' || canon === 'skill') {
          save[canon] = allowedActionSet.has('save') ? ['save'] : [];
        } else if (canon === 'profile') {
          save[canon] = ['enter', 'exit'].filter((a) => allowedActionSet.has(a));
        } else {
          save[canon] = SAVE_REGISTRY[canon].actions.filter((a) => allowedActionSet.has(a));
        }
      } else {
        save[canon] = SAVE_REGISTRY[canon].actions.filter((a) => allowedActionSet.has(a));
      }
    }
  }

  const hasRun = byName.has('loop__run');
  return {
    tools,
    ...(Array.isArray(searchEnum) ? { search: [...searchEnum] } : {}),
    ...(Array.isArray(inspectEnum) ? { inspect: [...inspectEnum] } : {}),
    ...(save ? { save } : {}),
    ...(hasRun && hostTools.length > 0 ? { hostTools: [...hostTools] } : {}),
  };
}
