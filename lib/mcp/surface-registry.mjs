// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Single registration table for Loop's built-in MCP surface: tool names, supported
// search/inspect/write/handoff types, module bindings, and per-type actions.
// JSON Schema enums (lib/mcp/tool-schemas.mjs), runtime validation/dispatch
// (lib/mcp/handlers/*), initialize metadata, and /health?detail=1 all derive from here.

export const BUILTIN_LOOP_TOOLS = Object.freeze([
  'loop__search',
  'loop__inspect',
  'loop__run',
  'loop__resume',
  'loop__write',
  'loop__handoff',
]);

// Accepted in tools/call for deployed agents still calling loop__save; never listed in tools/list.
export const LEGACY_LOOP_TOOLS = Object.freeze([
  'loop__save',
]);

// Canonical public search types, in schema order.
export const SEARCH_REGISTRY = Object.freeze({
  all: Object.freeze({ module: null }),
  tools: Object.freeze({ module: 'connections' }),
  connections: Object.freeze({ module: 'connections' }),
  // The apps that Loop can add (lib/app-catalog.mjs).
  catalog: Object.freeze({ module: 'connections' }),
  skills: Object.freeze({ module: 'skills' }),
  memory: Object.freeze({ module: 'memory' }),
  vault: Object.freeze({ module: 'vault' }),
  profiles: Object.freeze({ module: null, aliases: Object.freeze(['projects']) }),
  // What waits for the user, and what this agent did.
  status: Object.freeze({ module: null }),
  // Filtered recent tool calls, approvals, and errors (scoped to caller access).
  activity: Object.freeze({ module: null }),
});

// Canonical public inspect types, in schema order.
export const INSPECT_REGISTRY = Object.freeze({
  tool: Object.freeze({ module: 'connections' }),
  connection: Object.freeze({ module: 'connections' }),
  skill: Object.freeze({ module: 'skills' }),
  memory: Object.freeze({ module: 'memory' }),
  profile: Object.freeze({ module: null, aliases: Object.freeze(['project']) }),
  agent: Object.freeze({ module: null }),
  computer: Object.freeze({ module: null }),
  call: Object.freeze({ module: null }),
  limits: Object.freeze({ module: null }),
  catalog: Object.freeze({ module: 'connections' }),
  schema: Object.freeze({ module: null }),
  result: Object.freeze({ module: 'connections' }),
});

// Canonical public write types and actions for `loop__write`.
// Handoff/delegation/capture actions live on `loop__handoff` so verbs never collide.
export const WRITE_REGISTRY = Object.freeze({
  connection: Object.freeze({
    module: 'connections',
    actions: Object.freeze(['save', 'delete', 'sync']),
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
    actions: Object.freeze(['save', 'delete', 'enter', 'exit', 'add_tools']),
    sessionActions: Object.freeze(['enter', 'exit', 'add_tools']),
  }),
  agent: Object.freeze({
    module: null,
    actions: Object.freeze(['save', 'delete', 'memory']),
  }),
  job_default: Object.freeze({
    module: 'connections',
    actions: Object.freeze(['save', 'delete']),
  }),
  api_key: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'delete']),
  }),
  login: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'delete']),
  }),
  payment: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'delete']),
  }),
  note: Object.freeze({
    module: 'vault',
    actions: Object.freeze(['save', 'delete']),
  }),
});

// Canonical explicit handoff actions for `loop__handoff`.
export const HANDOFF_REGISTRY = Object.freeze({
  capture_secret: Object.freeze({ module: 'vault' }),
  connect_friend_account: Object.freeze({ module: 'connections' }),
  connect_my_agent: Object.freeze({ module: null }),
  preview_profile_install: Object.freeze({ module: null }),
  referral_link: Object.freeze({ module: null }),
  owner_link: Object.freeze({ module: null }),
});

// Legacy compatibility extensions on top of `WRITE_REGISTRY` (used by the hidden `loop__save`
// alias and `loop__handoff` delegation). Derived from `WRITE_REGISTRY` so the two registries
// cannot drift on shared types or actions.
const LEGACY_SAVE_EXTRA_ACTIONS = Object.freeze({
  connection: Object.freeze(['invite']),
  profile: Object.freeze(['invite', 'install']),
  agent: Object.freeze(['invite']),
  api_key: Object.freeze(['capture']),
  login: Object.freeze(['capture']),
  payment: Object.freeze(['capture']),
  note: Object.freeze(['capture']),
});

export const SAVE_REGISTRY = Object.freeze({
  ...Object.fromEntries(
    Object.entries(WRITE_REGISTRY).map(([type, spec]) => {
      const extra = LEGACY_SAVE_EXTRA_ACTIONS[type];
      if (!extra) return [type, spec];
      return [type, Object.freeze({ ...spec, actions: Object.freeze([...spec.actions, ...extra]) })];
    }),
  ),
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
const WRITE_ALIAS_MAP = aliasMapFrom(WRITE_REGISTRY);

export const SEARCH_TYPES = Object.freeze(Object.keys(SEARCH_REGISTRY));
export const SEARCH_TYPE_MODULES = moduleMapFrom(SEARCH_REGISTRY);

export const INSPECT_TYPES = Object.freeze(Object.keys(INSPECT_REGISTRY));
export const INSPECT_TYPE_MODULES = moduleMapFrom(INSPECT_REGISTRY);
export const VALID_INSPECT_TYPES = new Set([
  ...INSPECT_TYPES,
  ...Object.values(INSPECT_REGISTRY).flatMap((spec) => spec.aliases || []),
]);

export const WRITE_PUBLIC_TYPES = Object.freeze(Object.keys(WRITE_REGISTRY));
export const WRITE_TYPE_MODULES = moduleMapFrom(WRITE_REGISTRY);
export const WRITE_ACTIONS = Object.freeze([
  ...new Set(Object.values(WRITE_REGISTRY).flatMap((spec) => spec.actions)),
]);

export const HANDOFF_ACTIONS = Object.freeze(Object.keys(HANDOFF_REGISTRY));
export const HANDOFF_ACTION_MODULES = moduleMapFrom(HANDOFF_REGISTRY);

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

export function canonicalWriteType(raw) {
  const clean = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return WRITE_ALIAS_MAP.get(clean) || '';
}

export function saveActionsForType(raw, { includeSession = true } = {}) {
  const canon = canonicalSaveType(raw);
  if (!canon) return [];
  const spec = SAVE_REGISTRY[canon];
  if (includeSession || !spec.sessionActions?.length) return spec.actions;
  const sessionSet = new Set(spec.sessionActions);
  return spec.actions.filter((action) => !sessionSet.has(action));
}

export function writeActionsForType(raw, { includeSession = true } = {}) {
  const canon = canonicalWriteType(raw);
  if (!canon) return [];
  const spec = WRITE_REGISTRY[canon];
  if (includeSession || !spec.sessionActions?.length) return spec.actions;
  const sessionSet = new Set(spec.sessionActions);
  return spec.actions.filter((action) => !sessionSet.has(action));
}

/**
 * Single capability lookup consulted by both batch validation (`jsonrpc.mjs`) and the single-item
 * executor (`save.mjs`): enforces `WRITE_REGISTRY` for `loop__write` and `SAVE_REGISTRY` for
 * `loop__save` / `loop__handoff`.
 */
export function actionsForWriteTool(toolName, rawType, { includeSession = true } = {}) {
  if (toolName === 'loop__write') return writeActionsForType(rawType, { includeSession });
  return saveActionsForType(rawType, { includeSession });
}

export function handoffHintForWriteAction(rawType, action) {
  const canon = canonicalSaveType(rawType);
  if (action === 'capture' && ['api_key', 'login', 'payment', 'note'].includes(canon)) {
    return 'Use loop__handoff({ action: "capture_secret", secretType: "' + canon + '", label: "<label>" }) instead.';
  }
  if (canon === 'connection' && action === 'invite') {
    return 'Use loop__handoff({ action: "connect_friend_account", connectionId | catalogId }) instead.';
  }
  if (canon === 'agent' && action === 'invite') {
    return 'Use loop__handoff({ action: "connect_my_agent", name, profile | allowedConnections }) instead.';
  }
  if (canon === 'profile' && action === 'install') {
    return 'Use loop__handoff({ action: "preview_profile_install", bundle | link }) instead.';
  }
  if (canon === 'invite') {
    return 'Use loop__handoff({ action: "referral_link" }) instead.';
  }
  return '';
}

export function describeBuiltinSurface({ hostTools = [] } = {}) {
  const write = {};
  for (const type of WRITE_PUBLIC_TYPES) {
    write[type] = [...WRITE_REGISTRY[type].actions];
  }
  const save = {};
  for (const type of SAVE_PUBLIC_TYPES) {
    save[type] = [...SAVE_REGISTRY[type].actions];
  }
  return {
    tools: [...BUILTIN_LOOP_TOOLS],
    search: [...SEARCH_TYPES],
    inspect: [...INSPECT_TYPES],
    write,
    handoff: [...HANDOFF_ACTIONS],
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
  const writeProps = byName.get('loop__write')?.inputSchema?.properties;
  const writeTypeEnum = writeProps?.type?.enum;
  const writeActionEnum = writeProps?.action?.enum;
  const allowedWriteActions = Array.isArray(writeActionEnum) ? new Set(writeActionEnum) : null;
  const handoffEnum = byName.get('loop__handoff')?.inputSchema?.properties?.action?.enum;

  let write;
  if (Array.isArray(writeTypeEnum)) {
    write = {};
    for (const rawType of writeTypeEnum) {
      const canon = canonicalWriteType(rawType);
      if (!canon) continue;
      if (!allowedWriteActions) {
        write[canon] = ['save'];
      } else if (!canManage) {
        if (canon === 'connection' || canon === 'skill') {
          write[canon] = allowedWriteActions.has('save') ? ['save'] : [];
        } else if (canon === 'profile') {
          write[canon] = ['enter', 'exit'].filter((a) => allowedWriteActions.has(a));
        } else {
          write[canon] = WRITE_REGISTRY[canon].actions.filter((a) => allowedWriteActions.has(a));
        }
      } else {
        write[canon] = WRITE_REGISTRY[canon].actions.filter((a) => allowedWriteActions.has(a));
      }
    }
  }

  // Legacy `save` summary kept for callers inspecting older `surface.save` keys.
  const saveProps = byName.get('loop__save')?.inputSchema?.properties;
  let save;
  if (Array.isArray(saveProps?.type?.enum)) {
    const allowedActionSet = Array.isArray(saveProps?.action?.enum) ? new Set(saveProps.action.enum) : null;
    save = {};
    for (const rawType of saveProps.type.enum) {
      const canon = canonicalSaveType(rawType);
      if (!canon) continue;
      save[canon] = allowedActionSet
        ? SAVE_REGISTRY[canon].actions.filter((a) => allowedActionSet.has(a))
        : ['save'];
    }
  } else if (write) {
    save = { ...write };
  }

  const hasRun = byName.has('loop__run');
  return {
    tools,
    ...(Array.isArray(searchEnum) ? { search: [...searchEnum] } : {}),
    ...(Array.isArray(inspectEnum) ? { inspect: [...inspectEnum] } : {}),
    ...(write ? { write } : {}),
    ...(Array.isArray(handoffEnum) ? { handoff: [...handoffEnum] } : {}),
    ...(save ? { save } : {}),
    ...(hasRun && hostTools.length > 0 ? { hostTools: [...hostTools] } : {}),
  };
}
