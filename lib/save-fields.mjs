// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 2 — Intake Desk (Single Typed Write Contract):
// Structured typed field table for `loop__write` and legacy `loop__save` payloads.
//
// Every output — unknown-field validation (`unknownSaveFields`), on-demand JSON Schema
// (`writeDataJsonSchema`, `describeSaveSchema`), compact tool text (`saveDataText`), and
// test introspection (`shownFields`, `checkedActions`) — is generated from ONE typed table
// instead of parsing English prose strings by hand.

import { WRITE_REGISTRY } from './mcp/surface-registry.mjs';

function f(name, { optional = false, type = null, enum: enumValues = null, items = null, properties = null } = {}) {
  return Object.freeze({
    name,
    optional: Boolean(optional),
    ...(type ? { type } : {}),
    ...(Array.isArray(enumValues) ? { enum: Object.freeze([...enumValues]) } : {}),
    ...(Array.isArray(items) ? { items: Object.freeze(items) } : {}),
    ...(Array.isArray(properties) ? { properties: Object.freeze(properties) } : {}),
  });
}

const opt = (name, opts = {}) => f(name, { ...opts, optional: true });

// Structured typed payload descriptors per canonical item family and action.
export const WRITE_FIELD_TABLE = Object.freeze({
  connection: Object.freeze({
    fields: Object.freeze([
      f('name', { type: 'string' }),
      opt('catalogId', { type: 'string' }),
      opt('url', { type: 'string' }),
      opt('transport', { type: 'string', enum: ['http', 'sse', 'stdio', 'rest', 'openapi', 'graphql', 'hub'] }),
      opt('specUrl', { type: 'string' }),
      opt('headers', { type: 'object' }),
      opt('command', { type: 'string' }),
      opt('args', { type: 'array' }),
      opt('env', { type: 'object' }),
      opt('description', { type: 'string' }),
      opt('pinnedTools', { type: 'array' }),
      opt('enabled', { type: 'boolean' }),
      opt('disabledTools', { type: 'array' }),
      opt('hubMaxCostUsd', { type: 'number' }),
      opt('allowManualAuth', { type: 'boolean' }),
    ]),
    after: '(catalogId alone adds an app of the Catalog, and loop__search type "catalog" has the ids; url for a hosted MCP server, or transport: "rest"|"openapi"|"graphql" with url/specUrl + headers for a web API with Vault auth, or command + args + env for a local program; enabled: false turns the connection off for every agent and true turns it on again; disabledTools: ["tool_name"] turns single tools off, for example to make a connection read only; hubMaxCostUsd caps per-call spend in USD on hub connections — agents can set or lower it, while raising or removing an existing cap requires the Loop dashboard; allowManualAuth: true saves a server that Loop cannot sign in to with one click as needing a key, which the owner pastes on the Loop page in the answer; action sync takes { waitForSignIn? }; a single-use Connect Link for someone else to connect their account is loop__handoff({ action: "connect_friend_account", connectionId | catalogId, accountLabel? }); legacy loop__save action invite takes { accountLabel?, ttlMinutes?, mode?, headerName?, headerPrefix? })',
    also: Object.freeze([
      'id', 'accountLabel', 'defaultAccount', 'agentNote', 'token', 'cwd', 'type', 'projects', 'profiles',
      'allowedTools', 'approval', 'oauth', 'mcpServers', 'remoteAccess', 'installSpec', 'toolSetupId', 'home',
      'apiOperations', 'parentConnectionId', 'hubProvider', 'hubApp', 'hubAccountId', 'hubToolMap', 'hubMeta',
    ]),
    actions: Object.freeze({
      sync: Object.freeze({ fields: Object.freeze([opt('waitForSignIn', { type: 'boolean' })]), also: Object.freeze([]) }),
      invite: Object.freeze({
        fields: Object.freeze([
          opt('catalogId', { type: 'string' }),
          opt('accountLabel', { type: 'string' }),
          opt('ttlMinutes', { type: 'number' }),
          opt('mode', { type: 'string' }),
          opt('headerName', { type: 'string' }),
          opt('headerPrefix', { type: 'string' }),
        ]),
        also: Object.freeze(['projects', 'profiles']),
      }),
      delete: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id']) }),
    }),
    extra: 'description',
  }),

  skill: Object.freeze({
    fields: Object.freeze([
      f('name', { type: 'string' }),
      f('description', { type: 'string' }),
      f('content', { type: 'string' }),
      opt('profiles', { type: 'array' }),
      opt('needs', { type: 'array' }),
      opt('pinned', { type: 'boolean' }),
    ]),
    after: '(keep one job per Skill: separate cross-profile workflows from single-profile runbooks, pass profiles for single-profile Skills — Loop auto-creates a new personal Profile slug unless it looks like a typo — omit local machine paths and one-off session details, and keep Loop as the single copy instead of duplicating locally; needs: ["<connection id or name>"] lists the Connections that the Skill uses; search shows the Skill as not ready until each of them works; [] removes the list; pinned: true marks the Skill for thin local stub sync and puts it first in MCP prompts)',
    also: Object.freeze(['id', 'markdown', 'projects', 'source']),
    actions: Object.freeze({
      delete: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id']) }),
    }),
    extra: 'content',
  }),

  project: Object.freeze({
    label: 'profile',
    fields: Object.freeze([
      f('name', { type: 'string' }),
      opt('description', { type: 'string' }),
      opt('repositoryUrl', { type: 'string' }),
      opt('repositoryUrls', { type: 'array' }),
    ]),
    after: '(repositoryUrl / repositoryUrls: Git repo URL(s) for repo-based switching; action enter takes id or { repositoryUrl?, repositoryUrls? }; action add_tools takes { connections?, tools?: [{ connectionId, toolName? }] }; a profile bundle install preview is loop__handoff({ action: "preview_profile_install", bundle | link }); legacy loop__save action invite takes { name?, description?, kind?: "other"|"me", createIfMissing?, copyToClipboard? } and action install takes { bundle?, link? })',
    also: Object.freeze(['id', 'profile']),
    actions: Object.freeze({
      invite: Object.freeze({
        fields: Object.freeze([
          opt('name', { type: 'string' }),
          opt('description', { type: 'string' }),
          opt('kind', { type: 'string', enum: ['other', 'me'] }),
          opt('createIfMissing', { type: 'boolean' }),
          opt('copyToClipboard', { type: 'boolean' }),
        ]),
        also: Object.freeze(['id', 'profile', 'ownerName']),
      }),
      add_tools: Object.freeze({
        fields: Object.freeze([
          opt('connections', { type: 'array' }),
          opt('tools', {
            type: 'array',
            items: [f('connectionId', { type: 'string' }), opt('toolName', { type: 'string' })],
          }),
        ]),
        also: Object.freeze(['id', 'profile']),
      }),
      install: Object.freeze({
        fields: Object.freeze([opt('bundle', { type: 'object' }), opt('link', { type: 'string' })]),
        also: Object.freeze([]),
      }),
      enter: Object.freeze({
        fields: Object.freeze([opt('repositoryUrl', { type: 'string' }), opt('repositoryUrls', { type: 'array' })]),
        also: Object.freeze(['id', 'profile', 'project', 'name']),
      }),
      exit: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id', 'profile', 'project', 'name']) }),
      delete: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id', 'profile', 'project', 'name']) }),
    }),
    extra: 'description',
  }),

  agent: Object.freeze({
    label: 'agent (action save, delete or memory)',
    fields: Object.freeze([
      f('name', { type: 'string' }),
      opt('kind', { type: 'string' }),
      opt('project', { type: 'string' }),
      opt('allowedConnections', { type: 'array' }),
      opt('allowedSkills', { type: 'array' }),
      opt('pinnedSkills', { type: 'array' }),
      opt('secrets', { type: 'array' }),
      opt('instructions', { type: 'string' }),
      opt('copyFrom', { type: 'string' }),
      opt('ttlMinutes', { type: 'number' }),
      opt('memoryAccess', { type: 'string', enum: ['none', 'read', 'read_write'] }),
      opt('modules', { type: 'object' }),
      opt('rateLimitPerMin', { type: 'number' }),
      opt('toolMode', { type: 'string' }),
    ]),
    after: '(loop__handoff({ action: "connect_my_agent", name, profile | allowedConnections, kind?, canManage?, memoryAccess? }) connects another AI agent of this owner — never a friend — with memoryAccess defaulting to "none"; action delete takes id or { agentId }; action memory takes { memory: "on" | "off" })',
    also: Object.freeze(['profile', 'accessSet', 'approvalMode', 'canManage', 'memoryOff', 'noPersonalCredentials']),
    actions: Object.freeze({
      delete: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id', 'agentId']) }),
      invite: Object.freeze({
        fields: Object.freeze([
          f('name', { type: 'string' }),
          opt('kind', { type: 'string' }),
          opt('profile', { type: 'string' }),
          opt('allowedConnections', { type: 'array' }),
          opt('canManage', { type: 'boolean' }),
          opt('memoryAccess', { type: 'string', enum: ['none', 'read', 'read_write'] }),
        ]),
        also: Object.freeze(['project', 'accountChoice', 'accessSet', 'approvalMode']),
      }),
      // The Memory switch of the agent that calls (lib/mcp/handlers/save.mjs: switchOwnMemory).
      memory: Object.freeze({
        fields: Object.freeze([f('memory', { type: 'string', enum: ['on', 'off'] })]),
        also: Object.freeze([]),
      }),
    }),
  }),

  memory: Object.freeze({
    fields: Object.freeze([
      f('content', { type: 'string' }),
      opt('title', { type: 'string' }),
      opt('key', { type: 'string' }),
      opt('profile', { type: 'string' }),
      opt('pinned', { type: 'boolean' }),
      opt('kind', { type: 'string', enum: ['fact', 'preference', 'decision', 'project', 'note'] }),
      opt('tags', { type: 'array' }),
      opt('append', { type: 'boolean' }),
      opt('force', { type: 'boolean' }),
    ]),
    after: '(one Markdown note: a fact, a preference or a decision, never a secret; profile: the id of the profile that the note is about, or "all" for a note that every profile needs; without profile a new note goes to the profile that the session works in; title: a short line for the index, made from the content when left out; pinned: true asks the owner to pin it, and a pin of the owner puts the whole note in the startup context of agents; key: a stable name to update the same note later; force: true saves a note close to an existing one as a different fact)',
    also: Object.freeze(['id', 'text', 'project', 'projects', 'profiles', 'scope', 'source']),
    actions: Object.freeze({
      delete: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id', 'key']) }),
    }),
    extra: 'content',
  }),

  vault: Object.freeze({
    label: 'Vault action save',
    fields: Object.freeze([
      f('key', { type: 'string' }),
      f('value', { type: 'string' }),
      f('description', { type: 'string' }),
      opt('category', { type: 'string' }),
      opt('username', { type: 'string' }),
    ]),
    after: ', Vault action capture { value } only (put the service name in id)',
    also: Object.freeze(['id', 'projects', 'profiles', 'approval']),
    actions: Object.freeze({
      delete: Object.freeze({ fields: Object.freeze([]), also: Object.freeze(['id', 'key']) }),
    }),
    extra: 'description',
  }),

  invite: Object.freeze({
    fields: Object.freeze([opt('inviterName', { type: 'string' }), opt('slug', { type: 'string' })]),
    after: '(get or customize your personal Loop invite link to invite someone to Loop; returns inviteUrl, shareMessage, and remaining invites)',
    actions: Object.freeze({
      invite: Object.freeze({
        fields: Object.freeze([opt('inviterName', { type: 'string' }), opt('slug', { type: 'string' })]),
        also: Object.freeze([]),
      }),
    }),
  }),

  job_default: Object.freeze({
    fields: Object.freeze([
      f('job', { type: 'string' }),
      f('target', { type: 'string' }),
      opt('profile', { type: 'string' }),
    ]),
    after: '(when the user says which connection or skill does a kind of job, for example job "send email" and target "Gmail"; each agent reads it when it starts; action delete takes id or { job })',
    also: Object.freeze(['project']),
    actions: Object.freeze({
      delete: Object.freeze({
        fields: Object.freeze([opt('job', { type: 'string' }), opt('profile', { type: 'string' })]),
        also: Object.freeze(['project']),
      }),
    }),
  }),
});

const VAULT_TYPES = new Set(['api_key', 'login', 'payment', 'note']);
// What an agent calls the item in a sentence.
const NOUN = { vault: 'Vault item', job_default: 'job default' };

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function formatField(field) {
  const q = field.optional ? '?' : '';
  if (Array.isArray(field.items) && field.items.length > 0) {
    return `${field.name}${q}: [{ ${formatFields(field.items)} }]`;
  }
  if (Array.isArray(field.properties) && field.properties.length > 0) {
    return `${field.name}${q}: { ${formatFields(field.properties)} }`;
  }
  if (Array.isArray(field.enum) && field.enum.length > 0 && !field.optional) {
    return `${field.name}: ${field.enum.map((v) => `"${v}"`).join(' | ')}`;
  }
  return `${field.name}${q}`;
}

function formatFields(fieldList) {
  return (Array.isArray(fieldList) ? fieldList : []).map(formatField).join(', ');
}

function compileFieldMap(fieldList) {
  const map = new Map();
  for (const field of Array.isArray(fieldList) ? fieldList : []) {
    const isList = Array.isArray(field.items) && field.items.length > 0;
    const isObj = Array.isArray(field.properties) && field.properties.length > 0;
    const innerList = isList ? field.items : isObj ? field.properties : null;
    map.set(field.name, {
      spec: field,
      list: isList,
      inner: innerList ? compileFieldMap(innerList) : null,
      shape: innerList ? `{ ${formatFields(innerList)} }` : '',
    });
  }
  return map;
}

function fieldToJsonSchema(field) {
  if (Array.isArray(field.items) && field.items.length > 0) {
    return { type: 'array', items: fieldListToJsonSchema(field.items) };
  }
  if (Array.isArray(field.properties) && field.properties.length > 0) {
    return fieldListToJsonSchema(field.properties);
  }
  const out = {};
  if (field.type) out.type = field.type;
  if (Array.isArray(field.enum) && field.enum.length > 0) out.enum = [...field.enum];
  return out;
}

function fieldListToJsonSchema(fieldList, also = []) {
  const properties = {};
  const required = [];
  for (const field of Array.isArray(fieldList) ? fieldList : []) {
    properties[field.name] = fieldToJsonSchema(field);
    if (!field.optional) required.push(field.name);
  }
  for (const name of also) {
    if (!Object.hasOwn(properties, name)) properties[name] = {};
  }
  return {
    type: 'object',
    properties,
    ...(required.length > 0 ? { required } : {}),
    additionalProperties: false,
  };
}

function compileSpec(spec) {
  const fieldList = Array.isArray(spec.fields) ? spec.fields : [];
  const fields = compileFieldMap(fieldList);
  const shown = fieldList.map((entry) => entry.name);
  for (const name of spec.also || []) {
    if (!fields.has(name)) fields.set(name, { spec: opt(name), list: false, inner: null, shape: '' });
  }
  return {
    fields,
    fieldList,
    also: spec.also || [],
    shown,
    text: formatFields(fieldList),
    schema: fieldListToJsonSchema(fieldList, spec.also || []),
  };
}

const COMPILED = new Map(Object.entries(WRITE_FIELD_TABLE).map(([type, payload]) => {
  const base = compileSpec(payload);
  const actions = new Map([['save', base]]);
  for (const [action, spec] of Object.entries(payload.actions || {})) {
    actions.set(action, compileSpec(spec));
  }
  return [type, { base, actions }];
}));

function payloadKey(type) {
  if (VAULT_TYPES.has(type)) return 'vault';
  return type === 'profile' ? 'project' : type;
}

function normalizeAction(action) {
  const clean = typeof action === 'string' ? action.trim().toLowerCase() : '';
  return clean || 'save';
}

function actionSpec(type, action) {
  const entry = COMPILED.get(type);
  if (!entry) return null;
  return entry.actions.get(action) || entry.base;
}

function payloadText(type) {
  const payload = WRITE_FIELD_TABLE[type];
  const compiled = COMPILED.get(type);
  const after = payload.after ? (payload.after.startsWith(',') ? payload.after : ` ${payload.after}`) : '';
  return `${payload.label || type} { ${compiled.base.text} }${after}`;
}

/** Generated JSON Schema for `data` of a given `(type, action)` with `additionalProperties: false`. */
export function writeDataJsonSchema(rawType, action = 'save') {
  const key = payloadKey(String(rawType || '').trim().toLowerCase());
  const spec = actionSpec(key, normalizeAction(action));
  return spec ? structuredClone(spec.schema) : null;
}

// The text of `data` in the tool, for the types that this agent can save.
export function saveDataText(types, { lead = 'Item payload: ' } = {}) {
  const texts = types.map(payloadText);
  const last = texts.pop();
  return `${lead}${texts.length ? `${texts.join(', ')}, or ` : ''}${last}.`;
}

// The names of a type that the tool text shows, for the tests that keep text and check together.
export function shownFields(type, action = null) {
  const key = payloadKey(type);
  const entry = COMPILED.get(key);
  if (!entry) return [];
  if (action !== null) {
    return [...(actionSpec(key, normalizeAction(action))?.shown || [])];
  }
  const names = new Set(entry.base.shown);
  for (const spec of entry.actions.values()) {
    for (const name of spec.shown) names.add(name);
  }
  return [...names];
}

// All actions whose data fields are checked for a type.
export function checkedActions(type) {
  const entry = COMPILED.get(payloadKey(type));
  return entry ? [...entry.actions.keys()] : [];
}

function collectUnknown(value, fields, path, found) {
  for (const [key, entry] of Object.entries(value)) {
    const field = fields.get(key);
    if (!field) {
      found.push({ path, key });
      continue;
    }
    if (!field.inner) continue;
    const items = field.list ? (Array.isArray(entry) ? entry : []) : [entry];
    items.forEach((item, n) => {
      if (isPlainObject(item)) collectUnknown(item, field.inner, `${path}${key}${field.list ? `[${n}]` : ''}.`, found);
    });
  }
}

function quoted(names) {
  return names.map((name) => `"${name}"`).join(', ');
}

function findOtherActionForKeys(type, currentAction, keys) {
  const entry = COMPILED.get(type);
  if (!entry) return null;
  for (const [otherAction, spec] of entry.actions.entries()) {
    if (otherAction === currentAction || !spec.text) continue;
    const matched = keys.filter((k) => spec.fields.has(k));
    if (matched.length > 0) return { action: otherAction, keys: matched };
  }
  return null;
}

// On-demand schema summary for `loop__inspect({ type: "schema", id })` so agents fetch write payload
// definitions only when needed instead of paying 6 KB of prose on every turn.
export function describeSaveSchema(rawType = '') {
  const clean = String(rawType || '').trim().toLowerCase();
  const keys = clean ? [payloadKey(clean)] : Object.keys(WRITE_FIELD_TABLE);
  const out = {};
  for (const key of keys) {
    const payload = WRITE_FIELD_TABLE[key];
    const compiled = COMPILED.get(key);
    if (!payload || !compiled) continue;
    // Only the actions that loop__write takes (lib/mcp/surface-registry.mjs). Invites and installs are
    // loop__handoff jobs; the legacy loop__save still accepts them, but an agent is never shown them here.
    const writeType = key === 'project' ? 'profile' : key === 'vault' ? 'api_key' : key;
    const writeActions = WRITE_REGISTRY[writeType]?.actions;
    if (!writeActions) {
      if (HANDOFF_ROUTES[key]) out[payload.label || key] = { type: key, handoff: HANDOFF_ROUTES[key] };
      continue;
    }
    const actions = {};
    for (const [act, spec] of compiled.actions.entries()) {
      if (!writeActions.includes(act)) continue;
      actions[act] = { fields: spec.shown, ...(spec.text ? { shape: `{ ${spec.text} }` } : {}) };
    }
    out[payload.label || key] = {
      type: writeType === 'api_key' ? 'vault' : writeType,
      ...(HANDOFF_ROUTES[key] ? { handoff: HANDOFF_ROUTES[key] } : {}),
      fields: compiled.base.shown,
      shape: `{ ${compiled.base.text} }`,
      // The legacy loop__save actions are not loop__write ones: leave them out of what an agent inspects.
      ...(payload.after ? { notes: payload.after.replace(/^\s*,\s*/, '').replace(/; legacy loop__save [^)]*\)$/, ')') } : {}),
      actions,
    };
  }
  return clean ? (Object.values(out)[0] || null) : out;
}

// Jobs of these types that are loop__handoff actions, not loop__write ones.
const HANDOFF_ROUTES = {
  connection: 'Connect Link for someone else: loop__handoff({ action: "connect_friend_account", connectionId | catalogId, accountLabel? })',
  agent: 'Connect another AI agent of this owner: loop__handoff({ action: "connect_my_agent", name, profile | allowedConnections })',
  project: 'Preview a profile bundle install: loop__handoff({ action: "preview_profile_install", bundle | link })',
  invite: 'Personal Loop invite link: loop__handoff({ action: "referral_link", inviterName?, slug? })',
};

const BATCH_DELETE_SCHEMA_TYPES = new Set(['memory', 'skill', 'connection']);

// Null when Loop keeps every name in `data`. Otherwise the sentence for the agent: which names Loop
// would drop, that the call did nothing, and the names that the place takes.
export function unknownSaveFields(rawType, data, action = 'save') {
  const type = payloadKey(rawType);
  const payload = WRITE_FIELD_TABLE[type];
  if (!payload || payload.ownCheck || !isPlainObject(data)) return null;
  const effAction = normalizeAction(action);
  const spec = actionSpec(type, effAction);
  if (!spec) return null;

  const found = [];
  collectUnknown(data, spec.fields, '', found);
  if (found.length === 0) return null;

  const noun = NOUN[type] || type;
  const nothing = effAction === 'save' ? 'nothing was saved' : 'nothing was done';
  const top = found.filter((f) => f.path === '').map((f) => f.key);
  const lines = [];
  if (top.length > 0) {
    if (!spec.text) {
      const idHint = BATCH_DELETE_SCHEMA_TYPES.has(type) ? 'Pass id or ids instead of data.' : 'Pass id instead of data.';
      lines.push(`Loop does not keep ${quoted(top)} for ${noun} action "${effAction}", so ${nothing}. ${idHint}`);
    } else {
      const other = findOtherActionForKeys(type, effAction, top);
      const actionNote = other ? ` Use action "${other.action}" for ${quoted(other.keys)}.` : '';
      const scopeLabel = effAction === 'save' ? `a ${noun}` : `${noun} action "${effAction}"`;
      lines.push(`Loop does not keep ${quoted(top)} for ${scopeLabel}, so ${nothing}.${actionNote} data takes { ${spec.text} }.${effAction === 'save' && payload.extra ? ` Put other details in ${payload.extra}.` : ''}`);
    }
  }
  // One sentence for each nested place, with the shape of that place.
  const nested = new Map();
  for (const f of found.filter((f) => f.path !== '')) nested.set(f.path, [...(nested.get(f.path) || []), f.key]);
  for (const [path, keys] of nested) {
    const place = path.slice(0, -1);
    const field = place.replace(/\[\d+\]/g, '').split('.').reduce((at, name) => at?.inner?.get(name) || at?.get?.(name), spec.fields);
    lines.push(`Loop does not keep ${quoted(keys)} in data.${place}, so ${nothing}. It takes ${field?.shape || 'other fields'}.`);
  }
  return lines.join(' ');
}
