// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What `loop__save` takes in `data`, for each type of item and action.
//
// Each `fields` line is the text an agent reads in the tool, and the same line is read back here to
// refuse a name that Loop would drop. So the text and the check cannot say different things, and an
// agent never hears "saved" for something that was not kept.
//
// A line is a list of names. `?` marks a name that can be left out. `name: { ... }` and
// `name: [{ ... }]` give the names inside an object, or inside each object of a list. Any other text
// after a name is only for the reader.
//
// `also`    names that work and that the text leaves out: an older name, or one that only a page of Loop sends.
// `actions` action-specific field lines (`save` uses the top-level `fields` and `also` by default).
// `modes`   mutually exclusive groups of keys (for example `dream` operations).
// `after`   a note that follows the fields in the tool text.
// `extra`   where a detail without a field of its own can go.
// `ownCheck` the type refuses unknown names itself, with words of its own.

import { WRITE_REGISTRY } from './mcp/surface-registry.mjs';

const PAYLOADS = {
  connection: {
    fields: 'name, catalogId?, url?, transport?, specUrl?, headers?, command?, args?, env?, description?, pinnedTools?, enabled?, disabledTools?, hubMaxCostUsd?, allowManualAuth?',
    after: '(catalogId alone adds an app of the Catalog, and loop__search type "catalog" has the ids; url for a hosted MCP server, or transport: "rest"|"openapi"|"graphql" with url/specUrl + headers for a web API with Vault auth, or command + args + env for a local program; enabled: false turns the connection off for every agent and true turns it on again; disabledTools: ["tool_name"] turns single tools off, for example to make a connection read only; hubMaxCostUsd caps per-call spend in USD on hub connections — agents can set or lower it, while raising or removing an existing cap requires the Loop dashboard; allowManualAuth: true saves a server that Loop cannot sign in to with one click as needing a key, which the owner pastes on the Loop page in the answer; action sync takes { waitForSignIn? }; a single-use Connect Link for someone else to connect their account is loop__handoff({ action: "connect_friend_account", connectionId | catalogId, accountLabel? }); legacy loop__save action invite takes { accountLabel?, ttlMinutes?, mode?, headerName?, headerPrefix? })',
    also: ['id', 'accountLabel', 'defaultAccount', 'agentNote', 'token', 'cwd', 'type', 'projects', 'profiles', 'allowedTools', 'approval',
      'oauth', 'mcpServers', 'remoteAccess', 'installSpec', 'toolSetupId', 'home', 'apiOperations',
      'parentConnectionId', 'hubProvider', 'hubApp', 'hubAccountId', 'hubToolMap', 'hubMeta'],
    actions: {
      sync: { fields: 'waitForSignIn?', also: [] },
      invite: { fields: 'catalogId?, accountLabel?, ttlMinutes?, mode?, headerName?, headerPrefix?', also: ['projects', 'profiles'] },
      delete: { fields: '', also: ['id'] },
    },
    extra: 'description',
  },
  skill: {
    fields: 'name, description, content, projects?, needs?, pinned?',
    after: '(keep one job per Skill: separate cross-project workflows from single-project runbooks, pass projects for single-project Skills — Loop auto-creates a new personal Project slug unless it looks like a typo — omit local machine paths and one-off session details, and keep Loop as the single copy instead of duplicating locally; needs: ["<connection id or name>"] lists the Connections that the Skill uses; search shows the Skill as not ready until each of them works; [] removes the list; pinned: true marks the Skill for thin local stub sync and puts it first in MCP prompts)',
    also: ['id', 'markdown', 'profiles', 'source'],
    actions: {
      delete: { fields: '', also: ['id'] },
    },
    extra: 'content',
  },
  project: {
    label: 'profile',
    fields: 'name, description?, repositoryUrl?, repositoryUrls?',
    after: '(repositoryUrl / repositoryUrls: Git repo URL(s) for repo-based switching; action enter takes id or { repositoryUrl?, repositoryUrls? }; action add_tools takes { connections?, tools?: [{ connectionId, toolName? }] }; a profile bundle install preview is loop__handoff({ action: "preview_profile_install", bundle | link }); legacy loop__save action invite takes { name?, description?, kind?: "other"|"me", createIfMissing?, copyToClipboard? } and action install takes { bundle?, link? })',
    also: ['id', 'profile'],
    actions: {
      invite: {
        fields: 'name?, description?, kind?: "other"|"me", createIfMissing?, copyToClipboard?',
        also: ['id', 'profile', 'ownerName'],
      },
      add_tools: {
        fields: 'connections?, tools?: [{ connectionId, toolName? }]',
        also: ['id', 'profile'],
      },
      install: { fields: 'bundle?, link?', also: [] },
      enter: { fields: 'repositoryUrl?, repositoryUrls?', also: ['id', 'profile', 'project', 'name'] },
      exit: { fields: '', also: ['id', 'profile', 'project', 'name'] },
      delete: { fields: '', also: ['id', 'profile', 'project', 'name'] },
    },
    extra: 'description',
  },
  agent: {
    label: 'agent (action save, delete or memory)',
    fields: 'name, kind?, project?, allowedConnections?, allowedSkills?, pinnedSkills?, secrets?, instructions?, copyFrom?, ttlMinutes?, memoryAccess?, modules?, rateLimitPerMin?, toolMode?',
    after: '(loop__handoff({ action: "connect_my_agent", name, profile | allowedConnections, kind?, canManage?, memoryAccess? }) connects another AI agent of this owner — never a friend — with memoryAccess defaulting to "none"; action delete takes id or { agentId }; action memory takes { memory: "on" | "off" })',
    also: ['profile', 'accessSet', 'approvalMode', 'canManage', 'memoryOff', 'noPersonalCredentials'],
    actions: {
      save: {
        fields: 'name, kind?, project?, allowedConnections?, allowedSkills?, pinnedSkills?, secrets?, instructions?, copyFrom?, ttlMinutes?, memoryAccess?, modules?, rateLimitPerMin?, toolMode?',
        also: ['profile', 'accessSet', 'approvalMode', 'canManage', 'memoryOff', 'noPersonalCredentials'],
      },
      delete: {
        fields: '',
        also: ['id', 'agentId'],
      },
      invite: {
        fields: 'name, kind?, profile?, allowedConnections?, canManage?, memoryAccess?',
        also: ['project', 'accountChoice', 'accessSet', 'approvalMode'],
      },
      // The Memory switch of the agent that calls (lib/mcp/handlers/save.mjs: switchOwnMemory).
      memory: { fields: 'memory: "on" | "off"', also: [] },
    },
  },
  memory: {
    fields: 'content, title?, key?, profile?, pinned?, kind?, tags?, append?, force?',
    after: '(one Markdown note: a fact, a preference or a decision, never a secret; profile: the id of the profile that the note is about, or "all" for a note that every profile needs; without profile a new note goes to the profile that the session works in; title: a short line for the index, made from the content when left out; pinned: true asks the owner to pin it, and a pin of the owner puts the whole note in the startup context of agents; key: a stable name to update the same note later; force: true saves a note close to an existing one as a different fact)',
    also: ['id', 'text', 'project', 'projects', 'profiles', 'scope', 'source'],
    actions: {
      delete: { fields: '', also: ['id', 'key'] },
    },
    extra: 'content',
  },
  vault: {
    label: 'Vault action save',
    fields: 'key, value, description, category?, username?',
    after: ', Vault action capture { value } only (put the service name in id)',
    also: ['id', 'projects', 'profiles', 'approval'],
    actions: {
      delete: { fields: '', also: ['id', 'key'] },
    },
    extra: 'description',
  },
  invite: {
    fields: 'inviterName?, slug?',
    after: '(get or customize your personal Loop invite link to invite someone to Loop; returns inviteUrl, shareMessage, and remaining invites)',
    actions: {
      invite: { fields: 'inviterName?, slug?', also: [] },
    },
  },
  job_default: {
    fields: 'job, target, profile?',
    after: '(when the user says which connection or skill does a kind of job, for example job "send email" and target "Gmail"; each agent reads it when it starts; action delete takes id or { job })',
    also: ['project'],
    actions: {
      delete: { fields: 'job?, profile?', also: ['project'] },
    },
  },
};

const VAULT_TYPES = new Set(['api_key', 'login', 'payment', 'note']);
// What an agent calls the item in a sentence.
const NOUN = { vault: 'Vault item', job_default: 'job default' };

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// The parts of a field line, cut at the commas that are not inside brackets or quotes.
function parts(line) {
  const out = [];
  let depth = 0;
  let quote = false;
  let start = 0;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') quote = !quote;
    else if (quote) continue;
    else if ('{[('.includes(ch)) depth += 1;
    else if ('}])'.includes(ch)) depth -= 1;
    else if (ch === ',' && depth === 0) {
      out.push(line.slice(start, i));
      start = i + 1;
    }
  }
  out.push(line.slice(start));
  return out.map((part) => part.trim()).filter(Boolean);
}

// name -> { list, inner, shape }: `inner` holds the names of a nested object, or null when the value is free.
function readFields(line) {
  const fields = new Map();
  if (!line || !line.trim()) return fields;
  for (const part of parts(line)) {
    const found = /^([A-Za-z_]\w*)\??\s*([\s\S]*)$/.exec(part);
    if (!found) throw new Error(`Cannot read the field "${part}".`);
    const shape = found[2].startsWith(':') ? found[2].slice(1).trim() : '';
    const list = shape.startsWith('[{') && shape.endsWith('}]');
    const object = shape.startsWith('{') && shape.endsWith('}');
    fields.set(found[1], {
      list,
      inner: list ? readFields(shape.slice(2, -2)) : object ? readFields(shape.slice(1, -1)) : null,
      shape: list ? shape.slice(1, -1) : shape,
    });
  }
  return fields;
}

function compileSpec(spec) {
  const fields = readFields(spec.fields || '');
  const shown = [...fields.keys()];
  for (const name of spec.also || []) {
    if (!fields.has(name)) fields.set(name, { list: false, inner: null, shape: '' });
  }
  return { fields, shown, text: spec.fields || '' };
}

const COMPILED = new Map(Object.entries(PAYLOADS).map(([type, payload]) => {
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
  const payload = PAYLOADS[type];
  const after = payload.after ? (payload.after.startsWith(',') ? payload.after : ` ${payload.after}`) : '';
  return `${payload.label || type} { ${payload.fields} }${after}`;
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
  const keys = clean ? [payloadKey(clean)] : Object.keys(PAYLOADS);
  const out = {};
  for (const key of keys) {
    const payload = PAYLOADS[key];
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
      shape: `{ ${payload.fields} }`,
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
  const payload = PAYLOADS[type];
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
