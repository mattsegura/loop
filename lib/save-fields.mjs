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

const PAYLOADS = {
  connection: {
    fields: 'name, url?, command?, args?, env?, description?, pinnedTools?, enabled?, disabledTools?, hubMaxCostUsd?',
    after: '(url for a hosted MCP server, or transport: "rest"|"openapi"|"graphql" with url/specUrl + headers for a web API with Vault auth, or command + args + env for a local program; enabled: false turns the connection off for every agent and true turns it on again; disabledTools: ["tool_name"] turns single tools off, for example to make a connection read only; hubMaxCostUsd caps per-call spend in USD on hub connections — agents can set or lower it, while raising or removing an existing cap requires the Loop dashboard; action sync takes { waitForSignIn? }; action invite creates a single-use Connect Link for someone else to connect their account without a Loop login: { accountLabel?, ttlMinutes?, mode?, headerName?, headerPrefix? })',
    also: ['id', 'accountLabel', 'defaultAccount', 'agentNote', 'token', 'headers', 'cwd', 'transport', 'type', 'specUrl', 'projects', 'profiles', 'allowedTools', 'approval',
      'allowManualAuth', 'oauth', 'mcpServers', 'remoteAccess', 'installSpec', 'toolSetupId', 'home',
      'parentConnectionId', 'hubProvider', 'hubApp', 'hubAccountId', 'hubToolMap', 'hubMeta'],
    actions: {
      sync: { fields: 'waitForSignIn?', also: [] },
      invite: { fields: 'accountLabel?, ttlMinutes?, mode?, headerName?, headerPrefix?', also: ['projects', 'profiles'] },
      delete: { fields: '', also: [] },
    },
    extra: 'description',
  },
  skill: {
    fields: 'name, description, content, projects?, needs?, pinned?',
    after: '(keep one job per Skill: separate cross-project workflows from single-project runbooks, pass projects for single-project Skills — Loop auto-creates a new personal Project slug unless it looks like a typo — omit local machine paths and one-off session details, and keep Loop as the single copy instead of duplicating locally; needs: ["<connection id or name>"] lists the Connections that the Skill uses; search shows the Skill as not ready until each of them works; [] removes the list; pinned: true marks the Skill for thin local stub sync and puts it first in MCP prompts)',
    also: ['id', 'markdown', 'profiles', 'source'],
    actions: {
      delete: { fields: '', also: [] },
    },
    extra: 'content',
  },
  project: {
    label: 'profile',
    fields: 'name, description?, repositoryUrl?',
    after: '(repositoryUrl: Git repo URL; action invite takes { name?, description?, kind?: "other"|"me", createIfMissing?, copyToClipboard?, copyOnly?, shareCode? }; action add_tools takes { connections?, tools?: [{ connectionId, toolName? }] }; action install takes { bundle?, link? })',
    also: ['id', 'profile'],
    actions: {
      invite: {
        fields: 'name?, description?, kind?: "other"|"me", createIfMissing?, copyToClipboard?, copyOnly?, shareCode?',
        also: ['id', 'profile', 'ownerName'],
      },
      add_tools: {
        fields: 'connections?, tools?: [{ connectionId, toolName? }]',
        also: ['id', 'profile'],
      },
      install: { fields: 'bundle?, link?', also: [] },
      enter: { fields: '', also: ['id', 'profile', 'project', 'name'] },
      exit: { fields: '', also: ['id', 'profile', 'project', 'name'] },
      delete: { fields: '', also: ['id', 'profile', 'project', 'name'] },
    },
    extra: 'description',
  },
  agent: {
    label: 'agent (action save, invite, delete or memory)',
    fields: 'name, kind?, project?, allowedConnections?, allowedSkills?, pinnedSkills?, secrets?, instructions?, copyFrom?, ttlMinutes?, memoryAccess?, modules?, rateLimitPerMin?, toolMode?',
    after: '(action invite takes { name, kind?, project?, canManage?, memoryAccess? }; action delete takes id or { agentId }; action memory takes { memory: "on" | "off" })',
    also: ['profile', 'accountChoice', 'accessSet', 'approvalMode', 'canManage'],
    actions: {
      save: {
        fields: 'name, kind?, project?, allowedConnections?, allowedSkills?, pinnedSkills?, secrets?, instructions?, copyFrom?, ttlMinutes?, memoryAccess?, modules?, rateLimitPerMin?, toolMode?',
        also: ['profile', 'accountChoice', 'accessSet', 'approvalMode', 'canManage'],
      },
      delete: {
        fields: '',
        also: ['id', 'agentId'],
      },
      invite: {
        fields: 'name, kind?, project?, canManage?, memoryAccess?',
        also: ['profile', 'accountChoice', 'accessSet', 'approvalMode', 'allowedConnections'],
      },
      // The Memory switch of the agent that calls (lib/mcp/handlers/save.mjs: switchOwnMemory).
      memory: { fields: 'memory: "on" | "off"', also: [] },
    },
  },
  memory: {
    fields: 'content, title?, key?, profile?, pinned?, kind?, tags?, append?',
    after: '(one Markdown note: a fact, a preference or a decision, never a secret; profile: the id of the profile that the note is about, or "all" for a note that every profile needs; without profile a new note goes to the profile that the session works in; title: a short line for the index, made from the content when left out; pinned: true puts the whole note in the startup context of agents, when the owner pins it; key: a stable name to update the same note later)',
    also: ['id', 'text', 'project', 'projects', 'profiles', 'scope', 'source'],
    actions: {
      delete: { fields: '', also: [] },
    },
    extra: 'content',
  },
  vault: {
    label: 'Vault action save',
    fields: 'key, value, description, category?, username?',
    after: ', Vault action capture { value } only (put the service name in id)',
    also: ['id', 'projects', 'profiles', 'approval'],
    actions: {
      delete: { fields: '', also: [] },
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
};

const VAULT_TYPES = new Set(['api_key', 'login', 'payment', 'note']);
// What an agent calls the item in a sentence.
const NOUN = { vault: 'Vault item' };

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
      lines.push(`Loop does not keep ${quoted(top)} for ${noun} action "${effAction}", so ${nothing}. Pass id or ids instead of data.`);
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
