// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { isApiTransport } from '../transports.mjs';
import { admitConnectionWrite, checkConnectionWrite } from '../connection-admission.mjs';
import { normalizeEncodedVaultRefs } from '../api-common.mjs';
import { isPlainObject, isRawInternalError, readJsonBody, sendJson } from '../http/transport.mjs';
import { DATA_BYTES, hasData, packData, unpackData } from '../your-data.mjs';
import { isDuplicateEntry } from '../importers.mjs';
import { brandDomain } from '../logos.mjs';
import { getHostedOriginPolicy } from '../outbound-policy.mjs';
import { listPersonalUpstreamOrigins } from '../personal-upstreams.mjs';
import { vaultItemMode } from '../policies.mjs';
import { normalizeItemProfiles } from '../profiles.mjs';
import { removeWithUndo } from '../undo.mjs';
import { centsToday } from '../card-limit.mjs';
import { closeAndDeleteCard, madeCards } from '../card-maker.mjs';
import { APPROVAL_MODES, VAULT_TYPES, captureUsernameOf } from '../vault.mjs';
import { CAPTURE_KEY_RE } from '../vault-intake.mjs';
import { SECRET_KINDS, normalizeArgBindings, normalizeSecretKind, secretKindOf } from '../secret-kinds.mjs';
import { connectionSecretKeys, isInternalVaultKey } from '../secret-refs.mjs';
import { CREDENTIAL_MODES, checkCredentialUse, credentialAgentId, normalizeCredential } from '../credential-modes.mjs';
import { mergeAllowedSinks, normalizeAllowedSinkEntry, normalizeAllowedSinks, sinkKey, validateAllowedSinks } from '../sink.mjs';

const CAPTURE_REQUEST_KEYS = new Set([
  'form',
  'value',
  'existingKey',
  'label',
  'entries',
  'allowAgent',
  'bindDestination',
  'allowedSinks',
  'connect',
  'password',
  'confirmMove',
  'trustPrivateAddress',
  'confirmRebind',
  'credential',
  'kind',
  'username',
]);
const CAPTURE_BOOLEAN_KEYS = ['allowAgent', 'bindDestination', 'connect', 'confirmMove', 'trustPrivateAddress', 'confirmRebind'];
const CAPTURE_ENTRY_KEYS = new Set(['ref', 'value', 'existingKey', 'label', 'username']);
const MAX_CAPTURE_VALUE = 65536;
// Failures of a capture write that the page of the form explains in words of its own. Only the code goes out.
const CAPTURE_PUBLIC_CODES = new Set(['VAULT_CAPACITY', 'VAULT_USERNAME_INVALID', 'CAPTURE_USERNAME_NOT_LOGIN']);

function captureError(message, status = 400, extra = {}) {
  return Object.assign(new Error(message), { status, publicMessage: message, ...extra });
}

function destinationLabelOf(sink) {
  if (typeof sink !== 'string' || !sink) return '';
  if (sink.startsWith('origin:')) return sink.slice('origin:'.length);
  if (sink.startsWith('api:')) return sink.slice('api:'.length).replace(/\|q=[0-9a-f]{16}$/i, '');
  return sink;
}

function friendlyVaultLabel(item) {
  if (!item || typeof item.key !== 'string') return '';
  return CAPTURE_KEY_RE.test(item.key) && item.description ? item.description : item.key;
}

// Writes the Vault key that the owner typed or picked in place of each {{vault:REF}} that the agent named
// (also an encoded placeholder in an address).
function replaceSecretRefs(value, keyMap) {
  if (!(keyMap instanceof Map) || keyMap.size === 0) return value;
  if (typeof value === 'string') {
    return normalizeEncodedVaultRefs(value).replace(/\{\{vault:([^}]+)\}\}/g, (match, key) =>
      keyMap.has(key) ? `{{vault:${keyMap.get(key)}}}` : match,
    );
  }
  if (Array.isArray(value)) return value.map((item) => replaceSecretRefs(item, keyMap));
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = replaceSecretRefs(v, keyMap);
    return out;
  }
  return value;
}

// The connection write of a setup form, with the owner's keys in place of the agent's references. It keeps
// every field that the agent wrote (lib/mcp/handlers/save.mjs keeps them in the draft).
function buildDraftConnectionInput(draft, keyMap) {
  const base = isPlainObject(draft?.input)
    ? draft.input
    : {
        name: draft.name,
        ...(draft.id ? { id: draft.id } : {}),
        transport: draft.transport,
        url: draft.url,
        ...(draft.specUrl ? { specUrl: draft.specUrl } : {}),
        ...(draft.description ? { description: draft.description } : {}),
        ...(isPlainObject(draft.headers) ? { headers: draft.headers } : {}),
        ...(Array.isArray(draft.profiles) && draft.profiles.length > 0 ? { profiles: draft.profiles } : {}),
      };
  const input = {};
  for (const [field, value] of Object.entries(base)) {
    input[field] = field === 'url' || field === 'specUrl' || field === 'headers' ? replaceSecretRefs(value, keyMap) : value;
  }
  if (!draft.existingId) {
    if (input.name === undefined && draft.name) input.name = draft.name;
    if (input.transport === undefined && input.type === undefined && draft.transport) input.transport = draft.transport;
    if (input.url === undefined && draft.url) input.url = replaceSecretRefs(draft.url, keyMap);
    if (input.id === undefined && draft.id) input.id = draft.id;
  }
  return input;
}

// The binding that a key gets on a setup form: the sink key of the connection as it will be saved ("api:" with
// base path and query for a web API, "origin:" for an MCP server).
function draftDestinationOf(existing, input, fallback) {
  const candidate = { ...(existing || {}), ...input };
  const key = sinkKey(candidate);
  const norm = key ? normalizeAllowedSinkEntry(key) : null;
  if (norm && (norm.startsWith('api:') || norm.startsWith('origin:'))) return norm;
  const origin = typeof candidate.url === 'string' ? normalizeAllowedSinkEntry(candidate.url) : null;
  if (origin && origin.startsWith('origin:')) return origin;
  return fallback ? normalizeAllowedSinkEntry(fallback) : null;
}

function resolveCaptureAllowedSinks(body, destination) {
  if (body.allowedSinks !== undefined) {
    if (!Array.isArray(body.allowedSinks)) {
      throw captureError('allowedSinks must be a list of website URLs or destinations.', 400, { code: 'VAULT_SINK_INVALID' });
    }
    try {
      return validateAllowedSinks(body.allowedSinks);
    } catch (err) {
      throw captureError(
        err?.message || 'A destination entry is not valid.',
        400,
        { code: err?.code || 'VAULT_SINK_INVALID' },
      );
    }
  }
  if (body.bindDestination === true && destination) return normalizeAllowedSinks([destination]);
  return [];
}

// Who would use a key that the owner picks on a setup form: the agent that asked, or the owner.
function setupCallerOf(agent) {
  if (!agent?.id) return { kind: 'owner_session', agentId: null };
  return { kind: 'owners_agent', agentId: agent.id };
}

/**
 * Whether a saved item may be picked on a setup form, as { guarded }, or null. The rules: the same type as the
 * form; not an internal key or a Guest credential; not an item for tool arguments only; and a credential that
 * the asking agent may use (lib/credential-modes.mjs). An Agent credential of another agent, or a Personal
 * credential for a low-trust agent, is never offered. A Step-up item or an item on Guard needs the Vault PIN.
 */
function setupPickOf(item, { formType, caller, policies }) {
  if (!item || typeof item.key !== 'string' || !item.key || isInternalVaultKey(item.key)) return null;
  if (item.type !== formType) return null;
  // The kind decides only when the owner set it: an item without a kind becomes a connection credential here.
  if (secretKindOf(item, true) === 'explicit_arg_secret') return null;
  const verdict = checkCredentialUse(caller, [{ label: item.key, credential: item.credential || null }]);
  if (!verdict.ok) return null;
  const guarded = item.credential?.mode === 'delegated_step_up' || vaultItemMode(policies, item) === 'guard';
  return { guarded };
}

// The site of a destination: "api:https://api.acme.com/v1" -> "acme.com".
function siteOfSink(sink) {
  const host = /^(?:origin|api):https?:\/\/([^/:|#]+)/i.exec(sink || '')?.[1];
  return brandDomain(host) || host || '';
}

function setupDraftOf(form) {
  return form?.connectionDraft && isPlainObject(form.connectionDraft) ? form.connectionDraft : null;
}

function cleanLabel(raw) {
  return typeof raw === 'string' ? raw.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 120) : '';
}

function checkCaptureValue(value) {
  if (typeof value !== 'string' || !value.length || value.length > MAX_CAPTURE_VALUE) {
    throw captureError(`Each credential must be a non-empty text of at most ${MAX_CAPTURE_VALUE} characters.`, 400, { code: 'CAPTURE_VALUE_INVALID' });
  }
}

/**
 * The user name that the owner typed with a new login (P0-1), or undefined. It has the rule of the Vault for a
 * user name, and only a form that Loop made for a login takes one (lib/vault.mjs captureUsernameOf). A saved key
 * that the owner picks keeps its own. Every check runs before the form is used: a bad name leaves it open.
 */
function captureUsernameField(raw, formType, { isNew = true } = {}) {
  if (raw === undefined) return undefined;
  if (!isNew) throw captureError('A user name goes only with a new password. A saved key keeps its own.', 400, { code: 'CAPTURE_USERNAME_NOT_NEW' });
  try {
    return captureUsernameOf(raw, formType);
  } catch (err) {
    throw captureError(publicErrorOf(err, 'Invalid user name.'), 400, { code: err?.code || 'VAULT_USERNAME_INVALID' });
  }
}

/**
 * The rows of a setup submit: [{ ref, targetKey, value } | { ref, targetKey, existingKey }], one for each key
 * that the agent named. A form for one key also takes the short form (value, or existingKey, at the top).
 */
function setupEntriesOf(body, form, draft) {
  const refs = Array.isArray(draft.missingKeys) ? draft.missingKeys.filter((k) => typeof k === 'string' && k) : [];
  if (refs.length === 0) throw captureError('This setup form names no key.');
  const captureKeys = Array.isArray(draft.captureKeys) ? draft.captureKeys : [];
  const captureKeyOf = (i) => {
    const k = i === 0 && form.key ? form.key : captureKeys[i];
    return typeof k === 'string' && CAPTURE_KEY_RE.test(k) ? k : '';
  };
  let raw;
  if (body.entries !== undefined) {
    if (!Array.isArray(body.entries) || body.entries.length !== refs.length) {
      throw captureError(`entries must hold one row for each of the ${refs.length} keys.`);
    }
    raw = body.entries;
  } else {
    if (refs.length !== 1) throw captureError(`This form asks for ${refs.length} keys: send one row for each in entries.`);
    raw = [{
      ref: refs[0],
      ...(Object.hasOwn(body, 'value') ? { value: body.value } : {}),
      ...(Object.hasOwn(body, 'existingKey') ? { existingKey: body.existingKey } : {}),
      ...(body.label !== undefined ? { label: body.label } : {}),
      ...(body.username !== undefined ? { username: body.username } : {}),
    }];
  }
  const seen = new Set();
  return raw.map((row) => {
    if (!isPlainObject(row) || Object.keys(row).some((k) => !CAPTURE_ENTRY_KEYS.has(k))) {
      throw captureError('Each row has ref, and value or existingKey, and an optional label and username.');
    }
    const i = refs.indexOf(row.ref);
    if (i === -1 || seen.has(row.ref)) throw captureError('Each row names one key of this form, once.');
    seen.add(row.ref);
    const hasValue = Object.hasOwn(row, 'value');
    const hasExisting = Object.hasOwn(row, 'existingKey');
    if (hasValue === hasExisting) {
      throw captureError('Provide either a new credential value or an existing Vault key, not both.');
    }
    if (row.label !== undefined && (typeof row.label !== 'string' || row.label.length > 120)) {
      throw captureError('label must be a string of at most 120 characters.');
    }
    const username = captureUsernameField(row.username, form.type, { isNew: hasValue });
    if (hasValue) {
      checkCaptureValue(row.value);
      return { ref: row.ref, targetKey: captureKeyOf(i), value: row.value, label: cleanLabel(row.label), ...(username ? { username } : {}) };
    }
    const existingKey = typeof row.existingKey === 'string' ? row.existingKey.trim() : '';
    if (!existingKey || isInternalVaultKey(existingKey)) throw captureError('Invalid existing Vault key.');
    return { ref: row.ref, targetKey: existingKey, existingKey };
  });
}

async function grantToAgent(store, agentId, keys) {
  let grantsAdded = false;
  let grantError = '';
  for (const key of keys) {
    try {
      const granted = await store.grantAgentSecret(agentId, key);
      if (granted) grantsAdded = true;
      else if (!grantError) grantError = 'The agent that asked is not in Loop any more.';
    } catch (err) {
      if (!grantError) {
        grantError = isRawInternalError(err)
          ? 'Could not allow the agent to use this key.'
          : String(err?.message || 'Could not allow the agent to use this key.');
      }
    }
  }
  return { grantsAdded, grantError };
}

function publicErrorOf(err, fallback) {
  return isRawInternalError(err) ? fallback : String(err?.message || fallback);
}

function routeError(message) {
  return Object.assign(new Error(message), { status: 400 });
}

// Full sink config validation (lib/sink.mjs): every entry of allowedSinks must be valid so a bad
// entry is never silently dropped to [] (which would unbind the secret).
function validateRouteAllowedSinks(allowedSinks) {
  if (allowedSinks === undefined) return { value: undefined, error: null };
  try {
    return { value: validateAllowedSinks(allowedSinks), error: null };
  } catch (err) {
    return { value: undefined, error: err?.message || 'A destination entry is not valid.' };
  }
}

function isStepUpOrUnreadableCredential(credential) {
  const mode = credential?.mode;
  return Boolean(mode && (mode === 'delegated_step_up' || !CREDENTIAL_MODES.includes(mode)));
}

export function isProtectedVaultItem(policies, meta) {
  if (!meta) return false;
  return vaultItemMode(policies, meta) === 'guard' || isStepUpOrUnreadableCredential(meta.credential);
}

function stringListEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function protectedVaultMutationNeedsPin(existingMeta, body, resolvedFields = {}, { overwritingValue = false } = {}) {
  if (overwritingValue || body.value !== undefined || body.otp !== undefined || body.dayLimit !== undefined) return true;
  if (resolvedFields.allowedSinks !== undefined) {
    const before = Array.isArray(existingMeta.allowedSinks) ? normalizeAllowedSinks(existingMeta.allowedSinks) : [];
    const after = normalizeAllowedSinks(resolvedFields.allowedSinks);
    if (!stringListEqual(before, after)) return true;
  }
  if (resolvedFields.kind !== undefined) {
    const beforeKind = existingMeta.kind ?? null;
    const afterKind = normalizeSecretKind(resolvedFields.kind);
    if (beforeKind !== afterKind) return true;
  }
  if (resolvedFields.argBindings !== undefined) {
    const beforeBindings = JSON.stringify(Array.isArray(existingMeta.argBindings) ? existingMeta.argBindings : []);
    const afterBindings = JSON.stringify(normalizeArgBindings(resolvedFields.argBindings));
    if (beforeBindings !== afterBindings) return true;
  }
  if (body.profiles !== undefined) {
    const beforeProfiles = normalizeItemProfiles(existingMeta.profiles);
    const afterProfiles = normalizeItemProfiles(body.profiles);
    if (!stringListEqual(beforeProfiles, afterProfiles)) return true;
  }
  return false;
}

async function ownerArgBindings(store, raw) {
  if (raw === null) return [];
  if (!Array.isArray(raw)) throw routeError('argBindings must be a list.');
  const out = [];
  for (const binding of raw) {
    const connectionId = typeof binding?.connectionId === 'string' ? binding.connectionId.trim() : '';
    const conn = connectionId ? await store.get(connectionId) : null;
    if (!conn) throw routeError(`Connection "${connectionId}" was not found.`);
    const sink = sinkKey(conn);
    if (!sink) throw routeError(`Connection "${conn.name || conn.id}" has no fixed destination.`);
    // A binding of a REST tool may also name the HTTP method and the request path (lib/secret-kinds.mjs).
    out.push({
      sink,
      connectionId: conn.id,
      tool: binding.tool,
      path: binding.path,
      ...(binding.method !== undefined && binding.method !== null ? { method: binding.method } : {}),
      ...(binding.requestPath !== undefined && binding.requestPath !== null ? { requestPath: binding.requestPath } : {}),
    });
  }
  return out;
}

// The kind and bindings of an owner request. Bindings without a kind make an item for tool arguments.
async function ownerKindFields(store, body, target) {
  // Who may use the item (lib/credential-modes.mjs). An Agent credential names an Agent of this Loop.
  if (body.credential !== undefined) {
    const credential = normalizeCredential(body.credential);
    const agentId = credentialAgentId(credential);
    if (agentId && !(await store.getAgent(agentId).catch(() => null))) {
      throw routeError(`There is no agent "${agentId}" in this Loop to hold the credential.`);
    }
    target.credential = credential;
  }
  if (body.kind !== undefined) target.kind = body.kind;
  if (body.argBindings !== undefined) {
    target.argBindings = await ownerArgBindings(store, body.argBindings);
    if (body.kind === undefined && target.argBindings.length > 0) target.kind = 'explicit_arg_secret';
  }
}

// The connection of a setup form, checked before the form is used: the saved connection that the agent asked to
// change is still there with the same destination, the owner confirmed a move or a private address, and the
// write passes every rule of an owner write (checkConnectionWrite). Nothing is written here.
async function checkDraftConnection({ draft, existing, input, body, policy, store, vault, ownerBindKeys = [] }) {
  if (draft.existingId) {
    if (!existing) throw captureError('The connection that the agent asked to change is not in Loop any more.', 409, { code: 'CAPTURE_CONNECTION_GONE' });
    if ((sinkKey(existing) || '') !== (draft.fromSink || '')) {
      throw captureError('The connection changed after the agent asked. Ask the agent to send the change again.', 409, { code: 'CAPTURE_CONNECTION_CHANGED' });
    }
    if (draft.moves && existing.oauth) {
      throw captureError('Only the owner can change the address of a signed-in connection: on Home, open the app.', 409, { code: 'CAPTURE_CONNECTION_SIGNED_IN' });
    }
  }
  if (draft.moves && body.confirmMove !== true) {
    throw captureError(`Confirm that ${draft.name || 'the connection'} moves from ${draft.fromUrl || 'its address'} to ${draft.url}.`, 400, { code: 'CAPTURE_CONFIRM_NEEDED' });
  }
  if (draft.privateAddress && body.trustPrivateAddress !== true) {
    throw captureError('Confirm that you trust this local or private-network address.', 400, { code: 'CAPTURE_CONFIRM_NEEDED' });
  }
  if (input.specUrl && typeof policy?.assertConnectionUrl === 'function') {
    try {
      await policy.assertConnectionUrl(input.specUrl);
    } catch (err) {
      throw captureError(publicErrorOf(err, 'The specification address is not allowed.'));
    }
  }
  try {
    await checkConnectionWrite({
      actor: { kind: 'owner' },
      policy,
      existing,
      input,
      allowVaultRefs: true,
      store,
      vault,
      rebindSecrets: false,
    });
  } catch (err) {
    // A saved key that is locked to other destinations may go here only when the owner handled that key on this
    // page (picked it with the lock, or confirmed it). Any other locked key of the connection stays locked.
    if (err?.code !== 'VAULT_BINDING_MISMATCH') throw err;
    const allowed = new Set(ownerBindKeys);
    const others = (Array.isArray(err.keys) ? err.keys : []).filter((k) => !allowed.has(k));
    if (others.length > 0) {
      throw captureError(
        `Saved ${others.length === 1 ? 'key' : 'keys'} ${others.map((k) => `"${k}"`).join(', ')} of this connection ${others.length === 1 ? 'is' : 'are'} locked to other websites. Change ${others.length === 1 ? 'its' : 'their'} lock in the Vault first.`,
        409,
        { code: 'VAULT_BINDING_MISMATCH', keys: others },
      );
    }
  }
}

// Adds `sinks` to the binding of each saved key without erasing existing method/path limits;
// returns the old bindings, for a rollback.
async function widenBindings(vault, metas, sinks, conn = null) {
  const restore = [];
  for (const [key, meta] of metas) {
    const before = Array.isArray(meta?.allowedSinks) ? meta.allowedSinks : [];
    const merged = mergeAllowedSinks(before, sinks, conn);
    if (merged.length === before.length) continue;
    restore.push({ key, allowedSinks: before });
    await vault.updateMeta(key, { allowedSinks: merged });
  }
  return restore;
}

async function admitDraftConnection(ctx, { existing, input }) {
  const { store, vault, pool, getOutboundPolicy, syncInBackground, sanitizeMcp, track } = ctx;
  const admitted = await admitConnectionWrite({
    actor: { kind: 'owner' },
    policy: getOutboundPolicy(),
    existing,
    input,
    allowVaultRefs: true,
    ownerAsked: true,
    // The keys that the owner handled on the page are bound before this write; no other key moves here.
    rebindSecrets: false,
    store,
    vault,
  });
  if (pool && typeof syncInBackground === 'function') {
    if (existing && typeof pool.retire === 'function') await pool.retire(admitted.entry.id).catch(() => {});
    const syncPromise = syncInBackground(pool, [admitted.entry.id]);
    if (typeof track === 'function') track(syncPromise);
  }
  return sanitizeMcp(admitted.entry);
}

// `step: 'connection'` says that the keys were good and the connection was the problem: the page says so (P2-8).
function sendCaptureError(res, err, fallback, { step = '' } = {}) {
  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 500 ? err.status : 400;
  sendJson(res, status, {
    error: publicErrorOf(err, fallback),
    ...(typeof err?.code === 'string' && !isRawInternalError(err) ? { code: err.code } : {}),
    ...(step ? { step } : {}),
  });
}

/**
 * Who may use a new key and its kind, from the capture form (P1-7). Checked before the form is used. The owner
 * sets them only for a new key (a picked key keeps its own rule); the default stays a Workspace credential
 * (org_shared) with the kind that Loop applies. A Guest credential never comes from the owner's form. A Step-up
 * credential needs the Vault PIN on this page, as Guard does (THREAT_MODEL.md). Returns { fields } or
 * { refusal: { status, body } }.
 */
async function captureAccessFields(ctx, body, { draft, hasNewValue }) {
  if (body.credential === undefined && body.kind === undefined) return { fields: {} };
  if (!hasNewValue) {
    return { refusal: { status: 400, body: { error: 'Who can use it and its kind apply only to a new key. A saved key keeps its own rule.' } } };
  }
  const picked = {};
  try {
    await ownerKindFields(ctx.store, { credential: body.credential, kind: body.kind }, picked);
    if (picked.kind !== undefined) picked.kind = normalizeSecretKind(picked.kind);
  } catch (err) {
    return { refusal: { status: 400, body: { error: publicErrorOf(err, 'Invalid rule for who can use it.') } } };
  }
  if (draft && picked.kind === 'explicit_arg_secret') {
    return { refusal: { status: 400, body: { error: 'A key that a connection uses is a connection credential, not a tool argument.' } } };
  }
  // A new key on Step-up adds a Guard step to each use: a Vault PIN must exist. No typed PIN is needed to add it.
  if (picked.credential?.mode === 'delegated_step_up') {
    const refusal = await ctx.guardSetupRefusal();
    if (refusal) return { refusal };
  }
  return {
    fields: {
      ...(picked.credential ? { credential: picked.credential } : {}),
      ...(picked.kind ? { kind: picked.kind } : {}),
    },
  };
}

// The page of a capture form: what it asks for, which agent asks, and for a setup form the connection and the
// saved items that the owner may pick (never a value).
async function captureFormInfo(ctx, form) {
  const { store, vault, policyStore } = ctx;
  const agent = form.agentId ? await store.getAgent(form.agentId).catch(() => null) : null;
  const draft = setupDraftOf(form);
  const out = {
    type: form.type,
    label: form.label,
    ...(form.purpose ? { purpose: form.purpose } : {}),
    ...(form.agentId ? { agent: { id: form.agentId, ...(agent?.name ? { name: agent.name } : {}) } } : {}),
    ...(form.destination ? { destination: form.destination, destinationLabel: destinationLabelOf(form.destination) } : {}),
  };
  if (!draft) return out;
  const policies = await policyStore.get().catch(() => null);
  const caller = setupCallerOf(agent);
  const existingConn = draft.existingId ? await store.get(draft.existingId).catch(() => null) : null;
  out.connection = {
    name: draft.name,
    transport: draft.transport,
    url: draft.url,
    mode: draft.mode === 'rebind' ? 'rebind' : 'setup',
    ...(draft.specUrl ? { specUrl: draft.specUrl } : {}),
    ...(draft.description ? { description: draft.description } : {}),
    ...(draft.privateAddress ? { privateAddress: true } : {}),
    ...(draft.existingId ? { existingId: draft.existingId, update: true, ...(existingConn ? {} : { gone: true }) } : {}),
    ...(draft.moves ? { moves: true, fromUrl: draft.fromUrl || '' } : {}),
    missingKeys: Array.isArray(draft.missingKeys) ? draft.missingKeys : [],
  };
  if (draft.mode === 'rebind') {
    const keys = [];
    for (const key of Array.isArray(draft.rebindKeys) ? draft.rebindKeys : []) {
      if (typeof key !== 'string' || isInternalVaultKey(key)) continue;
      const meta = await vault.getMeta(key).catch(() => null);
      if (!meta) continue;
      keys.push({
        key,
        name: friendlyVaultLabel({ ...meta, key }),
        allowedSinks: Array.isArray(meta.allowedSinks) ? meta.allowedSinks : [],
        ...(isProtectedVaultItem(policies, meta) ? { guarded: true } : {}),
      });
    }
    out.rebind = { keys };
    return out;
  }
  const listed = await vault.list().catch(() => []);
  // The key of another app is not offered: one that only other sites get, or that an app at another site uses.
  const here = siteOfSink(form.destination);
  const others = (await store.list().catch(() => [])).filter((m) => m.id !== draft.existingId && siteOfSink(sinkKey(m)) !== here);
  const usedElsewhere = new Set(others.flatMap((m) => connectionSecretKeys(m)));
  const isForHere = ({ key, allowedSinks }) => (allowedSinks?.length ? allowedSinks.some((sink) => siteOfSink(sink) === here) : !usedElsewhere.has(key));
  out.existingSecrets = [];
  for (const item of listed) {
    const pick = isForHere(item) && setupPickOf(item, { formType: form.type, caller, policies });
    if (!pick) continue;
    out.existingSecrets.push({
      key: item.key,
      name: friendlyVaultLabel(item),
      ...(item.description ? { description: item.description } : {}),
      allowedSinks: Array.isArray(item.allowedSinks) ? item.allowedSinks : [],
      ...(pick.guarded ? { guarded: true } : {}),
    });
  }
  return out;
}

// The owner confirms that a shared key, bound to other destinations, may also go to this connection (P0-4).
async function submitRebindForm(ctx, res, body, form, draft) {
  const { store, vault, policyStore, guardPasswordRefusal, getOutboundPolicy } = ctx;
  if (
    Object.hasOwn(body, 'value') ||
    Object.hasOwn(body, 'existingKey') ||
    body.entries !== undefined ||
    body.allowedSinks !== undefined ||
    body.credential !== undefined ||
    body.kind !== undefined
  ) {
    sendJson(res, 400, { error: 'This form only confirms a saved key for this connection.' });
    return;
  }
  if (body.confirmRebind !== true) {
    sendJson(res, 400, { error: 'Confirm that the saved key may go to this connection.' });
    return;
  }
  if (body.connect === false) {
    sendJson(res, 400, { error: 'This form connects the saved key; it cannot only change the binding.' });
    return;
  }
  const keys = (Array.isArray(draft.rebindKeys) ? draft.rebindKeys : []).filter((k) => typeof k === 'string' && k && !isInternalVaultKey(k));
  if (keys.length === 0) {
    sendJson(res, 400, { error: 'This form names no saved key.' });
    return;
  }
  const policies = await policyStore.get().catch(() => null);
  let guardedKey = '';
  const metas = new Map();
  for (const key of keys) {
    const meta = await vault.getMeta(key).catch(() => null);
    if (!meta) {
      sendJson(res, 404, { error: 'The saved key is not in the Vault any more.', code: 'CAPTURE_PICK_GONE' });
      return;
    }
    metas.set(key, meta);
    if (!guardedKey && isProtectedVaultItem(policies, meta)) guardedKey = key;
  }
  if (guardedKey) {
    const refusal = await guardPasswordRefusal(body, `vault:${guardedKey}`);
    if (refusal) {
      sendJson(res, refusal.status, refusal.body);
      return;
    }
  }
  const existing = draft.existingId ? await store.get(draft.existingId).catch(() => null) : null;
  const input = buildDraftConnectionInput(draft, new Map());
  const destination = draftDestinationOf(existing, input, null);
  if (!destination) {
    sendJson(res, 400, { error: 'This connection has no fixed destination to bind a saved key to.' });
    return;
  }
  try {
    await checkDraftConnection({ draft, existing, input, body, policy: getOutboundPolicy(), store, vault, ownerBindKeys: keys });
  } catch (err) {
    sendCaptureError(res, err, 'Could not check the connection.', { step: 'connection' });
    return;
  }
  if (!vault.takeCaptureForm(body.form)) {
    sendJson(res, 410, { error: 'Capture form is expired or unavailable.', code: 'CAPTURE_FORM_GONE' });
    return;
  }
  const candidateConn = { ...(existing || {}), ...input };
  let restore = [];
  let connection;
  try {
    restore = await widenBindings(vault, metas, [destination], candidateConn);
    connection = await admitDraftConnection(ctx, { existing, input });
  } catch (err) {
    for (const { key, allowedSinks } of restore) await vault.updateMeta(key, { allowedSinks }).catch(() => {});
    vault.giveBackCaptureForm(body.form);
    sendCaptureError(res, err, 'Could not complete connection setup.', { step: 'connection' });
    return;
  }
  vault.finishCaptureForm(body.form);
  ctx.broadcastSse?.('vault', { at: Date.now() });
  ctx.broadcastSse?.('mcps', { at: Date.now() });
  ctx.broadcastMcpNotification?.('notifications/tools/list_changed');
  sendJson(res, 201, { saved: true, rebound: keys, connection });
}

// The owner types or picks each key that the agent named, and Loop saves, binds, connects and allows in one
// step. Every check runs before the form is used; a connection that still fails after the save takes back what
// changed saved items (their binding), and reports the failure for new items (connectionError).
async function submitSetupForm(ctx, res, body, form, draft) {
  const { store, vault, policyStore, guardPasswordRefusal, getOutboundPolicy } = ctx;
  if (body.confirmRebind !== undefined) {
    sendJson(res, 400, { error: 'This form does not confirm a saved key.' });
    return;
  }
  let entries;
  try {
    entries = setupEntriesOf(body, form, draft);
  } catch (err) {
    sendCaptureError(res, err, 'Invalid capture request.');
    return;
  }
  const agent = form.agentId ? await store.getAgent(form.agentId).catch(() => null) : null;
  const policies = await policyStore.get().catch(() => null);
  const caller = setupCallerOf(agent);
  const picked = new Map();
  let guardedKey = '';
  for (const entry of entries) {
    if (!entry.existingKey) continue;
    if (picked.has(entry.existingKey)) continue;
    const meta = await vault.getMeta(entry.existingKey).catch(() => null);
    if (!meta) {
      // The owner removed it after the page showed it. The form stays open: `ref` says which row to choose again.
      sendJson(res, 404, { error: 'Selected Vault item was not found.', code: 'CAPTURE_PICK_GONE', ref: entry.ref });
      return;
    }
    const pick = setupPickOf({ ...meta, key: entry.existingKey }, { formType: form.type, caller, policies });
    if (!pick) {
      sendJson(res, 400, { error: 'This saved key cannot be used for this connection or by this agent.', code: 'CAPTURE_PICK_REFUSED', ref: entry.ref });
      return;
    }
    if (pick.guarded && !guardedKey) guardedKey = entry.existingKey;
    picked.set(entry.existingKey, meta);
  }
  if (guardedKey) {
    // An item on Guard (or a Step-up item) goes to a new place only with the Vault PIN (THREAT_MODEL.md).
    const refusal = await guardPasswordRefusal(body, `vault:${guardedKey}`);
    if (refusal) {
      sendJson(res, refusal.status, refusal.body);
      return;
    }
  }
  const access = await captureAccessFields(ctx, body, { draft, hasNewValue: entries.some((e) => !e.existingKey) });
  if (access.refusal) {
    sendJson(res, access.refusal.status, access.refusal.body);
    return;
  }

  const connect = body.connect !== false;
  const keyMap = new Map(entries.map((e) => [e.ref, e.targetKey || e.ref]));
  // A new key without a capture key from the form (an old form) gets one now, before the write is checked.
  for (const entry of entries) {
    if (!entry.existingKey && !entry.targetKey) {
      entry.targetKey = vault.newCaptureKey();
      keyMap.set(entry.ref, entry.targetKey);
    }
  }
  const existing = draft.existingId ? await store.get(draft.existingId).catch(() => null) : null;
  const input = buildDraftConnectionInput(draft, keyMap);
  let requestedSinks;
  try {
    requestedSinks = resolveCaptureAllowedSinks(body, draftDestinationOf(existing, input, form.destination));
  } catch (err) {
    sendCaptureError(res, err, 'Invalid allowedSinks.');
    return;
  }
  // A saved key that the owner picked with the lock gets this destination; that lets it go here.
  const ownerBindKeys = requestedSinks.length > 0 ? [...picked.keys()] : [];
  if (connect) {
    try {
      await checkDraftConnection({ draft, existing, input, body, policy: getOutboundPolicy(), store, vault, ownerBindKeys });
    } catch (err) {
      sendCaptureError(res, err, 'Could not check the connection.', { step: 'connection' });
      return;
    }
  }

  const taken = vault.takeCaptureForm(body.form);
  if (!taken) {
    sendJson(res, 410, { error: 'Capture form is expired or unavailable.', code: 'CAPTURE_FORM_GONE' });
    return;
  }
  const created = [];
  const restoreSinks = [];
  const rollback = async () => {
    for (const { key, allowedSinks } of restoreSinks) await vault.updateMeta(key, { allowedSinks }).catch(() => {});
    for (const key of created) await vault.delete(key).catch(() => {});
    vault.giveBackCaptureForm(body.form);
  };
  const single = entries.length === 1;
  const candidateConn = { ...(existing || {}), ...input };
  const mergedSinksOf = new Map();
  try {
    for (const entry of entries) {
      if (entry.existingKey) {
        if (requestedSinks.length === 0 || mergedSinksOf.has(entry.existingKey)) continue;
        const before = Array.isArray(picked.get(entry.existingKey)?.allowedSinks) ? picked.get(entry.existingKey).allowedSinks : [];
        const merged = mergeAllowedSinks(before, requestedSinks, candidateConn);
        mergedSinksOf.set(entry.existingKey, merged);
        if (merged.length !== before.length) {
          restoreSinks.push({ key: entry.existingKey, allowedSinks: before });
          await vault.updateMeta(entry.existingKey, { allowedSinks: merged });
        }
        continue;
      }
      const label = entry.label || (single ? cleanLabel(body.label) : '') || (single ? form.label : `${draft.name || 'API'} ${entry.ref}`);
      const receipt = await vault.capture(entry.value, {
        label,
        type: form.type,
        profile: form.profile,
        key: entry.targetKey,
        allowedSinks: requestedSinks,
        ...access.fields,
        // The user name of a new login goes into the same create-only write as its password (P0-1).
        ...(entry.username ? { username: entry.username } : {}),
      });
      created.push(receipt.key);
      entry.targetKey = receipt.key;
    }
  } catch (err) {
    await rollback();
    sendCaptureError(res, err, 'Credential could not be captured.');
    return;
  }

  let connection = null;
  let connectionError = '';
  if (connect) {
    try {
      connection = await admitDraftConnection(ctx, { existing, input });
    } catch (err) {
      if (picked.size > 0 || existing) {
        // A saved item or a saved connection was part of this: nothing stays half done.
        await rollback();
        sendCaptureError(res, err, 'Could not complete connection setup.', { step: 'connection' });
        return;
      }
      connectionError = publicErrorOf(err, 'Could not create connection.');
    }
  }
  vault.finishCaptureForm(body.form);

  const targetKeys = [...new Set(entries.map((e) => e.targetKey))];
  let grantsAdded = false;
  let grantError = '';
  if (body.allowAgent === true && taken.agentId) {
    ({ grantsAdded, grantError } = await grantToAgent(store, taken.agentId, targetKeys));
  }
  ctx.broadcastSse?.('vault', { at: Date.now() });
  if (grantsAdded) ctx.broadcastSse?.('agents', { at: Date.now() });
  if (connection) {
    ctx.broadcastSse?.('mcps', { at: Date.now() });
    ctx.broadcastMcpNotification?.('notifications/tools/list_changed');
  }
  const first = entries[0];
  const singleSinks = single ? (first.existingKey ? mergedSinksOf.get(first.existingKey) || picked.get(first.existingKey)?.allowedSinks || [] : requestedSinks) : [];
  sendJson(res, 201, {
    saved: true,
    key: first.targetKey,
    ...(single ? {} : { keys: Object.fromEntries(entries.map((e) => [e.ref, e.targetKey])) }),
    ...(single && first.existingKey ? { existing: true } : {}),
    type: single && first.existingKey ? picked.get(first.existingKey)?.type || taken.type : taken.type,
    grantsAdded,
    ...(grantsAdded ? { allowedAgent: taken.agentId } : {}),
    ...(grantError ? { grantError } : {}),
    ...(single && singleSinks.length > 0 ? { allowedSinks: singleSinks } : {}),
    ...(!single && requestedSinks.length > 0 ? { allowedSinks: requestedSinks } : {}),
    ...(connection ? { connection } : {}),
    ...(connectionError ? { connectionError } : {}),
  });
}

async function handleVaultCapture(req, res, ctx) {
  const { store, vault } = ctx;
  const body = await readJsonBody(req, { maxBytes: 512 * 1024 });
  if (
    !isPlainObject(body) ||
    !/^[0-9a-f]{48}$/.test(body.form || '') ||
    Object.keys(body).some((k) => !CAPTURE_REQUEST_KEYS.has(k))
  ) {
    sendJson(res, 400, { error: 'Invalid capture request.' });
    return;
  }
  for (const field of CAPTURE_BOOLEAN_KEYS) {
    if (body[field] !== undefined && typeof body[field] !== 'boolean') {
      sendJson(res, 400, { error: `${field} must be true or false.` });
      return;
    }
  }
  if (body.label !== undefined && (typeof body.label !== 'string' || body.label.length > 120)) {
    sendJson(res, 400, { error: 'label must be a string of at most 120 characters.' });
    return;
  }
  if (body.password !== undefined && (typeof body.password !== 'string' || body.password.length > 1024)) {
    sendJson(res, 400, { error: 'password must be text.' });
    return;
  }
  const hasValue = Object.hasOwn(body, 'value');
  const hasExistingKey = Object.hasOwn(body, 'existingKey');
  const hasEntries = body.entries !== undefined;
  if ([hasValue, hasExistingKey, hasEntries].filter(Boolean).length > 1) {
    sendJson(res, 400, { error: 'Provide either a new credential value or an existing Vault key, not both.' });
    return;
  }
  // A user name comes only with the new password that it belongs to, in the same request (P0-1). A form for
  // several keys has it in the row of that key.
  if (body.username !== undefined && !hasValue) {
    sendJson(res, 400, { error: 'A user name goes only with a new password. A saved key keeps its own.', code: 'CAPTURE_USERNAME_NOT_NEW' });
    return;
  }
  const form = vault.captureForm(body.form);
  if (!form) {
    sendJson(res, 410, { error: 'Capture form is expired or unavailable.', code: 'CAPTURE_FORM_GONE' });
    return;
  }
  const draft = setupDraftOf(form);
  if (!hasValue && !hasExistingKey && !hasEntries && body.confirmRebind === undefined) {
    sendJson(res, 200, await captureFormInfo(ctx, form));
    return;
  }
  if (draft?.mode === 'rebind') {
    await submitRebindForm(ctx, res, body, form, draft);
    return;
  }
  if (draft) {
    await submitSetupForm(ctx, res, body, form, draft);
    return;
  }

  // A form without a connection (loop__save capture without a value): one new value, its binding, and the agent.
  if (!hasValue || body.confirmRebind !== undefined || body.connect !== undefined || body.confirmMove !== undefined || body.trustPrivateAddress !== undefined) {
    sendJson(res, 400, {
      error: hasExistingKey || hasEntries
        ? 'Selecting an existing Vault key is only supported for connection setup forms.'
        : 'Invalid capture request.',
    });
    return;
  }
  let requestedSinks;
  try {
    requestedSinks = resolveCaptureAllowedSinks(body, form.destination);
  } catch (err) {
    sendCaptureError(res, err, 'Invalid allowedSinks.');
    return;
  }
  const access = await captureAccessFields(ctx, body, { draft: null, hasNewValue: true });
  if (access.refusal) {
    sendJson(res, access.refusal.status, access.refusal.body);
    return;
  }
  // The user name of a login: its rule and the type of this form, checked while the form is still open.
  let username;
  try {
    username = captureUsernameField(body.username, form.type);
  } catch (err) {
    sendCaptureError(res, err, 'Invalid user name.');
    return;
  }
  let receipt;
  try {
    // One create-only write saves the password and its user name: no second request, and no half-saved login.
    receipt = await vault.submitCaptureForm(body.form, body.value, {
      ...(body.label !== undefined ? { label: body.label } : {}),
      ...(requestedSinks.length > 0 ? { allowedSinks: requestedSinks } : {}),
      ...access.fields,
      ...(username ? { username } : {}),
    });
  } catch (err) {
    if (err?.code === 'CAPTURE_FORM_GONE') sendJson(res, 410, { error: 'Capture form is expired or unavailable.', code: 'CAPTURE_FORM_GONE' });
    // The page has words of its own for these (public/ui/vault-capture.js): the Vault is full, a bad user name.
    else if (CAPTURE_PUBLIC_CODES.has(err?.code)) sendJson(res, err.status === 409 ? 409 : 400, { error: 'Credential could not be captured.', code: err.code });
    else sendJson(res, 400, { error: 'Credential could not be captured.' });
    return;
  }
  if (body.allowAgent === true && form.agentId) {
    const { grantsAdded, grantError } = await grantToAgent(store, form.agentId, [receipt.key]);
    if (grantsAdded) {
      receipt.grantsAdded = true;
      receipt.allowedAgent = form.agentId;
    }
    if (grantError) receipt.grantError = grantError;
  }
  ctx.broadcastSse?.('vault', { at: Date.now() });
  if (receipt.grantsAdded) ctx.broadcastSse?.('agents', { at: Date.now() });
  sendJson(res, 201, receipt);
}

export async function handleVaultAndSettingsRoute(req, res, ctx) {
  const {
    pathname,
    url,
    method,
    id,
    endpoint,
    activePort,
    stdioPath,
    personal,
    legacy,
    sharedSearch,
    store,
    activity,
    vault,
    pool,
    skillStore,
    memoryStore,
    policyStore,
    searchIndex,
    parseProfileQueryParam,
    buildProfileRecords,
    vaultGuardRefusal,
    guardSetupRefusal,
    guardPasswordRefusal,
    owner = null,
    runSearchReindex,
    buildExportPayload,
    stripRedactedRecord,
    getOutboundPolicy,
    syncInBackground,
    sanitizeMcp,
    track,
    broadcastSse,
    broadcastMcpNotification,
    onOwnerNameChange = null,
  } = ctx;

  // An authenticated owner submits a one-use workspace-local capture form. No raw value in responses.
  if (pathname === '/api/vault/capture' && method === 'POST') {
    await handleVaultCapture(req, res, ctx);
    return true;
  }

  // Vault API
  if (pathname === '/api/vault' && method === 'GET') {
    const profileFilter = parseProfileQueryParam(url);
    const [secrets, allSecrets, mcps] = await Promise.all([
      vault.list({ profile: profileFilter }),
      profileFilter !== 'all' ? vault.list() : Promise.resolve(null),
      store.list(),
    ]);
    const profileData = await buildProfileRecords({
      store,
      skillStore,
      memoryStore,
      vault,
      mcps,
      secrets: allSecrets || secrets,
    });
    const oauthConnections = mcps
      .filter((m) => m.oauth?.accessTokenVaultKey)
      .map((m) => ({ id: m.id, name: m.name, expiresAt: m.oauth.expiresAt }));
    // The kind that Loop applies: an item without a kind is a connection credential when a Connection uses it.
    const usedByConnections = new Set(mcps.flatMap((m) => connectionSecretKeys(m)));
    const made = await madeCards(vault);
    sendJson(res, 200, {
      secrets: secrets.map((item) => ({
        ...item,
        effectiveKind: secretKindOf(item, usedByConnections.has(item.key)),
        ...(item.dayLimit ? { paidToday: centsToday(vault.dir, item.key) / 100 } : {}),
        ...(made[item.key] ? { once: made[item.key].dollars } : {}),
      })),
      secretKinds: SECRET_KINDS,
      oauthConnections,
      vaultTypes: VAULT_TYPES,
      approvalModes: APPROVAL_MODES,
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
    });
    return true;
  }

  if (pathname === '/api/vault' && method === 'POST') {
    const body = await readJsonBody(req);
    if (typeof body.key !== 'string' || !body.key.trim()) {
      sendJson(res, 400, { error: 'Vault key must be a non-empty string.' });
      return true;
    }
    const key = body.key.trim();
    if (key.startsWith('__')) {
      sendJson(res, 400, { error: 'Vault keys starting with "__" are reserved.' });
      return true;
    }
    if (typeof body.value !== 'string' || body.value.length === 0) {
      sendJson(res, 400, { error: 'Secret value must be a non-empty string.' });
      return true;
    }
    const metaOpts = {};
    if (body.description !== undefined) metaOpts.description = body.description;
    if (body.type !== undefined) metaOpts.type = body.type;
    if (body.category !== undefined) metaOpts.category = body.category;
    if (body.username !== undefined) metaOpts.username = body.username;
    if (body.otp !== undefined) metaOpts.otp = body.otp;
    if (body.dayLimit !== undefined) metaOpts.dayLimit = body.dayLimit;
    if (body.approval !== undefined) metaOpts.approval = body.approval;
    const validatedSinks = validateRouteAllowedSinks(body.allowedSinks);
    if (validatedSinks.error) {
      sendJson(res, 400, { error: validatedSinks.error, code: 'VAULT_SINK_INVALID' });
      return true;
    }
    if (validatedSinks.value !== undefined) metaOpts.allowedSinks = validatedSinks.value;
    if (body.profiles !== undefined) metaOpts.profiles = body.profiles;
    await ownerKindFields(store, body, metaOpts);
    const overwrite = body.overwrite === true;
    let refusal = await vaultGuardRefusal(key, body);
    if (!refusal && overwrite) {
      const existingMeta = await vault.getMeta(key).catch(() => null);
      if (
        existingMeta &&
        isProtectedVaultItem(await policyStore.get(), existingMeta) &&
        protectedVaultMutationNeedsPin(existingMeta, body, metaOpts, { overwritingValue: true })
      ) {
        refusal = await guardPasswordRefusal(body, `vault:${key}`);
      }
    }
    if (refusal) {
      sendJson(res, refusal.status, refusal.body);
      return true;
    }
    if (!overwrite) metaOpts.createOnly = true;
    try {
      const secret = await vault.set(key, body.value, metaOpts);
      sendJson(res, overwrite ? 200 : 201, { secret, replaced: overwrite });
      return true;
    } catch (err) {
      if (err?.code === 'VAULT_EXISTS') {
        const existingApproval = vaultItemMode(await policyStore.get(), err.existing);
        sendJson(res, 409, {
          error: err.message,
          code: 'VAULT_EXISTS',
          existing: err.existing,
          existingApproval,
        });
        return true;
      }
      throw err;
    }
  }

  const vaultItemMatch = pathname.match(/^\/api\/vault\/([^/]+)$/);
  if (vaultItemMatch && method === 'PATCH') {
    let key;
    try {
      key = decodeURIComponent(vaultItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid vault key.' });
      return true;
    }
    if (key.startsWith('__')) {
      sendJson(res, 400, { error: 'Vault keys starting with "__" are managed by Loop.' });
      return true;
    }
    const body = await readJsonBody(req);
    const patch = {};
    if (body.description !== undefined) patch.description = body.description;
    if (body.type !== undefined) patch.type = body.type;
    if (body.category !== undefined) patch.category = body.category;
    if (body.otp !== undefined) patch.otp = body.otp;
    if (body.dayLimit !== undefined) patch.dayLimit = body.dayLimit;
    if (body.approval !== undefined) patch.approval = body.approval;
    const validatedSinks = validateRouteAllowedSinks(body.allowedSinks);
    if (validatedSinks.error) {
      sendJson(res, 400, { error: validatedSinks.error, code: 'VAULT_SINK_INVALID' });
      return true;
    }
    if (validatedSinks.value !== undefined) patch.allowedSinks = validatedSinks.value;
    if (body.profiles !== undefined) patch.profiles = body.profiles;
    await ownerKindFields(store, body, patch);
    let refusal = await vaultGuardRefusal(key, body);
    if (!refusal) {
      const existingMeta = await vault.getMeta(key).catch(() => null);
      if (
        existingMeta &&
        isProtectedVaultItem(await policyStore.get(), existingMeta) &&
        protectedVaultMutationNeedsPin(existingMeta, body, patch)
      ) {
        refusal = await guardPasswordRefusal(body, `vault:${key}`);
      }
    }
    if (refusal) {
      sendJson(res, refusal.status, refusal.body);
      return true;
    }
    const secret = await vault.updateMeta(key, patch);
    if (!secret) {
      sendJson(res, 404, { error: 'Secret not found.' });
      return true;
    }
    sendJson(res, 200, { secret });
    return true;
  }

  if (vaultItemMatch && method === 'DELETE') {
    let key;
    try {
      key = decodeURIComponent(vaultItemMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid vault key.' });
      return true;
    }
    if (key.startsWith('__')) {
      sendJson(res, 400, { error: 'Vault keys starting with "__" are managed by Loop.' });
      return true;
    }
    const existingMeta = await vault.getMeta(key);
    if (!existingMeta) {
      sendJson(res, 404, { error: 'Secret not found.' });
      return true;
    }
    const hasPin = typeof owner?.hasPin === 'function'
      ? await owner.hasPin()
      : (typeof guardSetupRefusal === 'function' ? !(await guardSetupRefusal()) : false);
    if (isProtectedVaultItem(await policyStore.get(), existingMeta) || hasPin) {
      const body = await readJsonBody(req);
      const refusal = await guardPasswordRefusal(body, `vault:${key}`);
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return true;
      }
    }
    let closedCard;
    try {
      closedCard = await closeAndDeleteCard(vault, key);
    } catch (err) {
      if (err?.code !== 'CARD_MAKER') throw err;
      sendJson(res, err.status, { code: `card_${err.reason}`, error: err.message });
      return true;
    }
    if (closedCard) {
      broadcastSse?.('vault', { at: Date.now() });
      sendJson(res, 200, { removed: true, closed: closedCard.closed });
      return true;
    }
    const { done, undo } = await removeWithUndo(store, 'secret', key, () => vault.delete(key));
    if (!done) {
      sendJson(res, 404, { error: 'Secret not found.' });
      return true;
    }
    sendJson(res, 200, { removed: true, ...(undo ? { undo } : {}) });
    return true;
  }

  // Search Index status & manual reindex API (owner-authenticated)
  if (pathname === '/api/search/status' && method === 'GET') {
    const [connsNow, skillsNow, memoriesNow] = await Promise.all([
      store.list({ clone: false }),
      skillStore.list().catch(() => []),
      memoryStore.list().catch(() => []),
    ]);
    let enabledTools = 0;
    for (const c of connsNow) {
      if (c && c.enabled !== false && Array.isArray(c.tools)) enabledTools += c.tools.length;
    }
    searchIndex._lastToolCount = enabledTools;
    searchIndex._lastConnCount = connsNow.length;
    searchIndex._lastSkillCount = skillsNow.length;
    searchIndex._lastMemoryCount = memoriesNow.length;
    const status = await searchIndex.getStatus();
    sendJson(res, 200, status);
    return true;
  }

  if (pathname === '/api/search/reindex' && method === 'POST') {
    const result = await runSearchReindex();
    const status = await searchIndex.getStatus();
    sendJson(res, 200, { ok: true, result, status });
    return true;
  }

  // Settings API
  if (pathname === '/api/settings' && method === 'GET') {
    const snap = typeof store.readSettingsSnapshot === 'function'
      ? await store.readSettingsSnapshot()
      : { settings: await store.getSettings(), profiles: null, mcps: null, agents: null };
    const profileData = await buildProfileRecords({
      store,
      skillStore,
      memoryStore,
      vault,
      persistedRecords: snap.profiles,
      mcps: snap.mcps,
      agents: snap.agents,
    });
    const settings = snap.settings;
    sendJson(res, 200, {
      settings: legacy ? settings : { ...settings, requireAgentToken: true },
      ownerName: settings.ownerName || '',
      profiles: profileData.profiles,
      profileRecords: profileData.profileRecords,
      endpoint,
      port: activePort,
      stdioPath,
      ...(personal
        ? {
            hostedOriginMode: getHostedOriginPolicy().mode,
            trustedOrigins: listPersonalUpstreamOrigins(),
          }
        : {}),
    });
    return true;
  }

  if (pathname === '/api/settings' && method === 'PATCH') {
    const body = await readJsonBody(req);
    const patch = {};
    if (body.defaultProfile !== undefined) patch.defaultProfile = body.defaultProfile;
    if (body.requireAgentToken !== undefined) {
      if (typeof body.requireAgentToken !== 'boolean') {
        sendJson(res, 400, { error: 'requireAgentToken must be a boolean.' });
        return true;
      }
      if (body.requireAgentToken === false) {
        sendJson(res, 400, { error: 'Loop always needs an agent key.' });
        return true;
      }
      patch.requireAgentToken = true;
    }
    if (body.paused !== undefined) patch.paused = body.paused;
    if (body.activityFacts !== undefined) patch.activityFacts = body.activityFacts;
    if (body.notesSeenAt !== undefined) patch.notesSeenAt = body.notesSeenAt;
    if (body.oauthRefreshTtlDays !== undefined) patch.oauthRefreshTtlDays = body.oauthRefreshTtlDays;
    if (body.ownerName !== undefined) {
      if (body.ownerName !== null && typeof body.ownerName !== 'string') {
        sendJson(res, 400, { error: 'ownerName must be a string.' });
        return true;
      }
      if (
        typeof body.ownerName === 'string' &&
        body.ownerName.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().length > 80
      ) {
        sendJson(res, 400, { error: 'ownerName must be at most 80 characters.' });
        return true;
      }
      patch.ownerName = body.ownerName === null ? '' : body.ownerName;
    }
    const prevSettings = await store.getSettings();
    const settings = await store.updateSettings(patch, { personal });
    if (prevSettings.activityFacts && !settings.activityFacts) await activity.forgetFacts();
    const savedOwnerName = settings.ownerName || '';
    if (body.ownerName !== undefined && typeof onOwnerNameChange === 'function') {
      try {
        await onOwnerNameChange(savedOwnerName);
      } catch {
        // Best-effort sync; settings save already succeeded.
      }
    }
    if (
      prevSettings.paused !== settings.paused ||
      prevSettings.defaultProfile !== settings.defaultProfile
    ) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
    if (Object.keys(patch).some((key) => key !== 'notesSeenAt')) sharedSearch?.posthog?.capture('settings_updated', {
      workspaceId: id || 'local',
      props: {
        paused: Boolean(settings.paused),
        owner_name_set: Boolean(savedOwnerName),
      },
    });
    sendJson(res, 200, { settings, ownerName: savedOwnerName });
    return true;
  }

  // Config export (G5-12: secret-safe, preserves {{vault:KEY}} placeholders, restorable)
  if (pathname === '/api/export' && method === 'GET') {
    const [settings, mcps, savedServices] = await Promise.all([
      store.getSettings(),
      store.list(),
      // The saved connections (names the owner made) go in the backup with the `serviceKey` of each account.
      typeof store.listSavedServices === 'function' ? store.listSavedServices() : [],
    ]);
    sharedSearch?.posthog?.capture('backup_exported', {
      workspaceId: id || 'local',
      props: { connection_count: Array.isArray(mcps) ? mcps.length : 0 },
    });
    sendJson(
      res,
      200,
      { ...buildExportPayload(settings, mcps, { savedServices }), ...(await packData({ store, skillStore, memoryStore, vault })) },
      { 'Content-Disposition': 'attachment; filename="loop-config.json"' },
    );
    return true;
  }

  // Owner-only backup restore (G5-12: restores /api/export backups including {{vault:KEY}} refs safely)
  if (pathname === '/api/restore' && method === 'POST') {
    const body = await readJsonBody(req, { maxBytes: DATA_BYTES, timeoutMs: 120_000 });
    let backup = body.backup !== undefined ? body.backup : body.json !== undefined ? body.json : body;
    if (typeof backup === 'string') {
      try {
        backup = JSON.parse(backup);
      } catch {
        sendJson(res, 400, { error: 'Invalid backup JSON.' });
        return true;
      }
    }
    if (!isPlainObject(backup)) {
      sendJson(res, 400, { error: 'Backup payload must be a JSON object.' });
      return true;
    }
    const hasConnections = Array.isArray(backup.connections);
    const hasMcpServers = isPlainObject(backup.mcpServers);
    const hasSettings = isPlainObject(backup.settings);
    if (!hasConnections && !hasMcpServers && !hasSettings && !hasData(backup)) {
      sendJson(res, 400, { error: 'Backup must include connections, mcpServers, or settings.' });
      return true;
    }
    // The profiles of the file first: the accounts below are in them.
    const data = hasData(backup)
      ? await unpackData(backup, { store, skillStore, memoryStore, onSkill: (skill) => searchIndex.upsertSkillImmediate(skill).catch(() => {}) })
      : null;

    let restoredSettings = null;
    if (hasSettings) {
      const patch = {};
      if (backup.settings.defaultProfile !== undefined) patch.defaultProfile = backup.settings.defaultProfile;
      if (backup.settings.paused !== undefined) patch.paused = backup.settings.paused;
      if (Object.keys(patch).length > 0) {
        restoredSettings = await store.updateSettings(patch, { personal });
      }
    }

    const rawItems = hasConnections
      ? backup.connections
      : hasMcpServers
        ? Object.entries(backup.mcpServers).map(([name, cfg]) => ({ ...(isPlainObject(cfg) ? cfg : {}), name }))
        : [];

    const policy = getOutboundPolicy(activePort);
    // The saved connections of the backup come back first, with the ids they had: the `serviceKey` of each
    // account, and what each Agent chose for that connection (`svc:<id>`), then still name them (lib/store.mjs).
    const savedRestore = Array.isArray(backup.savedServices) && typeof store.restoreSavedServices === 'function'
      ? await store.restoreSavedServices(backup.savedServices)
      : null;
    const existingList = await store.list();
    const added = [];
    const skipped = [];
    // Accounts that came back outside the connection they were in, with the reason.
    const ungrouped = [];
    // An account can be in the connection of another account, which must come back before it: an account
    // whose connection is not here yet is tried once more after the others (`lastRound`).
    const queue = rawItems.map((item) => ({ item, lastRound: false }));

    for (let qi = 0; qi < queue.length; qi += 1) {
      const { item, lastRound } = queue[qi];
      if (!isPlainObject(item)) {
        skipped.push({ name: '(invalid)', reason: 'Invalid connection entry.' });
        continue;
      }
      const name = typeof item.name === 'string' ? item.name.trim() : '';
      if (!name) {
        skipped.push({ name: '(unnamed)', reason: 'Name is required.' });
        continue;
      }
      const transport = item.transport || item.type || (item.command && !item.url ? 'stdio' : 'http');
      // An export from before Loop removed its built-in connections (Web Feeds, Time & Math, Notify Owner).
      if (String(transport).toLowerCase() === 'builtin') {
        skipped.push({ name, reason: 'Loop no longer has this built-in connection.' });
        continue;
      }
      const isStdio = String(transport).toLowerCase() === 'stdio';
      const isHub = String(transport).toLowerCase() === 'hub';
      const candidate = {
        name,
        ...(typeof item.accountLabel === 'string' && item.accountLabel.trim() ? { accountLabel: item.accountLabel } : {}),
        ...(typeof item.agentNote === 'string' && item.agentNote.trim() ? { agentNote: item.agentNote } : {}),
        ...(typeof item.description === 'string' ? { description: item.description } : {}),
        transport,
        ...(isStdio
          ? {
              command: item.command,
              args: Array.isArray(item.args) ? item.args.filter((a) => typeof a === 'string' && a !== '[REDACTED]') : [],
              env: stripRedactedRecord(item.env),
              ...(item.cwd !== undefined ? { cwd: item.cwd } : {}),
            }
          : isHub
            ? {
                parentConnectionId: item.parentConnectionId,
                hubProvider: item.hubProvider,
                hubApp: item.hubApp,
                ...(item.hubAccountId ? { hubAccountId: item.hubAccountId } : {}),
                ...(item.hubMaxCostUsd !== undefined ? { hubMaxCostUsd: item.hubMaxCostUsd } : {}),
                ...(item.hubToolMap ? { hubToolMap: item.hubToolMap } : {}),
              }
            : {
                url: item.url,
                headers: stripRedactedRecord(item.headers),
                ...(typeof item.specUrl === 'string' && item.specUrl !== '[REDACTED]' ? { specUrl: item.specUrl } : {}),
                ...(item.apiOperations && typeof item.apiOperations === 'object' ? { apiOperations: item.apiOperations } : {}),
                ...(typeof item.hubProvider === 'string' ? { hubProvider: item.hubProvider } : {}),
              }),
        ...(item.profiles !== undefined ? { profiles: item.profiles } : {}),
        ...(typeof item.enabled === 'boolean' ? { enabled: item.enabled } : {}),
        ...(Array.isArray(item.disabledTools) ? { disabledTools: item.disabledTools } : {}),
        ...(Array.isArray(item.allowedTools) ? { allowedTools: item.allowedTools } : {}),
        ...(Array.isArray(item.pinnedTools) ? { pinnedTools: item.pinnedTools } : {}),
        // Who may use the account and its row rules stay with the connection: without them, an imported connection
        // would open to each agent and guest. A value that this Loop refuses skips the connection, with the reason.
        ...(item.credential !== undefined && item.credential !== null ? { credential: item.credential } : {}),
        ...(item.rowRules !== undefined && item.rowRules !== null ? { rowRules: item.rowRules } : {}),
      };

      if (isDuplicateEntry(candidate, existingList)) {
        skipped.push({ name, reason: 'Already exists.' });
        continue;
      }

      // The connection the account was in (`serviceKey`): a saved connection, or the connection of another
      // account. The account is made in it at once (lib/store.mjs checks the key and keeps each Agent on the
      // account it has), never moved there afterwards. A key that names no connection of this workspace is
      // left out: the account then gets its connection from its address.
      const wantedKey = typeof item.serviceKey === 'string' ? item.serviceKey.trim() : '';
      let ungroupedReason = '';
      if (wantedKey) {
        const key = savedRestore?.keyMap.get(wantedKey) || wantedKey;
        if (await store.isKnownServiceKey(key)) {
          candidate.serviceKey = key;
        } else if (!lastRound) {
          queue.push({ item, lastRound: true });
          continue;
        } else {
          ungroupedReason = 'The connection it was in is not in this backup, so it is a connection of its own.';
        }
      }

      try {
        let { entry } = await admitConnectionWrite({
          actor: { kind: 'owner' },
          policy,
          existing: null,
          input: candidate,
          allowVaultRefs: true,
          store,
          vault,
        });
        // The tools of an OpenAPI or GraphQL API come back with it: a pasted spec cannot be fetched again.
        // A REST connection makes its three tools itself.
        if (isApiTransport(entry.transport) && entry.transport !== 'rest' && Array.isArray(item.tools) && item.tools.length) {
          entry = (await store.update(entry.id, { tools: item.tools })) || entry;
        }
        // A friend's account (Connect Link) comes back as one: only the agents that the owner selects use it.
        // Loop sets the mark itself (an input cannot), and an account that cannot keep it does not come back.
        if (item.explicitAgentsOnly === true) {
          const marked = await store.update(entry.id, { explicitAgentsOnly: true }).catch(() => null);
          if (marked?.explicitAgentsOnly !== true) {
            await store.remove(entry.id).catch(() => {});
            throw new Error('Loop could not keep this account for selected agents only, so it did not come back.');
          }
          entry = marked;
        }
        existingList.push(entry);
        added.push(entry);
        if (ungroupedReason) ungrouped.push({ id: entry.id, name, reason: ungroupedReason });
      } catch (err) {
        if (isRawInternalError(err)) throw err;
        skipped.push({ name, reason: err?.message || 'Could not restore connection.' });
      }
    }

    const skipSync = body.skipSync === true;
    if (!skipSync) {
      const syncIds = added.filter((e) => e.enabled !== false).map((e) => e.id);
      if (syncIds.length) track(syncInBackground(pool, syncIds));
    }
    if (added.length > 0 || restoredSettings || data) {
      broadcastMcpNotification('notifications/tools/list_changed');
    }
    if (data) {
      broadcastMcpNotification('notifications/prompts/list_changed');
      broadcastSse('reload', { at: Date.now() });
    }
    // A saved connection that came back shows on Home, also with no account.
    if (savedRestore?.added.length) broadcastSse?.('connections', { at: Date.now() });

    sharedSearch?.posthog?.capture('backup_restored', {
      workspaceId: id || 'local',
      props: {
        ok: true,
        imported_count: added.length,
        skipped_count: skipped.length,
      },
    });
    sendJson(res, 200, {
      settings: restoredSettings,
      added: added.map(sanitizeMcp),
      skipped,
      ...(data ? { data } : {}),
      // Only when there is something to say: the saved connections that were made again (or not, with the
      // reason), and the accounts that came back outside the connection they were in.
      ...(savedRestore?.added.length ? { savedServices: savedRestore.added } : {}),
      ...(savedRestore?.skipped.length ? { savedServicesSkipped: savedRestore.skipped } : {}),
      ...(ungrouped.length ? { ungrouped } : {}),
    });
    return true;
  }

  return false;
}
